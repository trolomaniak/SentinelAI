using System.Globalization;
using System.Security.Cryptography;
using Microsoft.Data.Sqlite;
using SentinelAI.Contracts.Notifications;
using SentinelAI.Contracts.Operations;
using SentinelAI.Contracts.ResponseCases;
using SentinelAI.Core.Notifications;

namespace SentinelAI.Core.Operations;

internal enum TicketSendOutcome { Recorded, NotFound, Conflict, Unavailable, Capacity }
internal sealed record TicketSendResult(TicketSendOutcome Outcome, TicketDeliveryView? Delivery = null);

internal sealed partial class TicketIntegrationStore
{
    private const string DeliveryColumns = "DeliveryId, CaseId, CaseVersion, PolicyVersion, Status, RequestedUtcTicks, CompletedUtcTicks, HttpStatus";

    internal async Task<TicketDeliveryPage> ListAsync(int offset, int limit, CancellationToken token)
    {
        if (!OperationsContract.IsPage(offset, limit))
            throw new ArgumentOutOfRangeException(nameof(limit));
        await using var connection = await OpenAsync(token);
        await ReconcileInterruptedAsync(connection, token);
        using var transaction = connection.BeginTransaction(deferred: true);
        var total = await CountAsync(connection, transaction, token);
        var items = new List<TicketDeliveryView>(limit);
        await using var query = Command(connection, transaction, $"""
            SELECT {DeliveryColumns} FROM TicketDeliveries ORDER BY RequestedUtcTicks DESC, DeliveryId LIMIT $limit OFFSET $offset;
            """, ("$limit", limit), ("$offset", offset));
        await using (var row = await query.ExecuteReaderAsync(token))
        {
            while (await row.ReadAsync(token)) items.Add(ReadDelivery(row));
        }
        await transaction.CommitAsync(token);
        return new(items.AsReadOnly(), total, offset, limit);
    }

    internal async Task<TicketSendResult> SendAsync(Guid deliveryId, TicketDeliveryRequest input, CancellationToken token)
    {
        if (deliveryId == Guid.Empty || input.CaseId == Guid.Empty || input.ExpectedCaseVersion < 1 || input.ExpectedPolicyVersion < 1)
            throw new ArgumentException("Invalid ticket delivery request.");

        await using (var connection = await OpenAsync(token))
        {
            await ReconcileInterruptedAsync(connection, token);
            var replay = await FindAsync(connection, null, deliveryId, token);
            if (replay is not null) return Replay(replay, input);
        }
        if (!await _outboundGate.WaitAsync(0, token)) return new(TicketSendOutcome.Conflict);
        try
        {
            var admission = await ReserveAsync(deliveryId, input, token);
            if (admission is not { Payload: { } payload, Destination: { } destination }) return admission.Result;
            using (destination)
            {
                // A disconnected Desktop cannot cancel an admitted attempt or cause it to be sent again.
                // Core shutdown and the fixed deadline still bound the attempt, and completion has its own budget.
                using var deadline = CancellationTokenSource.CreateLinkedTokenSource(lifetime.ApplicationStopping);
                deadline.CancelAfter(TimeSpan.FromSeconds(25));
                TicketTransportResult result;
                try { result = await sender.SendTicketAsync(payload, destination, deadline.Token); }
                catch (Exception) { result = new("unknown"); }
                var accepted = admission.Result.Delivery!;
                var completed = time.GetUtcNow().ToUniversalTime();
                var receipt = accepted with
                {
                    Status = result.Status,
                    HttpStatus = result.HttpStatus,
                    CompletedUtc = completed < accepted.RequestedUtc ? accepted.RequestedUtc : completed
                };
                if (!OperationsContract.IsValid(receipt)) receipt = receipt with { Status = "unknown", HttpStatus = null };
                return await CompleteAsync(receipt);
            }
        }
        finally { _outboundGate.Release(); }
    }

    private async Task<Reservation> ReserveAsync(Guid deliveryId, TicketDeliveryRequest input, CancellationToken token)
    {
        await using var connection = await OpenAsync(token);
        using var transaction = connection.BeginTransaction(deferred: false);
        var replay = await FindAsync(connection, transaction, deliveryId, token);
        if (replay is not null) return new(Replay(replay, input));

        var policy = await ReadPolicyAsync(connection, transaction, token);
        if (policy.Version != input.ExpectedPolicyVersion) return new(new(TicketSendOutcome.Conflict));
        if (!policy.Enabled || !protection.IsSupported || lifetime.ApplicationStopping.IsCancellationRequested)
            return new(new(TicketSendOutcome.Unavailable));
        var responseCase = await ReadCaseAsync(connection, transaction, input.CaseId, token);
        if (responseCase is null) return new(new(TicketSendOutcome.NotFound));
        if (responseCase.Version != input.ExpectedCaseVersion) return new(new(TicketSendOutcome.Conflict));
        if (await CountAsync(connection, transaction, token) >= MaximumDeliveries) return new(new(TicketSendOutcome.Capacity));

        var destination = ReadDestination(policy);
        if (destination is null) return new(new(TicketSendOutcome.Unavailable));
        var reserved = false;
        try
        {
            var targetHash = DestinationHash(destination.WebhookUri!);
            var requested = time.GetUtcNow().ToUniversalTime();
            await using var insert = Command(connection, transaction, """
                INSERT INTO TicketDeliveries(DeliveryId, CaseId, CaseVersion, PolicyVersion, DestinationHash, Status, RequestedUtcTicks)
                VALUES ($id, $case, $caseVersion, $policyVersion, $target, 'sending', $now)
                ON CONFLICT(CaseId, DestinationHash) DO NOTHING;
                """, ("$id", deliveryId.ToString("D")), ("$case", input.CaseId.ToString("D")),
                ("$caseVersion", responseCase.Version), ("$policyVersion", policy.Version),
                ("$target", targetHash), ("$now", requested.UtcTicks));
            if (await insert.ExecuteNonQueryAsync(token) != 1) return new(new(TicketSendOutcome.Conflict));
            await transaction.CommitAsync(token);
            reserved = true;
            return new(new(TicketSendOutcome.Recorded, new(deliveryId, input.CaseId, responseCase.Version, policy.Version,
                "sending", requested, null, null)), new(deliveryId, input.CaseId, responseCase.Version, responseCase.Status, responseCase.DueDate), destination);
        }
        finally { if (!reserved) destination.Dispose(); }
    }

    private async Task<TicketSendResult> CompleteAsync(TicketDeliveryView receipt)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        await using var connection = await OpenAsync(deadline.Token);
        await using var complete = Command(connection, null, """
            UPDATE TicketDeliveries SET Status=$status, CompletedUtcTicks=$now, HttpStatus=$http
            WHERE DeliveryId=$id AND Status='sending';
            """, ("$id", receipt.DeliveryId.ToString("D")), ("$status", receipt.Status),
            ("$now", receipt.CompletedUtc!.Value.UtcTicks), ("$http", receipt.HttpStatus));
        if (await complete.ExecuteNonQueryAsync(deadline.Token) != 1)
            throw new InvalidDataException("Ticket delivery completion is unavailable.");
        return new(TicketSendOutcome.Recorded, receipt);
    }

    private static TicketSendResult Replay(TicketDeliveryView receipt, TicketDeliveryRequest input) =>
        receipt.CaseId == input.CaseId && receipt.CaseVersion == input.ExpectedCaseVersion && receipt.PolicyVersion == input.ExpectedPolicyVersion
            ? new(TicketSendOutcome.Recorded, receipt) : new(TicketSendOutcome.Conflict);

    private static async Task<TicketDeliveryView?> FindAsync(SqliteConnection connection, SqliteTransaction? transaction,
        Guid id, CancellationToken token)
    {
        await using var query = Command(connection, transaction, $"""
            SELECT {DeliveryColumns} FROM TicketDeliveries WHERE DeliveryId=$id;
            """, ("$id", id.ToString("D")));
        await using var row = await query.ExecuteReaderAsync(token);
        return await row.ReadAsync(token) ? ReadDelivery(row) : null;
    }

    private static TicketDeliveryView ReadDelivery(SqliteDataReader row)
    {
        var id = RequiredGuid(row, 0);
        var caseId = RequiredGuid(row, 1);
        if (row.GetValue(2) is not long caseVersion || row.GetValue(3) is not long policyVersion ||
            row.GetValue(4) is not string status || ReadTime(row, 5) is not { } requested)
            throw InvalidHistory();
        var httpStatus = row.GetValue(7) switch
        {
            DBNull => (int?)null,
            long number when number is >= 100 and <= 599 => (int)number,
            _ => throw InvalidHistory()
        };
        var receipt = new TicketDeliveryView(id, caseId, caseVersion, policyVersion, status, requested, ReadTime(row, 6), httpStatus);
        return OperationsContract.IsValid(receipt) ? receipt : throw InvalidHistory();
    }

    private static Guid RequiredGuid(SqliteDataReader row, int ordinal) => row.GetValue(ordinal) is string text &&
        Guid.TryParseExact(text, "D", out var value) && value != Guid.Empty && text == value.ToString("D")
            ? value : throw InvalidHistory();

    private static DateTimeOffset? ReadTime(SqliteDataReader row, int ordinal) => row.GetValue(ordinal) switch
    {
        DBNull => null,
        long ticks when ticks > DateTimeOffset.UnixEpoch.UtcTicks && ticks <= DateTimeOffset.MaxValue.UtcTicks => new(ticks, TimeSpan.Zero),
        _ => throw InvalidHistory()
    };

    private static async Task<long> CountAsync(SqliteConnection connection, SqliteTransaction transaction, CancellationToken token)
    {
        await using var query = Command(connection, transaction, "SELECT COUNT(*) FROM TicketDeliveries;");
        return (long)(await query.ExecuteScalarAsync(token))!;
    }

    private static async Task<CaseMetadata?> ReadCaseAsync(SqliteConnection connection, SqliteTransaction transaction,
        Guid caseId, CancellationToken token)
    {
        await using var query = Command(connection, transaction, """
            SELECT COALESCE(d.Version, 1), COALESCE(d.Status, 'open'), d.DueDate
            FROM ResponseCases c LEFT JOIN ResponseCaseDetails d ON d.CaseId=c.CaseId WHERE c.CaseId=$case;
            """, ("$case", caseId.ToString("D")));
        await using var row = await query.ExecuteReaderAsync(token);
        if (!await row.ReadAsync(token)) return null;
        var status = row.GetString(1);
        if (!ResponseCaseContract.IsCaseStatus(status)) throw new InvalidDataException("Invalid ticket case status.");
        DateOnly? dueDate = null;
        if (!row.IsDBNull(2))
        {
            if (!DateOnly.TryParseExact(row.GetString(2), "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var parsed))
                throw new InvalidDataException("Invalid ticket case due date.");
            dueDate = parsed;
        }
        return new(row.GetInt64(0), status, dueDate);
    }

    private NotificationDestination? ReadDestination(Policy policy)
    {
        if (policy.ProtectedDestination is null || policy.ProtectedSecret is null) return null;
        byte[] destinationBytes = [];
        byte[]? secret = null;
        try
        {
            destinationBytes = protection.Unprotect(policy.ProtectedDestination);
            if (destinationBytes.Length is < 1 or > MaximumDestinationLength ||
                !TryReadDestination(StrictUtf8.GetString(destinationBytes), out var uri) ||
                !string.Equals(uri!.GetLeftPart(UriPartial.Authority), policy.DestinationOrigin, StringComparison.Ordinal))
                return null;
            secret = protection.Unprotect(policy.ProtectedSecret);
            if (secret.Length is < WebhookSigningKey.MinimumStoredBytes or > WebhookSigningKey.MaximumBytes) return null;
            var destination = new NotificationDestination("webhook", uri, secret);
            secret = null;
            return destination;
        }
        catch (Exception exception) when (exception is CryptographicException or System.Text.DecoderFallbackException)
        {
            return null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(destinationBytes);
            if (secret is not null) CryptographicOperations.ZeroMemory(secret);
        }
    }

    private static string DestinationHash(Uri uri)
    {
        var bytes = StrictUtf8.GetBytes(uri.AbsoluteUri);
        try { return Convert.ToHexStringLower(SHA256.HashData(bytes)); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    private sealed record Reservation(TicketSendResult Result, TicketWebhookPayload? Payload = null, NotificationDestination? Destination = null);
    private sealed record CaseMetadata(long Version, string Status, DateOnly? DueDate);
}
