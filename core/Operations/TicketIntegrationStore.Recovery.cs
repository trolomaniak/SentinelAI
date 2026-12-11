using Microsoft.Data.Sqlite;
using SentinelAI.Contracts.Operations;
using SentinelAI.Core.Notifications;

namespace SentinelAI.Core.Operations;

internal sealed partial class TicketIntegrationStore
{
    internal static async Task<bool> IsFreshMigrationTargetAsync(SqliteConnection connection, SqliteTransaction transaction,
        CancellationToken token)
    {
        try
        {
            if (!await HasSchemaAsync(connection, transaction, token)) return true;
            await using var query = Command(connection, transaction, """
                SELECT (SELECT COUNT(*) FROM TicketIntegrationPolicy)=1
                    AND EXISTS (SELECT 1 FROM TicketIntegrationPolicy WHERE Singleton=1 AND Version>=1 AND Enabled=0
                        AND DestinationOrigin IS NULL AND ProtectedDestination IS NULL AND ProtectedSecret IS NULL)
                    AND NOT EXISTS (SELECT 1 FROM TicketDeliveries);
                """);
            return await query.ExecuteScalarAsync(token) is 1L;
        }
        catch (Exception exception) when (exception is InvalidDataException or SqliteException)
        {
            return false;
        }
    }

    internal static async Task ValidateBackupAsync(SqliteConnection connection, CancellationToken token)
    {
        if (!await HasSchemaAsync(connection, null, token)) return;
        long policyVersion;
        await using (var policy = Command(connection, null, """
            SELECT Singleton, Version, Enabled, DestinationOrigin, typeof(ProtectedDestination), length(ProtectedDestination),
                typeof(ProtectedSecret), length(ProtectedSecret) FROM TicketIntegrationPolicy LIMIT 2;
            """))
        await using (var row = await policy.ExecuteReaderAsync(token))
        {
            if (!await row.ReadAsync(token) || row.GetValue(0) is not 1L || row.GetValue(1) is not long version ||
                row.GetValue(2) is not long enabled || enabled is not (0 or 1) || row.GetValue(3) is not (string or DBNull) ||
                !ValidProtectedValue(row, 4) || !ValidProtectedValue(row, 6))
                throw InvalidHistory();
            var origin = row.IsDBNull(3) ? null : row.GetString(3);
            var hasDestination = !row.IsDBNull(5);
            var hasSecret = !row.IsDBNull(7);
            if (hasDestination != (origin is not null) || hasSecret && !hasDestination ||
                !OperationsContract.IsValid(new TicketIntegrationSettings(version, enabled == 1, origin, hasSecret)) ||
                origin is not null && !NotificationNetwork.IsValidWebhookUri(new Uri(origin)) ||
                await row.ReadAsync(token))
                throw InvalidHistory();
            policyVersion = version;
        }

        var deliveryIds = new HashSet<Guid>();
        var targets = new HashSet<(Guid CaseId, string Hash)>();
        await using var deliveries = Command(connection, null, """
            SELECT DeliveryId, t.CaseId, CaseVersion, PolicyVersion, t.Status, RequestedUtcTicks, CompletedUtcTicks, HttpStatus,
                DestinationHash, c.CaseId, COALESCE(d.Version, 1)
            FROM TicketDeliveries t LEFT JOIN ResponseCases c ON c.CaseId=t.CaseId
            LEFT JOIN ResponseCaseDetails d ON d.CaseId=t.CaseId LIMIT $limit;
            """, ("$limit", MaximumDeliveries + 1));
        await using var receiptRow = await deliveries.ExecuteReaderAsync(token);
        while (await receiptRow.ReadAsync(token))
        {
            var receipt = ReadDelivery(receiptRow);
            if (receiptRow.GetValue(8) is not string { Length: 64 } destinationHash ||
                !destinationHash.All(character => character is >= '0' and <= '9' or >= 'a' and <= 'f') ||
                receiptRow.IsDBNull(9) || receipt.PolicyVersion > policyVersion ||
                receiptRow.GetValue(10) is not long caseVersion || receipt.CaseVersion > caseVersion ||
                !deliveryIds.Add(receipt.DeliveryId) || !targets.Add((receipt.CaseId, destinationHash)) || deliveryIds.Count > MaximumDeliveries)
                throw InvalidHistory();
        }
    }

    internal static async Task PrepareForRecoveryAsync(SqliteConnection connection, SqliteTransaction transaction,
        DateTimeOffset now, CancellationToken token)
    {
        if (!await HasSchemaAsync(connection, transaction, token)) return;
        await using var disable = Command(connection, transaction, """
            UPDATE TicketIntegrationPolicy SET Enabled=0, DestinationOrigin=NULL, ProtectedDestination=NULL, ProtectedSecret=NULL,
                Version=CASE WHEN Version=9223372036854775807 THEN Version ELSE Version+1 END WHERE Singleton=1;
            """);
        await disable.ExecuteNonQueryAsync(token);
        await MarkInterruptedAsync(connection, transaction, now, token);
    }

    private async Task ReconcileInterruptedAsync(SqliteConnection connection, CancellationToken token)
    {
        await using var pending = Command(connection, null, "SELECT 1 FROM TicketDeliveries WHERE Status='sending' LIMIT 1;");
        if (await pending.ExecuteScalarAsync(token) is null || !await _outboundGate.WaitAsync(0, token)) return;
        try
        {
            // A send holds this gate through its final write. Any reservation left here has no active sender.
            await MarkInterruptedAsync(connection, null, time.GetUtcNow(), token);
        }
        finally { _outboundGate.Release(); }
    }

    private static async Task MarkInterruptedAsync(SqliteConnection connection, SqliteTransaction? transaction,
        DateTimeOffset now, CancellationToken token)
    {
        await using var interrupt = Command(connection, transaction, """
            UPDATE TicketDeliveries SET Status='unknown', CompletedUtcTicks=MAX(RequestedUtcTicks,$now), HttpStatus=NULL
            WHERE Status='sending';
            """, ("$now", now.UtcTicks));
        await interrupt.ExecuteNonQueryAsync(token);
    }

    private static async Task<bool> HasSchemaAsync(SqliteConnection connection, SqliteTransaction? transaction, CancellationToken token)
    {
        await using var query = Command(connection, transaction, """
            SELECT COUNT(*) FROM sqlite_schema WHERE type='table' AND name IN ('TicketIntegrationPolicy','TicketDeliveries');
            """);
        return await query.ExecuteScalarAsync(token) switch
        {
            0L => false,
            2L => true,
            _ => throw InvalidHistory()
        };
    }

    private static bool ValidProtectedValue(SqliteDataReader row, int typeOrdinal) => row.GetString(typeOrdinal) switch
    {
        "null" => row.IsDBNull(typeOrdinal + 1),
        "blob" => row.GetValue(typeOrdinal + 1) is long length && length is >= 1 and <= MaximumProtectedCredentialBytes,
        _ => false
    };

    private static InvalidDataException InvalidHistory() => new("Invalid ticket integration history.");
}
