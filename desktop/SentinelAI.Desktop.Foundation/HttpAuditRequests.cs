using System.IO.Compression;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SentinelAI.Contracts.Auditing;
using SentinelAI.Contracts.OperatorAccess;
using SentinelAI.Contracts.SecurityEvents;

namespace SentinelAI.Desktop.Foundation;

public sealed partial class HttpAuthenticationClient : IAuditClient
{
    private const int MaximumAuditResponseBytes = 256 * 1024;
    private const string DiagnosticsMediaType = "application/zip";

    public Task<DeviceReadResult<AuditPage>> GetAuditAsync(string? action, long? before, int limit,
        CancellationToken cancellationToken)
    {
        if (action is not null && !AuditContract.IsAction(action) || before is <= 0 ||
            limit is < 1 or > AuditContract.MaximumPageSize)
            return Task.FromResult(new DeviceReadResult<AuditPage>(DeviceReadOutcome.InvalidResponse));

        var path = FormattableString.Invariant($"api/admin/audit?limit={limit}");
        if (before is { } cursor) path += FormattableString.Invariant($"&before={cursor}");
        if (action is not null) path += "&action=" + Uri.EscapeDataString(action);
        return ReadDeviceResourceAsync(path, MaximumAuditResponseBytes,
            root => ParseAuditPage(root, action, before, limit), allowNotFound: false, cancellationToken,
            request =>
            {
                request.Headers.Add(AuditContract.CatalogHeader, AuditContract.ExtendedCatalog);
                request.Headers.Add(AuditContract.PolicyCatalogHeader, "1");
                request.Headers.Add(AuditContract.RecoveryHeader, "1");
                request.Headers.Add(AuditContract.TicketPolicyHeader, "1");
                request.Headers.Add(AuditContract.OperationsCatalogHeader, AuditContract.OperationsCatalog);
            });
    }

    private static AuditPage ParseAuditPage(JsonElement root, string? action, long? before, int limit)
    {
        var fields = CoverageFields(root, "items", "nextBefore");
        var items = fields["items"];
        if (items.ValueKind != JsonValueKind.Array || items.GetArrayLength() > limit)
            throw new InvalidResponseException();

        var returned = new List<AuditEntry>(items.GetArrayLength());
        var ids = new HashSet<Guid>();
        var upperBound = before;
        foreach (var item in items.EnumerateArray())
        {
            var entry = ParseAuditEntry(item);
            if (upperBound is { } bound && entry.Sequence >= bound ||
                action is not null && entry.Action != action || !ids.Add(entry.EventId))
                throw new InvalidResponseException();
            upperBound = entry.Sequence;
            returned.Add(entry);
        }

        var next = OptionalDeviceInteger(fields, "nextBefore", 1, long.MaxValue);
        if (next is { } cursor && (returned.Count == 0 || cursor != returned[^1].Sequence))
            throw new InvalidResponseException();
        return new(returned.AsReadOnly(), next);
    }

    private static AuditEntry ParseAuditEntry(JsonElement root)
    {
        var fields = CoverageFields(root, "eventId", "sequence", "occurredUtc", "action", "targetKind", "targetId", "actor", "outcome", "statusCode");
        var eventId = AuditId(fields["eventId"]) ?? throw new InvalidResponseException();
        var sequence = OptionalDeviceInteger(fields, "sequence", 1, long.MaxValue) ?? throw new InvalidResponseException();
        var occurred = CoverageDate(fields, "occurredUtc");
        var action = OptionalDeviceText(fields, "action", 64);
        var outcome = OptionalDeviceText(fields, "outcome", 32);
        var kind = OptionalDeviceText(fields, "targetKind", 32);
        var target = AuditId(fields["targetId"]);
        if (occurred <= DateTimeOffset.UnixEpoch || !AuditContract.IsAction(action) || !AuditContract.IsOutcome(outcome) ||
            fields["targetKind"].ValueKind != JsonValueKind.Null && !AuditContract.IsTargetKind(kind) || target.HasValue && kind is null)
            throw new InvalidResponseException();
        var actor = fields["actor"].ValueKind == JsonValueKind.Null ? null : ParseAuditActor(fields["actor"]);
        var status = (int?)OptionalDeviceInteger(fields, "statusCode", 100, 599);
        return new(eventId, sequence, occurred, action!, kind, target, actor, outcome!, status);
    }

    private static AuditActor ParseAuditActor(JsonElement root)
    {
        var fields = CoverageFields(root, "accountId", "username", "role");
        var name = OptionalDeviceText(fields, "username", AuditContract.MaximumActorNameLength);
        var role = OptionalDeviceText(fields, "role", 32);
        if (fields["username"].ValueKind != JsonValueKind.Null && !SecurityEventContract.IsBoundedText(name, AuditContract.MaximumActorNameLength) ||
            fields["role"].ValueKind != JsonValueKind.Null && !OperatorAccessContract.IsRole(role))
            throw new InvalidResponseException();
        return new(AuditId(fields["accountId"]), name, role);
    }

    private static Guid? AuditId(JsonElement value) => value.ValueKind switch
    {
        JsonValueKind.Null => null,
        JsonValueKind.String when value.TryGetGuid(out var id) && id != Guid.Empty => id,
        _ => throw new InvalidResponseException()
    };

    public async Task<DiagnosticsResult> GenerateDiagnosticsAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Operation operation;
        byte[] token;
        lock (_gate)
        {
            if (_disposed || _token is null) return new(DeviceReadOutcome.Unauthenticated);
            if (_time.GetUtcNow() >= _expiresAt)
            {
                ResetGenerationLocked();
                return new(DeviceReadOutcome.Unauthenticated);
            }
            operation = CreateOperationLocked(cancellationToken);
            token = _token.ToArray();
        }

        using (operation)
        {
            operation.Cancellation.CancelAfter(TimeSpan.FromSeconds(15));
            DiagnosticsDocument? unclaimed = null;
            try
            {
                DiagnosticsResult result;
                try
                {
                    result = await RequestDiagnosticsAsync(token, operation.Token).ConfigureAwait(false);
                    unclaimed = result.Document;
                }
                catch (DeviceReadTooLargeException) { result = new(DeviceReadOutcome.TooLarge); }
                catch (Exception exception) when (exception is InvalidResponseException or InvalidDataException)
                {
                    result = new(DeviceReadOutcome.InvalidResponse);
                }
                catch (Exception)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    result = new(DeviceReadOutcome.Unavailable);
                }

                cancellationToken.ThrowIfCancellationRequested();
                lock (_gate)
                {
                    if (_disposed || operation.Generation != _generation || _token is null)
                        return new(DeviceReadOutcome.Unauthenticated);
                    if (_time.GetUtcNow() >= _expiresAt)
                    {
                        ResetGenerationLocked();
                        return new(DeviceReadOutcome.Unauthenticated);
                    }
                    if (operation.Token.IsCancellationRequested) return new(DeviceReadOutcome.Unavailable);
                    if (result.Outcome is DeviceReadOutcome.Unauthenticated or DeviceReadOutcome.UntrustedConnection)
                        ResetGenerationLocked();
                    if (result.Outcome == DeviceReadOutcome.Success) unclaimed = null;
                    return result;
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(token);
                unclaimed?.Dispose();
            }
        }
    }

    private async Task<DiagnosticsResult> RequestDiagnosticsAsync(byte[] token, CancellationToken cancellationToken)
    {
        if (!await _trust.IsTrustedAsync(_origin, cancellationToken).ConfigureAwait(false))
            return new(DeviceReadOutcome.UntrustedConnection);

        cancellationToken.ThrowIfCancellationRequested();
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(_origin, "api/admin/diagnostics"));
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue(DiagnosticsMediaType));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Encoding.ASCII.GetString(token));
        try
        {
            using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            if (response.StatusCode == HttpStatusCode.Unauthorized) return new(DeviceReadOutcome.Unauthenticated);
            if (response.StatusCode is HttpStatusCode.RequestEntityTooLarge or HttpStatusCode.UnprocessableEntity)
                return new(DeviceReadOutcome.TooLarge);
            if (response.StatusCode != HttpStatusCode.OK) return new(DeviceReadOutcome.Unavailable);
            if (!string.Equals(response.Content.Headers.ContentType?.MediaType, DiagnosticsMediaType, StringComparison.OrdinalIgnoreCase))
                throw new InvalidResponseException();
            if (response.Content.Headers.ContentLength > AuditContract.MaximumDiagnosticBytes)
                throw new DeviceReadTooLargeException();

            var buffer = new byte[AuditContract.MaximumDiagnosticBytes + 1];
            try
            {
                using var stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
                var length = 0;
                while (length < buffer.Length)
                {
                    var count = await stream.ReadAsync(buffer.AsMemory(length), cancellationToken).ConfigureAwait(false);
                    if (count == 0) break;
                    length += count;
                }
                cancellationToken.ThrowIfCancellationRequested();
                if (length > AuditContract.MaximumDiagnosticBytes) throw new DeviceReadTooLargeException();
                InspectDiagnosticsArchive(buffer, length);
                cancellationToken.ThrowIfCancellationRequested();
                return new(DeviceReadOutcome.Success, new DiagnosticsDocument(buffer.AsSpan(0, length)));
            }
            finally { CryptographicOperations.ZeroMemory(buffer); }
        }
        finally { request.Headers.Authorization = null; }
    }

    private static void InspectDiagnosticsArchive(byte[] buffer, int length)
    {
        using var source = new MemoryStream(buffer, 0, length, writable: false);
        using var archive = new ZipArchive(source, ZipArchiveMode.Read);
        var parts = new HashSet<string>(StringComparer.Ordinal);
        long expanded = 0;
        foreach (var entry in archive.Entries)
        {
            var unixKind = (entry.ExternalAttributes >> 16) & 0xf000;
            if (entry.FullName is not ("core.json" or "audit-summary.json") || !parts.Add(entry.FullName) ||
                unixKind is not (0 or 0x8000) ||
                (entry.ExternalAttributes & ((int)FileAttributes.Directory | (int)FileAttributes.ReparsePoint)) != 0 ||
                entry.Length is < 1 or > AuditContract.MaximumDiagnosticBytes ||
                entry.CompressedLength is < 1 || entry.CompressedLength > length)
                throw new InvalidResponseException();
            expanded += entry.Length;
        }

        if (parts.Count != 2 || expanded > AuditContract.MaximumDiagnosticBytes) throw new InvalidResponseException();
    }
}
