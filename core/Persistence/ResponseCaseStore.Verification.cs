using Microsoft.Data.Sqlite;
using SentinelAI.Contracts.ResponseCases;
using SentinelAI.Contracts.SecurityEvents;

namespace SentinelAI.Core.Persistence;

internal sealed record ResponseCaseVerificationWriteResult(ResponseCaseWriteOutcome Outcome,
    ResponseCaseVerificationWorkspace? Workspace = null);

internal sealed partial class ResponseCaseStore
{
    internal async Task<ResponseCaseVerificationWorkspace?> FindVerificationAsync(Guid caseId,
        CancellationToken cancellationToken = default)
    {
        await using var connection = await OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction(deferred: true);
        return await ReadVerificationAsync(connection, transaction, caseId, time.GetUtcNow(), cancellationToken);
    }

    internal async Task<ResponseCaseVerificationWriteResult> RequestVerificationAsync(Guid caseId, long expected,
        Guid alertId, string actor, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(actor);
        await using var connection = await OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction(deferred: false);
        var now = time.GetUtcNow();
        var row = await ReadCaseAsync(connection, transaction, caseId, now, cancellationToken);
        if (row is null)
            return new(ResponseCaseWriteOutcome.NotFound);
        if (row.Summary.Version != expected)
            return new(ResponseCaseWriteOutcome.Conflict);

        var targets = await ReadVerificationTargetsAsync(connection, transaction, caseId, cancellationToken);
        var target = targets.Find(item => item.AlertId == alertId);
        if (target is not { IsActive: true, EndpointId: { } endpointId, RuleId: { } ruleId, LastObservedUtc: not null } ||
            !ResponseCaseVerificationEvidence.IsSupported(ruleId))
            return new(ResponseCaseWriteOutcome.MissingLink);

        // Record the last collection already visible in this write transaction, even if UTC rolled back.
        var baseline = await ResponseCaseVerificationEvidence.ReadBaselineAsync(connection, transaction, endpointId, ruleId,
            cancellationToken);
        await using var write = Command(connection, transaction, """
            INSERT INTO ResponseCaseVerificationRequests (CaseId, AlertId, RequestedUtcTicks, RequestedBy, BaselineCollectedUtcTicks)
            VALUES ($case, $alert, $now, $actor, $baseline)
            ON CONFLICT(CaseId, AlertId) DO UPDATE SET RequestedUtcTicks = excluded.RequestedUtcTicks,
                RequestedBy = excluded.RequestedBy, BaselineCollectedUtcTicks = excluded.BaselineCollectedUtcTicks;
            """, ("$case", caseId.ToString("D")), ("$alert", alertId.ToString("D")), ("$now", now.UtcTicks),
            ("$actor", actor), ("$baseline", baseline));
        await write.ExecuteNonQueryAsync(cancellationToken);
        if (!await RecordAsync(connection, transaction, caseId, row,
                new(checked(expected + 1), now, actor, new("verification", TargetId: alertId)), cancellationToken))
            return new(ResponseCaseWriteOutcome.Capacity);
        await SaveDetailsAsync(connection, transaction, caseId, CurrentInput(row.Summary), checked(expected + 1), now,
            cancellationToken);

        var workspace = await ReadVerificationAsync(connection, transaction, caseId, now, cancellationToken)
            ?? throw new InvalidOperationException("Response case was not found inside its verification write transaction.");
        await transaction.CommitAsync(cancellationToken);
        return new(ResponseCaseWriteOutcome.Saved, workspace);
    }

    private async Task<ResponseCaseVerificationWorkspace?> ReadVerificationAsync(SqliteConnection connection,
        SqliteTransaction transaction, Guid caseId, DateTimeOffset now, CancellationToken cancellationToken)
    {
        var detail = await ReadDetailAsync(connection, transaction, caseId, now, cancellationToken);
        if (detail is null)
            return null;

        var targets = await ReadVerificationTargetsAsync(connection, transaction, caseId, cancellationToken);
        var checks = new List<ResponseCaseRemediationCheck>(targets.Count);
        foreach (var target in targets)
        {
            var evidence = await AssessVerificationTargetAsync(connection, transaction, target, now, cancellationToken);
            checks.Add(new ResponseCaseRemediationCheck(target.AlertId, target.EndpointId, target.RuleId, target.Title,
                evidence.Status, target.RequestedUtc, target.RequestedBy, evidence.CollectedUtc, evidence.ReceivedUtc));
        }

        return new ResponseCaseVerificationWorkspace(detail, now, checks);
    }

    private Task<ResponseCaseVerificationEvidenceResult> AssessVerificationTargetAsync(SqliteConnection connection,
        SqliteTransaction transaction, VerificationTarget target, DateTimeOffset now, CancellationToken cancellationToken)
    {
        if (target is not { IsActive: true, EndpointId: { } endpointId, RuleId: { } ruleId, LastObservedUtc: { } lastObservedUtc })
            return Task.FromResult(new ResponseCaseVerificationEvidenceResult("unavailable"));
        if (!ResponseCaseVerificationEvidence.IsSupported(ruleId))
            return Task.FromResult(new ResponseCaseVerificationEvidenceResult("unsupported"));
        if (target.RequestedUtc is not { } requestedUtc)
            return Task.FromResult(new ResponseCaseVerificationEvidenceResult("notRequested"));

        return ResponseCaseVerificationEvidence.ReadAsync(connection, transaction, endpointId, ruleId, requestedUtc,
            target.BaselineCollectedUtcTicks, lastObservedUtc, now, risk.InventoryFreshForHours, cancellationToken);
    }

    private static async Task<List<VerificationTarget>> ReadVerificationTargetsAsync(SqliteConnection connection,
        SqliteTransaction transaction, Guid caseId, CancellationToken cancellationToken)
    {
        await using var query = Command(connection, transaction, """
            SELECT l.TargetId, a.EndpointId, a.RuleId, a.Title, a.LastObservedUtcTicks,
                   (e.EndpointId IS NOT NULL AND e.RemovedUtcTicks IS NULL) AS IsActive,
                   v.RequestedUtcTicks, v.RequestedBy, v.BaselineCollectedUtcTicks
            FROM ResponseCaseLinks l
            LEFT JOIN TrackedAlerts a ON a.AlertId = l.TargetId
            LEFT JOIN EndpointEnrollments e ON e.EndpointId = a.EndpointId
            LEFT JOIN ResponseCaseVerificationRequests v ON v.CaseId = l.CaseId AND v.AlertId = l.TargetId
            WHERE l.CaseId = $case AND l.Kind = 'alert'
            ORDER BY l.TargetId
            LIMIT $limit;
            """, ("$case", caseId.ToString("D")), ("$limit", ResponseCaseContract.MaximumLinks));
        return await ReadRowsAsync(query, ReadVerificationTarget, cancellationToken);
    }

    private static VerificationTarget ReadVerificationTarget(SqliteDataReader reader)
    {
        var alertId = ReadId(reader, 0);
        var rule = ReadOptionalText(reader, 2);
        var requestedUtc = ReadOptionalVerificationUtc(reader, 6);
        var requestedBy = requestedUtc is not null ? ReadOptionalText(reader, 7) : null;
        var baseline = reader.IsDBNull(8) ? (long?)null : reader.GetInt64(8);
        if (!Guid.TryParseExact(ReadOptionalText(reader, 1), "D", out var endpointId) || endpointId == Guid.Empty ||
            !SecurityEventContract.IsBoundedText(rule, 64))
            return new(alertId, null, null, null, null, false, requestedUtc, requestedBy, baseline);

        var title = ReadOptionalText(reader, 3);
        return new VerificationTarget(alertId, endpointId, rule, SecurityEventContract.IsBoundedText(title, 256) ? title : null,
            ReadOptionalVerificationUtc(reader, 4), reader.GetBoolean(5), requestedUtc, requestedBy, baseline);
    }

    private static DateTimeOffset? ReadOptionalVerificationUtc(SqliteDataReader reader, int ordinal)
    {
        if (reader.IsDBNull(ordinal)) return null;
        var ticks = reader.GetInt64(ordinal);
        return ticks > 0 && ticks <= DateTimeOffset.MaxValue.Ticks ? new DateTimeOffset(ticks, TimeSpan.Zero) : null;
    }

    private sealed record VerificationTarget(Guid AlertId, Guid? EndpointId, string? RuleId, string? Title,
        DateTimeOffset? LastObservedUtc, bool IsActive, DateTimeOffset? RequestedUtc, string? RequestedBy,
        long? BaselineCollectedUtcTicks);
}
