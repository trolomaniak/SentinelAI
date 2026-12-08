using System.Globalization;
using Microsoft.Data.Sqlite;
using SentinelAI.Contracts.ResponseCases;
using SentinelAI.Contracts.RiskHistory;
using SentinelAI.Core.History;
using SentinelAI.Core.Persistence;

namespace SentinelAI.Core.Reports;

internal sealed class PilotReportReadStore(AdminStore admins, RiskScoringOptions options, TimeProvider time)
{
    internal const int MaximumVerificationCountPerPeriod = 1000;

    internal static bool IsValidPeriods(ReportPeriod? baseline, ReportPeriod? comparison) =>
        baseline is { IsValid: true } && comparison is { IsValid: true } && baseline.To < comparison.From &&
        baseline.To.DayNumber - baseline.From.DayNumber < RiskHistoryContract.RetentionDays &&
        comparison.To.DayNumber - comparison.From.DayNumber < RiskHistoryContract.RetentionDays;

    internal async Task<PilotOutcomeReport> GenerateAsync(ReportPeriod baseline, ReportPeriod comparison,
        CancellationToken cancellationToken = default)
    {
        if (!IsValidPeriods(baseline, comparison))
            throw new ArgumentException("Pilot report periods must be valid, ordered and non-overlapping.");

        var now = time.GetUtcNow().ToUniversalTime();
        await using var connection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = admins.DatabasePath, Mode = SqliteOpenMode.ReadOnly, DefaultTimeout = 30
        }.ToString());
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction(deferred: true);

        var restoreUtc = await ReadRestoreUtcAsync(connection, transaction, now, cancellationToken);
        var before = await ReadWindowAsync(connection, transaction, baseline, now, restoreUtc, cancellationToken);
        var after = await ReadWindowAsync(connection, transaction, comparison, now, restoreUtc, cancellationToken);
        var risk = await CompareAsync(connection, transaction, before.LatestCapture, after.LatestCapture, restoreUtc, cancellationToken);
        transaction.Commit();
        return new PilotOutcomeReport(now, before, after, risk) { LatestRestoreUtc = restoreUtc };
    }

    private async Task<PilotReportWindow> ReadWindowAsync(SqliteConnection connection, SqliteTransaction transaction,
        ReportPeriod period, DateTimeOffset now, DateTimeOffset? restoreUtc, CancellationToken cancellationToken)
    {
        var points = await RiskHistoryStore.ReadReportPointsAsync(connection, transaction, period.StartUtc,
            period.EndExclusiveUtc, now, cancellationToken);
        var latest = points.LastOrDefault();
        var capture = latest is null ? null : new PilotRiskCapture(latest.CapturedUtc, latest.EndpointCount!.Value,
            latest.Score, latest.RawScore, latest.PolicyVersion, latest.PolicyFingerprint);
        var verification = await ReadVerificationAsync(connection, transaction, period, now, restoreUtc, cancellationToken);
        return new PilotReportWindow(period, points.Count, capture, verification);
    }

    private static async Task<PilotRiskComparison> CompareAsync(SqliteConnection connection, SqliteTransaction transaction,
        PilotRiskCapture? before, PilotRiskCapture? after, DateTimeOffset? latestRestoreUtc, CancellationToken cancellationToken)
    {
        if (before is null || after is null)
            return new("missingCapture", null, null, null, null, null, null, null, null, null, []);

        var baselineScores = await ReadScoresAsync(connection, transaction, before, cancellationToken);
        var comparisonScores = await ReadScoresAsync(connection, transaction, after, cancellationToken);
        var pairedIds = baselineScores.Keys.Intersect(comparisonScores.Keys).Order().ToArray();
        var pairedCount = pairedIds.Length;
        var baselineOnly = baselineScores.Count - pairedCount;
        var comparisonOnly = comparisonScores.Count - pairedCount;
        // Core can capture the restored database before the offline restore records its successful commit.
        var restoreUtc = latestRestoreUtc >= before.CapturedUtc ? latestRestoreUtc : null;
        var status = restoreUtc.HasValue ? "restored"
            : before.PolicyFingerprint != after.PolicyFingerprint ? "policyChanged"
            : pairedCount == 0 ? "noSharedEndpoints" : "comparable";
        if (status != "comparable")
            return new(status, restoreUtc, pairedCount, baselineOnly, comparisonOnly, null, null, null, null, null, []);

        var pairs = pairedIds.Select(id => new PilotRiskPair(id, baselineScores[id], comparisonScores[id])).ToArray();
        var lower = pairs.Count(pair => pair.ComparisonRawScore < pair.BaselineRawScore);
        var higher = pairs.Count(pair => pair.ComparisonRawScore > pair.BaselineRawScore);
        return new(status, null, pairedCount, baselineOnly, comparisonOnly, pairs.Max(pair => pair.BaselineRawScore),
            pairs.Max(pair => pair.ComparisonRawScore), lower, pairedCount - lower - higher, higher,
            Array.AsReadOnly(pairs.Take(PilotOutcomeReport.MaximumTechnicalRows).ToArray()));
    }

    private static async Task<Dictionary<Guid, decimal>> ReadScoresAsync(SqliteConnection connection,
        SqliteTransaction transaction, PilotRiskCapture capture, CancellationToken cancellationToken)
    {
        if (capture.EndpointCount > SecurityReportReadStore.MaximumEndpointCount)
            throw new ReportCapacityException();

        var scores = new Dictionary<Guid, decimal>(capture.EndpointCount);
        await using var query = Command(connection, transaction, """
            SELECT e.EndpointId, e.RawScore FROM RiskHistoryCaptures c
            JOIN RiskHistoryEndpointPoints e ON e.Bucket = c.Bucket
            WHERE c.CapturedUtcTicks = $captured
            LIMIT $limit;
            """, ("$captured", capture.CapturedUtc.UtcTicks), ("$limit", capture.EndpointCount + 1));
        await using var reader = await query.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            var id = RequiredId(reader, 0);
            if (!decimal.TryParse(reader.GetString(1), NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out var raw) ||
                raw < 0m || !scores.TryAdd(id, raw))
                throw new InvalidDataException("Invalid stored pilot risk measurement.");
        }
        if (scores.Count != capture.EndpointCount || (scores.Count > 0 && scores.Values.Max() != capture.RawScore))
            throw new InvalidDataException("Incomplete stored pilot risk measurement.");
        return scores;
    }

    private static async Task<DateTimeOffset?> ReadRestoreUtcAsync(SqliteConnection connection, SqliteTransaction transaction,
        DateTimeOffset now, CancellationToken cancellationToken)
    {
        await using var query = Command(connection, transaction, """
            SELECT MAX(OccurredUtcTicks) FROM OperatorAudit
            WHERE Action = 'backup.restore' AND Outcome = 'succeeded' AND OccurredUtcTicks <= $now;
            """, ("$now", now.UtcTicks));
        return await query.ExecuteScalarAsync(cancellationToken) is long ticks ? new DateTimeOffset(ticks, TimeSpan.Zero) : null;
    }

    private async Task<PilotVerificationSummary> ReadVerificationAsync(SqliteConnection connection, SqliteTransaction transaction,
        ReportPeriod period, DateTimeOffset now, DateTimeOffset? restoreUtc, CancellationToken cancellationToken)
    {
        var targets = await ReadVerificationTargetsAsync(connection, transaction, period, now, cancellationToken);
        var rows = new List<PilotVerificationRow>(targets.Count);
        foreach (var target in targets)
        {
            var evidence = await AssessAsync(connection, transaction, target, now, restoreUtc, cancellationToken);
            rows.Add(new PilotVerificationRow(target.AlertId, target.EndpointId, target.RuleId, evidence.Status,
                target.RequestedUtc, evidence.CollectedUtc, evidence.ReceivedUtc));
        }

        return new PilotVerificationSummary(rows.Count(row => row.Status == "verified"), rows.Count(row => row.Status == "detected"),
            rows.Count(row => row.Status == "waiting"), rows.Count(row => row.Status == "stale"), rows.Count(row => row.Status == "unknown"),
            rows.Count(row => row.Status == "unavailable"), rows.Count(row => row.Status == "unsupported"),
            Array.AsReadOnly(rows.OrderByDescending(row => row.Status == "verified").Take(PilotOutcomeReport.MaximumTechnicalRows).ToArray()));
    }

    private static async Task<List<VerificationTarget>> ReadVerificationTargetsAsync(SqliteConnection connection,
        SqliteTransaction transaction, ReportPeriod period, DateTimeOffset now, CancellationToken cancellationToken)
    {
        await using var query = Command(connection, transaction, """
            SELECT v.AlertId, a.EndpointId, a.RuleId, a.LastObservedUtcTicks,
                   (e.EndpointId IS NOT NULL AND e.RemovedUtcTicks IS NULL) AS IsActive,
                   v.RequestedUtcTicks, v.BaselineCollectedUtcTicks
            FROM ResponseCaseVerificationRequests v
            LEFT JOIN TrackedAlerts a ON a.AlertId = v.AlertId
            LEFT JOIN EndpointEnrollments e ON e.EndpointId = a.EndpointId
            WHERE v.RequestedUtcTicks >= $start AND v.RequestedUtcTicks < $end AND v.RequestedUtcTicks <= $now
            ORDER BY v.RequestedUtcTicks DESC, v.BaselineCollectedUtcTicks DESC, v.AlertId, v.CaseId
            LIMIT $limit;
            """, ("$start", period.StartUtc.UtcTicks), ("$end", period.EndExclusiveUtc.UtcTicks),
            ("$now", now.UtcTicks), ("$limit", ResponseCaseContract.MaximumTotalLinks + 1));
        var seen = new HashSet<(Guid Id, string? Rule)>();
        var targets = new List<VerificationTarget>();
        var read = 0;
        await using var reader = await query.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            if (++read > ResponseCaseContract.MaximumTotalLinks) throw new ReportCapacityException();
            var alertId = RequiredId(reader, 0);
            var endpointId = reader.IsDBNull(1) ? (Guid?)null : RequiredId(reader, 1);
            var ruleId = ReadRule(reader, 2);
            var key = endpointId is { } id && ruleId is not null ? (id, ruleId) : (alertId, null);
            if (!seen.Add(key)) continue;
            if (targets.Count == MaximumVerificationCountPerPeriod) throw new ReportCapacityException();
            var observed = ReadUtc(reader, 3);
            var requested = ReadUtc(reader, 5) ?? throw new InvalidDataException("Invalid pilot verification request time.");
            var baseline = reader.IsDBNull(6) ? (long?)null : reader.GetInt64(6);
            targets.Add(new VerificationTarget(alertId, endpointId, ruleId, observed, reader.GetBoolean(4), requested, baseline));
        }
        return targets;
    }

    private Task<ResponseCaseVerificationEvidenceResult> AssessAsync(SqliteConnection connection, SqliteTransaction transaction,
        VerificationTarget target, DateTimeOffset now, DateTimeOffset? restoreUtc, CancellationToken cancellationToken)
    {
        if (target is not { IsActive: true, EndpointId: { } endpointId, RuleId: { } ruleId, ObservedUtc: { } observed })
            return Task.FromResult(new ResponseCaseVerificationEvidenceResult("unavailable"));
        var baselineTicks = restoreUtc is { } restore ? Math.Max(target.BaselineTicks ?? 0, restore.UtcTicks) : target.BaselineTicks;
        return ResponseCaseVerificationEvidence.ReadAsync(connection, transaction, endpointId, ruleId, target.RequestedUtc,
            baselineTicks, observed, now, options.InventoryFreshForHours, cancellationToken);
    }

    private static Guid RequiredId(SqliteDataReader reader, int ordinal) =>
        Guid.TryParseExact(reader.GetString(ordinal), "D", out var id) && id != Guid.Empty
            ? id : throw new InvalidDataException("Invalid stored pilot evidence identifier.");

    private static string? ReadRule(SqliteDataReader reader, int ordinal)
    {
        var value = reader.IsDBNull(ordinal) ? null : reader.GetString(ordinal);
        return value is { Length: > 0 and <= 64 } && value.All(character => char.IsAsciiLetterOrDigit(character) || character is '.' or '_' or '-')
            ? value : null;
    }

    private static DateTimeOffset? ReadUtc(SqliteDataReader reader, int ordinal)
    {
        if (reader.IsDBNull(ordinal)) return null;
        var ticks = reader.GetInt64(ordinal);
        return ticks > 0 && ticks <= DateTimeOffset.MaxValue.UtcTicks ? new DateTimeOffset(ticks, TimeSpan.Zero) : null;
    }

    private static SqliteCommand Command(SqliteConnection connection, SqliteTransaction transaction, string sql,
        params (string Name, object Value)[] parameters)
    {
        var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = sql;
        foreach (var (name, value) in parameters) command.Parameters.AddWithValue(name, value);
        return command;
    }

    private sealed record VerificationTarget(Guid AlertId, Guid? EndpointId, string? RuleId, DateTimeOffset? ObservedUtc,
        bool IsActive, DateTimeOffset RequestedUtc, long? BaselineTicks);
}
