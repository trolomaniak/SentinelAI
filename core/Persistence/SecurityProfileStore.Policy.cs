using System.Globalization;
using Microsoft.Data.Sqlite;
using SentinelAI.Contracts.SecurityProfiles;
using SentinelAI.Core.History;
using SentinelAI.Rules;
using SentinelAI.Rules.Vulnerabilities;
using SentinelAI.Scoring;

namespace SentinelAI.Core.Persistence;

internal sealed partial class SecurityProfileStore
{
    private static readonly string[] ConfidenceRules = RuleEngine.CreateDefault().Rules.Select(rule => rule.Id)
        .Concat(EventRuleEngine.CreateDefault().Rules.Select(rule => rule.Id))
        .Concat(TelemetryRuleEngine.CreateDefault().Rules.Select(rule => rule.Id))
        .Concat(VulnerabilityRules.RuleIds).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToArray();

    private static Dictionary<string, decimal> Fields(ScoringPolicySnapshot policy)
    {
        var fields = new Dictionary<string, decimal>(StringComparer.Ordinal);
        foreach (var item in policy.SeverityPoints) fields.Add("severity." + item.Key, item.Value);
        foreach (var item in policy.AssetMultipliers) fields.Add("asset." + item.Key, item.Value);
        foreach (var item in policy.ExposureMultipliers) fields.Add("exposure." + item.Key, item.Value);
        fields.Add("correlation.points", policy.CorrelationPointsPerExtraGroup);
        fields.Add("correlation.cap", policy.MaximumCorrelationBaseBonus);
        foreach (var id in ConfidenceRules)
            fields.Add("confidence." + id, policy.ConfidenceByRule.GetValueOrDefault(id, policy.DefaultConfidence));
        return fields;
    }

    private static RiskScorer Apply(RiskScorer baseline, Dictionary<string, decimal> overrides)
    {
        if (overrides.Count == 0) return baseline;
        var source = baseline.Policy;
        var policy = new ScoringPolicy
        {
            Version = source.Version,
            SeverityPoints = new(source.SeverityPoints, StringComparer.Ordinal),
            DefaultConfidence = source.DefaultConfidence,
            ConfidenceByRule = new(source.ConfidenceByRule, StringComparer.Ordinal),
            AssetMultipliers = new(source.AssetMultipliers, StringComparer.Ordinal),
            ExposureMultipliers = new(source.ExposureMultipliers, StringComparer.Ordinal),
            RemainingRiskByStatus = new(source.RemainingRiskByStatus, StringComparer.Ordinal),
            FreshForDays = source.FreshForDays, AgingForDays = source.AgingForDays,
            AgingMultiplier = source.AgingMultiplier, OldMultiplier = source.OldMultiplier,
            CorrelationGroupsByRule = new(source.CorrelationGroupsByRule, StringComparer.Ordinal),
            CorrelationPointsPerExtraGroup = source.CorrelationPointsPerExtraGroup,
            MaximumCorrelationBaseBonus = source.MaximumCorrelationBaseBonus
        };
        var allowed = Fields(source);
        foreach (var (key, value) in overrides)
        {
            if (!allowed.ContainsKey(key)) throw new InvalidDataException("Unknown risk policy field.");
            var name = key[(key.IndexOf('.') + 1)..];
            switch (key.Split('.')[0])
            {
                case "severity": policy.SeverityPoints[name] = value; break;
                case "asset": policy.AssetMultipliers[name] = value; break;
                case "exposure": policy.ExposureMultipliers[name] = value; break;
                case "confidence": policy.ConfidenceByRule[name] = value; break;
                case "correlation" when name == "cap": policy.MaximumCorrelationBaseBonus = value; break;
                case "correlation": policy.CorrelationPointsPerExtraGroup = value; break;
            }
        }
        var scorer = new RiskScorer(policy);
        RiskScoringOptions.RequireVisibleLocalSignal(scorer.Policy);
        return scorer;
    }

    private static async Task<Dictionary<string, decimal>> OverridesAsync(SqliteConnection connection,
        SqliteTransaction transaction, CancellationToken token)
    {
        var values = new Dictionary<string, decimal>(StringComparer.Ordinal);
        await using var query = Command(connection, transaction, "SELECT Field, Value FROM RiskPolicyOverrides;");
        await using var reader = await query.ExecuteReaderAsync(token);
        while (await reader.ReadAsync(token)) values.Add(reader.GetString(0), reader.GetDecimal(1));
        return values;
    }

    internal static async Task<RiskScorer> ReadScorerAsync(SqliteConnection connection, SqliteTransaction transaction,
        RiskScorer baseline, CancellationToken token) => Apply(baseline, await OverridesAsync(connection, transaction, token));

    private async Task<RiskPolicyView> PolicyViewAsync(SqliteConnection connection, SqliteTransaction transaction,
        Dictionary<string, decimal> overrides, CancellationToken token)
    {
        var policy = Apply(risk.Scorer, overrides).Policy;
        var fields = Fields(risk.Scorer.Policy).Select(pair => new RiskPolicyField(pair.Key,
            overrides.GetValueOrDefault(pair.Key, pair.Value), pair.Value, overrides.ContainsKey(pair.Key))).ToArray();
        var changes = new List<RiskPolicyChange>();
        await using var query = Command(connection, transaction, """
            SELECT Revision, ChangedUtcTicks, Actor, Field, Previous, Current, Reset, Rationale
            FROM RiskPolicyChanges ORDER BY Revision DESC LIMIT 10;
            """);
        await using var reader = await query.ExecuteReaderAsync(token);
        while (await reader.ReadAsync(token))
            changes.Add(new(reader.GetInt64(0), ReadUtc(reader, 1), reader.GetString(2), reader.GetString(3),
                reader.GetDecimal(4), reader.GetDecimal(5), reader.GetBoolean(6), reader.GetString(7)));
        return new(changes.FirstOrDefault()?.Revision ?? 0, RiskHistoryEvidence.DescribePolicy(policy).Fingerprint, fields, changes);
    }

    internal async Task<RiskPolicyView> ReadPolicyAsync(CancellationToken token)
    {
        await using var connection = await OpenAsync(token);
        using var transaction = connection.BeginTransaction(deferred: true);
        return await PolicyViewAsync(connection, transaction, await OverridesAsync(connection, transaction, token), token);
    }

    internal async Task<SecurityProfilesPolicyResult> EditPolicyAsync(RiskPolicyEdit edit, string actor, CancellationToken token)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(actor);
        await using var connection = await OpenAsync(token);
        using var transaction = connection.BeginTransaction(deferred: false);
        var overrides = await OverridesAsync(connection, transaction, token);
        var before = await PolicyViewAsync(connection, transaction, overrides, token);
        if (before.Revision != edit.ExpectedRevision || before.Fingerprint != edit.ExpectedFingerprint)
            return new(SecurityProfileWriteOutcome.Conflict);
        var field = before.Fields.SingleOrDefault(item => item.Key == edit.Key);
        if (field is null) return new(SecurityProfileWriteOutcome.Rejected);
        var value = edit.Value ?? field.Baseline;
        if (value == field.Value && field.Overridden == edit.Value.HasValue)
            return new(SecurityProfileWriteOutcome.Saved, before);
        if (edit.Value is null) overrides.Remove(field.Key);
        else overrides[field.Key] = value;
        try { RiskHistoryEvidence.DescribePolicy(Apply(risk.Scorer, overrides).Policy); }
        catch (Exception error) when (error is InvalidOperationException or ArgumentException or InvalidDataException)
        {
            return new(SecurityProfileWriteOutcome.Rejected);
        }

        await using var write = Command(connection, transaction, """
            DELETE FROM RiskPolicyOverrides WHERE Field=$field;
            INSERT INTO RiskPolicyOverrides(Field, Value) SELECT $field, $new WHERE $reset=0;
            INSERT INTO RiskPolicyChanges(ChangedUtcTicks, Actor, Field, Previous, Current, Reset, Rationale)
                VALUES($now, $actor, $field, $old, $new, $reset, $reason);
            DELETE FROM RiskPolicyChanges WHERE Revision <= (SELECT MAX(Revision) - 20000 FROM RiskPolicyChanges);
            """, ("$field", field.Key), ("$old", field.Value.ToString(CultureInfo.InvariantCulture)),
            ("$new", value.ToString(CultureInfo.InvariantCulture)), ("$reset", edit.Value is null),
            ("$now", time.GetUtcNow().UtcTicks), ("$actor", actor), ("$reason", edit.Rationale));
        await write.ExecuteNonQueryAsync(token);
        var after = await PolicyViewAsync(connection, transaction, overrides, token);
        await transaction.CommitAsync(token);
        return new(SecurityProfileWriteOutcome.Saved, after);
    }
}

internal sealed record SecurityProfilesPolicyResult(SecurityProfileWriteOutcome Outcome, RiskPolicyView? Policy = null);
