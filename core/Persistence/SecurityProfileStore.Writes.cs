using System.Globalization;
using Microsoft.Data.Sqlite;
using SentinelAI.Contracts.SecurityEvents;
using SentinelAI.Contracts.SecurityProfiles;

namespace SentinelAI.Core.Persistence;

internal sealed partial class SecurityProfileStore
{
    internal async Task<SecurityProfileWriteResult> CreateAsync(Guid id, SecurityProfileInput input, string actor,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(actor);
        if (CanonicalRules(input.RuleIds) is not { } rules)
            return new(SecurityProfileWriteOutcome.Rejected);

        await using var connection = await OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction(deferred: false);
        var existing = await ReadProfileAsync(connection, transaction, id, cancellationToken);
        if (existing is not null)
            return string.Equals(existing.CreatedBy, actor, StringComparison.Ordinal)
                ? new(SecurityProfileWriteOutcome.Saved, existing.Summary) : new(SecurityProfileWriteOutcome.Conflict);
        if (await AtCapacityAsync(connection, transaction, "SELECT COUNT(*) FROM SecurityProfiles;",
                SecurityProfileContract.MaximumProfiles, cancellationToken))
            return new(SecurityProfileWriteOutcome.Rejected);

        var now = time.GetUtcNow();
        await using (var create = Command(connection, transaction, """
            INSERT INTO SecurityProfiles (ProfileId, Version, Name, Description, Archived,
                CreatedUtcTicks, CreatedBy, UpdatedUtcTicks, UpdatedBy)
            VALUES ($id, 1, $name, $description, $archived, $now, $actor, $now, $actor);
            """, ("$id", Key(id)), ("$name", input.Name), ("$description", input.Description), ("$archived", input.Archived),
            ("$now", now.UtcTicks), ("$actor", actor)))
            await create.ExecuteNonQueryAsync(cancellationToken);
        foreach (var rule in rules)
            await InsertRuleAsync(connection, transaction, id, rule, cancellationToken);
        return await FinishAsync(connection, transaction, id, cancellationToken);
    }

    internal Task<SecurityProfileWriteResult> UpdateAsync(Guid id, long expected, SecurityProfileInput input, string actor,
        CancellationToken cancellationToken = default)
        => MutateAsync(id, expected, actor, async (connection, transaction, profile, now) =>
        {
            if (input.Archived && profile.DeviceCount != 0 || CanonicalRules(input.RuleIds) is not { } rules)
                return new(SecurityProfileWriteOutcome.Rejected);
            var oldRules = await ReadRulesAsync(connection, transaction, id, cancellationToken);
            if (input.Archived == profile.Archived && input.Name == profile.Name && input.Description == profile.Description &&
                rules.SequenceEqual(oldRules, StringComparer.Ordinal))
                return new();

            await using (var update = Command(connection, transaction, """
                UPDATE SecurityProfiles SET Name = $name, Description = $description, Archived = $archived WHERE ProfileId = $id;
                """, ("$id", Key(id)), ("$name", input.Name), ("$description", input.Description), ("$archived", input.Archived)))
                await update.ExecuteNonQueryAsync(cancellationToken);
            foreach (var removed in oldRules.Except(rules, StringComparer.Ordinal))
            {
                await RecordExceptionsAsync(connection, transaction, id, null, removed, "remove-rule", null, now, actor, cancellationToken);
                await using var delete = Command(connection, transaction, """
                    DELETE FROM SecurityProfileRequirements WHERE ProfileId = $id AND RuleId = $rule;
                    """, ("$id", Key(id)), ("$rule", removed));
                await delete.ExecuteNonQueryAsync(cancellationToken);
            }
            foreach (var added in rules.Except(oldRules, StringComparer.Ordinal))
                await InsertRuleAsync(connection, transaction, id, added, cancellationToken);
            return new(Changed: true);
        }, cancellationToken);

    internal Task<SecurityProfileWriteResult> AssignAsync(Guid id, SecurityProfileAssignmentWrite input, string actor,
        CancellationToken cancellationToken = default)
        => MutateAsync(id, input.ExpectedVersion, actor, async (connection, transaction, profile, now) =>
        {
            var endpoint = Key(input.EndpointId);
            await using var find = Command(connection, transaction, """
                SELECT ProfileId FROM SecurityProfileAssignments WHERE EndpointId = $endpoint;
                """, ("$endpoint", endpoint));
            var current = await find.ExecuteScalarAsync(cancellationToken) as string;
            if (current is not null && current != Key(id))
                return new(SecurityProfileWriteOutcome.Conflict);
            if ((current is not null) == input.Assigned)
                return new();
            if (!input.Assigned)
            {
                await RecordExceptionsAsync(connection, transaction, id, endpoint, null, "unassign", null, now, actor, cancellationToken);
                await using var remove = Command(connection, transaction, """
                    DELETE FROM SecurityProfileAssignments WHERE EndpointId = $endpoint AND ProfileId = $id;
                    """, ("$endpoint", endpoint), ("$id", Key(id)));
                await remove.ExecuteNonQueryAsync(cancellationToken);
                return new(Changed: true);
            }

            if (profile.Archived || await AtCapacityAsync(connection, transaction, "SELECT COUNT(*) FROM SecurityProfileAssignments;",
                    SecurityProfileContract.MaximumAssignments, cancellationToken))
                return new(SecurityProfileWriteOutcome.Rejected);
            await using var assign = Command(connection, transaction, """
                INSERT INTO SecurityProfileAssignments (EndpointId, ProfileId, AssignedUtcTicks, AssignedBy)
                SELECT $endpoint, $id, $now, $actor FROM EndpointEnrollments
                WHERE EndpointId = $endpoint AND RemovedUtcTicks IS NULL;
                """, ("$endpoint", endpoint), ("$id", Key(id)), ("$now", now.UtcTicks), ("$actor", actor));
            return await assign.ExecuteNonQueryAsync(cancellationToken) == 1
                ? new(Changed: true) : new(SecurityProfileWriteOutcome.Rejected);
        }, cancellationToken);

    internal Task<SecurityProfileWriteResult> SetExceptionAsync(Guid id, SecurityProfileExceptionWrite input, string actor,
        CancellationToken cancellationToken = default)
        => MutateAsync(id, input.ExpectedVersion, actor, async (connection, transaction, _, now) =>
        {
            var key = Key(id);
            var endpoint = Key(input.EndpointId);
            await using var scope = Command(connection, transaction, """
                SELECT e.RemovedUtcTicks IS NULL
                FROM SecurityProfileAssignments a
                JOIN EndpointEnrollments e ON e.EndpointId = a.EndpointId
                JOIN SecurityProfileRequirements r ON r.ProfileId = a.ProfileId AND r.RuleId = $rule
                WHERE a.ProfileId = $id AND a.EndpointId = $endpoint;
                """, ("$id", key), ("$endpoint", endpoint), ("$rule", input.RuleId));
            var active = await scope.ExecuteScalarAsync(cancellationToken);
            if (active is not long activeFlag)
                return new(SecurityProfileWriteOutcome.Rejected);

            if (input.Exception is not { } proposed)
            {
                await RecordExceptionsAsync(connection, transaction, id, endpoint, input.RuleId, "revoke", null, now, actor, cancellationToken);
                await using var revoke = Command(connection, transaction, """
                    UPDATE SecurityProfileExceptions SET RevokedUtcTicks = MAX($now, GrantedUtcTicks), RevokedBy = $actor
                    WHERE ProfileId = $id AND EndpointId = $endpoint AND RuleId = $rule AND RevokedUtcTicks IS NULL;
                    """, ("$id", key), ("$endpoint", endpoint), ("$rule", input.RuleId), ("$now", now.UtcTicks), ("$actor", actor));
                return new(Changed: await revoke.ExecuteNonQueryAsync(cancellationToken) == 1);
            }

            var daysUntilExpiry = proposed.ExpiresOn.DayNumber - Today(now).DayNumber;
            if (activeFlag != 1L || daysUntilExpiry is <= 0 or > SecurityProfileContract.MaximumExceptionDays ||
                !SecurityEventContract.IsBoundedText(proposed.Reason, SecurityProfileContract.MaximumReasonLength))
                return new(SecurityProfileWriteOutcome.Rejected);
            var expiry = proposed.ExpiresOn.ToString(DateFormat, CultureInfo.InvariantCulture);

            bool exists;
            await using (var existing = Command(connection, transaction, """
                SELECT Reason, ExpiresOn, GrantedUtcTicks, RevokedUtcTicks FROM SecurityProfileExceptions
                WHERE ProfileId = $id AND EndpointId = $endpoint AND RuleId = $rule;
                """, ("$id", key), ("$endpoint", endpoint), ("$rule", input.RuleId)))
            await using (var reader = await existing.ExecuteReaderAsync(cancellationToken))
            {
                exists = await reader.ReadAsync(cancellationToken);
                if (exists && reader.IsDBNull(3) && now.UtcTicks >= reader.GetInt64(2) &&
                    proposed.Reason == reader.GetString(0) && expiry == reader.GetString(1))
                    return new();
            }
            if (!exists && await AtCapacityAsync(connection, transaction, "SELECT COUNT(*) FROM SecurityProfileExceptions;",
                    SecurityProfileContract.MaximumExceptions, cancellationToken))
                return new(SecurityProfileWriteOutcome.Rejected);

            await RecordExceptionsAsync(connection, transaction, id, endpoint, input.RuleId, "grant", proposed, now, actor, cancellationToken);
            await using var grant = Command(connection, transaction, """
                INSERT INTO SecurityProfileExceptions (ProfileId, EndpointId, RuleId, Reason, ExpiresOn, GrantedUtcTicks, GrantedBy)
                VALUES ($id, $endpoint, $rule, $reason, $expiry, $now, $actor)
                ON CONFLICT(ProfileId, EndpointId, RuleId) DO UPDATE SET
                    Reason = excluded.Reason, ExpiresOn = excluded.ExpiresOn,
                    GrantedUtcTicks = excluded.GrantedUtcTicks, GrantedBy = excluded.GrantedBy,
                    RevokedUtcTicks = NULL, RevokedBy = NULL;
                """, ("$id", key), ("$endpoint", endpoint), ("$rule", input.RuleId), ("$reason", proposed.Reason),
                ("$expiry", expiry), ("$now", now.UtcTicks), ("$actor", actor));
            await grant.ExecuteNonQueryAsync(cancellationToken);
            return new(Changed: true);
        }, cancellationToken);

    private async Task<SecurityProfileWriteResult> MutateAsync(Guid id, long expected, string actor,
        Func<SqliteConnection, SqliteTransaction, SecurityProfileSummary, DateTimeOffset, Task<ProfileChange>> change,
        CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(actor);
        await using var connection = await OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction(deferred: false);
        var profile = await ReadProfileAsync(connection, transaction, id, cancellationToken);
        if (profile is null) return new(SecurityProfileWriteOutcome.NotFound);
        if (profile.Summary.Version != expected) return new(SecurityProfileWriteOutcome.Conflict);

        var now = time.GetUtcNow();
        var result = await change(connection, transaction, profile.Summary, now);
        if (result.Outcome != SecurityProfileWriteOutcome.Saved) return new(result.Outcome);
        if (!result.Changed) return new(SecurityProfileWriteOutcome.Saved, profile.Summary);

        await using (var bump = Command(connection, transaction, """
            UPDATE SecurityProfiles SET Version = $version, UpdatedUtcTicks = MAX(UpdatedUtcTicks, $now), UpdatedBy = $actor
            WHERE ProfileId = $id;
            """, ("$id", Key(id)), ("$version", checked(expected + 1)), ("$now", now.UtcTicks), ("$actor", actor)))
            await bump.ExecuteNonQueryAsync(cancellationToken);
        return await FinishAsync(connection, transaction, id, cancellationToken);
    }

    private static async Task<SecurityProfileWriteResult> FinishAsync(SqliteConnection connection, SqliteTransaction transaction,
        Guid id, CancellationToken cancellationToken)
    {
        var profile = await ReadProfileAsync(connection, transaction, id, cancellationToken)
            ?? throw new InvalidDataException("The saved profile could not be found in its write transaction.");
        await transaction.CommitAsync(cancellationToken);
        return new(SecurityProfileWriteOutcome.Saved, profile.Summary);
    }

    private static async Task InsertRuleAsync(SqliteConnection connection, SqliteTransaction transaction,
        Guid id, string rule, CancellationToken cancellationToken)
    {
        await using var insert = Command(connection, transaction, """
            INSERT INTO SecurityProfileRequirements (ProfileId, RuleId) VALUES ($id, $rule);
            """, ("$id", Key(id)), ("$rule", rule));
        await insert.ExecuteNonQueryAsync(cancellationToken);
    }

    private static async Task<bool> AtCapacityAsync(SqliteConnection connection, SqliteTransaction transaction,
        string countSql, int maximum, CancellationToken cancellationToken)
    {
        await using var count = Command(connection, transaction, countSql);
        return await count.ExecuteScalarAsync(cancellationToken) is long total && total >= maximum;
    }

    private static string[]? CanonicalRules(IReadOnlyList<string>? ruleIds)
    {
        if (ruleIds is not { Count: > 0 } || ruleIds.Count > SecurityProfileContract.RuleIds.Count) return null;
        var unique = ruleIds.ToHashSet(StringComparer.Ordinal);
        var canonical = SecurityProfileContract.RuleIds.Where(unique.Contains).ToArray();
        return canonical.Length == ruleIds.Count ? canonical : null;
    }

    private sealed record ProfileChange(SecurityProfileWriteOutcome Outcome = SecurityProfileWriteOutcome.Saved, bool Changed = false);
}
