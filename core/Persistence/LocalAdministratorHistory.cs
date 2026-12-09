using System.Text.Json;
using Microsoft.Data.Sqlite;
using SentinelAI.Contracts.EndpointTelemetry;
using SentinelAI.Contracts.WindowsControls;

namespace SentinelAI.Core.Persistence;

/// <summary>Compares adjacent trusted snapshots. The stored dates bound observation intervals.</summary>
internal static class LocalAdministratorHistory
{
    internal const int MaximumChangesPerEndpoint = WindowsControlContract.MaximumChangesPerEndpoint;
    internal const int MaximumTotalChanges = 10_000;
    private const int MaximumSidListLength = 12_000;
    private static readonly TimeSpan FreshFor = TimeSpan.FromHours(WindowsControlContract.FreshHours);
    private static readonly long RetentionTicks = TimeSpan.FromDays(WindowsControlContract.HistoryRetentionDays).Ticks;
    private const string ChangeColumns = "PreviousCollectedUtcTicks, CollectedUtcTicks, ReceivedUtcTicks, AddedSidsJson, RemovedSidsJson";
    private const string Schema = """
        CREATE TABLE IF NOT EXISTS LocalAdministratorChanges (
            EndpointId TEXT NOT NULL REFERENCES EndpointEnrollments(EndpointId) ON DELETE CASCADE,
            PreviousCollectedUtcTicks INTEGER NOT NULL,
            CollectedUtcTicks INTEGER NOT NULL,
            ReceivedUtcTicks INTEGER NOT NULL,
            AddedSidsJson TEXT NOT NULL,
            RemovedSidsJson TEXT NOT NULL,
            PRIMARY KEY (EndpointId, CollectedUtcTicks),
            CHECK (PreviousCollectedUtcTicks > 0 AND PreviousCollectedUtcTicks < CollectedUtcTicks
                   AND CollectedUtcTicks <= ReceivedUtcTicks)
        ) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS IX_LocalAdministratorChanges_Received
            ON LocalAdministratorChanges(ReceivedUtcTicks, EndpointId, CollectedUtcTicks);
        CREATE TABLE IF NOT EXISTS LocalAdministratorContinuity (
            EndpointId TEXT NOT NULL PRIMARY KEY REFERENCES EndpointEnrollments(EndpointId) ON DELETE CASCADE,
            PreviousCollectedUtcTicks INTEGER,
            CollectedUtcTicks INTEGER NOT NULL,
            CHECK (CollectedUtcTicks > 0 AND (PreviousCollectedUtcTicks IS NULL OR
                (PreviousCollectedUtcTicks > 0 AND PreviousCollectedUtcTicks < CollectedUtcTicks)))
        ) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS LocalAdministratorRecovery (
            Singleton INTEGER NOT NULL PRIMARY KEY CHECK (Singleton = 1),
            AppliedUtcTicks INTEGER NOT NULL CHECK (AppliedUtcTicks > 0)
        );
        """;

    internal sealed record Comparison(DateTimeOffset PreviousCollectedUtc, string[] Added, string[] Removed);

    internal static async Task InitializeAsync(SqliteConnection connection, DateTimeOffset now, CancellationToken token)
    {
        using var transaction = connection.BeginTransaction(deferred: false);
        await using var schema = Command(connection, transaction, Schema);
        await schema.ExecuteNonQueryAsync(token);
        await PruneExpiredAsync(connection, transaction, now, token);
        await PruneTotalAsync(connection, transaction, token);
        transaction.Commit();
    }

    /// <summary>Runs before Core can serve the restored database, including before the commit audit is written.</summary>
    internal static async Task PrepareForRecoveryAsync(SqliteConnection connection, SqliteTransaction transaction,
        DateTimeOffset appliedUtc, CancellationToken token)
    {
        await using var prepare = Command(connection, transaction, Schema + "\n" + """
            DELETE FROM LocalAdministratorContinuity;
            INSERT INTO LocalAdministratorRecovery (Singleton, AppliedUtcTicks) VALUES (1, $applied)
            ON CONFLICT (Singleton) DO UPDATE SET AppliedUtcTicks = MAX(AppliedUtcTicks, excluded.AppliedUtcTicks);
            """, ("$applied", appliedUtc.UtcTicks));
        await prepare.ExecuteNonQueryAsync(token);
    }

    /// <summary>Reads the previous snapshot while the incoming report is still uncommitted.</summary>
    internal static async Task<Comparison?> CompareAsync(SqliteConnection connection, SqliteTransaction transaction,
        EndpointTelemetryReport report, DateTimeOffset received, CancellationToken token)
    {
        if (!Fresh(report.CollectedUtc, received, received) || CompleteSids(report.LocalAdministrators) is not { } current)
            return null;

        DateTimeOffset earlier;
        DateTimeOffset earlierReceipt;
        string[] previous;
        await using (var query = Command(connection, transaction, """
            SELECT t.CollectedUtcTicks, t.ReceivedUtcTicks, json_extract(t.ReportJson, '$.localAdministrators')
            FROM EndpointSecurityTelemetry t JOIN LocalAdministratorContinuity c
                ON c.EndpointId = t.EndpointId AND c.CollectedUtcTicks = t.CollectedUtcTicks
            WHERE t.EndpointId = $endpoint AND t.CollectedUtcTicks < $current AND json_valid(t.ReportJson)
                AND typeof(t.CollectedUtcTicks) = 'integer' AND typeof(t.ReceivedUtcTicks) = 'integer'
                AND t.CollectedUtcTicks > $epoch AND t.CollectedUtcTicks <= t.ReceivedUtcTicks AND t.ReceivedUtcTicks <= $now;
            """, ("$endpoint", report.EndpointId.ToString("D")), ("$current", report.CollectedUtc.UtcTicks),
            ("$epoch", DateTimeOffset.UnixEpoch.UtcTicks), ("$now", received.UtcTicks)))
        await using (var reader = await query.ExecuteReaderAsync(token))
        {
            if (!await reader.ReadAsync(token) || reader.IsDBNull(2)) return null;
            earlier = Time(reader.GetInt64(0));
            earlierReceipt = Time(reader.GetInt64(1));
            if (!Fresh(earlier, earlierReceipt, received) ||
                report.CollectedUtc - earlier > FreshFor ||
                ParseSids(reader.GetString(2)) is not { } parsed)
                return null;
            previous = parsed;
        }

        if (await RecoveryFloorAsync(connection, transaction, token) >= earlier.UtcTicks) return null;
        return new Comparison(earlier, current.Except(previous, StringComparer.Ordinal).ToArray(),
            previous.Except(current, StringComparer.Ordinal).ToArray());
    }

    internal static async Task RecordAsync(SqliteConnection connection, SqliteTransaction transaction,
        EndpointTelemetryReport report, DateTimeOffset received, Comparison? comparison, CancellationToken token)
    {
        var id = report.EndpointId.ToString("D");
        await PruneExpiredAsync(connection, transaction, received, token);
        // This marker identifies samples observed by the live Core. Restore clears it before Core starts.
        await using (var continuity = Command(connection, transaction, """
            INSERT INTO LocalAdministratorContinuity (EndpointId, PreviousCollectedUtcTicks, CollectedUtcTicks)
                VALUES ($endpoint, $previous, $collected)
            ON CONFLICT (EndpointId) DO UPDATE SET PreviousCollectedUtcTicks = excluded.PreviousCollectedUtcTicks,
                CollectedUtcTicks = excluded.CollectedUtcTicks;
            """, ("$endpoint", id), ("$previous", (object?)comparison?.PreviousCollectedUtc.UtcTicks ?? DBNull.Value),
            ("$collected", report.CollectedUtc.UtcTicks)))
        {
            await continuity.ExecuteNonQueryAsync(token);
        }

        if (comparison is null || comparison.Added.Length + comparison.Removed.Length == 0) return;
        await using var change = Command(connection, transaction, """
            INSERT INTO LocalAdministratorChanges (EndpointId, PreviousCollectedUtcTicks, CollectedUtcTicks,
                ReceivedUtcTicks, AddedSidsJson, RemovedSidsJson)
            VALUES ($endpoint, $previous, $collected, $received, $added, $removed);
            DELETE FROM LocalAdministratorChanges WHERE EndpointId = $endpoint AND CollectedUtcTicks < (
                SELECT CollectedUtcTicks FROM LocalAdministratorChanges WHERE EndpointId = $endpoint
                ORDER BY CollectedUtcTicks DESC LIMIT 1 OFFSET $lastEndpoint
            );
            """, ("$endpoint", id), ("$previous", comparison.PreviousCollectedUtc.UtcTicks),
            ("$collected", report.CollectedUtc.UtcTicks), ("$received", received.UtcTicks),
            ("$added", JsonSerializer.Serialize(comparison.Added)), ("$removed", JsonSerializer.Serialize(comparison.Removed)),
            ("$lastEndpoint", MaximumChangesPerEndpoint - 1));
        await change.ExecuteNonQueryAsync(token);
        await PruneTotalAsync(connection, transaction, token);
    }

    internal static async Task<string> CoverageAsync(SqliteConnection connection, SqliteTransaction transaction,
        StoredEndpointTelemetry? latest, long total, DateTimeOffset now, CancellationToken token)
    {
        if (latest is null) return total == 0 ? "missing" : "partial";
        if (!Fresh(latest.Report.CollectedUtc, latest.ReceivedUtc, now) || CompleteSids(latest.Report.LocalAdministrators) is null)
            return "partial";
        await using var query = Command(connection, transaction, """
            SELECT PreviousCollectedUtcTicks FROM LocalAdministratorContinuity
            WHERE EndpointId = $endpoint AND CollectedUtcTicks = $collected;
            """, ("$endpoint", latest.Report.EndpointId.ToString("D")), ("$collected", latest.Report.CollectedUtc.UtcTicks));
        var previous = await query.ExecuteScalarAsync(token);
        return previous is long ticks && ticks > await RecoveryFloorAsync(connection, transaction, token)
            ? "continuous" : "partial";
    }

    internal static async Task<(IReadOnlyList<LocalAdministratorChange> Changes, long Total)> ReadAsync(SqliteConnection connection,
        SqliteTransaction transaction, Guid endpointId, DateTimeOffset now, int offset, int limit, CancellationToken token)
    {
        const string filter = """
             FROM LocalAdministratorChanges
             WHERE EndpointId = $endpoint AND ReceivedUtcTicks BETWEEN $cutoff AND $now
            """;
        var id = endpointId.ToString("D");
        var cutoff = Cutoff(now);
        long total;
        await using (var count = Command(connection, transaction, "SELECT COUNT(*)" + filter,
            ("$endpoint", id), ("$cutoff", cutoff), ("$now", now.UtcTicks)))
            total = (long)(await count.ExecuteScalarAsync(token))!;

        if (offset >= total) return ([], total);
        var rows = new List<LocalAdministratorChange>(limit);
        await using var query = Command(connection, transaction,
            "SELECT " + ChangeColumns + filter + " ORDER BY CollectedUtcTicks DESC LIMIT $limit OFFSET $offset;",
            ("$endpoint", id), ("$cutoff", cutoff), ("$now", now.UtcTicks), ("$limit", limit), ("$offset", offset));
        await using var reader = await query.ExecuteReaderAsync(token);
        while (await reader.ReadAsync(token)) rows.Add(ReadChange(reader, 0));
        return (rows.AsReadOnly(), total);
    }

    internal static async Task ValidateBackupAsync(SqliteConnection connection, CancellationToken token)
    {
        await using (var tables = Command(connection, null, """
            SELECT COUNT(*) FROM sqlite_schema WHERE type = 'table' AND name IN
                ('LocalAdministratorChanges', 'LocalAdministratorContinuity', 'LocalAdministratorRecovery');
            """))
        {
            var count = (long)(await tables.ExecuteScalarAsync(token))!;
            if (count == 0) return;
            if (count != 3) throw InvalidHistory();
        }

        await using (var invalid = Command(connection, null, """
            SELECT 1 FROM LocalAdministratorChanges h
            WHERE typeof(h.EndpointId) <> 'text' OR length(h.EndpointId) <> 36
                OR NOT EXISTS (SELECT 1 FROM EndpointEnrollments e WHERE e.EndpointId = h.EndpointId)
                OR typeof(h.PreviousCollectedUtcTicks) <> 'integer' OR typeof(h.CollectedUtcTicks) <> 'integer'
                OR typeof(h.ReceivedUtcTicks) <> 'integer' OR h.PreviousCollectedUtcTicks <= $first
                OR h.ReceivedUtcTicks > $last OR h.PreviousCollectedUtcTicks >= h.CollectedUtcTicks
                OR h.CollectedUtcTicks > h.ReceivedUtcTicks OR h.ReceivedUtcTicks - h.PreviousCollectedUtcTicks > $fresh
                OR typeof(h.AddedSidsJson) <> 'text' OR length(h.AddedSidsJson) > $jsonLength
                OR typeof(h.RemovedSidsJson) <> 'text' OR length(h.RemovedSidsJson) > $jsonLength
            UNION ALL
            SELECT 1 FROM LocalAdministratorContinuity c
            WHERE typeof(c.EndpointId) <> 'text' OR length(c.EndpointId) <> 36
                OR NOT EXISTS (SELECT 1 FROM EndpointEnrollments e WHERE e.EndpointId = c.EndpointId)
                OR typeof(c.CollectedUtcTicks) <> 'integer' OR c.CollectedUtcTicks <= $first OR c.CollectedUtcTicks > $last
                OR (c.PreviousCollectedUtcTicks IS NOT NULL AND (typeof(c.PreviousCollectedUtcTicks) <> 'integer'
                    OR c.PreviousCollectedUtcTicks <= $first OR c.PreviousCollectedUtcTicks >= c.CollectedUtcTicks
                    OR c.CollectedUtcTicks - c.PreviousCollectedUtcTicks > $fresh))
            UNION ALL
            SELECT 1 FROM LocalAdministratorContinuity GROUP BY EndpointId HAVING COUNT(*) > 1
            UNION ALL
            SELECT 1 FROM LocalAdministratorRecovery
            WHERE typeof(Singleton) <> 'integer' OR Singleton <> 1 OR typeof(AppliedUtcTicks) <> 'integer'
                OR AppliedUtcTicks <= $first OR AppliedUtcTicks > $last
            UNION ALL
            SELECT 1 FROM LocalAdministratorRecovery GROUP BY Singleton HAVING COUNT(*) > 1
            LIMIT 1;
            """, ("$first", DateTimeOffset.UnixEpoch.UtcTicks), ("$last", DateTimeOffset.MaxValue.UtcTicks),
            ("$fresh", FreshFor.Ticks), ("$jsonLength", MaximumSidListLength)))
        {
            if (await invalid.ExecuteScalarAsync(token) is not null) throw InvalidHistory();
        }

        await using var entries = Command(connection, null,
            "SELECT EndpointId, " + ChangeColumns + " FROM LocalAdministratorChanges ORDER BY EndpointId, CollectedUtcTicks LIMIT $limit;",
            ("$limit", MaximumTotalChanges + 1));
        await using var reader = await entries.ExecuteReaderAsync(token);
        var total = 0;
        var endpointCount = 0;
        var endpoint = Guid.Empty;
        DateTimeOffset? previousChange = null;
        while (await reader.ReadAsync(token))
        {
            var id = reader.GetString(0);
            if (++total > MaximumTotalChanges || !Guid.TryParseExact(id, "D", out var current) ||
                current == Guid.Empty || id != current.ToString("D"))
                throw InvalidHistory();
            if (current != endpoint)
            {
                endpoint = current;
                previousChange = null;
                endpointCount = 0;
            }
            var change = ReadChange(reader, 1);
            if (++endpointCount > MaximumChangesPerEndpoint ||
                previousChange is { } previous && change.PreviousCollectedUtc < previous)
                throw InvalidHistory();
            previousChange = change.CollectedUtc;
        }
    }

    private static bool Fresh(DateTimeOffset collected, DateTimeOffset received, DateTimeOffset now) =>
        collected > DateTimeOffset.UnixEpoch && collected <= received && received <= now && now - collected <= FreshFor;

    private static string[]? CompleteSids(LocalAdministratorsTelemetry? sample) =>
        sample is { Availability: TelemetryAvailability.Collected, Members: { } members } &&
        sample.MemberCount == members.Count && EndpointTelemetryContract.IsValid(sample) &&
        members.All(member => WindowsControlContract.IsCanonicalAdministratorSid(member.Sid))
            ? members.Select(member => member.Sid).Order(StringComparer.Ordinal).ToArray() : null;

    private static string[]? ParseSids(string json)
    {
        try { return CompleteSids(JsonSerializer.Deserialize<LocalAdministratorsTelemetry>(json, EndpointTelemetryContract.Json)); }
        catch (JsonException) { return null; }
    }

    private static async Task<long> RecoveryFloorAsync(SqliteConnection connection, SqliteTransaction transaction, CancellationToken token)
    {
        await using var query = Command(connection, transaction, """
            SELECT MAX(
                COALESCE((SELECT AppliedUtcTicks FROM LocalAdministratorRecovery WHERE Singleton = 1), 0),
                COALESCE((SELECT MAX(OccurredUtcTicks) FROM OperatorAudit WHERE Action = 'backup.restore'
                          AND Outcome = 'succeeded'), 0)
            );
            """);
        return (long)(await query.ExecuteScalarAsync(token))!;
    }

    private static async Task PruneExpiredAsync(SqliteConnection connection, SqliteTransaction transaction,
        DateTimeOffset now, CancellationToken token)
    {
        await using var prune = Command(connection, transaction,
            "DELETE FROM LocalAdministratorChanges WHERE ReceivedUtcTicks < $cutoff;", ("$cutoff", Cutoff(now)));
        await prune.ExecuteNonQueryAsync(token);
    }

    private static async Task PruneTotalAsync(SqliteConnection connection, SqliteTransaction transaction,
        CancellationToken token)
    {
        await using var prune = Command(connection, transaction, """
            DELETE FROM LocalAdministratorChanges WHERE (ReceivedUtcTicks, EndpointId, CollectedUtcTicks) < (
                SELECT ReceivedUtcTicks, EndpointId, CollectedUtcTicks FROM LocalAdministratorChanges
                ORDER BY ReceivedUtcTicks DESC, EndpointId DESC, CollectedUtcTicks DESC LIMIT 1 OFFSET $lastTotal
            );
            """, ("$lastTotal", MaximumTotalChanges - 1));
        await prune.ExecuteNonQueryAsync(token);
    }

    private static long Cutoff(DateTimeOffset now) => Math.Max(0, now.UtcTicks - RetentionTicks);
    private static DateTimeOffset Time(long ticks) => new(ticks, TimeSpan.Zero);

    private static LocalAdministratorChange ReadChange(SqliteDataReader reader, int ordinal)
    {
        try
        {
            var added = JsonSerializer.Deserialize<string[]>(reader.GetString(ordinal + 3));
            var removed = JsonSerializer.Deserialize<string[]>(reader.GetString(ordinal + 4));
            var change = new LocalAdministratorChange(Time(reader.GetInt64(ordinal)), Time(reader.GetInt64(ordinal + 1)),
                Time(reader.GetInt64(ordinal + 2)), added!, removed!);
            return WindowsControlContract.IsValid(change) ? change : throw InvalidHistory();
        }
        catch (JsonException)
        {
            throw InvalidHistory();
        }
    }

    private static InvalidDataException InvalidHistory() => new("Invalid local administrator change history.");

    private static SqliteCommand Command(SqliteConnection connection, SqliteTransaction? transaction, string sql,
        params (string Name, object Value)[] parameters)
    {
        var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = sql;
        foreach (var (name, value) in parameters) command.Parameters.AddWithValue(name, value);
        return command;
    }
}
