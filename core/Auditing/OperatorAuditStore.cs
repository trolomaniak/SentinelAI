using Microsoft.Data.Sqlite;
using SentinelAI.Contracts.Auditing;
using SentinelAI.Contracts.OperatorAccess;
using SentinelAI.Contracts.SecurityEvents;
using SentinelAI.Core.Persistence;

namespace SentinelAI.Core.Auditing;

internal sealed partial class OperatorAuditStore(AdminStore admins, TimeProvider time)
{
    private const string TableName = "OperatorAudit";
    private const int ProtectedEntries = AuditContract.MaximumEntries - AuditContract.MaximumAuthenticationAttemptsWithoutSession;
    private const string AuthenticationWithoutSession = """
        (Action IN ('auth.login', 'auth.mfa') AND (ActorAccountId IS NULL OR Outcome <> 'succeeded'))
        """;
    private const string SelectEntries = """
        SELECT EventId, Sequence, OccurredUtcTicks, Action, TargetKind, TargetId, ActorAccountId, ActorUsername, ActorRole,
               Outcome, StatusCode FROM OperatorAudit
        """;
    private const string Schema = """
        CREATE TABLE IF NOT EXISTS OperatorAudit (
            Sequence INTEGER PRIMARY KEY AUTOINCREMENT CHECK (Sequence > 0),
            EventId TEXT NOT NULL UNIQUE CHECK (length(EventId) = 36),
            OccurredUtcTicks INTEGER NOT NULL CHECK (typeof(OccurredUtcTicks) = 'integer' AND OccurredUtcTicks > 0),
            Action TEXT NOT NULL CHECK (length(Action) BETWEEN 1 AND 64),
            TargetKind TEXT CHECK (length(TargetKind) BETWEEN 1 AND 32),
            TargetId TEXT CHECK (length(TargetId) = 36),
            ActorAccountId TEXT CHECK (length(ActorAccountId) = 36),
            ActorUsername TEXT CHECK (length(ActorUsername) BETWEEN 1 AND 128),
            ActorRole TEXT CHECK (ActorRole IN ('administrator','technician','reader')),
            Outcome TEXT NOT NULL CHECK (Outcome IN ('started','succeeded','accepted','rejected','failed','interrupted')),
            StatusCode INTEGER CHECK (StatusCode BETWEEN 100 AND 599),
            CHECK (TargetId IS NULL OR TargetKind IS NOT NULL),
            CHECK (Outcome <> 'started' OR StatusCode IS NULL)
        );
        CREATE INDEX IF NOT EXISTS IX_OperatorAudit_Occurred ON OperatorAudit(OccurredUtcTicks);
        CREATE INDEX IF NOT EXISTS IX_OperatorAudit_Action ON OperatorAudit(Action, Sequence DESC);
        """;

    internal async Task InitializeAsync(CancellationToken cancellationToken = default)
    {
        await using var connection = await OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction(deferred: false);
        await using var schema = Command(connection, transaction, Schema + """

            UPDATE OperatorAudit SET Outcome = 'interrupted' WHERE Outcome = 'started';
            """);
        await schema.ExecuteNonQueryAsync(cancellationToken);
        await PruneAsync(connection, transaction, time.GetUtcNow(), cancellationToken);
        transaction.Commit();
    }

    internal async Task TrimAsync(CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction(deferred: false);
        await PruneAsync(connection, transaction, time.GetUtcNow(), cancellationToken);
        transaction.Commit();
    }

    internal async Task<Guid> BeginAsync(string action, string? targetKind, Guid? targetId, AuditActor? actor,
        CancellationToken cancellationToken = default)
    {
        if (!AuditContract.IsAction(action)) throw new ArgumentOutOfRangeException(nameof(action));
        if (!ValidTarget(targetKind, targetId)) throw new ArgumentException("The audit target is invalid.");

        var id = Guid.NewGuid();
        await using var connection = await OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction(deferred: false);
        var now = time.GetUtcNow();
        await InsertAsync(connection, transaction, new AuditEntry(id, 0, now, action, targetKind, targetId,
            NormalizeActor(actor), "started", null), cancellationToken);
        await PruneAsync(connection, transaction, now, cancellationToken);
        transaction.Commit();
        return id;
    }

    internal async Task<bool> CompleteAsync(Guid eventId, string outcome, int? statusCode, AuditActor? actor,
        CancellationToken cancellationToken = default)
    {
        if (!AuditContract.IsOutcome(outcome) || outcome == "started") throw new ArgumentOutOfRangeException(nameof(outcome));
        if (!ValidStatus(statusCode)) throw new ArgumentOutOfRangeException(nameof(statusCode));
        if (eventId == Guid.Empty) return false;

        actor = NormalizeActor(actor);
        await using var connection = await OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction(deferred: false);
        await using var command = Command(connection, transaction, """
            UPDATE OperatorAudit SET Outcome = $outcome, StatusCode = $status,
                ActorAccountId = COALESCE(ActorAccountId, $actorId),
                ActorUsername = COALESCE(ActorUsername, $username), ActorRole = COALESCE(ActorRole, $role)
            WHERE EventId = $id AND Outcome = 'started';
            """, ("$id", eventId.ToString("D")), ("$outcome", outcome), ("$status", statusCode),
            ("$actorId", actor?.AccountId?.ToString("D")), ("$username", actor?.Username), ("$role", actor?.Role));
        var completed = await command.ExecuteNonQueryAsync(cancellationToken) == 1;
        // Completing a successful authentication with a known actor moves it into the protected history.
        if (completed && outcome == "succeeded") await PruneAsync(connection, transaction, time.GetUtcNow(), cancellationToken);
        transaction.Commit();
        return completed;
    }

    internal async Task<AuditPage> ReadAsync(int limit, long? before, string? action, CancellationToken cancellationToken = default,
        bool includeExtended = true, bool includeOperations = true, bool includePolicy = true, bool includeTickets = true, bool includeRecovery = true)
    {
        if (limit is < 1 or > AuditContract.MaximumPageSize) throw new ArgumentOutOfRangeException(nameof(limit));
        if (before is <= 0) throw new ArgumentOutOfRangeException(nameof(before));
        if (action is not null && !AuditContract.IsAction(action)) throw new ArgumentOutOfRangeException(nameof(action));

        await using var connection = await OpenAsync(cancellationToken);
        await using var query = Command(connection, null, SelectEntries + """

            WHERE OccurredUtcTicks >= $cutoff AND ($before IS NULL OR Sequence < $before) AND ($action IS NULL OR Action = $action)
                AND ($policy = 1 OR Action <> 'risk.policy')
                AND ($recovery = 1 OR Action <> 'operator.recovery.rotate')
                AND ($tickets = 1 OR Action <> 'ticket.policy')
                AND ($extended = 1 OR Action NOT LIKE 'fleet.%')
                AND ($operations = 1 OR (Action NOT LIKE 'controlled-action.%' AND Action NOT LIKE 'ticket.%'))
            ORDER BY Sequence DESC LIMIT $limit;
            """, ("$cutoff", Cutoff(time.GetUtcNow())), ("$before", before), ("$action", action), ("$limit", limit + 1),
            ("$recovery", includeRecovery ? 1 : 0), ("$tickets", includeTickets ? 1 : 0), ("$policy", includePolicy ? 1 : 0), ("$extended", includeExtended ? 1 : 0), ("$operations", includeOperations ? 1 : 0));
        var entries = new List<AuditEntry>(limit);
        await using var reader = await query.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            if (entries.Count == limit) return new AuditPage(entries, entries[^1].Sequence);
            entries.Add(ReadEntry(reader));
        }
        return new AuditPage(entries, null);
    }

    internal Task<IReadOnlyList<AuditActionCount>> SummarizeAsync(DateTimeOffset fromUtc, CancellationToken cancellationToken = default) =>
        SummarizeAsync(fromUtc, time.GetUtcNow(), cancellationToken);

    internal async Task<IReadOnlyList<AuditActionCount>> SummarizeAsync(DateTimeOffset fromUtc, DateTimeOffset throughUtc,
        CancellationToken cancellationToken = default)
    {
        var now = time.GetUtcNow();
        await using var connection = await OpenAsync(cancellationToken);
        await using var query = Command(connection, null, """
            SELECT Action, Outcome, COUNT(*) FROM OperatorAudit
            WHERE OccurredUtcTicks BETWEEN $from AND $now GROUP BY Action, Outcome ORDER BY Action, Outcome;
            """, ("$from", Math.Max(Cutoff(now), fromUtc.UtcTicks)), ("$now", Math.Min(throughUtc.UtcTicks, now.UtcTicks)));
        query.CommandTimeout = 3;
        var results = new List<AuditActionCount>();
        await using var reader = await query.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            var action = reader.GetString(0);
            var outcome = reader.GetString(1);
            if (AuditContract.IsAction(action) && AuditContract.IsOutcome(outcome))
                results.Add(new AuditActionCount(action, outcome, reader.GetInt32(2)));
        }
        return results;
    }

    private static async Task InsertAsync(SqliteConnection connection, SqliteTransaction transaction, AuditEntry entry,
        CancellationToken cancellationToken)
    {
        await using var command = Command(connection, transaction, """
            INSERT INTO OperatorAudit (Sequence, EventId, OccurredUtcTicks, Action, TargetKind, TargetId, ActorAccountId,
                ActorUsername, ActorRole, Outcome, StatusCode)
            VALUES ($seq, $id, $occurred, $action, $targetKind, $targetId, $actorId, $username, $role, $outcome, $status);
            """, ("$seq", entry.Sequence > 0 ? entry.Sequence : null), ("$id", entry.EventId.ToString("D")),
            ("$occurred", entry.OccurredUtc.UtcTicks), ("$action", entry.Action), ("$targetKind", entry.TargetKind),
            ("$targetId", entry.TargetId?.ToString("D")), ("$actorId", entry.Actor?.AccountId?.ToString("D")),
            ("$username", entry.Actor?.Username), ("$role", entry.Actor?.Role), ("$outcome", entry.Outcome), ("$status", entry.StatusCode));
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private static async Task PruneAsync(SqliteConnection connection, SqliteTransaction transaction, DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        await using var command = Command(connection, transaction, $"""
            DELETE FROM OperatorAudit WHERE OccurredUtcTicks < $cutoff;
            DELETE FROM OperatorAudit WHERE {AuthenticationWithoutSession} AND Sequence <= (
                SELECT Sequence FROM OperatorAudit WHERE {AuthenticationWithoutSession}
                ORDER BY Sequence DESC LIMIT 1 OFFSET $maxAttempts);
            DELETE FROM OperatorAudit WHERE NOT {AuthenticationWithoutSession} AND Sequence <= (
                SELECT Sequence FROM OperatorAudit WHERE NOT {AuthenticationWithoutSession}
                ORDER BY Sequence DESC LIMIT 1 OFFSET $maxProtected);
            """, ("$cutoff", Cutoff(now)), ("$maxAttempts", AuditContract.MaximumAuthenticationAttemptsWithoutSession),
            ("$maxProtected", ProtectedEntries));
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private static long Cutoff(DateTimeOffset now) => Math.Max(0, now.UtcTicks - TimeSpan.FromDays(AuditContract.RetentionDays).Ticks);

    private static AuditEntry ReadEntry(SqliteDataReader reader)
    {
        var actorId = ReadGuid(reader, 6);
        var username = ReadText(reader, 7);
        var role = ReadText(reader, 8);
        var actor = actorId is null && username is null && role is null ? null : new AuditActor(actorId, username, role);
        return new AuditEntry(Guid.ParseExact(reader.GetString(0), "D"), reader.GetInt64(1),
            new DateTimeOffset(reader.GetInt64(2), TimeSpan.Zero), reader.GetString(3), ReadText(reader, 4), ReadGuid(reader, 5), actor,
            reader.GetString(9), reader.IsDBNull(10) ? null : reader.GetInt32(10));
    }

    private static string? ReadText(SqliteDataReader reader, int index) => reader.IsDBNull(index) ? null : reader.GetString(index);
    private static Guid? ReadGuid(SqliteDataReader reader, int index) => reader.IsDBNull(index) ? null : Guid.ParseExact(reader.GetString(index), "D");

    private static AuditActor? NormalizeActor(AuditActor? actor)
    {
        if (actor is null) return null;
        var id = actor.AccountId is { } accountId && accountId != Guid.Empty ? accountId : (Guid?)null;
        var name = actor.Username?.Trim();
        if (name is { Length: > AuditContract.MaximumActorNameLength })
        {
            var length = AuditContract.MaximumActorNameLength;
            if (char.IsHighSurrogate(name[length - 1])) length--;
            name = name[..length].TrimEnd();
        }
        name = SecurityEventContract.IsBoundedText(name, AuditContract.MaximumActorNameLength) &&
            name.AsSpan().IndexOfAny('\u2028', '\u2029') < 0 ? name : null;
        var role = OperatorAccessContract.IsRole(actor.Role) ? actor.Role : null;
        return id is null && name is null && role is null ? null : new AuditActor(id, name, role);
    }

    private static bool ValidTarget(string? kind, Guid? id) =>
        kind is not null ? AuditContract.IsTargetKind(kind) && id != Guid.Empty : id is null;
    private static bool ValidStatus(int? statusCode) => statusCode is null or (>= 100 and <= 599);

    private async Task<SqliteConnection> OpenAsync(CancellationToken cancellationToken)
    {
        var connection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = admins.DatabasePath, Mode = SqliteOpenMode.ReadWrite, DefaultTimeout = 30
        }.ToString());
        try
        {
            await connection.OpenAsync(cancellationToken);
            return connection;
        }
        catch
        {
            await connection.DisposeAsync();
            throw;
        }
    }

    private static SqliteCommand Command(SqliteConnection connection, SqliteTransaction? transaction, string sql,
        params (string Name, object? Value)[] parameters)
    {
        var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = sql;
        foreach (var (name, value) in parameters) command.Parameters.AddWithValue(name, value ?? DBNull.Value);
        return command;
    }
}
