using Microsoft.Data.Sqlite;
using SentinelAI.Contracts.Operations;

namespace SentinelAI.Core.Operations;

internal sealed partial class ControlledActionStore
{
    internal static async Task<bool> IsFreshMigrationTargetAsync(SqliteConnection connection, SqliteTransaction transaction,
        CancellationToken token)
    {
        if (!await HasTableAsync(connection, transaction, token)) return true;
        await using var entries = Command(connection, transaction, "SELECT NOT EXISTS(SELECT 1 FROM ControlledActions);");
        return await entries.ExecuteScalarAsync(token) is 1L;
    }

    internal static async Task ValidateBackupAsync(SqliteConnection connection, CancellationToken token)
    {
        if (!await HasTableAsync(connection, null, token)) return;
        await using (var shape = Command(connection, null, """
            SELECT 1 FROM ControlledActions a
            WHERE typeof(ActionId) <> 'text' OR length(CAST(ActionId AS BLOB)) <> 36
                OR typeof(EndpointId) <> 'text' OR length(CAST(EndpointId AS BLOB)) <> 36
                OR NOT EXISTS (SELECT 1 FROM EndpointEnrollments e WHERE e.EndpointId = a.EndpointId)
                OR typeof(ActorId) <> 'text' OR length(CAST(ActorId AS BLOB)) <> 36
                OR typeof(Kind) <> 'text' OR length(CAST(Kind AS BLOB)) > 22
                OR typeof(Status) <> 'text' OR length(CAST(Status AS BLOB)) > 11
                OR typeof(RequestedUtcTicks) <> 'integer'
                OR typeof(CompletedUtcTicks) NOT IN ('integer', 'null')
                OR typeof(EvaluatedUtcTicks) NOT IN ('integer', 'null')
                OR typeof(HeartbeatUtcTicks) NOT IN ('integer', 'null')
                OR typeof(InventoryUtcTicks) NOT IN ('integer', 'null')
                OR typeof(ControlsCollectedUtcTicks) NOT IN ('integer', 'null')
                OR typeof(AvailableControls) NOT IN ('integer', 'null')
                OR (EvidenceState IS NOT NULL AND
                    (typeof(EvidenceState) <> 'text' OR length(CAST(EvidenceState AS BLOB)) > 7))
            LIMIT 1;
            """))
        {
            if (await shape.ExecuteScalarAsync(token) is not null) throw InvalidHistory();
        }
        var ids = new HashSet<Guid>();
        await using var query = Command(connection, null, "SELECT " + Columns +
            " FROM ControlledActions LIMIT $limit;", ("$limit", OperationsContract.MaximumHistoryEntries + 1));
        await using var reader = await query.ExecuteReaderAsync(token);
        while (await reader.ReadAsync(token))
        {
            var row = ReadEntry(reader);
            if (!ids.Add(row.Entry.ActionId) || ids.Count > OperationsContract.MaximumHistoryEntries)
                throw InvalidHistory();
        }
    }

    internal static async Task PrepareForRecoveryAsync(SqliteConnection connection, SqliteTransaction transaction,
        DateTimeOffset now, CancellationToken token)
    {
        if (!await HasTableAsync(connection, transaction, token)) return;
        await using var interrupt = Command(connection, transaction, """
            UPDATE ControlledActions SET Status = 'interrupted', CompletedUtcTicks = MAX(RequestedUtcTicks, $now)
            WHERE Status = 'started';
            """, ("$now", now.UtcTicks));
        await interrupt.ExecuteNonQueryAsync(token);
        await PruneAsync(connection, transaction, now, token);
    }

    private static async Task<bool> HasTableAsync(SqliteConnection connection, SqliteTransaction? transaction, CancellationToken token)
    {
        await using var table = Command(connection, transaction,
            "SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'ControlledActions';");
        return await table.ExecuteScalarAsync(token) is long;
    }

    private static async Task PruneAsync(SqliteConnection connection, SqliteTransaction transaction, DateTimeOffset now,
        CancellationToken token)
    {
        await using var prune = Command(connection, transaction, """
            DELETE FROM ControlledActions WHERE RequestedUtcTicks < $cutoff AND Status <> 'started';
            """, ("$cutoff", Cutoff(now)));
        await prune.ExecuteNonQueryAsync(token);
    }

    private static async Task InterruptOverdueAsync(SqliteConnection connection, SqliteTransaction? transaction,
        DateTimeOffset now, CancellationToken token)
    {
        await using var interrupt = Command(connection, transaction, """
            UPDATE ControlledActions SET Status = 'interrupted', CompletedUtcTicks = RequestedUtcTicks + $lifetime
            WHERE Status = 'started' AND RequestedUtcTicks <= $cutoff;
            """, ("$lifetime", RunningLifetime.Ticks), ("$cutoff", RunningCutoff(now)));
        await interrupt.ExecuteNonQueryAsync(token);
    }

    private static long RunningCutoff(DateTimeOffset now) => Math.Max(0, now.UtcTicks - RunningLifetime.Ticks);

    private static long Cutoff(DateTimeOffset now) =>
        Math.Max(0, now.UtcTicks - TimeSpan.FromDays(OperationsContract.RetentionDays).Ticks);

    private async Task<SqliteConnection> OpenAsync(CancellationToken token)
    {
        var connection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = admins.DatabasePath, Mode = SqliteOpenMode.ReadWrite, ForeignKeys = true, DefaultTimeout = 5
        }.ToString());
        try
        {
            await connection.OpenAsync(token);
            return connection;
        }
        catch
        {
            await connection.DisposeAsync();
            throw;
        }
    }

    private static StoredAction ReadEntry(SqliteDataReader reader)
    {
        var id = RequiredGuid(reader, 0);
        var endpoint = RequiredGuid(reader, 1);
        var actor = RequiredGuid(reader, 2);
        var kind = ReadText(reader, 3);
        var status = ReadText(reader, 4);
        var requested = ReadTime(reader, 5) ?? throw InvalidHistory();
        var completed = ReadTime(reader, 6);
        var evaluated = ReadTime(reader, 7);
        var state = ReadText(reader, 8);
        var heartbeat = ReadTime(reader, 9);
        var inventory = ReadTime(reader, 10);
        var controls = ReadTime(reader, 11);
        var available = reader.GetValue(12) switch
        {
            DBNull => (int?)null,
            long number when number is >= 0 and <= 5 => (int)number,
            _ => throw InvalidHistory()
        };
        ControlledActionEvidence? evidence = evaluated is { } evaluatedAt && state is not null
            ? new(evaluatedAt, state, heartbeat, inventory, controls, available) : null;
        if (evidence is null && (evaluated is not null || state is not null || heartbeat is not null || inventory is not null ||
                 controls is not null || available is not null))
            throw InvalidHistory();

        var entry = new ControlledActionEntry(id, endpoint, kind!, status!, requested, completed, evidence);
        return OperationsContract.IsValid(entry) ? new(actor, entry) : throw InvalidHistory();
    }

    private static Guid RequiredGuid(SqliteDataReader reader, int ordinal) => ReadText(reader, ordinal) is { } text &&
        Guid.TryParseExact(text, "D", out var value) && value != Guid.Empty && text == value.ToString("D")
            ? value : throw InvalidHistory();

    private static DateTimeOffset? ReadTime(SqliteDataReader reader, int ordinal) => reader.GetValue(ordinal) switch
    {
        DBNull => null,
        long ticks when ticks > 0 && ticks <= DateTimeOffset.MaxValue.UtcTicks => new DateTimeOffset(ticks, TimeSpan.Zero),
        _ => throw InvalidHistory()
    };

    private static string? ReadText(SqliteDataReader reader, int ordinal) => reader.GetValue(ordinal) switch
    {
        DBNull => null,
        string value => value,
        _ => throw InvalidHistory()
    };

    private static InvalidDataException InvalidHistory() => new("Invalid controlled action history.");

    private static SqliteCommand Command(SqliteConnection connection, SqliteTransaction? transaction, string sql,
        params (string Name, object? Value)[] parameters)
    {
        var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = sql;
        foreach (var (name, value) in parameters)
            command.Parameters.AddWithValue(name, value ?? DBNull.Value);
        return command;
    }

    private sealed record StoredAction(Guid ActorId, ControlledActionEntry Entry);
}
