using Microsoft.Data.Sqlite;
using SentinelAI.Contracts.Auditing;

namespace SentinelAI.Core.Auditing;

internal sealed partial class OperatorAuditStore
{
    internal static async Task ValidateBackupAsync(SqliteConnection connection, CancellationToken cancellationToken) =>
        _ = await ReadSnapshotAsync(connection, null, cancellationToken);

    internal static async Task PrepareForRecoveryAsync(SqliteConnection destination, SqliteTransaction destinationTransaction,
        SqliteConnection? current, DateTimeOffset now, CancellationToken cancellationToken)
    {
        AuditSnapshot? live = null;
        if (current is not null)
        {
            try
            {
                await current.OpenAsync(cancellationToken);
                using var read = current.BeginTransaction(deferred: true);
                live = await ReadSnapshotAsync(current, read, cancellationToken);
                read.Commit();
            }
            catch (Exception exception) when (exception is IOException or InvalidDataException or SqliteException or UnauthorizedAccessException)
            {
                // The verified archive still supplies its retained history when the current audit is unavailable.
            }
        }

        var archive = await ReadSnapshotAsync(destination, destinationTransaction, cancellationToken);
        if (live is null && archive is null) return;
        if (live is not null)
        {
            await using var replace = Command(destination, destinationTransaction, Schema + "\nDELETE FROM OperatorAudit;");
            await replace.ExecuteNonQueryAsync(cancellationToken);

            var archivedEvents = archive?.Entries.ToDictionary(entry => entry.EventId) ?? new Dictionary<Guid, AuditEntry>();
            var currentEvents = live.Entries.ToDictionary(entry => entry.EventId);
            // A sequence already issued by the live database is authoritative. If its entry is absent, rotation
            // may have removed it. Only archive-only rows above that watermark can be restored.
            var archiveOnly = archivedEvents.Values.Where(entry => entry.Sequence > live.SequenceHighWatermark &&
                !currentEvents.ContainsKey(entry.EventId));
            var merged = live.Entries.Select(entry => PreferMeasuredOutcome(entry, archivedEvents.GetValueOrDefault(entry.EventId)))
                .Concat(archiveOnly).Where(entry => entry.OccurredUtc.UtcTicks >= Cutoff(now))
                .OrderBy(entry => entry.Sequence);
            foreach (var entry in merged)
                await InsertAsync(destination, destinationTransaction, entry, cancellationToken);

            // AUTOINCREMENT does not lower its watermark when rows are removed. A restore into a pre-audit
            // archive has no previous watermark to inherit, so preserve the maximum even if no row survives.
            var high = Math.Max(live.SequenceHighWatermark, archive?.SequenceHighWatermark ?? 0);
            if (high > 0)
            {
                await using var sequence = Command(destination, destinationTransaction, """
                    INSERT INTO sqlite_sequence (name, seq)
                    SELECT $table, $sequence WHERE NOT EXISTS (SELECT 1 FROM sqlite_sequence WHERE name = $table);
                    UPDATE sqlite_sequence SET seq = MAX(seq, $sequence) WHERE name = $table;
                    """, ("$table", TableName), ("$sequence", high));
                await sequence.ExecuteNonQueryAsync(cancellationToken);
            }
        }
        await PruneAsync(destination, destinationTransaction, now, cancellationToken);
    }

    internal static async Task RecordCompletedRecoveryAsync(SqliteConnection connection, Guid eventId, Guid archiveId,
        DateTimeOffset committedUtc, DateTimeOffset now, CancellationToken cancellationToken)
    {
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction(deferred: false);
        await using var schema = Command(connection, transaction, Schema);
        await schema.ExecuteNonQueryAsync(cancellationToken);
        await PruneAsync(connection, transaction, now, cancellationToken);
        await using var exists = Command(connection, transaction, $"""
            SELECT 1 FROM OperatorAudit WHERE EventId = $id
            UNION ALL
            SELECT 1 FROM OperatorAudit WHERE Sequence = (
                SELECT Sequence FROM OperatorAudit WHERE NOT {AuthenticationWithoutSession}
                ORDER BY Sequence DESC LIMIT 1 OFFSET $last)
                AND OccurredUtcTicks > $committed
            LIMIT 1;
            """, ("$id", eventId.ToString("D")), ("$last", ProtectedEntries - 1), ("$committed", committedUtc.UtcTicks));
        if (committedUtc.UtcTicks >= Cutoff(now) && await exists.ExecuteScalarAsync(cancellationToken) is null)
        {
            await InsertAsync(connection, transaction,
                new AuditEntry(eventId, 0, committedUtc, "backup.restore", "backup", archiveId, null, "succeeded", null), cancellationToken);
            await PruneAsync(connection, transaction, now, cancellationToken);
        }
        transaction.Commit();
    }

    private static AuditEntry PreferMeasuredOutcome(AuditEntry current, AuditEntry? archive) =>
        current.Outcome == "started" && archive is not null && archive.Outcome != "started" &&
        archive.OccurredUtc == current.OccurredUtc && archive.Action == current.Action &&
        archive.TargetKind == current.TargetKind && archive.TargetId == current.TargetId
            ? current with { Outcome = archive.Outcome, StatusCode = archive.StatusCode, Actor = current.Actor ?? archive.Actor }
            : current;

    private static async Task<AuditSnapshot?> ReadSnapshotAsync(SqliteConnection connection, SqliteTransaction? transaction,
        CancellationToken cancellationToken)
    {
        await using (var exists = Command(connection, transaction, """
            SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = $table;
            """, ("$table", TableName)))
        {
            if (await exists.ExecuteScalarAsync(cancellationToken) is null) return null;
        }
        await using (var bounds = Command(connection, transaction, """
            SELECT 1 FROM OperatorAudit WHERE typeof(Sequence) <> 'integer' OR typeof(EventId) <> 'text' OR length(EventId) <> 36
                OR typeof(Action) <> 'text' OR length(Action) NOT BETWEEN 1 AND 64
                OR (TargetKind IS NOT NULL AND (typeof(TargetKind) <> 'text' OR length(TargetKind) > 32))
                OR (TargetId IS NOT NULL AND (typeof(TargetId) <> 'text' OR length(TargetId) <> 36))
                OR (ActorAccountId IS NOT NULL AND (typeof(ActorAccountId) <> 'text' OR length(ActorAccountId) <> 36))
                OR (ActorUsername IS NOT NULL AND (typeof(ActorUsername) <> 'text' OR length(ActorUsername) > $maxUsername))
                OR (ActorRole IS NOT NULL AND (typeof(ActorRole) <> 'text' OR length(ActorRole) > 16))
                OR typeof(Outcome) <> 'text' OR length(Outcome) > 16
                OR typeof(OccurredUtcTicks) <> 'integer' OR OccurredUtcTicks NOT BETWEEN 1 AND $maxTime
                OR (StatusCode IS NOT NULL AND (typeof(StatusCode) <> 'integer' OR StatusCode NOT BETWEEN 100 AND 599)) LIMIT 1;
            """, ("$maxTime", DateTimeOffset.MaxValue.UtcTicks), ("$maxUsername", AuditContract.MaximumActorNameLength)))
        {
            if (await bounds.ExecuteScalarAsync(cancellationToken) is not null) throw InvalidAudit();
        }

        long sequenceHigh = 0;
        await using (var sequence = Command(connection, transaction, """
            SELECT CASE WHEN typeof(seq) = 'integer' THEN seq END FROM sqlite_sequence WHERE name = $table;
            """, ("$table", TableName)))
        await using (var reader = await sequence.ExecuteReaderAsync(cancellationToken))
        {
            if (await reader.ReadAsync(cancellationToken))
            {
                if (reader.IsDBNull(0)) throw InvalidAudit();
                sequenceHigh = reader.GetInt64(0);
                if (sequenceHigh <= 0 || sequenceHigh == long.MaxValue || await reader.ReadAsync(cancellationToken)) throw InvalidAudit();
            }
        }

        var entries = new List<AuditEntry>();
        var ids = new HashSet<Guid>();
        await using var query = Command(connection, transaction, SelectEntries + " ORDER BY Sequence LIMIT $limit;",
            ("$limit", AuditContract.MaximumEntries + 1));
        await using var rows = await query.ExecuteReaderAsync(cancellationToken);
        long previous = 0;
        try
        {
            while (await rows.ReadAsync(cancellationToken))
            {
                var entry = ReadEntry(rows);
                if (entries.Count == AuditContract.MaximumEntries || entry.Sequence <= previous || entry.Sequence > sequenceHigh ||
                    entry.EventId == Guid.Empty || !ids.Add(entry.EventId) || !AuditContract.IsAction(entry.Action) ||
                    !ValidTarget(entry.TargetKind, entry.TargetId) || NormalizeActor(entry.Actor) != entry.Actor ||
                    !AuditContract.IsOutcome(entry.Outcome) || !ValidStatus(entry.StatusCode) ||
                    entry.Outcome == "started" && entry.StatusCode is not null)
                    throw InvalidAudit();
                entries.Add(entry);
                previous = entry.Sequence;
            }
        }
        catch (Exception exception) when (exception is FormatException or ArgumentOutOfRangeException or InvalidCastException)
        {
            throw InvalidAudit();
        }
        return new AuditSnapshot(sequenceHigh, entries);
    }

    private static InvalidDataException InvalidAudit() => new("The operator audit history cannot be recovered safely.");
    private sealed record AuditSnapshot(long SequenceHighWatermark, IReadOnlyList<AuditEntry> Entries);
}
