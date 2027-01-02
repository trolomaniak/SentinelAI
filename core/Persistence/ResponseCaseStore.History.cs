using System.Text.Json;
using Microsoft.Data.Sqlite;
using SentinelAI.Contracts.ResponseCases;

namespace SentinelAI.Core.Persistence;

internal sealed partial class ResponseCaseStore
{
    // Older cases have no revision journal. Never infer the editor of a pre-upgrade version.
    private static TicketRevision Baseline(CaseRow row) => new(row.Summary.Version, row.Summary.UpdatedUtc,
        row.Summary.Version == 1 ? row.CreatedBy : null,
        new(row.Summary.Version == 1 ? "created" : "baseline", CurrentInput(row.Summary)));

    internal async Task<TicketHistory?> HistoryAsync(Guid id, long? before, CancellationToken token)
    {
        await using var connection = await OpenAsync(token);
        using var transaction = connection.BeginTransaction(deferred: true);
        var row = await ReadCaseAsync(connection, transaction, id, time.GetUtcNow(), token);
        if (row is null) return null;
        await using var query = Command(connection, transaction, """
            SELECT Version, ChangedUtcTicks, Actor, ChangeJson FROM TicketHistory
            WHERE CaseId = $case AND ($before IS NULL OR Version < $before)
            ORDER BY Version DESC LIMIT $limit;
            """, ("$case", id.ToString("D")), ("$before", before), ("$limit", ResponseCaseContract.HistoryPageSize + 1));
        var entries = await ReadRowsAsync(query, reader => new TicketRevision(reader.GetInt64(0), ReadUtc(reader, 1),
            ReadOptionalText(reader, 2), JsonSerializer.Deserialize<TicketChange>(reader.GetString(3))
                ?? throw new InvalidDataException("Missing ticket revision.")), token);
        if (entries.Count == 0 && (before is null || row.Summary.Version < before))
            entries.Add(Baseline(row));
        var more = entries.Count > ResponseCaseContract.HistoryPageSize;
        if (more) entries.RemoveAt(entries.Count - 1);
        return new(id, row.Summary.Version, entries, more);
    }

    private static async Task<bool> RecordAsync(SqliteConnection connection, SqliteTransaction transaction, Guid id,
        CaseRow? previous, TicketRevision revision, CancellationToken token)
    {
        var key = id.ToString("D");
        await using var count = Command(connection, transaction, """
            SELECT (SELECT COUNT(*) FROM TicketHistory WHERE CaseId = $case), (SELECT COUNT(*) FROM TicketHistory);
            """, ("$case", key));
        bool baseline;
        await using (var reader = await count.ExecuteReaderAsync(token))
        {
            await reader.ReadAsync(token);
            var current = reader.GetInt64(0);
            baseline = previous is not null && current == 0;
            var required = baseline ? 2 : 1;
            if (current + required > ResponseCaseContract.MaximumHistory ||
                reader.GetInt64(1) + required > ResponseCaseContract.MaximumTotalHistory) return false;
        }

        if (baseline) await AppendAsync(Baseline(previous!));
        await AppendAsync(revision);
        return true;

        async Task AppendAsync(TicketRevision entry)
        {
            await using var insert = Command(connection, transaction, """
                INSERT INTO TicketHistory (CaseId, Version, ChangedUtcTicks, Actor, ChangeJson)
                VALUES ($case, $version, $time, $actor, $change);
                """, ("$case", key), ("$version", entry.Version), ("$time", entry.ChangedUtc.UtcTicks),
                ("$actor", entry.Actor), ("$change", JsonSerializer.Serialize(entry.Change)));
            await insert.ExecuteNonQueryAsync(token);
        }
    }

    private static async Task SaveTicketFieldsAsync(SqliteConnection connection, SqliteTransaction transaction,
        Guid id, ResponseCaseInput input, CancellationToken token)
    {
        var fields = input.Ticket ?? TicketFields.Default;
        await using var command = Command(connection, transaction, """
            INSERT INTO TicketFields (CaseId, Priority, Description, Tags, DueTimeUtc, Phase)
            VALUES ($case, $priority, $description, $tags, $due, $phase)
            ON CONFLICT(CaseId) DO UPDATE SET Priority = excluded.Priority, Description = excluded.Description,
                Tags = excluded.Tags, DueTimeUtc = excluded.DueTimeUtc, Phase = excluded.Phase;
            """, ("$case", id.ToString("D")), ("$priority", fields.Priority), ("$description", fields.Description),
            ("$tags", fields.Tags), ("$due", fields.DueTimeUtc),
            ("$phase", input.Status is "waiting" or "resolved" ? input.Status : null));
        await command.ExecuteNonQueryAsync(token);
    }
}
