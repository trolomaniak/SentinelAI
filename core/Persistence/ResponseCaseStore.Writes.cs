using Microsoft.Data.Sqlite;
using SentinelAI.Contracts.ResponseCases;

namespace SentinelAI.Core.Persistence;

internal sealed partial class ResponseCaseStore
{
    internal async Task<ResponseCaseWriteResult> CreateAsync(Guid id, ResponseCaseInput input, string actor,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(actor);
        await using var connection = await OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction(deferred: false);
        var now = time.GetUtcNow();
        var existing = await ReadCaseAsync(connection, transaction, id, now, cancellationToken);
        if (existing is not null)
        {
            if (!string.Equals(existing.CreatedBy, actor, StringComparison.Ordinal))
                return new(ResponseCaseWriteOutcome.Conflict);

            return await FinishAsync(connection, transaction, id, now, cancellationToken);
        }

        await using var count = Command(connection, transaction, "SELECT COUNT(*) FROM ResponseCases;");
        if (await count.ExecuteScalarAsync(cancellationToken) is long total && total >= ResponseCaseContract.MaximumCases)
            return new(ResponseCaseWriteOutcome.Capacity);

        await using var create = Command(connection, transaction, """
            INSERT INTO ResponseCases (CaseId, CreatedUtcTicks, CreatedBy) VALUES ($case, $now, $actor);
            """, ("$case", id.ToString("D")), ("$now", now.UtcTicks), ("$actor", actor));
        await create.ExecuteNonQueryAsync(cancellationToken);
        if (!await RecordAsync(connection, transaction, id, null, new(1, now, actor, new("created", input)), cancellationToken))
            return new(ResponseCaseWriteOutcome.Capacity);
        await SaveDetailsAsync(connection, transaction, id, input, 1, now, cancellationToken);
        await UpdateTimersAsync(connection, transaction, id, null, input, now, cancellationToken);
        return await FinishAsync(connection, transaction, id, now, cancellationToken);
    }

    internal Task<ResponseCaseWriteResult> UpdateAsync(Guid id, long expected, ResponseCaseInput input, string actor,
        CancellationToken cancellationToken = default)
        => MutateAsync(id, expected, actor, (_, _, current, _) =>
        {
            // A legacy edit cannot express phases or precise deadlines. Preserve fields it did not edit.
            if (input.Ticket is null && current.Ticket is { } ticket)
            {
                input = input with
                {
                    Ticket = input.DueDate == current.DueDate ? ticket : ticket with { DueTimeUtc = null },
                    Status = input.Status == ResponseCaseContract.LegacyStatus(current.Status) ? current.Status : input.Status
                };
            }
            return Task.FromResult(input == CurrentInput(current) ? new CaseChange() :
                new CaseChange(Updated: input, Change: new("edited", input)));
        }, cancellationToken);

    internal Task<ResponseCaseWriteResult> WriteTaskAsync(Guid id, Guid? taskId, long expected, ResponseTaskInput input,
        string actor, CancellationToken cancellationToken = default)
        => MutateAsync(id, expected, actor, async (connection, transaction, current, now) =>
        {
            var caseId = id.ToString("D");
            var changedId = taskId ?? Guid.NewGuid();
            ResponseTaskInput? previous = null;
            if (taskId is { } existingId)
            {
                var key = existingId.ToString("D");
                await using var find = Command(connection, transaction, """
                    SELECT TaskId, Title, Owner, DueDate, Status, CreatedUtcTicks, UpdatedUtcTicks
                    FROM ResponseCaseTasks WHERE CaseId = $case AND TaskId = $task;
                    """, ("$case", caseId), ("$task", key));
                ResponseTask existing;
                await using (var reader = await find.ExecuteReaderAsync(cancellationToken))
                {
                    if (!await reader.ReadAsync(cancellationToken))
                        return new CaseChange(ResponseCaseWriteOutcome.NotFound);

                    existing = ReadTask(reader, Today(now));
                }

                previous = new(existing.Title, existing.Owner, existing.DueDate, existing.Status);
                if (input == previous)
                    return new CaseChange();

                await using var update = Command(connection, transaction, """
                    UPDATE ResponseCaseTasks
                    SET Title = $title, Owner = $owner, DueDate = $due, Status = $status, UpdatedUtcTicks = $now
                    WHERE CaseId = $case AND TaskId = $task;
                    """, ("$title", input.Title), ("$owner", input.Owner), ("$due", FormatDate(input.DueDate)),
                    ("$status", input.Status), ("$now", now.UtcTicks), ("$case", caseId), ("$task", key));
                await update.ExecuteNonQueryAsync(cancellationToken);
            }
            else
            {
                await using var count = Command(connection, transaction, "SELECT COUNT(*) FROM ResponseCaseTasks;");
                if (current.TaskCount >= ResponseCaseContract.MaximumTasks ||
                    await count.ExecuteScalarAsync(cancellationToken) is long total && total >= ResponseCaseContract.MaximumTotalTasks)
                {
                    return new CaseChange(ResponseCaseWriteOutcome.Capacity);
                }

                await using var create = Command(connection, transaction, """
                    INSERT INTO ResponseCaseTasks
                        (TaskId, CaseId, Title, Owner, DueDate, Status, CreatedUtcTicks, UpdatedUtcTicks)
                    VALUES ($task, $case, $title, $owner, $due, $status, $now, $now);
                    """, ("$task", changedId.ToString("D")), ("$case", caseId), ("$title", input.Title),
                    ("$owner", input.Owner), ("$due", FormatDate(input.DueDate)), ("$status", input.Status),
                    ("$now", now.UtcTicks));
                await create.ExecuteNonQueryAsync(cancellationToken);
            }

            return new CaseChange(Updated: CurrentInput(current),
                Change: new(taskId is null ? "taskAdded" : "taskEdited", TargetId: changedId, Task: input, PreviousTask: previous));
        }, cancellationToken);

    internal Task<ResponseCaseWriteResult> CommentAsync(Guid id, long expected, string text, string actor,
        CancellationToken cancellationToken = default)
        => MutateAsync(id, expected, actor, async (connection, transaction, current, now) =>
        {
            var caseId = id.ToString("D");
            await using var count = Command(connection, transaction, """
                SELECT (SELECT COUNT(*) FROM ResponseCaseComments WHERE CaseId = $case) >= $perCase
                    OR (SELECT COUNT(*) FROM ResponseCaseComments) >= $global;
                """, ("$case", caseId), ("$perCase", ResponseCaseContract.MaximumComments),
                ("$global", ResponseCaseContract.MaximumTotalComments));
            if (await count.ExecuteScalarAsync(cancellationToken) is 1L)
                return new CaseChange(ResponseCaseWriteOutcome.Capacity);

            var commentId = Guid.NewGuid();
            await using var insert = Command(connection, transaction, """
                INSERT INTO ResponseCaseComments (CommentId, CaseId, CaseVersion, Text, Author, CreatedUtcTicks)
                VALUES ($comment, $case, $version, $text, $actor, $now);
                """, ("$comment", commentId.ToString("D")), ("$case", caseId),
                ("$version", checked(current.Version + 1)), ("$text", text), ("$actor", actor), ("$now", now.UtcTicks));
            await insert.ExecuteNonQueryAsync(cancellationToken);
            return new CaseChange(Updated: CurrentInput(current),
                Change: new("comment", TargetId: commentId, Text: text));
        }, cancellationToken);

    internal Task<ResponseCaseWriteResult> SetLinkAsync(Guid id, long expected, string kind, Guid target, bool linked,
        string actor, CancellationToken cancellationToken = default)
        => MutateAsync(id, expected, actor, async (connection, transaction, current, now) =>
        {
            var caseId = id.ToString("D");
            var targetId = target.ToString("D");
            await using var find = Command(connection, transaction, """
                SELECT 1 FROM ResponseCaseLinks WHERE CaseId = $case AND Kind = $kind AND TargetId = $target;
                """, ("$case", caseId), ("$kind", kind), ("$target", targetId));
            var existing = await find.ExecuteScalarAsync(cancellationToken) is 1L;
            if (existing == linked)
                return new CaseChange();

            if (linked)
            {
                if (!await LinkTargetExistsAsync(connection, transaction, kind, target, cancellationToken))
                    return new CaseChange(ResponseCaseWriteOutcome.MissingLink);

                await using var count = Command(connection, transaction, """
                    SELECT (SELECT COUNT(*) FROM ResponseCaseLinks WHERE CaseId = $case) >= $perCase
                        OR (SELECT COUNT(*) FROM ResponseCaseLinks) >= $global;
                    """, ("$case", caseId), ("$perCase", ResponseCaseContract.MaximumLinks),
                    ("$global", ResponseCaseContract.MaximumTotalLinks));
                if (await count.ExecuteScalarAsync(cancellationToken) is 1L)
                    return new CaseChange(ResponseCaseWriteOutcome.Capacity);

                await using var insert = Command(connection, transaction, """
                    INSERT INTO ResponseCaseLinks (CaseId, Kind, TargetId, LinkedUtcTicks)
                    VALUES ($case, $kind, $target, $now);
                    """, ("$case", caseId), ("$kind", kind), ("$target", targetId), ("$now", now.UtcTicks));
                await insert.ExecuteNonQueryAsync(cancellationToken);
            }
            else
            {
                await using var delete = Command(connection, transaction, """
                    DELETE FROM ResponseCaseLinks WHERE CaseId = $case AND Kind = $kind AND TargetId = $target;
                    """, ("$case", caseId), ("$kind", kind), ("$target", targetId));
                await delete.ExecuteNonQueryAsync(cancellationToken);
            }

            return new CaseChange(Updated: CurrentInput(current),
                Change: new(linked ? "linked" : "unlinked", TargetId: target, Text: kind));
        }, cancellationToken);

    private async Task<ResponseCaseWriteResult> MutateAsync(Guid id, long expected, string actor,
        Func<SqliteConnection, SqliteTransaction, ResponseCaseSummary, DateTimeOffset, Task<CaseChange>> change,
        CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(actor);
        await using var connection = await OpenAsync(cancellationToken);
        // Keep version checks, eligibility checks and each aggregate change under the same write lock.
        using var transaction = connection.BeginTransaction(deferred: false);
        var now = time.GetUtcNow();
        var row = await ReadCaseAsync(connection, transaction, id, now, cancellationToken);
        if (row is null)
            return new(ResponseCaseWriteOutcome.NotFound);
        if (row.Summary.Version != expected)
            return new(ResponseCaseWriteOutcome.Conflict);

        var edit = await change(connection, transaction, row.Summary, now);
        if (edit.Outcome != ResponseCaseWriteOutcome.Saved)
            return new(edit.Outcome);

        if (edit.Updated is { } input)
        {
            var revision = new TicketRevision(checked(expected + 1), now, actor,
                edit.Change ?? throw new InvalidOperationException("A ticket edit requires a revision."));
            if (!await RecordAsync(connection, transaction, id, row, revision, cancellationToken))
                return new(ResponseCaseWriteOutcome.Capacity);
            await SaveDetailsAsync(connection, transaction, id, input, revision.Version, now, cancellationToken);
            if (revision.Change.Action == "edited")
                await UpdateTimersAsync(connection, transaction, id, row.Summary, input, now, cancellationToken);
        }

        return await FinishAsync(connection, transaction, id, now, cancellationToken);
    }

    private static async Task<ResponseCaseWriteResult> FinishAsync(SqliteConnection connection,
        SqliteTransaction transaction, Guid id, DateTimeOffset now, CancellationToken cancellationToken)
    {
        var detail = await ReadDetailAsync(connection, transaction, id, now, cancellationToken)
            ?? throw new InvalidOperationException("Response case was not found inside its write transaction.");
        await transaction.CommitAsync(cancellationToken);
        return new(ResponseCaseWriteOutcome.Saved, detail);
    }

    private static async Task SaveDetailsAsync(SqliteConnection connection, SqliteTransaction transaction,
        Guid id, ResponseCaseInput input, long version, DateTimeOffset now, CancellationToken cancellationToken)
    {
        await using var command = Command(connection, transaction, """
            INSERT INTO ResponseCaseDetails (CaseId, Title, Owner, DueDate, Status, Version, UpdatedUtcTicks)
            VALUES ($case, $title, $owner, $due, $status, $version, $now)
            ON CONFLICT(CaseId) DO UPDATE SET Title = excluded.Title, Owner = excluded.Owner,
                DueDate = excluded.DueDate, Status = excluded.Status, Version = excluded.Version,
                UpdatedUtcTicks = excluded.UpdatedUtcTicks;
            """, ("$case", id.ToString("D")), ("$title", input.Title), ("$owner", input.Owner),
            ("$due", FormatDate(input.DueDate)), ("$status", ResponseCaseContract.LegacyStatus(input.Status!)),
            ("$version", version), ("$now", now.UtcTicks));
        await command.ExecuteNonQueryAsync(cancellationToken);
        if (input.Ticket is not null || input.Status is "waiting" or "resolved")
            await SaveTicketFieldsAsync(connection, transaction, id, input, cancellationToken);
    }

    private static async Task<bool> LinkTargetExistsAsync(SqliteConnection connection, SqliteTransaction transaction,
        string kind, Guid target, CancellationToken cancellationToken)
    {
        if (kind == "endpoint")
            return await DefenderResponseReadStore.IsActiveEndpointAsync(connection, transaction, target, cancellationToken);

        var sql = kind switch
        {
            "alert" => "SELECT 1 FROM TrackedAlerts WHERE AlertId = $target;",
            "risk" => "SELECT 1 FROM RiskRegister WHERE RiskId = $target;",
            _ => throw new ArgumentOutOfRangeException(nameof(kind))
        };
        await using var query = Command(connection, transaction, sql, ("$target", target.ToString("D")));
        return await query.ExecuteScalarAsync(cancellationToken) is 1L;
    }

    private static ResponseCaseInput CurrentInput(ResponseCaseSummary current)
        => new(current.Title, current.Owner, current.DueDate, current.Status, current.Ticket);

    private sealed record CaseChange(ResponseCaseWriteOutcome Outcome = ResponseCaseWriteOutcome.Saved,
        ResponseCaseInput? Updated = null, TicketChange? Change = null);
}
