using Microsoft.Data.Sqlite;
using SentinelAI.Contracts.ResponseCases;
using SentinelAI.Contracts.SecurityEvents;

namespace SentinelAI.Core.Persistence;

internal sealed partial class ResponseCaseStore
{
    private const string AutomationActor = "system:ticket-automation";
    private const int BatchSize = 20;
    private sealed record Occurrence(Guid AlertId, Guid EndpointId, string Rule, string Severity, long Sequence, bool Recurring);

    internal async Task ProcessTicketsAsync(CancellationToken token)
    {
        if (!(await GetPolicyAsync(token)).Enabled) return;
        await using var connection = await OpenAsync(token);
        connection.CreateFunction<string?, bool>("is_manual_ticket", TicketAutomationPolicy.IsManual, isDeterministic: true);
        // Recheck the latest configuration after taking the same write lock as human edits.
        using var tx = connection.BeginTransaction(deferred: false);
        var policy = await PolicyAsync(connection, tx, token);
        if (!policy.Enabled) return;
        var now = time.GetUtcNow();
        if (policy.Escalate) await EscalateAsync(connection, tx, now, token);

        // One alert identifies an endpoint and rule. New observations advance its Version,
        // but only a real transition back to active work starts another occurrence.
        await using var query = Command(connection, tx, """
            SELECT a.AlertId, a.EndpointId, a.RuleId, a.Severity, h.SequenceId, r.AlertId IS NOT NULL
            FROM TrackedAlerts a
            JOIN EndpointEnrollments e ON e.EndpointId = a.EndpointId AND e.RemovedUtcTicks IS NULL
            JOIN AlertStatusHistory h ON h.SequenceId = (
                SELECT MAX(x.SequenceId) FROM AlertStatusHistory x WHERE x.AlertId = a.AlertId
                AND x.Status IN ('open','investigating')
                AND (x.PreviousStatus IS NULL OR x.PreviousStatus IN ('resolved','accepted')))
            LEFT JOIN TicketAlertCycles r ON r.AlertId = a.AlertId
            WHERE a.Status IN ('open','investigating') AND (r.AlertId IS NULL OR h.SequenceId > r.SequenceId)
              AND CASE a.Severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2
                  WHEN 'low' THEN 1 WHEN 'info' THEN 0 ELSE -1 END >= $min
            ORDER BY h.SequenceId LIMIT $batch;
            """, ("$min", TicketAutomationPolicy.SeverityRank(policy.MinimumSeverity)), ("$batch", BatchSize));
        var pending = await ReadRowsAsync(query, r => new Occurrence(ReadId(r, 0), ReadId(r, 1),
            r.GetString(2), r.GetString(3), r.GetInt64(4), r.GetBoolean(5)), token);
        foreach (var alert in pending)
        {
            tx.Save("occurrence");
            var ticket = await HandleAlertAsync(connection, tx, policy, alert, now, token);
            if (ticket is null)
            {
                tx.Rollback("occurrence");
                tx.Release("occurrence");
                continue;
            }
            await using var receipt = Command(connection, tx, """
                INSERT INTO TicketAlertCycles (AlertId, SequenceId, CaseId) VALUES ($alert,$seq,$case)
                ON CONFLICT(AlertId) DO UPDATE SET SequenceId=excluded.SequenceId, CaseId=excluded.CaseId;
                """, ("$alert", alert.AlertId.ToString("D")), ("$seq", alert.Sequence), ("$case", ticket.Value.ToString("D")));
            await receipt.ExecuteNonQueryAsync(token);
            tx.Release("occurrence");
        }
        await tx.CommitAsync(token);
    }

    private static async Task<Guid?> HandleAlertAsync(SqliteConnection db, SqliteTransaction tx,
        TicketAutomationPolicy policy, Occurrence alert, DateTimeOffset now, CancellationToken token)
    {
        var alertKey = alert.AlertId.ToString("D");
        var endpointKey = alert.EndpointId.ToString("D");
        await using var match = Command(db, tx, """
            SELECT l.CaseId FROM ResponseCaseLinks l JOIN ResponseCaseDetails d ON d.CaseId=l.CaseId
            LEFT JOIN TicketFields f ON f.CaseId=l.CaseId
            WHERE l.Kind='alert' AND l.TargetId=$alert
            ORDER BY coalesce(f.Phase,d.Status) IN ('closed','resolved'), d.UpdatedUtcTicks DESC, l.CaseId LIMIT 1;
            """, ("$alert", alertKey));
        if (await match.ExecuteScalarAsync(token) is string linked)
        {
            var id = Guid.Parse(linked);
            if (!alert.Recurring) return id;
            var row = (await ReadCaseAsync(db, tx, id, now, token))!;
            if (TicketAutomationPolicy.IsManual(row.Summary.Ticket?.Tags)) return id;
            var reopen = policy.Reopen && row.Summary.Status is "closed" or "resolved";
            var input = CurrentInput(row.Summary);
            if (reopen) input = input with { Status = "open" };
            return await AutomatedEditAsync(db, tx, row, now, new(reopen ? "autoReopened" : "recurrence",
                input, alert.AlertId, alert.Severity), token) ? id : null;
        }

        // A removed link is a human override. Don't recreate it on a later observation.
        if (alert.Recurring)
        {
            await using var prior = Command(db, tx, "SELECT CaseId FROM TicketAlertCycles WHERE AlertId=$alert;", ("$alert", alertKey));
            return Guid.Parse((string)(await prior.ExecuteScalarAsync(token))!);
        }
        Guid? group = null;
        if (policy.GroupByEndpoint)
        {
            await using var find = Command(db, tx, """
                SELECT l.CaseId FROM ResponseCaseLinks l JOIN ResponseCases c ON c.CaseId=l.CaseId
                JOIN ResponseCaseDetails d ON d.CaseId=c.CaseId JOIN TicketFields f ON f.CaseId=c.CaseId
                WHERE l.Kind='endpoint' AND l.TargetId=$endpoint AND c.CreatedBy=$system
                  AND coalesce(f.Phase,d.Status) NOT IN ('closed','resolved')
                  AND NOT is_manual_ticket(f.Tags)
                  AND (SELECT count(*) FROM TicketHistory h WHERE h.CaseId=c.CaseId) < $history
                  AND (SELECT count(*) FROM ResponseCaseLinks t WHERE t.CaseId=c.CaseId) < $max
                ORDER BY c.CreatedUtcTicks, c.CaseId LIMIT 1;
                """, ("$endpoint", endpointKey), ("$system", AutomationActor),
                ("$history", ResponseCaseContract.MaximumHistory), ("$max", ResponseCaseContract.MaximumLinks));
            if (await find.ExecuteScalarAsync(token) is string found) group = Guid.Parse(found);
        }
        await using var limits = Command(db, tx, """
            SELECT (SELECT count(*) FROM ResponseCaseLinks) + $links <= $maxLinks
              AND (SELECT count(*) FROM ResponseCases) + $cases <= $maxCases;
            """, ("$links", group.HasValue ? 1 : 2), ("$maxLinks", ResponseCaseContract.MaximumTotalLinks),
            ("$cases", group.HasValue ? 0 : 1), ("$maxCases", ResponseCaseContract.MaximumCases));
        if (await limits.ExecuteScalarAsync(token) is not 1L) return null;
        var caseId = group ?? Guid.NewGuid();
        var key = caseId.ToString("D");
        if (group.HasValue)
        {
            var row = (await ReadCaseAsync(db, tx, caseId, now, token))!;
            if (!await AutomatedEditAsync(db, tx, row, now, new("autoLinked",
                CurrentInput(row.Summary), alert.AlertId, alert.Severity), token)) return null;
        }
        else
        {
            var priority = alert.Severity switch { "critical" => "P1", "high" => "P2", "medium" => "P3", _ => "P4" };
            var rule = SecurityEventContract.IsBoundedText(alert.Rule, 100) ? alert.Rule : alertKey;
            var input = new ResponseCaseInput($"{rule} · {endpointKey}", policy.DefaultAssignee, null, "open",
                new(priority, "", "", null));
            await using var create = Command(db, tx, """
                INSERT INTO ResponseCases (CaseId, CreatedUtcTicks, CreatedBy) VALUES ($case,$now,$actor);
                INSERT INTO ResponseCaseLinks (CaseId,Kind,TargetId,LinkedUtcTicks) VALUES ($case,'endpoint',$endpoint,$now);
                """, ("$case", key), ("$actor", AutomationActor), ("$endpoint", endpointKey), ("$now", now.UtcTicks));
            await create.ExecuteNonQueryAsync(token);
            if (!await RecordAsync(db, tx, caseId, null, new(1, now, AutomationActor,
                    new("autoCreated", input, alert.AlertId, alert.Severity)), token)) return null;
            await SaveDetailsAsync(db, tx, caseId, input, 1, now, token);
            await UpdateTimersAsync(db, tx, caseId, null, input, now, token);
        }
        await using var attach = Command(db, tx, """
            INSERT INTO ResponseCaseLinks (CaseId,Kind,TargetId,LinkedUtcTicks) VALUES ($case,'alert',$alert,$now);
            """, ("$case", key), ("$alert", alertKey), ("$now", now.UtcTicks));
        await attach.ExecuteNonQueryAsync(token);
        return caseId;
    }

    private static async Task EscalateAsync(SqliteConnection db, SqliteTransaction tx, DateTimeOffset now,
        CancellationToken token)
    {
        await using var query = Command(db, tx, """
            SELECT s.CaseId, s.RespondedTicks IS NULL OR s.RespondedTicks >= s.ResponseTicks AS missedResponse
            FROM TicketTimers s
            JOIN ResponseCaseDetails d ON d.CaseId=s.CaseId LEFT JOIN TicketFields f ON f.CaseId=s.CaseId
            WHERE s.EscalatedTicks IS NULL AND coalesce(f.Phase,d.Status) NOT IN ('closed','resolved')
              AND CASE WHEN missedResponse THEN s.ResponseTicks ELSE s.ResolutionTicks END <= $now
              AND (SELECT count(*) FROM TicketHistory h WHERE h.CaseId=s.CaseId) < $history
              AND NOT is_manual_ticket(f.Tags)
            ORDER BY s.StartTicks, s.CaseId LIMIT $batch;
            """, ("$now", now.UtcTicks), ("$batch", BatchSize), ("$history", ResponseCaseContract.MaximumHistory));
        var expired = await ReadRowsAsync(query, r => (Id: ReadId(r, 0), Response: r.GetBoolean(1)), token);
        foreach (var item in expired)
        {
            var row = (await ReadCaseAsync(db, tx, item.Id, now, token))!;
            var input = CurrentInput(row.Summary);
            input = input with { Ticket = (input.Ticket ?? TicketFields.Default) with { Priority = "P1" } };
            if (!await AutomatedEditAsync(db, tx, row, now,
                new(item.Response ? "responseBreached" : "resolutionBreached", input), token)) continue;
            await using var mark = Command(db, tx, "UPDATE TicketTimers SET EscalatedTicks=$now WHERE CaseId=$case;",
                ("$now", now.UtcTicks), ("$case", item.Id.ToString("D")));
            await mark.ExecuteNonQueryAsync(token);
        }
    }

    private static async Task<bool> AutomatedEditAsync(SqliteConnection db, SqliteTransaction tx, CaseRow row,
        DateTimeOffset now, TicketChange change, CancellationToken token)
    {
        var id = row.Summary.CaseId;
        var revision = new TicketRevision(checked(row.Summary.Version + 1), now, AutomationActor, change);
        if (!await RecordAsync(db, tx, id, row, revision, token)) return false;
        await SaveDetailsAsync(db, tx, id, change.Fields!, revision.Version, now, token);
        if (change.Action == "autoReopened")
            await UpdateTimersAsync(db, tx, id, row.Summary, change.Fields!, now, token);
        return true;
    }
}
