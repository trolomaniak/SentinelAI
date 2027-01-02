using System.Net;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using SentinelAI.Contracts.ResponseCases;
using SentinelAI.Core.Auditing;
using SentinelAI.Core.Persistence;
using SentinelAI.Rules;

internal static partial class DefenderDetectionApiTests
{
    internal static async Task VerifyTicketAutomationAsync(string username, string password)
    {
        const string tickets = "/api/admin/tickets";
        const string settings = tickets + "/automation";
        var directory = Path.Combine(Path.GetTempPath(), $"sentinelai-automation-{Guid.NewGuid():N}");
        var start = DateTimeOffset.UtcNow;
        var clock = new ManualTime(start);
        var policy = new TicketAutomationPolicy(1, true, "high", username, 10, 20, true, true, true);
        Guid ticketId = default;
        try
        {
            for (var pass = 0; pass < 2; pass++)
            {
                await using var app = BuildResponseHost(directory, clock);
                using var client = await StartAsync(app);
                try
                {
                    var token = await LoginAsync(client, username, password);
                    var store = app.Services.GetRequiredService<ResponseCaseStore>();
                    var alerts = app.Services.GetRequiredService<AlertStore>();
                    Task Tick() => store.ProcessTicketsAsync(default);
                    async Task<T> Read<T>(string path, object? body = null) where T : class
                    {
                        using var reply = await SendCaseAsync(client, token, body is null ? HttpMethod.Get : HttpMethod.Put, path, body);
                        return await ReadCaseJsonAsync<T>(reply);
                    }
                    Task<ResponseCasePage> List(string queue) => Read<ResponseCasePage>(tickets + "?queue=" + queue);
                    if (pass == 1)
                    {
                        await Tick();
                        var restored = (await List("mine")).Items.Single();
                        var history = await Read<TicketHistory>($"{tickets}/{ticketId:D}/history");
                        Check(await Read<TicketAutomationPolicy>(settings) == policy && restored.CaseId == ticketId &&
                            restored.Sla?.ResolutionDueUtc == start.AddMinutes(31) &&
                            restored.Sla.EscalatedUtc == start.AddMinutes(31) &&
                            history.Items.Count(x => x.Change.Action == "autoCreated") == 1 &&
                            history.Items.Count(x => x.Change.Action == "responseBreached") == 1 &&
                            history.Items.Count(x => x.Change.Action == "resolutionBreached") == 1 &&
                            history.Items.Any(x => x.Change.Action == "autoReopened") &&
                            history.Items.Any(x => x.Change is { Action: "autoLinked", Text: "high" }),
                            "Restart changed automation receipts, deadlines, policy or escalation history.");
                        var audit = await app.Services.GetRequiredService<OperatorAuditStore>().ReadAsync(10, null, "ticket.policy");
                        Check(audit.Items.Any(x => x.Outcome == "succeeded" && x.Actor?.Username == username),
                            "The operator audit lost the administrator policy change.");
                        // A late first response between worker ticks still misses the response deadline.
                        var late = await ReadCaseWriteAsync(client, token, HttpMethod.Post, tickets,
                            new ResponseCaseCreate(Guid.NewGuid(), new("Delayed response", null, null, "open")));
                        clock.Advance(TimeSpan.FromMinutes(policy.ResponseMinutes) + TimeSpan.FromTicks(1));
                        var latePath = $"{tickets}/{late.Case.CaseId:D}";
                        await Read<ResponseCaseDetail>(latePath, new ResponseCaseUpdate(1,
                            new("Delayed response", null, null, "inProgress")));
                        await Tick();
                        Check((await Read<TicketHistory>(latePath + "/history")).Items.First().Change.Action == "responseBreached",
                            "A late response between worker ticks hid the missed deadline.");
                        continue;
                    }
                    using var unauthenticated = await client.GetAsync(settings);
                    Check(unauthenticated.StatusCode == HttpStatusCode.Unauthorized, "Anonymous access to automation settings.");
                    var agent = await EnrollAsync(app);
                    async Task Observe(string rule, string severity = "high")
                    {
                        await using var db = await OpenCaseFixtureDatabaseAsync(app);
                        using var tx = db.BeginTransaction();
                        await alerts.RecordObservedAsync(db, tx, new SecurityAlert(rule, "Synthetic alert", severity,
                            "Synthetic reason", [], agent.EndpointId, clock.GetUtcNow(), "Review"), "Synthetic PC", default);
                        await tx.CommitAsync();
                    }
                    await Observe("first");
                    await Observe("second");
                    await Observe("below", "medium");
                    await Tick();
                    Check(await Read<TicketAutomationPolicy>(settings) == TicketAutomationPolicy.Default &&
                        (await List("all")).Total == 0, "Automation must start disabled.");
                    await ExpectCaseAsync(client, token, HttpMethod.Put, settings, HttpStatusCode.BadRequest,
                        policy with { ResolutionMinutes = 9 });
                    var saved = await Read<TicketAutomationPolicy>(settings, policy);
                    await ExpectCaseAsync(client, token, HttpMethod.Put, settings, HttpStatusCode.Conflict, policy);
                    Check(saved == (policy with { Version = 2 }), "Policy was not versioned.");
                    policy = saved;
                    await Tick();
                    var page = await List("assigned");
                    var ticket = page.Items.Single();
                    ticketId = ticket.CaseId;
                    var path = $"{tickets}/{ticketId:D}";
                    var detail = await Read<ResponseCaseDetail>(path);
                    var alert = detail.Links.First(l => l.Kind == "alert").TargetId;
                    Check(detail.Links.Count == 3 && ticket is { Version: 2, Ticket.Priority: "P2", Sla.State: "onTrack" } &&
                        page.Notices == new TicketNotices(1, 1) && (await List("high")).Total == 1 &&
                        (await List("unassigned")).Total == 0 && (await Read<ResponseCasePage>(tickets)).Notices is null,
                        "Grouping, minimum severity, assignment or notification counts failed.");
                    clock.Advance(TimeSpan.FromMinutes(8) - TimeSpan.FromTicks(1));
                    for (int i = 0; i < 5; i++)
                    {
                        await Observe("first");
                        await Tick();
                    }
                    Check((await List("atRisk")).Total == 0 && (await List("all")).Items.Single() == ticket,
                        "Repeated observations duplicated a ticket or moved its clock.");
                    clock.Advance(TimeSpan.FromTicks(1));
                    Check((await List("atRisk")).Items.Single().CaseId == ticketId, "Missing 80% warning.");
                    clock.Advance(TimeSpan.FromMinutes(2));
                    await Tick();
                    await Tick();
                    var overdue = (await List("overdue")).Items.Single();
                    Check(overdue is { Version: 3, Ticket.Priority: "P1", Sla.State: "overdue" },
                        "Response deadline did not cause exactly one escalation.");
                    await Read<ResponseCaseDetail>(path, new ResponseCaseUpdate(3,
                        new(ticket.Title, username, null, "closed", ticket.Ticket)));
                    await Observe("first");
                    await Tick();
                    Check((await List("all")).Items.Single().Status == "closed", "An observation undid a manual close.");
                    var current = (await alerts.FindAsync(alert))!;
                    await alerts.UpdateStatusAsync(alert, "resolved", current.Version, username);
                    clock.Advance(TimeSpan.FromMinutes(1));
                    await Observe(current.RuleId);
                    await Tick();
                    var reopened = (await List("mine")).Items.Single();
                    Check(reopened is { Version: 5, Status: "open", Sla.EscalatedUtc: null } &&
                        reopened.Sla.StartedUtc == clock.GetUtcNow(), "A distinct recurrence failed to reset the SLA.");
                    await Read<ResponseCaseDetail>(path, new ResponseCaseUpdate(5,
                        new(ticket.Title, username, null, "inProgress", ticket.Ticket)));
                    await ReadCaseWriteAsync(client, token, HttpMethod.Post, tickets, new ResponseCaseCreate(Guid.NewGuid(),
                        new("Manual", null, null, "open", TicketFields.Default with { Tags = "manual" })));
                    clock.Advance(TimeSpan.FromMinutes(20) - TimeSpan.FromTicks(1));
                    token = await LoginAsync(client, username, password);
                    await Tick();
                    Check((await List("atRisk")).Items.Single().Version == 6 &&
                        (await List("unassigned")).Items.Single().Version == 1, "Early escalation or manual override failure.");
                    clock.Advance(TimeSpan.FromTicks(1));
                    await Tick();
                    Check((await List("mine")).Items.Single().Version == 7, "Missing resolution escalation.");
                    policy = await Read<TicketAutomationPolicy>(settings, policy with { Reopen = false, ResponseMinutes = 5 });
                    var linked = (await alerts.FindAsync(alert))!;
                    await alerts.UpdateStatusAsync(alert, "resolved", linked.Version, username);
                    clock.Advance(TimeSpan.FromSeconds(1));
                    await Observe(linked.RuleId);
                    await Tick();
                    var recurrence = (await Read<TicketHistory>(path + "/history")).Items.First();
                    Check(recurrence.Change.Action == "recurrence" && recurrence.Change.TargetId == alert &&
                        (await List("mine")).Items.Single().Sla?.ResponseDueUtc == start.AddMinutes(21),
                        "A link-only recurrence reset existing targets or lost the recurrence.");
                }
                finally { await app.StopAsync(); }
            }
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(directory)) Directory.Delete(directory, recursive: true);
        }
        Console.WriteLine("Ticket automation tests passed (policy, deduplication, SLA boundaries, override, restart).");
    }
}
