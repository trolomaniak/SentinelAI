using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using SentinelAI.Contracts.ResponseCases;
using SentinelAI.Contracts.SecurityEvents;
using SentinelAI.Core;
using SentinelAI.Core.Persistence;

internal static partial class DefenderDetectionApiTests
{
    private const string CasesPath = "/api/admin/response-cases";
    private const string LegacyCreator = "synthetic-legacy-administrator";
    private const string SecondAdministrator = "synthetic-second-administrator";

    public static async Task VerifyCasesAsync(string username, string password)
    {
        var directory = Path.Combine(Path.GetTempPath(), $"sentinelai-response-cases-{Guid.NewGuid():N}");
        var today = DateOnly.FromDateTime(DateTime.UtcNow);
        var timeZone = TimeZoneInfo.CreateCustomTimeZone("Synthetic UTC+02", TimeSpan.FromHours(2), "Synthetic UTC+02", "Synthetic UTC+02");
        var clock = new ManualTime(new DateTimeOffset(today.ToDateTime(new TimeOnly(23, 59, 59), DateTimeKind.Utc)), timeZone);
        try
        {
            var (manual, legacy) = await VerifyLiveCasesAsync(directory, clock, today, username, password);
            await using var app = BuildResponseHost(directory, clock);
            using var client = await StartAsync(app);
            try
            {
                var token = await LoginAsync(client, username, password);
                var historyPath = $"/api/admin/tickets/{manual.Case.CaseId:D}/history";
                using var first = await SendCaseAsync(client, token, HttpMethod.Get, historyPath);
                var latest = await ReadCaseJsonAsync<TicketHistory>(first);
                Check(latest.More && latest.Version == manual.Case.Version && latest.Items.Count == ResponseCaseContract.HistoryPageSize &&
                    latest.Items[0].Change.Fields is { Status: "closed", Ticket.Priority: "P1" } &&
                    latest.Items.Any(item => item.Change.Fields?.Status == "resolved") &&
                    latest.Items.Any(item => item.Change is { Action: "unlinked", Text: "endpoint" }),
                    "Restart lost ticket metadata, revisions or link history.");
                using var older = await SendCaseAsync(client, token, HttpMethod.Get, historyPath + "?before=" + latest.Items[^1].Version);
                var previous = await ReadCaseJsonAsync<TicketHistory>(older);
                var all = latest.Items.Concat(previous.Items).Reverse().ToArray();
                Check(!previous.More && all.Length == latest.Version && all.Select((entry, i) => entry.Version == i + 1).All(x => x)
                    && all[0].Change.Action == "created" && all[1].Change.Task?.Status == "todo" &&
                    all[2].Change is { Task.Status: "done", PreviousTask.Status: "todo" } &&
                    all[4].Actor == SecondAdministrator && all[4].Change.Action == "comment",
                    "History skipped, duplicated or misattributed an edit.");
                foreach (var original in new[] { manual, legacy })
                {
                    var restored = await ReadCaseAsync(client, token, original.Case.CaseId);
                    Check(restored.Case == original.Case && restored.CreatedBy == original.CreatedBy &&
                        restored.Defender == original.Defender && restored.Tasks.SequenceEqual(original.Tasks) &&
                        restored.Comments.SequenceEqual(original.Comments) && restored.Links.SequenceEqual(original.Links),
                        "Restart lost response case state or changed its immutable creator or Defender origin.");
                }
            }
            finally
            {
                await app.StopAsync();
            }
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(directory)) Directory.Delete(directory, recursive: true);
        }
        Console.WriteLine("Response case API tests passed (access, Defender compatibility, UTC deadlines, concurrency, linked records, and restart).");
    }

    private static async Task<(ResponseCaseDetail Manual, ResponseCaseDetail Legacy)> VerifyLiveCasesAsync(
        string directory, ManualTime clock, DateOnly today, string username, string password)
    {
        await using var app = BuildResponseHost(directory, clock);
        await SeedLegacyCaseAdministratorsAsync(app, username, password);
        using var client = await StartAsync(app);
        try
        {
            var token = await LoginAsync(client, username, password);
            var admin = new AuthenticationHeaderValue("Bearer", token);
            var agent = await EnrollAsync(app);
            await VerifyCaseAccessAsync(client, token, agent);

            var id = Guid.NewGuid();
            var path = CasePath(id);
            var create = new ResponseCaseCreate(id, new("  Alpha 100%_ triage  ", "  First responder  ", null, "open"));
            var created = await Task.WhenAll(Enumerable.Range(0, 5)
                .Select(_ => ReadCaseWriteAsync(client, token, HttpMethod.Post, CasesPath, create)));
            var original = created[0];
            Check(original.Case is { Version: 1, Title: "Alpha 100%_ triage", Owner: "First responder",
                      Status: "open", OpenTaskCount: 0, TaskCount: 0, Overdue: false } &&
                original.Case.CaseId == id && original.CreatedBy == username && original.Defender is null &&
                created.All(result => result.Case == original.Case),
                "Case creation did not normalize metadata or replay one stable identity for concurrent retries.");
            var second = await ReadCaseWriteAsync(client, token, HttpMethod.Post, "/api/admin/tickets",
                new ResponseCaseCreate(Guid.NewGuid(), new("Alpha 100x triage", null, today, "open",
                    new("P2", "Synthetic ticket", "test", "23:58"))));
            Check(second.Case.Overdue && second.CreatedBy == username &&
                !(await ReadCaseAsync(client, token, second.Case.CaseId)).Case.Overdue,
                "Precise UTC deadline or legacy day-level deadline was incorrect.");
            var listing = await ReadCasesAsync(client, token, "?status=open&q=ALPHA");
            Check(listing is { Total: 2, Offset: 0, Limit: ResponseCaseContract.DefaultLimit } &&
                listing.Today == today && listing.Items.Select(row => row.CaseId).Distinct().Count() == 2,
                "List filtering lost response cases or returned duplicate retries.");
            var page = await ReadCasesAsync(client, token, "?status=open&q=alpha&offset=1&limit=1");
            Check(page is { Total: 2, Offset: 1, Limit: 1 } && page.Items.Single() == listing.Items[1],
                "The case list lost total counts or stable ordering when paginated.");
            var literal = await ReadCasesAsync(client, token, "?q=" + Uri.EscapeDataString("100%_"));
            Check(literal.Total == 1 && literal.Items.Single().CaseId == id,
                "The response case search treated literal punctuation as wildcards.");
            await ExpectResponseAsync(client, HttpMethod.Get, CasePath(Guid.NewGuid()), HttpStatusCode.NotFound, admin);

            var task = new ResponseTaskInput("Collect investigation notes", "Investigator", today, "todo");
            var added = await ReadCaseWriteAsync(client, token, HttpMethod.Post, path + "/tasks", new ResponseTaskWrite(1, task));
            var taskId = added.Tasks.Single().TaskId;
            Check(added.Case is { Version: 2, TaskCount: 1, OpenTaskCount: 1, Overdue: false } &&
                added.Tasks.Single() is { Owner: "Investigator", Overdue: false, Status: "todo" } &&
                added.Tasks[0].DueDate == today && taskId != Guid.Empty,
                "A task due today was overdue or missing its owner, deadline, or identity.");
            clock.Advance(TimeSpan.FromSeconds(1));
            var overdue = await ReadCasesAsync(client, token, "?overdue=true");
            Check(overdue.Today == today.AddDays(1) && overdue.Items.Select(row => row.CaseId).ToHashSet().SetEquals([id, second.Case.CaseId]) &&
                (await ReadCaseAsync(client, token, id)).Tasks.Single().Overdue,
                "The UTC day rollover did not mark the unfinished task and its open case, and the overdue case, as overdue.");
            var done = await ReadCaseWriteAsync(client, token, HttpMethod.Put, path + $"/tasks/{taskId:D}",
                new ResponseTaskWrite(2, task with { Status = "done" }));
            Check(done.Case is { Version: 3, Overdue: false, TaskCount: 1, OpenTaskCount: 0 } &&
                done.Tasks.Single() is { Status: "done", Overdue: false } && done.Tasks[0].CreatedUtc == added.Tasks[0].CreatedUtc,
                "Finishing a task did not clear its overdue state or preserve its original timestamp.");
            await ExpectCaseAsync(client, token, HttpMethod.Put, path + $"/tasks/{Guid.NewGuid():D}",
                HttpStatusCode.NotFound, new ResponseTaskWrite(3, task));

            var comment = new ResponseCommentWrite(3, "Synthetic investigation\r\nPending follow-up.");
            await ExpectCaseAsync(client, token, HttpMethod.Post, path + "/comments", HttpStatusCode.BadRequest,
                """{"expectedVersion":3,"text":"Synthetic comment","author":"forged"}""");
            var commentAttempts = await Task.WhenAll(Enumerable.Range(0, 2).Select(async _ =>
            {
                using var response = await SendCaseAsync(client, token, HttpMethod.Post, path + "/comments", comment);
                return response.StatusCode;
            }));
            Check(commentAttempts.Count(status => status == HttpStatusCode.OK) == 1 &&
                commentAttempts.Count(status => status == HttpStatusCode.Conflict) == 1,
                "Concurrent comments using the same case version both wrote, or no comment was saved.");
            var commented = await ReadCaseAsync(client, token, id);
            Check(commented.Case.Version == 4 && commented.Comments.Single().Author == username &&
                commented.Comments[0].Text == "Synthetic investigation\nPending follow-up.",
                "Comments did not preserve multiline text or attribute it to the authenticated administrator.");

            var legacy = await VerifyLegacyCaseAsync(app, client, token, clock);
            var alternateToken = await LoginAsync(client, SecondAdministrator, password);
            await ExpectCaseAsync(client, alternateToken, HttpMethod.Post, CasesPath, HttpStatusCode.Conflict, create);
            var replied = await ReadCaseWriteAsync(client, alternateToken, HttpMethod.Post, path + "/comments",
                new ResponseCommentWrite(4, "Synthetic second administrator reply."));
            Check(replied.Case.Version == 5 && replied.CreatedBy == username &&
                replied.Comments.Select(item => item.Author).SequenceEqual(new[] { username, SecondAdministrator }),
                "The second administrator's comment changed the case creator or lost ordered attribution.");

            var manual = await VerifyCaseLinksAsync(client, token, id, agent, clock, today, replied.Case.Version);
            await VerifyCaseCapacityAsync(app, client, token, create, clock);
            return (manual, legacy);
        }
        finally
        {
            await app.StopAsync();
        }
    }

    private static async Task VerifyCaseAccessAsync(HttpClient client, string token, Agent agent)
    {
        var path = CasePath(Guid.NewGuid());
        var admin = new AuthenticationHeaderValue("Bearer", token);
        foreach (var (method, route) in new[]
                 {
                     (HttpMethod.Get, "/api/admin/tickets"), (HttpMethod.Post, "/api/admin/tickets"),
                     (HttpMethod.Get, $"/api/admin/tickets/{Guid.NewGuid():D}/history"),
                     (HttpMethod.Get, CasesPath), (HttpMethod.Get, path), (HttpMethod.Post, CasesPath),
                     (HttpMethod.Put, path), (HttpMethod.Post, path + "/tasks"), (HttpMethod.Put, path + $"/tasks/{Guid.NewGuid():D}"),
                     (HttpMethod.Post, path + "/comments"), (HttpMethod.Put, path + "/links")
                 })
        {
            await ExpectResponseAsync(client, method, route, HttpStatusCode.Unauthorized);
            await ExpectResponseAsync(client, method, route, HttpStatusCode.Unauthorized, new("SentinelAgent", agent.Authorization));
            await ExpectResponseAsync(client, method, route, HttpStatusCode.Forbidden, admin, remote: true);
        }
        foreach (var query in new[] { "?status=done", "?overdue=yes", "?offset=-1", "?limit=0", "?limit=1&limit=2", "?other=1" })
            await ExpectResponseAsync(client, HttpMethod.Get, CasesPath + query, HttpStatusCode.BadRequest, admin);
        await ExpectResponseAsync(client, HttpMethod.Get, CasePath(Guid.Empty), HttpStatusCode.BadRequest, admin);
        await ExpectCaseAsync(client, token, HttpMethod.Post, CasesPath, HttpStatusCode.BadRequest, "{");
        await ExpectCaseAsync(client, token, HttpMethod.Post, CasesPath, HttpStatusCode.BadRequest,
            """{"caseId":"00000000-0000-4000-8000-000000000001","case":{"title":"Synthetic title","dueDate":null,"status":"open"}}""");
        await ExpectCaseAsync(client, token, HttpMethod.Post, CasesPath, HttpStatusCode.RequestEntityTooLarge,
            new ResponseCaseCreate(Guid.NewGuid(), new(new string('x', ResponseCaseContract.MaximumRequestBytes), null, null, "open")));
    }

    private static async Task SeedLegacyCaseAdministratorsAsync(WebApplication app, string username, string password)
    {
        await app.Services.GetRequiredService<AdminStore>().InitializeWithCredentialsAsync(username, password);
        await using var connection = await OpenCaseFixtureDatabaseAsync(app);
        await using var seed = connection.CreateCommand();
        seed.CommandText = """
            INSERT INTO Administrators (Username, PasswordHash)
            SELECT $alternate, PasswordHash FROM Administrators WHERE Username = $current;
            """;
        seed.Parameters.AddWithValue("$alternate", SecondAdministrator);
        seed.Parameters.AddWithValue("$current", username);
        Check(await seed.ExecuteNonQueryAsync() == 1, "The second legacy administrator fixture could not be seeded.");
    }

    private static async Task<ResponseCaseDetail> VerifyLegacyCaseAsync(WebApplication app, HttpClient client,
        string token, ManualTime clock)
    {
        var agent = await EnrollAsync(app, overLocalNetwork: true);
        var id = Guid.NewGuid();
        var detection = Guid.NewGuid();
        var created = clock.GetUtcNow().AddDays(-2);
        await using (var connection = await OpenCaseFixtureDatabaseAsync(app))
        {
            await using var seed = connection.CreateCommand();
            seed.CommandText = """
                INSERT INTO ResponseCases (CaseId, CreatedUtcTicks, CreatedBy) VALUES ($caseId, $created, $creator);
                INSERT INTO DefenderCaseLinks (EndpointId, DetectionId, CaseId) VALUES ($endpoint, $detection, $caseId);
                """;
            seed.Parameters.AddWithValue("$caseId", id.ToString("D"));
            seed.Parameters.AddWithValue("$created", created.UtcTicks);
            seed.Parameters.AddWithValue("$creator", LegacyCreator);
            seed.Parameters.AddWithValue("$endpoint", agent.EndpointId.ToString("D"));
            seed.Parameters.AddWithValue("$detection", detection.ToString("D"));
            Check(await seed.ExecuteNonQueryAsync() == 2, "The legacy case fixture could not be seeded.");
        }
        var defenderPath = ResponsePath(agent.EndpointId, detection);
        var opened = await OpenResponseCaseAsync(client, defenderPath, token);
        var legacy = await ReadCaseAsync(client, token, id);
        Check(opened.CaseId == id && opened.CreatedUtc == created &&
            legacy.Case is { Version: 1, Status: "open" } && legacy.Case.CreatedUtc == created &&
            legacy.CreatedBy == LegacyCreator && legacy.Defender == new DefenderCaseOrigin(agent.EndpointId, detection),
            "The original Defender route and response case workspace returned different identities or original authors.");
        Check(await app.Services.GetRequiredService<EnrollmentStore>().RemoveEndpointAsync(agent.EndpointId) == EndpointRemoval.Removed,
            "The legacy case fixture could not retire its synthetic endpoint.");
        await ExpectResponseAsync(client, HttpMethod.Get, defenderPath, HttpStatusCode.NotFound, new("Bearer", token));
        var updated = await ReadCaseWriteAsync(client, token, HttpMethod.Put, CasePath(id),
            new ResponseCaseUpdate(legacy.Case.Version, new("Legacy Defender case", "Investigator", null, "inProgress")));
        Check(updated.Case is { Version: 2, Title: "Legacy Defender case", Owner: "Investigator", Status: "inProgress" } &&
            updated.Case.CreatedUtc == created && updated.CreatedBy == LegacyCreator && updated.Defender == legacy.Defender,
            "Editing a legacy Defender case after endpoint retirement changed its original author or reference.");
        return updated;
    }

    private static async Task<ResponseCaseDetail> VerifyCaseLinksAsync(HttpClient client, string token, Guid id, Agent agent,
        ManualTime clock, DateOnly today, long version)
    {
        var detection = Guid.NewGuid();
        await IngestAsync(client, agent, clock,
            [ResponseEvent(1116, 1, clock.GetUtcNow(), detection)], [Status(clock, SecurityEventSourceStates.Collecting)]);
        var defenderPath = ResponsePath(agent.EndpointId, detection);
        var timeline = await ReadTimelineAsync(client, defenderPath, token, SecondAdministrator);
        var alert = timeline.Alerts.Single();
        using var riskRequest = new HttpRequestMessage(HttpMethod.Post, "/api/admin/risk-register")
        {
            Content = JsonContent.Create(new RiskRecordInput("Synthetic response risk", null, null, 2, 2, null, 2, 2,
                null, null, null, null, today.AddDays(7).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture), "open", [], [], [], null))
        };
        riskRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var riskResponse = await client.SendAsync(riskRequest);
        Check(riskResponse.StatusCode == HttpStatusCode.Created, "The case link fixture could not save a synthetic risk.");
        using var risk = JsonDocument.Parse(await riskResponse.Content.ReadAsByteArrayAsync());
        var riskId = risk.RootElement.GetProperty("riskId").GetGuid();

        var path = CasePath(id);
        var linkPath = path + "/links";
        await ExpectCaseAsync(client, token, HttpMethod.Put, linkPath, HttpStatusCode.UnprocessableEntity,
            new ResponseLinkWrite(version, "endpoint", alert.AlertId, true));

        var targets = new[] { ("endpoint", agent.EndpointId), ("alert", alert.AlertId), ("risk", riskId) };
        foreach (var (kind, targetId) in targets)
        {
            var linked = await ReadCaseWriteAsync(client, token, HttpMethod.Put, linkPath,
                new ResponseLinkWrite(version, kind, targetId, true));
            ++version;
            Check(linked.Case.Version == version && linked.Links.Any(item => item.Kind == kind && item.TargetId == targetId),
                "The response case failed to link a valid target with its type.");
        }
        var duplicate = await ReadCaseWriteAsync(client, token, HttpMethod.Put, linkPath,
            new ResponseLinkWrite(version, "risk", riskId, true));
        Check(duplicate.Case.Version == version && duplicate.Links.Count == 3,
            "Linking the same target twice added a duplicate or changed the case version.");
        var unlinked = await ReadCaseWriteAsync(client, token, HttpMethod.Put, linkPath,
            new ResponseLinkWrite(version, "endpoint", agent.EndpointId, false));
        ++version;
        Check(unlinked.Case.Version == version && unlinked.Links.Count == 2 && unlinked.Links.All(item => item.Kind is "alert" or "risk"),
            "Unlinking one target removed unrelated case evidence.");

        var ticketPath = $"/api/admin/tickets/{id:D}";
        var metadata = new TicketFields("P1", "Check the affected PC", "triage,network", "10:15");
        var edit = new ResponseCaseInput("Alpha", "Duty team", today, "waiting", metadata);
        foreach (var invalid in new[] { metadata with { Tags = "a, A" }, metadata with { Priority = "P5" },
                     metadata with { DueTimeUtc = "25:61" }, metadata with { Tags = "a,,b" } })
            await ExpectCaseAsync(client, token, HttpMethod.Put, ticketPath, HttpStatusCode.BadRequest,
                new ResponseCaseUpdate(version, edit with { Ticket = invalid }));
        var waiting = await ReadCaseWriteAsync(client, token, HttpMethod.Put, ticketPath, new ResponseCaseUpdate(version++, edit));
        Check(waiting.Case is { Status: "waiting", Ticket: { Tags: "triage, network", Priority: "P1" } },
            "Ticket fields were not saved or normalized.");
        var noChange = await ReadCaseWriteAsync(client, token, HttpMethod.Put, ticketPath, new ResponseCaseUpdate(version, edit));
        Check(noChange.Case.Version == version, "A no-op ticket update advanced history.");
        using var filtered = await SendCaseAsync(client, token, HttpMethod.Get, "/api/admin/tickets?q=NETWORK&status=waiting&priority=P1");
        Check((await ReadCaseJsonAsync<ResponseCasePage>(filtered)).Items.Single() == waiting.Case,
            "Ticket status, priority or tag search did not return the saved ticket.");
        var projected = await ReadCaseAsync(client, token, id);
        Check(projected.Case is { Status: "inProgress", Ticket: null }, "Legacy detail leaked a v2-only status or metadata.");
        var resolved = await ReadCaseWriteAsync(client, token, HttpMethod.Put, ticketPath,
            new ResponseCaseUpdate(version++, edit with { Status = "resolved" }));
        Check(resolved.Case.Status == "resolved" &&
            (await ReadTimelineAsync(client, defenderPath, token, SecondAdministrator)).Alerts.Single() == alert,
            "Resolving a ticket changed its linked Defender alert.");
        var close = new ResponseCaseInput("Alpha resolved", "First responder", today, "closed");
        await ExpectCaseAsync(client, token, HttpMethod.Put, path, HttpStatusCode.Conflict, new ResponseCaseUpdate(version - 1, close));
        var closed = await ReadCaseWriteAsync(client, token, HttpMethod.Put, path, new ResponseCaseUpdate(version, close));
        var alertAfter = (await ReadTimelineAsync(client, defenderPath, token, SecondAdministrator)).Alerts.Single();
        Check(closed.Case.Version == version + 1 && closed.Case is { Status: "closed", Overdue: false } &&
            closed.Links.SequenceEqual(unlinked.Links) && alertAfter == alert,
            "Closing the case changed its linked Defender alert or kept a closed case overdue.");
        return closed;
    }

    private static async Task VerifyCaseCapacityAsync(WebApplication app, HttpClient client, string token,
        ResponseCaseCreate replay, ManualTime clock)
    {
        await using (var connection = await OpenCaseFixtureDatabaseAsync(app))
        {
            await using var seed = connection.CreateCommand();
            seed.CommandText = """
                WITH RECURSIVE fixture(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM fixture WHERE n < $count)
                INSERT INTO ResponseCases (CaseId, CreatedUtcTicks, CreatedBy)
                SELECT printf('deff2099-0000-4000-8000-%012d', n), $created, 'synthetic-capacity-fixture'
                FROM fixture;
                """;
            seed.Parameters.AddWithValue("$count", ResponseCaseContract.MaximumCases - 3);
            seed.Parameters.AddWithValue("$created", clock.GetUtcNow().UtcTicks);
            Check(await seed.ExecuteNonQueryAsync() == ResponseCaseContract.MaximumCases - 3,
                "The response case fixture could not fill its shared case capacity.");
        }
        await ExpectCaseAsync(client, token, HttpMethod.Post, CasesPath, HttpStatusCode.UnprocessableEntity,
            replay with { CaseId = Guid.NewGuid() });
        var existing = await ReadCaseWriteAsync(client, token, HttpMethod.Post, CasesPath, replay);
        Check(existing.Case.CaseId == replay.CaseId && existing.Case.Status == "closed",
            "Case capacity blocked a retry or the retry overwrote later changes.");
    }

    private static async Task<SqliteConnection> OpenCaseFixtureDatabaseAsync(WebApplication app)
    {
        var database = app.Services.GetRequiredService<AdminStore>().DatabasePath;
        var connection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = database, Mode = SqliteOpenMode.ReadWrite, Pooling = false, ForeignKeys = true
        }.ToString());
        await connection.OpenAsync();
        return connection;
    }

    private static string CasePath(Guid id) => $"{CasesPath}/{id:D}";

    private static async Task<ResponseCaseDetail> ReadCaseAsync(HttpClient client, string token, Guid id)
    {
        using var response = await SendCaseAsync(client, token, HttpMethod.Get, CasePath(id));
        return await ReadCaseJsonAsync<ResponseCaseDetail>(response);
    }

    private static async Task<ResponseCasePage> ReadCasesAsync(HttpClient client, string token, string query)
    {
        using var response = await SendCaseAsync(client, token, HttpMethod.Get, CasesPath + query);
        return await ReadCaseJsonAsync<ResponseCasePage>(response);
    }

    private static async Task<ResponseCaseDetail> ReadCaseWriteAsync(HttpClient client, string token, HttpMethod method, string path, object body)
    {
        using var response = await SendCaseAsync(client, token, method, path, body);
        return await ReadCaseJsonAsync<ResponseCaseDetail>(response);
    }

    private static async Task<T> ReadCaseJsonAsync<T>(HttpResponseMessage response) where T : class
    {
        Check(response.StatusCode == HttpStatusCode.OK && response.Content.Headers.ContentType?.MediaType == "application/json",
            $"Response case API returned {(int)response.StatusCode}, expected 200 JSON.");
        var json = await response.Content.ReadAsByteArrayAsync();
        Check(json.Length <= ResponseCaseContract.MaximumResponseBytes, "The response case API exceeded its response size limit.");
        return JsonSerializer.Deserialize<T>(json, JsonSerializerOptions.Web) ??
            throw new InvalidDataException("Response case API returned empty JSON.");
    }

    private static async Task ExpectCaseAsync(HttpClient client, string token, HttpMethod method, string path,
        HttpStatusCode expected, object body)
    {
        // An oversized body may be rejected before the server drains it. Keep the next request off that connection.
        using var response = await SendCaseAsync(client, token, method, path, body, expected == HttpStatusCode.RequestEntityTooLarge);
        Check(response.StatusCode == expected, $"{method} {path} returned {(int)response.StatusCode}, expected {(int)expected}.");
    }

    private static async Task<HttpResponseMessage> SendCaseAsync(HttpClient client, string token, HttpMethod method, string path,
        object? body = null, bool closeConnection = false)
    {
        using var request = new HttpRequestMessage(method, path);
        if (closeConnection) request.Headers.ConnectionClose = true;
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        if (body is string json) request.Content = new StringContent(json, Encoding.UTF8, "application/json");
        else if (body is not null) request.Content = JsonContent.Create(body);
        var response = await client.SendAsync(request);
        if (response.Headers.CacheControl?.NoStore == true) return response;
        response.Dispose();
        throw new InvalidOperationException($"{method} {path} omitted the response case no-store header.");
    }
}
