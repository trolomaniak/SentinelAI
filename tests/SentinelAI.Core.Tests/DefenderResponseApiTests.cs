using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using SentinelAI.Contracts.DefenderDetections;
using SentinelAI.Contracts.SecurityEvents;
using SentinelAI.Core;
using SentinelAI.Core.Persistence;

internal static partial class DefenderDetectionApiTests
{
    private const string ResponseRemoteHeader = "Synthetic-Remote-Defender-Response";
    private const string ResponseThreat = "Synthetic shared Defender threat";
    private const string DetectedRule = "SA-EVT-DEF-001";
    private const string FailedRule = "SA-EVT-DEF-002";
    private static readonly string[] TimelineFields =
        ["endpointId", "detectionId", "generatedUtc", "retentionDays", "offset", "limit", "totalCount", "events", "alerts", "case"];
    private static readonly string[] ResponseAlertFields = ["alertId", "ruleId", "status", "lastObservedUtc"];
    private static readonly string[] ResponseCaseFields = ["caseId", "createdUtc"];

    public static async Task VerifyResponseAsync(string username, string password)
    {
        var directory = Path.Combine(Path.GetTempPath(), $"sentinelai-defender-response-{Guid.NewGuid():N}");
        var clock = new ManualTime(DateTimeOffset.UtcNow);
        try
        {
            var fixture = await VerifyLiveResponseAsync(directory, clock, username, password);
            await VerifyRestoredResponseAsync(directory, clock, username, password, fixture);
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(directory)) Directory.Delete(directory, recursive: true);
        }
        Console.WriteLine("Defender response API tests passed (exact detection scope, retention, chronological paging, current alerts, durable cases, capacity and local authorization).");
    }

    private static async Task<ResponseFixture> VerifyLiveResponseAsync(string directory, ManualTime clock, string username, string password)
    {
        await using var app = BuildResponseHost(directory, clock);
        using var client = await StartAsync(app);
        try
        {
            var token = await LoginAsync(client, username, password);
            var a = await EnrollAsync(app);
            var b = await EnrollAsync(app, overLocalNetwork: true);
            var detection = Guid.NewGuid();
            var otherDetection = Guid.NewGuid();
            var timelinePath = ResponsePath(a.EndpointId, detection);
            var otherTimelinePath = ResponsePath(a.EndpointId, otherDetection);
            var crossDevicePath = ResponsePath(b.EndpointId, detection);
            var now = clock.GetUtcNow();
            var observedLongAgo = now.AddDays(-40);
            var failedAt = now.AddMinutes(-2);
            await VerifyResponseAccessAsync(client, a, detection, token);
            await ExpectResponseAsync(client, HttpMethod.Get, timelinePath, HttpStatusCode.NotFound, new("Bearer", token));
            await ExpectResponseAsync(client, HttpMethod.Post, timelinePath + "/case", HttpStatusCode.NotFound, new("Bearer", token));

            await IngestAsync(client, a, clock,
            [
                ResponseEvent(1119, 8, failedAt, detection),
                ResponseEvent(1116, 1, observedLongAgo, detection),
                ResponseEvent(1118, 7, failedAt, detection),
                ResponseEvent(1116, 2, observedLongAgo.AddDays(-1), otherDetection),
                ResponseEvent(1117, 6, now.AddMinutes(-3), detection),
                ResponseEvent(1117, 4, now.AddMinutes(-1), null),
                ResponseEvent(1117, 5, now.AddMinutes(-1), Guid.Empty),
                Observation(5001, 3, now)
            ], [Status(clock, SecurityEventSourceStates.Collecting)]);
            await IngestAsync(client, b, clock,
                [ResponseEvent(1117, 1, now.AddHours(-1), detection)], [Status(clock, SecurityEventSourceStates.Collecting)]);

            var timeline = await ReadTimelineAsync(client, timelinePath, token, username);
            Check(timeline is { TotalCount: 4, Offset: 0, Limit: 50, RetentionDays: 30, Case: null } &&
                timeline.EndpointId == a.EndpointId && timeline.DetectionId == detection && timeline.GeneratedUtc == now &&
                timeline.Events.Select(row => row.EventId).SequenceEqual(new[] { 1116, 1117, 1119, 1118 }) &&
                timeline.Events.All(row => row.DetectionId == detection && row.ThreatName == ResponseThreat && row.ReceivedUtc == now) &&
                timeline.Events[0].TimeCreatedUtc == observedLongAgo &&
                timeline.Events[2].TimeCreatedUtc == failedAt && timeline.Events[3].TimeCreatedUtc == failedAt,
                "Defender timeline merged different detections or failed to preserve chronology and receipt-based retention.");
            Check(timeline.Alerts.Select(link => link.RuleId).Order(StringComparer.Ordinal).SequenceEqual(new[] { DetectedRule, FailedRule }) &&
                timeline.Alerts.Select(link => link.AlertId).Distinct().Count() == 2 &&
                timeline.Alerts.All(link => link.AlertId != Guid.Empty && link.Status == "open") &&
                timeline.Alerts.Single(link => link.RuleId == DetectedRule).LastObservedUtc == observedLongAgo &&
                timeline.Alerts.Single(link => link.RuleId == FailedRule).LastObservedUtc == failedAt,
                "Defender timeline did not link the actual current detection and failure alert evidence.");

            var page = await ReadTimelineAsync(client, timelinePath + "?offset=1&limit=2", token, username);
            Check(page is { Offset: 1, Limit: 2, TotalCount: 4 } && page.Events.SequenceEqual(timeline.Events.Skip(1).Take(2)) &&
                page.Alerts.SequenceEqual(timeline.Alerts), "Defender timeline did not filter before paging or dropped its alert context.");
            var emptyPage = await ReadTimelineAsync(client, timelinePath + "?offset=10000&limit=100", token, username);
            Check(emptyPage is { Offset: 10000, Limit: 100, TotalCount: 4, Events.Count: 0 },
                "Defender timeline rejected a valid bounded empty page.");
            var sameThreat = await ReadTimelineAsync(client, otherTimelinePath, token, username);
            Check(sameThreat is { TotalCount: 1, Alerts.Count: 0, Case: null } &&
                sameThreat.Events.Single().ThreatId == timeline.Events[0].ThreatId &&
                sameThreat.Events.Single().ThreatName == timeline.Events[0].ThreatName,
                "Defender associated events or alerts by shared threat ID or name.");
            var crossDevice = await ReadTimelineAsync(client, crossDevicePath, token, username);
            Check(crossDevice is { TotalCount: 1, Alerts.Count: 0, Case: null } && crossDevice.EndpointId == b.EndpointId &&
                crossDevice.Events.Single().EventId == 1117, "Defender conflated an action-only observation with another computer's detection.");

            var opened = await Task.WhenAll(Enumerable.Range(0, 6)
                .Select(_ => OpenResponseCaseAsync(client, timelinePath, token)));
            var firstCase = opened[0];
            var separateCase = await OpenResponseCaseAsync(client, crossDevicePath, token);
            var withCase = await ReadTimelineAsync(client, timelinePath, token, username);
            Check(firstCase.CaseId != Guid.Empty && firstCase.CreatedUtc == now && opened.All(item => item == firstCase) &&
                separateCase.CaseId != firstCase.CaseId && withCase.Case == firstCase &&
                withCase.Alerts.SequenceEqual(timeline.Alerts) && withCase.Events.SequenceEqual(timeline.Events),
                "Concurrent case creation failed to preserve one case per scoped detection or changed existing observations and alerts.");

            await IngestAsync(client, a, clock,
            [
                ResponseEvent(1116, 10, now.AddSeconds(-40), otherDetection),
                ResponseEvent(1118, 11, now.AddSeconds(-20), otherDetection)
            ], []);
            var former = await ReadTimelineAsync(client, timelinePath, token, username);
            var latest = await ReadTimelineAsync(client, otherTimelinePath, token, username);
            Check(former.Alerts.Count == 0 && former.Case == firstCase && former.Events.SequenceEqual(timeline.Events) &&
                latest.TotalCount == 3 && latest.Alerts.Count == 2 &&
                latest.Alerts.All(link => timeline.Alerts.Any(prior => prior.AlertId == link.AlertId && prior.RuleId == link.RuleId)),
                "A former detection kept an alert after its current evidence moved to a different detection.");

            Check(await app.Services.GetRequiredService<EnrollmentStore>().RemoveEndpointAsync(b.EndpointId) == EndpointRemoval.Removed,
                "The Defender response fixture could not retire its test endpoint.");
            await ExpectResponseAsync(client, HttpMethod.Get, crossDevicePath, HttpStatusCode.NotFound, new("Bearer", token));
            await ExpectResponseAsync(client, HttpMethod.Post, crossDevicePath + "/case", HttpStatusCode.NotFound, new("Bearer", token));
            await VerifyResponseCapacityAsync(app, client, token, clock, timelinePath, otherTimelinePath, firstCase);
            return new ResponseFixture(a.EndpointId, b.EndpointId, detection, otherDetection, firstCase);
        }
        finally
        {
            await app.StopAsync();
        }
    }

    private static async Task VerifyRestoredResponseAsync(string directory, ManualTime clock, string username, string password,
        ResponseFixture fixture)
    {
        await using var app = BuildResponseHost(directory, clock);
        using var client = await StartAsync(app);
        try
        {
            var token = await LoginAsync(client, username, password);
            var path = ResponsePath(fixture.EndpointId, fixture.DetectionId);
            var restored = await ReadTimelineAsync(client, path, token, username);
            Check(restored is { TotalCount: 4, Alerts.Count: 0 } && restored.Case == fixture.Case &&
                await OpenResponseCaseAsync(client, path, token) == fixture.Case,
                "Restart lost Defender case identity or resurrected replaced alert evidence.");
            await ExpectResponseAsync(client, HttpMethod.Get, ResponsePath(fixture.RetiredEndpointId, fixture.DetectionId),
                HttpStatusCode.NotFound, new("Bearer", token));

            clock.Advance(TimeSpan.FromDays(restored.RetentionDays));
            token = await LoginAsync(client, username, password);
            Check((await ReadTimelineAsync(client, path, token, username)).TotalCount == 4,
                "The Defender timeline excluded events at the inclusive receipt retention boundary.");

            clock.Advance(TimeSpan.FromSeconds(1));
            var expired = await ReadTimelineAsync(client, path, token, username);
            Check(expired is { TotalCount: 0, Events.Count: 0, Alerts.Count: 0 } && expired.Case == fixture.Case &&
                await OpenResponseCaseAsync(client, path, token) == fixture.Case,
                "Event expiry retained expired observations or removed access to an existing Defender case.");
            var unmatched = ResponsePath(fixture.EndpointId, fixture.OtherDetectionId);
            await ExpectResponseAsync(client, HttpMethod.Get, unmatched, HttpStatusCode.NotFound, new("Bearer", token));
            await ExpectResponseAsync(client, HttpMethod.Post, unmatched + "/case", HttpStatusCode.NotFound, new("Bearer", token));
        }
        finally
        {
            await app.StopAsync();
        }
    }

    private static async Task VerifyResponseAccessAsync(HttpClient client, Agent agent, Guid detection, string token)
    {
        var path = ResponsePath(agent.EndpointId, detection);
        foreach (var (method, route) in new[] { (HttpMethod.Get, path), (HttpMethod.Post, path + "/case") })
        {
            await ExpectResponseAsync(client, method, route, HttpStatusCode.Unauthorized);
            await ExpectResponseAsync(client, method, route, HttpStatusCode.Unauthorized, new("SentinelAgent", agent.Authorization));
            await ExpectResponseAsync(client, method, route, HttpStatusCode.Forbidden, new("Bearer", token), remote: true);
            Check(!LocalNetworkRoutes.IsAllowed(method.Method, route), "The Agent listener allowed an administrator Defender response route.");
        }
        var admin = new AuthenticationHeaderValue("Bearer", token);
        foreach (var query in new[] { "?offset=-1", "?offset=10001", "?limit=0", "?limit=101", "?limit=1&limit=2", "?other=1" })
            await ExpectResponseAsync(client, HttpMethod.Get, path + query, HttpStatusCode.BadRequest, admin);
        foreach (var invalid in new[] { ResponsePath(Guid.Empty, detection), ResponsePath(agent.EndpointId, Guid.Empty) })
        {
            await ExpectResponseAsync(client, HttpMethod.Get, invalid, HttpStatusCode.BadRequest, admin);
            await ExpectResponseAsync(client, HttpMethod.Post, invalid + "/case", HttpStatusCode.BadRequest, admin);
        }
        await ExpectResponseAsync(client, HttpMethod.Post, path + "/case?limit=1", HttpStatusCode.BadRequest, admin);
        await ExpectResponseAsync(client, HttpMethod.Post, path + "/case", HttpStatusCode.BadRequest, admin, body: true);
    }

    private static async Task VerifyResponseCapacityAsync(WebApplication app, HttpClient client, string token, ManualTime clock,
        string existingPath, string newPath, DefenderCaseReference existing)
    {
        var database = app.Services.GetRequiredService<AdminStore>().DatabasePath;
        await using (var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = database }.ToString()))
        {
            await connection.OpenAsync();
            await using var count = connection.CreateCommand();
            count.CommandText = "SELECT count(*) FROM ResponseCases; SELECT count(*) FROM DefenderCaseLinks;";
            await using (var reader = await count.ExecuteReaderAsync())
            {
                Check(await reader.ReadAsync() && reader.GetInt64(0) == 2 &&
                    await reader.NextResultAsync() && await reader.ReadAsync() && reader.GetInt64(0) == 2,
                    "Defender case creation left duplicate or orphan cases or removed a retired endpoint's case.");
            }
            await using var seed = connection.CreateCommand();
            seed.CommandText = """
                WITH RECURSIVE fixture(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM fixture WHERE n < $count)
                INSERT INTO ResponseCases (CaseId, CreatedUtcTicks, CreatedBy)
                SELECT printf('deff2099-0000-4000-8000-%012d', n), $created, 'synthetic-capacity-fixture'
                FROM fixture;
                """;
            seed.Parameters.AddWithValue("$count", DefenderResponseContract.MaximumCases - 2);
            seed.Parameters.AddWithValue("$created", clock.GetUtcNow().UtcTicks);
            Check(await seed.ExecuteNonQueryAsync() == DefenderResponseContract.MaximumCases - 2, "The Defender case capacity fixture failed to fill its test database.");
        }
        await ExpectResponseAsync(client, HttpMethod.Post, newPath + "/case", HttpStatusCode.UnprocessableEntity, new("Bearer", token));
        Check(await OpenResponseCaseAsync(client, existingPath, token) == existing, "Case capacity blocked a retry for an existing case.");
    }

    private static SecurityEventObservation ResponseEvent(int eventId, long record, DateTimeOffset time, Guid? detectionId) =>
        Observation(eventId, record, time) with
        {
            Malware = new MalwareEvent(detectionId, 2147735505, ResponseThreat, 5, 8,
                eventId == 1116 ? null : 2, eventId is 1118 or 1119 ? 2147942402L : null)
        };

    private static string ResponsePath(Guid endpointId, Guid detectionId) => $"/api/admin/defender-response/{endpointId:D}/{detectionId:D}";

    private static WebApplication BuildResponseHost(string directory, ManualTime clock) =>
        CoreHost.Build([$"--SentinelAI:DataDirectory={directory}"], false, builder =>
        {
            builder.Logging.ClearProviders();
            builder.Services.AddSingleton<TimeProvider>(clock);
        }, configureBeforeAuthentication: app => app.Use((context, next) =>
        {
            if (context.Request.Headers.ContainsKey(ResponseRemoteHeader))
            {
                context.Connection.RemoteIpAddress = IPAddress.Parse("192.0.2.70");
                context.Request.Scheme = "https";
            }
            return next(context);
        }));

    private static async Task<DefenderDetectionTimeline> ReadTimelineAsync(HttpClient client, string path, string token, string username)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, path);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var response = await client.SendAsync(request);
        using var json = await ReadResponseJsonAsync(response);
        var root = json.RootElement;
        Check(SameFields(root, TimelineFields) && root.GetProperty("events").EnumerateArray().All(item => SameFields(item, DetectionFields)) &&
            root.GetProperty("alerts").EnumerateArray().All(item => SameFields(item, ResponseAlertFields)) &&
            (root.GetProperty("case").ValueKind == JsonValueKind.Null || SameFields(root.GetProperty("case"), ResponseCaseFields)) &&
            !root.GetRawText().Contains(username, StringComparison.Ordinal),
            "Defender response returned data outside its typed projection or exposed the administrator actor.");
        return root.Deserialize<DefenderDetectionTimeline>(JsonSerializerOptions.Web) ??
            throw new InvalidDataException("Defender response did not return a timeline.");
    }

    private static async Task<DefenderCaseReference> OpenResponseCaseAsync(HttpClient client, string path, string token)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, path + "/case");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var response = await client.SendAsync(request);
        using var json = await ReadResponseJsonAsync(response);
        Check(SameFields(json.RootElement, ResponseCaseFields), "Opening a Defender case returned data outside the case reference.");
        return json.RootElement.Deserialize<DefenderCaseReference>(JsonSerializerOptions.Web) ??
            throw new InvalidDataException("Defender response did not return a case reference.");
    }

    private static async Task<JsonDocument> ReadResponseJsonAsync(HttpResponseMessage response)
    {
        Check(response.StatusCode == HttpStatusCode.OK && response.Headers.CacheControl?.NoStore == true &&
            response.Content.Headers.ContentType?.MediaType == "application/json",
            $"Defender response returned {(int)response.StatusCode} instead of successful no-store JSON.");
        var body = await response.Content.ReadAsByteArrayAsync();
        Check(body.Length <= DefenderResponseContract.MaximumResponseBytes, "Defender response exceeded its byte limit.");
        return JsonDocument.Parse(body);
    }

    private static async Task ExpectResponseAsync(HttpClient client, HttpMethod method, string path, HttpStatusCode status,
        AuthenticationHeaderValue? authorization = null, bool remote = false, bool body = false)
    {
        using var request = new HttpRequestMessage(method, path);
        request.Headers.Authorization = authorization;
        if (remote) request.Headers.Add(ResponseRemoteHeader, "1");
        if (body) request.Content = new StringContent("{}", Encoding.UTF8, "application/json");
        using var response = await client.SendAsync(request);
        Check(response.StatusCode == status && response.Headers.CacheControl?.NoStore == true,
            $"Defender {method} {path} returned {(int)response.StatusCode}, expected {(int)status} with no-store.");
    }

    private sealed record ResponseFixture(Guid EndpointId, Guid RetiredEndpointId, Guid DetectionId, Guid OtherDetectionId,
        DefenderCaseReference Case);
}
