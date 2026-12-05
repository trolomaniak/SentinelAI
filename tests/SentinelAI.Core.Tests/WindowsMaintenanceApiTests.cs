using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using SentinelAI.Contracts.EndpointTelemetry;
using SentinelAI.Contracts.Enrollment;
using SentinelAI.Contracts.Inventory;
using SentinelAI.Contracts.WindowsMaintenance;
using SentinelAI.Core;
using SentinelAI.Core.Persistence;

internal static class WindowsMaintenanceApiTests
{
    private const string Route = WindowsMaintenanceEndpoints.Route;
    private const string IngestRoute = WindowsMaintenanceEndpoints.IngestRoute;
    private const string Collected = TelemetryAvailability.Collected;

    internal static async Task VerifyAsync(string username, string password)
    {
        var directory = Path.Combine(Path.GetTempPath(), $"sentinelai-maintenance-{Guid.NewGuid():N}");
        var now = DateTimeOffset.UtcNow;
        var clock = new ManualTime(now);
        try
        {
            Agent device;
            using (var cancellation = new CancellationTokenSource(TimeSpan.FromMinutes(2)))
            {
                await using var app = Build(directory, clock);
                using var client = await StartAsync(app, cancellation.Token);
                var bearer = await LoginAsync(client, username, password);
                var empty = await ReadAsync<WindowsMaintenancePage>(client, Route, bearer);
                Check(empty is { Total: 0, Offset: 0, Limit: WindowsMaintenanceReadContract.DefaultPageSize, Items.Count: 0 },
                    "A clean database did not have an empty fleet.");
                var enrollments = app.Services.GetRequiredService<EnrollmentStore>();
                device = await EnrollAsync(enrollments);
                var legacy = await EnrollAsync(enrollments);
                var large = await EnrollAsync(enrollments);
                var retired = await EnrollAsync(enrollments);
                await VerifyAuthenticationAndInputAsync(client, bearer, device, legacy, now);
                await SeedInventoryAsync(client, device, now, "Żółty-Test-Maintenance");
                await SeedLegacyTelemetryAsync(client, legacy, now);

                var initial = SampleReport(device.EndpointId, now.AddHours(-18), now.AddHours(-24));
                Check(await PostReportAsync(client, device, initial) == HttpStatusCode.NoContent &&
                      await PostReportAsync(client, device, initial with { CollectedUtc = initial.CollectedUtc.AddMinutes(-5),
                          MissingUpdates = new(Collected, null, 0, []) }) == HttpStatusCode.NoContent &&
                      await PostReportAsync(client, device, initial with { Restart = new(TelemetryAvailability.Unavailable,
                          TelemetryAvailability.Unsupported) }) == HttpStatusCode.NoContent,
                    "Core did not acknowledge a valid report, an older report, or a duplicate.");
                var missing = await ReadAsync<WindowsMaintenanceDetail>(client, EndpointPath(legacy), bearer);
                Check(missing is { Endpoint: { ReportFreshness: "missing", CatalogFreshness: "missing", RestartStatus: "unknown",
                          MissingTotalCount: null, FailureCount: null, LastBootUtc: null, UpdatesCollectedUtc: null,
                          UpdatesFreshness: "missing" }, Report: null, Actions: ["checkTelemetry"] },
                    "Old client telemetry was presented as new Windows Update evidence.");

                var page = await ReadAsync<WindowsMaintenancePage>(client, Route + "?q=%C5%BB%C3%93%C5%81TY&offset=0&limit=1", bearer);
                Check(page is { Total: 1, Offset: 0, Limit: 1, Items: [{ Name: "Żółty-Test-Maintenance" } item] } &&
                      item.EndpointId == device.EndpointId && item.MissingTotalCount == 3 && item.FailureCount == 1,
                    "Fleet search or summary lost the computer name or measured counts.");
                var tooFar = await ReadAsync<WindowsMaintenancePage>(client, $"{Route}?q={device.EndpointId:D}&offset=1&limit=1", bearer);
                Check(tooFar is { Total: 1, Offset: 1, Items.Count: 0 }, "Fleet pagination lost its filtered total past the last row.");
                var caseId = await SeedCasesAsync(app.Services.GetRequiredService<ResponseCaseStore>(), device, legacy, username, now);
                var detail = await ReadAsync<WindowsMaintenanceDetail>(client, EndpointPath(device), bearer);
                Check(detail.GeneratedUtc == now && detail.Endpoint is { ReportFreshness: "fresh", CatalogFreshness: "fresh", UpdatesFreshness: "fresh",
                          RestartStatus: "pending", BootAvailability: Collected, FailuresTruncated: true } &&
                      detail.Endpoint.CollectedUtc == initial.CollectedUtc && detail.Endpoint.ReceivedUtc == now &&
                      detail.Endpoint.UpdatesCollectedUtc == initial.CollectedUtc && detail.Report?.UpdatesCollectedUtc is null &&
                      detail.Endpoint.LastBootUtc == initial.Restart.LastBootUtc && detail.Report?.Restart is { WindowsUpdate: true,
                          ComponentServicing: false, PendingFileRename: null } &&
                      detail.Report.MissingUpdates.Updates is [{ Title: "Synthetic Windows Update", KbIds: ["KB9100001"] }] &&
                      detail.Report.Failures.Items is [{ ErrorCode: "0x80240022" }] &&
                      detail.Actions.SequenceEqual(["reviewFailures", "planUpdates", "planRestart"]),
                    "Detail lost update identity, HRESULT, boot time, evidence freshness, or the suggested actions.");
                Check(detail.MoreCases && detail.Cases.Count == WindowsMaintenanceReadContract.MaximumRelatedCases &&
                      detail.Cases[0] is { Title: "Synthetic maintenance", Owner: "Synthetic operator", OpenTaskCount: 1,
                          Status: "inProgress" } planned && planned.CaseId == caseId && planned.DueDate == DateOnly.FromDateTime(now.UtcDateTime) &&
                      detail.Cases.All(item => item.Status != "closed" && !item.Title.Contains("Other", StringComparison.Ordinal)),
                    "Work planning leaked an unrelated or closed case, dropped task state, or exceeded the case bound.");

                clock.UtcNow = now.AddTicks(1);
                var stale = await ReadAsync<WindowsMaintenanceDetail>(client, EndpointPath(device), bearer);
                Check(stale.Endpoint is { ReportFreshness: "stale", RestartStatus: "pending" } &&
                      stale.Actions is ["checkTelemetry"] && stale.Report?.CollectedUtc == initial.CollectedUtc,
                    "A stale report triggered a recommendation or discarded available historical evidence.");
                Check(await PostReportAsync(client, device, initial with { CollectedUtc = initial.CollectedUtc.AddMinutes(1) }) ==
                      HttpStatusCode.NoContent, "Core did not accept a replacement observation.");
                var staleCatalog = await ReadAsync<WindowsMaintenanceDetail>(client, EndpointPath(device), bearer);
                Check(staleCatalog.Endpoint is { ReportFreshness: "fresh", CatalogFreshness: "stale", MissingTotalCount: 3 } &&
                      staleCatalog.Actions.SequenceEqual(["refreshCatalog", "reviewFailures", "planRestart"]),
                    "Old catalog evidence was treated as current or obscured independently fresh restart information.");

                clock.UtcNow = now;
                await VerifyWindowsUpdateSnapshotAsync(client, bearer, legacy, now);
                await VerifyLargestResponseAsync(client, bearer, large, now);
                await VerifyRestartStatesAsync(client, bearer, retired, now);
                Check(await enrollments.RemoveEndpointAsync(retired.EndpointId) == EndpointRemoval.Removed,
                    "Could not retire the synthetic remote endpoint.");
                var active = await ReadAsync<WindowsMaintenancePage>(client, Route, bearer);
                Check(active.Total == 3 && active.Items.All(item => item.EndpointId != retired.EndpointId) &&
                      await PostReportAsync(client, retired, SampleReport(retired.EndpointId, now, now)) == HttpStatusCode.Unauthorized,
                    "Retiring an endpoint left it searchable or allowed its credential to write again.");
                await ExpectReadAsync(client, EndpointPath(retired), HttpStatusCode.NotFound, bearer);
                await app.StopAsync(cancellation.Token);
            }

            await using var restarted = Build(directory, clock);
            using var afterRestart = await StartAsync(restarted, default);
            var nextBearer = await LoginAsync(afterRestart, username, password);
            var saved = await ReadAsync<WindowsMaintenanceDetail>(afterRestart, EndpointPath(device), nextBearer);
            Check(saved.Report is not null && saved.Endpoint is { MissingTotalCount: 3, RestartStatus: "pending" } &&
                  saved.Cases[0].OpenTaskCount == 1, "A Core restart lost the accepted observation or its work plan.");
            await restarted.StopAsync();
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(directory)) Directory.Delete(directory, recursive: true);
        }

        Console.WriteLine("Windows maintenance API tests passed (authorization, strict ingest, independent Windows Update and restart freshness, work planning, paging and persistence).");
    }

    internal static WindowsMaintenanceReport SampleReport(Guid endpointId, DateTimeOffset collected, DateTimeOffset catalog) =>
        new(WindowsMaintenanceContract.CurrentSchemaVersion, endpointId, collected,
            new(Collected, catalog, 3, [new(Guid.Parse("9fa4ea05-5110-453b-9905-c4f00fc99fe8"), 2, "Synthetic Windows Update", ["KB9100001"])]),
            new(Collected, [new(collected.AddMinutes(-20), "Synthetic failed Windows Update", "0x80240022")], true),
            new(Collected, Collected, collected.AddDays(-2), false, true));

    private static async Task VerifyAuthenticationAndInputAsync(HttpClient client, string bearer, Agent device, Agent other, DateTimeOffset now)
    {
        foreach (var path in new[] { Route, EndpointPath(device) })
        {
            await ExpectReadAsync(client, path, HttpStatusCode.Unauthorized);
            await ExpectReadAsync(client, path, HttpStatusCode.Unauthorized, device.Authorization, "SentinelAgent");
            await ExpectReadAsync(client, path, HttpStatusCode.Forbidden, bearer, remoteMode: "https");
        }

        foreach (var query in new[] { "?limit=0", "?limit=51", "?offset=-1", "?offset=100001", "?offset=0&offset=1",
                     "?q=a&q=b", "?q=%00", "?q=" + new string('a', 129), "?unexpected=10" })
            await ExpectReadAsync(client, Route + query, HttpStatusCode.BadRequest, bearer);
        await ExpectReadAsync(client, EndpointPath(device) + "?q=unused", HttpStatusCode.BadRequest, bearer);

        Check(await PostAsync(client, null, new StringContent("{", Encoding.UTF8, "application/json")) == HttpStatusCode.Unauthorized,
            "Core parsed an anonymous Agent payload.");
        Check(await PostAsync(client, device, new StringContent("{"), remoteMode: "http") == HttpStatusCode.Forbidden,
            "Core admitted Agent data over non-loopback HTTP.");
        Check(await PostAsync(client, device, new StringContent("{")) == HttpStatusCode.UnsupportedMediaType,
            "Core admitted Agent data in an unsupported media type.");
        Check(await PostAsync(client, device, new StringContent("{\"schemaVersion\":1,\"schemaVersion\":1}", Encoding.UTF8,
                  "application/json")) == HttpStatusCode.BadRequest, "Core accepted duplicate properties.");
        // Kestrel may close the connection after returning 413 without draining the rejected body.
        Check(await PostAsync(client, device, new StringContent(new string(' ', WindowsMaintenanceContract.MaximumRequestBytes + 1),
                  Encoding.UTF8, "application/json"), closeConnection: true) == HttpStatusCode.RequestEntityTooLarge,
            "Core accepted an oversized report.");
        var valid = SampleReport(device.EndpointId, now, now);
        Check(await PostReportAsync(client, other, valid) == HttpStatusCode.Unauthorized &&
              await PostReportAsync(client, device, valid with { SchemaVersion = 2 }) == HttpStatusCode.BadRequest &&
              await PostReportAsync(client, device, valid with { MissingUpdates = valid.MissingUpdates with { TotalCount = 0 } }) ==
                  HttpStatusCode.BadRequest &&
              await PostReportAsync(client, device, SampleReport(device.EndpointId, now.AddMinutes(6), now)) ==
                  HttpStatusCode.UnprocessableEntity,
            "Core accepted a foreign identity, unsupported version, invalid count, or incompatible clock.");
    }

    private static async Task<Guid> SeedCasesAsync(ResponseCaseStore cases, Agent device, Agent other, string actor, DateTimeOffset now)
    {
        var scheduled = Guid.NewGuid();
        var due = DateOnly.FromDateTime(now.UtcDateTime);
        Check((await cases.CreateAsync(scheduled, new("Synthetic maintenance", "Synthetic operator", due, "inProgress"), actor, default))
                  .Outcome == ResponseCaseWriteOutcome.Saved &&
              (await cases.SetLinkAsync(scheduled, 1, "endpoint", device.EndpointId, true, actor)).Outcome == ResponseCaseWriteOutcome.Saved &&
              (await cases.WriteTaskAsync(scheduled, null, 2, new("Synthetic change window", null, due, "todo"), actor))
                  .Outcome == ResponseCaseWriteOutcome.Saved &&
              (await cases.WriteTaskAsync(scheduled, null, 3, new("Synthetic completed task", null, due, "done"), actor))
                  .Outcome == ResponseCaseWriteOutcome.Saved,
            "Could not seed the synthetic maintenance plan.");

        async Task RelatedAsync(string title, string state, Agent target)
        {
            var id = Guid.NewGuid();
            Check((await cases.CreateAsync(id, new(title, null, null, state), actor, default)).Outcome == ResponseCaseWriteOutcome.Saved &&
                  (await cases.SetLinkAsync(id, 1, "endpoint", target.EndpointId, true, actor)).Outcome == ResponseCaseWriteOutcome.Saved,
                "Could not seed a synthetic linked case.");
        }

        await RelatedAsync("Other endpoint case", "open", other);
        await RelatedAsync("Synthetic closed case", "closed", device);
        for (var index = 0; index < WindowsMaintenanceReadContract.MaximumRelatedCases; index++)
            await RelatedAsync($"Synthetic active case {index}", "open", device);
        return scheduled;
    }

    private static async Task VerifyLargestResponseAsync(HttpClient client, string bearer, Agent agent, DateTimeOffset now)
    {
        var title = new string('Ż', WindowsMaintenanceContract.MaxTitleLength);
        var kbIds = Enumerable.Range(9100001, WindowsMaintenanceContract.MaxKbIds).Select(number => $"KB{number}").ToArray();
        var updates = Enumerable.Range(0, WindowsMaintenanceContract.MaxMissingUpdates)
            .Select(_ => new MissingWindowsUpdate(Guid.NewGuid(), int.MaxValue, title, kbIds)).ToArray();
        var failures = Enumerable.Range(0, WindowsMaintenanceContract.MaxFailures)
            .Select(index => new WindowsUpdateFailure(now.AddSeconds(-index), title, "0xFF240022")).ToArray();
        var largest = SampleReport(agent.EndpointId, now, now) with
        {
            MissingUpdates = new(Collected, now, updates.Length + 1, updates),
            Failures = new(Collected, failures, true)
        };
        Check(await PostReportAsync(client, agent, largest) == HttpStatusCode.NoContent, "A contract-sized report did not fit ingest.");
        using var request = new HttpRequestMessage(HttpMethod.Get, EndpointPath(agent));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
        using var response = await client.SendAsync(request);
        response.EnsureSuccessStatusCode();
        var bytes = await response.Content.ReadAsByteArrayAsync();
        var detail = JsonSerializer.Deserialize<WindowsMaintenanceDetail>(bytes, JsonSerializerOptions.Web);
        Check(bytes.Length <= WindowsMaintenanceReadContract.MaximumResponseBytes &&
              detail?.Report?.MissingUpdates.Updates?.Count == updates.Length && detail.Report.Failures.Items?.Count == failures.Length,
            "The largest measured detail exceeded the client response budget or omitted records.");
    }

    private static async Task VerifyRestartStatesAsync(HttpClient client, string bearer, Agent agent, DateTimeOffset now)
    {
        var partial = SampleReport(agent.EndpointId, now.AddSeconds(-1), now.AddSeconds(-1)) with
        {
            MissingUpdates = new(Collected, null, 0, []),
            Failures = new(TelemetryAvailability.AccessDenied),
            Restart = new(Collected, TelemetryAvailability.Unavailable, null, false, false)
        };
        Check(await PostReportAsync(client, agent, partial) == HttpStatusCode.NoContent, "Core rejected partial evidence.");
        var unknown = await ReadAsync<WindowsMaintenanceDetail>(client, EndpointPath(agent), bearer);
        Check(unknown.Endpoint is { RestartStatus: "unknown", BootAvailability: TelemetryAvailability.Unavailable,
                  CatalogFreshness: "missing", FailureCount: null } && unknown.Actions is ["checkTelemetry", "refreshCatalog"],
            "Unknown restart/boot/history or an undated empty catalog were treated as healthy.");
        var clear = partial with { CollectedUtc = now, Restart = partial.Restart with { PendingFileRename = false } };
        Check(await PostReportAsync(client, agent, clear) == HttpStatusCode.NoContent &&
              (await ReadAsync<WindowsMaintenanceDetail>(client, EndpointPath(agent), bearer)).Endpoint.RestartStatus == "clear",
            "Three negative restart markers did not produce an explicit clear status.");
    }

    private static async Task VerifyWindowsUpdateSnapshotAsync(HttpClient client, string bearer, Agent agent, DateTimeOffset now)
    {
        var noUpdates = SampleReport(agent.EndpointId, now.AddTicks(-2), now.AddTicks(-3)) with
        {
            MissingUpdates = new(TelemetryAvailability.Unavailable),
            Failures = new(TelemetryAvailability.Unavailable)
        };
        Check(await PostReportAsync(client, agent, noUpdates) == HttpStatusCode.NoContent,
            "Core rejected restart evidence without a Windows Update snapshot.");
        var restartOnly = await ReadAsync<WindowsMaintenanceDetail>(client, EndpointPath(agent), bearer);
        Check(restartOnly.Endpoint is { ReportFreshness: "fresh", UpdatesFreshness: "missing", UpdatesCollectedUtc: null,
                  RestartStatus: "pending", MissingTotalCount: null, FailureCount: null } &&
              restartOnly.Actions is ["checkTelemetry", "refreshCatalog", "planRestart"],
            "Fresh restart indicators were treated as a Windows Update observation or were omitted from the plan.");

        var updateTime = now.AddHours(-WindowsMaintenanceReadContract.UpdatesFreshHours).AddTicks(-1);
        var snapshot = new WindowsMaintenanceUpdateSnapshot(WindowsMaintenanceContract.CurrentSchemaVersion, updateTime,
            SampleReport(agent.EndpointId, updateTime, updateTime.AddMinutes(-1)).MissingUpdates,
            new(Collected, [new(updateTime - WindowsMaintenanceContract.FailureHistoryWindow, "Synthetic failure at history boundary", null)], false));
        Check(WindowsMaintenanceContract.IsValidUpdateSnapshot(snapshot) &&
              !WindowsMaintenanceContract.IsValidUpdateSnapshot(snapshot with { SchemaVersion = 2 }),
            "Windows Update snapshot version or history horizon was not respected.");
        var withSnapshot = SampleReport(agent.EndpointId, now.AddTicks(-1), now.AddTicks(-2)) with
        {
            UpdatesCollectedUtc = snapshot.CollectedUtc,
            MissingUpdates = snapshot.MissingUpdates,
            Failures = snapshot.Failures
        };
        Check(await PostReportAsync(client, agent, withSnapshot with { UpdatesCollectedUtc = now }) == HttpStatusCode.BadRequest &&
              await PostReportAsync(client, agent, withSnapshot with
              {
                  MissingUpdates = snapshot.MissingUpdates with { CatalogLastSearchUtc = updateTime.AddTicks(1) }
              }) == HttpStatusCode.BadRequest &&
              await PostReportAsync(client, agent, withSnapshot with
              {
                  Failures = new(Collected, [new(updateTime.AddTicks(1), "Synthetic failure after snapshot", null)], false)
              }) == HttpStatusCode.BadRequest,
            "Core accepted an update reading after the report, or individual evidence after the update reading.");
        Check(await PostReportAsync(client, agent, withSnapshot) == HttpStatusCode.NoContent,
            "Core did not anchor the 30-day history window to the Windows Update snapshot.");
        var staleUpdateRead = await ReadAsync<WindowsMaintenanceDetail>(client, EndpointPath(agent), bearer);
        Check(staleUpdateRead.Endpoint is { ReportFreshness: "fresh", UpdatesFreshness: "stale", CatalogFreshness: "fresh",
                  RestartStatus: "pending", MissingTotalCount: 3, FailureCount: 1 } &&
              staleUpdateRead.Report?.UpdatesCollectedUtc == updateTime && staleUpdateRead.Endpoint.UpdatesCollectedUtc == updateTime &&
              staleUpdateRead.Actions is ["checkTelemetry", "planRestart"],
            "A recently refreshed restart report renewed historic update evidence or hid it without retaining the restart action.");

        var withCurrentSnapshot = withSnapshot with
        {
            CollectedUtc = now,
            UpdatesCollectedUtc = updateTime.AddTicks(1),
            Failures = new(Collected, [new(updateTime.AddMinutes(-1), "Synthetic failure", null)], false)
        };
        Check(await PostReportAsync(client, agent, withCurrentSnapshot) == HttpStatusCode.NoContent,
            "Core rejected the current Windows Update snapshot at the freshness boundary.");
        var currentUpdateRead = await ReadAsync<WindowsMaintenanceDetail>(client, EndpointPath(agent), bearer);
        Check(currentUpdateRead.Endpoint is { UpdatesFreshness: "fresh", CatalogFreshness: "fresh" } &&
              currentUpdateRead.Actions is ["reviewFailures", "planUpdates", "planRestart"],
            "A current Windows Update snapshot at the freshness boundary lost its work recommendations.");
    }

    private static async Task SeedInventoryAsync(HttpClient client, Agent agent, DateTimeOffset collected, string name)
    {
        var report = new InventoryReport(agent.EndpointId, collected, "0.1.0-test", name, "Windows", "10.0", "x64",
            new CpuInventory(null, 4), null, [], new SecurityPostureInventory(null, null, null));
        Check(await PostAsync(client, agent, JsonContent.Create(report), "/api/agent/inventory") == HttpStatusCode.NoContent,
            "Core rejected existing inventory.");
    }

    private static async Task SeedLegacyTelemetryAsync(HttpClient client, Agent agent, DateTimeOffset now)
    {
        const string unsupported = TelemetryAvailability.Unsupported;
        var report = new EndpointTelemetryReport(EndpointTelemetryContract.CurrentSchemaVersion, agent.EndpointId, now,
            new(unsupported), new(unsupported), new(unsupported), new(unsupported), new(unsupported, unsupported),
            new(unsupported), new(unsupported), new(unsupported));
        Check(await PostAsync(client, agent, JsonContent.Create(report, options: EndpointTelemetryContract.Json),
                  "/api/agent/security-telemetry") == HttpStatusCode.NoContent, "Core rejected a legacy Agent report.");
    }

    private static WebApplication Build(string directory, ManualTime clock) => CoreHost.Build(
        [$"--SentinelAI:DataDirectory={directory}"], false, builder =>
        {
            builder.Logging.ClearProviders();
            builder.Services.AddSingleton<TimeProvider>(clock);
        }, configureBeforeAuthentication: application => application.Use((context, next) =>
        {
            if (context.Request.Headers.TryGetValue("Synthetic-Remote", out var scheme))
            {
                context.Connection.RemoteIpAddress = IPAddress.Parse("192.0.2.21");
                context.Request.Scheme = scheme.ToString();
            }
            return next(context);
        }));

    private static async Task<Agent> EnrollAsync(EnrollmentStore enrollments)
    {
        var token = await enrollments.IssueTokenAsync();
        var enrolled = (await enrollments.TryEnrollAsync(new(Guid.NewGuid(), token.Token), overLocalNetwork: true)).Response
            ?? throw new InvalidOperationException("Could not enroll a synthetic maintenance endpoint.");
        return new Agent(enrolled.EndpointId, enrolled.AgentCredential);
    }

    private static async Task<HttpClient> StartAsync(WebApplication app, CancellationToken cancellationToken)
    {
        app.Urls.Clear();
        app.Urls.Add("http://127.0.0.1:0");
        await app.StartAsync(cancellationToken);
        return new HttpClient(new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false })
        {
            BaseAddress = new Uri(app.Urls.Single()), Timeout = TimeSpan.FromSeconds(30)
        };
    }

    private static async Task<string> LoginAsync(HttpClient client, string username, string password)
    {
        using var response = await client.PostAsJsonAsync("/api/auth/login", new { username, password });
        response.EnsureSuccessStatusCode();
        using var body = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync());
        return body.RootElement.GetProperty("accessToken").GetString()!;
    }

    private static Task<HttpStatusCode> PostReportAsync(HttpClient client, Agent agent, WindowsMaintenanceReport report) =>
        PostAsync(client, agent, JsonContent.Create(report, options: WindowsMaintenanceContract.Json));

    private static async Task<HttpStatusCode> PostAsync(HttpClient client, Agent? agent, HttpContent content,
        string route = IngestRoute, string? remoteMode = null, bool closeConnection = false)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, route) { Content = content };
        if (agent is not null) request.Headers.Authorization = new AuthenticationHeaderValue("SentinelAgent", agent.Authorization);
        if (remoteMode is not null) request.Headers.Add("Synthetic-Remote", remoteMode);
        if (closeConnection) request.Headers.ConnectionClose = true;
        using var response = await client.SendAsync(request);
        return response.StatusCode;
    }

    private static async Task ExpectReadAsync(HttpClient client, string route, HttpStatusCode status, string? credential = null,
        string scheme = "Bearer", string? remoteMode = null)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, route);
        if (credential is not null) request.Headers.Authorization = new AuthenticationHeaderValue(scheme, credential);
        if (remoteMode is not null) request.Headers.Add("Synthetic-Remote", remoteMode);
        using var response = await client.SendAsync(request);
        Check(response.StatusCode == status && response.Headers.CacheControl?.NoStore == true,
            $"Expected uncached {status} from maintenance read, received {response.StatusCode}.");
    }

    private static async Task<T> ReadAsync<T>(HttpClient client, string route, string bearer) where T : class
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, route);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
        using var response = await client.SendAsync(request);
        response.EnsureSuccessStatusCode();
        Check(response.Headers.CacheControl?.NoStore == true, "Core allowed a maintenance result to be cached.");
        return await response.Content.ReadFromJsonAsync<T>() ?? throw new InvalidOperationException("Expected maintenance result.");
    }

    private static string EndpointPath(Agent agent) => $"{Route}/{agent.EndpointId:D}";

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException("Windows maintenance test: " + message);
    }

    private sealed record Agent(Guid EndpointId, string Credential)
    {
        public string Authorization => $"{EndpointId:D}.{Credential}";
        public override string ToString() => nameof(Agent);
    }

    private sealed class ManualTime(DateTimeOffset now) : TimeProvider
    {
        public DateTimeOffset UtcNow { get; set; } = now;
        public override DateTimeOffset GetUtcNow() => UtcNow;
    }
}
