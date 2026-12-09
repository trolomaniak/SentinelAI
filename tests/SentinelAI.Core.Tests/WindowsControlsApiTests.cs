using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using SentinelAI.Contracts.EndpointTelemetry;
using SentinelAI.Contracts.WindowsControls;
using SentinelAI.Core;
using SentinelAI.Core.Persistence;

internal static class WindowsControlsApiTests
{
    private const string Route = "/api/windows-controls";
    private const string IngestRoute = "/api/agent/security-telemetry";
    private const string KeepSid = "S-1-5-21-1000-1000-1000-500";
    private const string RemovedSid = "S-1-5-21-1000-1000-1000-1001";
    private const string AddedSid = "S-1-5-21-1000-1000-1000-1003";
    private const string Collected = TelemetryAvailability.Collected;

    internal static async Task VerifyAsync(string username, string password)
    {
        var directory = Path.Combine(Path.GetTempPath(), $"sentinelai-windows-controls-{Guid.NewGuid():N}");
        var now = DateTimeOffset.UtcNow;
        var clock = new ManualTime(now);
        try
        {
            await using var core = Build(directory, clock);
            core.Urls.Clear();
            core.Urls.Add("http://127.0.0.1:0");
            await core.StartAsync();
            using var client = new HttpClient(new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false })
            {
                BaseAddress = new Uri(core.Urls.Single()), Timeout = TimeSpan.FromSeconds(30)
            };
            var token = await LoginAsync(client, username, password);
            var enrollments = core.Services.GetRequiredService<EnrollmentStore>();
            var invitation = await enrollments.IssueTokenAsync();
            var enrolled = (await enrollments.TryEnrollAsync(new(Guid.NewGuid(), invitation.Token), overLocalNetwork: true)).Response
                ?? throw new InvalidOperationException("Could not enroll a synthetic endpoint for Windows controls.");
            var endpoint = enrolled.EndpointId;
            var credential = $"{endpoint:D}.{enrolled.AgentCredential}";
            var path = $"{Route}/{endpoint:D}";
            await VerifyAccessAsync(client, token, credential, path);

            var empty = await ReadAsync(client, token, path);
            Check(empty is { Freshness: "missing", HistoryCoverage: "missing", Controls: null, CollectedUtc: null,
                ReceivedUtc: null, Total: 0, Offset: 0, Limit: WindowsControlContract.DefaultPageSize } &&
                empty.GeneratedUtc == now && empty.EndpointId == endpoint,
                "A newly enrolled device exposed invented measurements or history.");

            var legacy = EndpointTelemetryApiTests.Benign(endpoint, now.AddHours(-2));
            Check(!JsonSerializer.Serialize(legacy, EndpointTelemetryContract.Json).Contains("\"windowsControls\"", StringComparison.Ordinal),
                "The fixture for an older Agent serialized stage 17 data.");
            await PostAsync(client, credential, legacy);
            var baseline = await ReadAsync(client, token, path);
            Check(baseline is { Freshness: "missing", HistoryCoverage: "partial", Controls: null, Total: 0 },
                "An older Agent's first administrator snapshot showed controls or continuous history.");

            var currentAt = now.AddHours(-1);
            var controls = SampleControls(currentAt);
            var current = legacy with
            {
                CollectedUtc = currentAt,
                LocalAdministrators = new(Collected, 2, [new(KeepSid), new(AddedSid)]),
                WindowsControls = controls
            };
            await PostAsync(client, credential, current);
            var view = await ReadAsync(client, token, path);
            Check(view is { Freshness: "current", HistoryCoverage: "continuous", Total: 1, Changes: [var change] } &&
                  view.CollectedUtc == currentAt && view.ReceivedUtc == now &&
                  view.Controls is { SecureBoot: { Availability: Collected, Enabled: true },
                      Tpm: { Availability: Collected, Present: true, Specification: "2.0" },
                      CredentialGuard: { Availability: Collected, Configured: true, Running: false },
                      DefenderDefinitions: { Availability: Collected, Version: "1.411.1001.0", AgeDays: 0, RunningMode: "passive" } } &&
                  view.Controls.Asr.Rules?.SequenceEqual(controls.Asr.Rules!) == true &&
                  view.Controls.DefenderDefinitions.UpdatedUtc == controls.DefenderDefinitions.UpdatedUtc &&
                  change.PreviousCollectedUtc == legacy.CollectedUtc && change.CollectedUtc == currentAt && change.ReceivedUtc == now &&
                  change.AddedSids.SequenceEqual([AddedSid]) && change.RemovedSids.SequenceEqual([RemovedSid]),
                "The control view lost source values, timestamps, or the administrator change between compatible snapshots.");

            var pastLast = await ReadAsync(client, token, path + "?offset=1&limit=1");
            Check(pastLast is { Total: 1, Changes.Count: 0, Offset: 1, Limit: 1 }, "Paging lost the snapshot history total.");
            await VerifyLegacyDeviceViewAsync(client, token, endpoint, currentAt);

            // Unreadable sources cannot carry claimed measurements.
            await PostAsync(client, credential, current with { CollectedUtc = now.AddMinutes(-45),
                WindowsControls = controls with { SecureBoot = new(TelemetryAvailability.AccessDenied, true) } },
                HttpStatusCode.BadRequest);

            // Replaying the same time with different values, or a previously accepted snapshot, is a no-op.
            await PostAsync(client, credential, legacy);
            await PostAsync(client, credential, legacy with { CollectedUtc = currentAt });
            var retained = await ReadAsync(client, token, path);
            Check(retained is { Freshness: "current", HistoryCoverage: "continuous", Total: 1, Controls.SecureBoot.Enabled: true } &&
                retained.CollectedUtc == currentAt, "Replay altered the accepted controls or duplicated a membership change.");

            await PostAsync(client, credential, current with { CollectedUtc = now.AddMinutes(-30),
                LocalAdministrators = new(TelemetryAvailability.AccessDenied) });
            var incomplete = await ReadAsync(client, token, path);
            Check(incomplete is { Freshness: "current", HistoryCoverage: "partial", Total: 1 },
                "An inaccessible membership snapshot was treated as a complete list or erased retained history.");
            await PostAsync(client, credential, current with { CollectedUtc = now.AddMinutes(-10),
                LocalAdministrators = legacy.LocalAdministrators });
            var resumed = await ReadAsync(client, token, path);
            Check(resumed is { Freshness: "current", HistoryCoverage: "partial", Total: 1 },
                "The first complete list after a collection gap reported invented membership changes.");

            clock.SetUtcNow(now.AddMinutes(-11));
            token = await LoginAsync(client, username, password);
            var future = await ReadAsync(client, token, path);
            Check(future is { Freshness: "future", HistoryCoverage: "partial", Total: 0, Controls.SecureBoot.Enabled: true } &&
                future.CollectedUtc == now.AddMinutes(-10), "Clock rollback exposed future-dated measurements as current history.");

            // Mark still-retained controls from the older collection as stale using the Core clock.
            clock.SetUtcNow(now.AddHours(4));
            token = await LoginAsync(client, username, password);
            var stale = await ReadAsync(client, token, path);
            Check(stale is { Freshness: "stale", HistoryCoverage: "partial", Total: 1, Controls.SecureBoot.Enabled: true } &&
                stale.CollectedUtc == now.AddMinutes(-10), "An old control observation was presented as current or discarded.");

            Check(await enrollments.RemoveEndpointAsync(endpoint) == EndpointRemoval.Removed, "The synthetic device could not be retired.");
            await ExpectStatusAsync(client, path, HttpStatusCode.NotFound, token);
            await core.StopAsync();
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(directory)) Directory.Delete(directory, recursive: true);
        }

        Console.WriteLine("Windows controls API tests passed (local access, compatible Agent ingest and older Desktop shape, evidence, replay, gaps, freshness and pagination).");
    }

    private static async Task VerifyAccessAsync(HttpClient client, string token, string credential, string path)
    {
        await ExpectStatusAsync(client, path, HttpStatusCode.Unauthorized);
        await ExpectStatusAsync(client, path, HttpStatusCode.Unauthorized, credential, "SentinelAgent");
        await ExpectStatusAsync(client, path, HttpStatusCode.Forbidden, token, remote: true);
        await ExpectStatusAsync(client, $"{Route}/{Guid.NewGuid():D}", HttpStatusCode.NotFound, token);
        foreach (var query in new[] { "?limit=0", "?limit=51", "?offset=-1", "?offset=10001", "?offset=0&offset=1", "?q=unused" })
            await ExpectStatusAsync(client, path + query, HttpStatusCode.BadRequest, token);
    }

    private static WindowsControlTelemetry SampleControls(DateTimeOffset collectedUtc) => new(
        new(Collected, [new(WindowsControlContract.AsrOfficeChildProcesses, "block"),
            new(WindowsControlContract.AsrOfficeExecutableContent, "audit"),
            new(WindowsControlContract.AsrEmailExecutableContent, "warn")]),
        new(Collected, true), new(Collected, true, "2.0"), new(Collected, true, false),
        new(Collected, "1.411.1001.0", collectedUtc.AddHours(-2), 0, "passive"));

    private static async Task VerifyLegacyDeviceViewAsync(HttpClient client, string token, Guid endpoint, DateTimeOffset captured)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, $"/api/admin/devices/{endpoint:D}");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var response = await client.SendAsync(request);
        response.EnsureSuccessStatusCode();
        using var json = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync());
        var telemetry = json.RootElement.GetProperty("securityTelemetry");
        Check(telemetry.GetProperty("collectedUtc").GetDateTimeOffset() == captured &&
              telemetry.EnumerateObject().Select(property => property.Name).Order(StringComparer.Ordinal).SequenceEqual(
                ["antivirus", "bitLocker", "collectedUtc", "defender", "localAdministrators", "pendingReboot", "receivedUtc",
                 "schemaVersion", "services", "software", "windowsUpdate"]),
            "The old Desktop projection changed its strict telemetry shape when stage 17 data was present.");
    }

    private static WebApplication Build(string directory, ManualTime clock) => CoreHost.Build(
        [$"--SentinelAI:DataDirectory={directory}"], false, builder =>
        {
            builder.Logging.ClearProviders();
            builder.Services.AddSingleton<TimeProvider>(clock);
        }, configureBeforeAuthentication: application => application.Use((context, next) =>
        {
            if (context.Request.Headers.ContainsKey("Synthetic-Remote"))
            {
                context.Connection.RemoteIpAddress = IPAddress.Parse("192.0.2.21");
                context.Request.Scheme = "https";
            }
            return next(context);
        }));

    private static async Task<string> LoginAsync(HttpClient client, string username, string password)
    {
        using var response = await client.PostAsJsonAsync("/api/auth/login", new { username, password });
        response.EnsureSuccessStatusCode();
        using var body = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync());
        return body.RootElement.GetProperty("accessToken").GetString()!;
    }

    private static async Task PostAsync(HttpClient client, string credential, EndpointTelemetryReport report,
        HttpStatusCode expected = HttpStatusCode.NoContent)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, IngestRoute)
        {
            Content = JsonContent.Create(report, options: EndpointTelemetryContract.Json)
        };
        request.Headers.Authorization = new AuthenticationHeaderValue("SentinelAgent", credential);
        using var response = await client.SendAsync(request);
        Check(response.StatusCode == expected, $"Telemetry ingest returned HTTP {(int)response.StatusCode}, expected {(int)expected}.");
    }

    private static async Task<WindowsControlView> ReadAsync(HttpClient client, string token, string path)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, path);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var response = await client.SendAsync(request);
        Check(response.StatusCode == HttpStatusCode.OK && response.Headers.CacheControl?.NoStore == true, "Expected a private control view.");
        var view = await response.Content.ReadFromJsonAsync<WindowsControlView>();
        Check(WindowsControlContract.IsValid(view), "Core sent an invalid Windows control view.");
        return view!;
    }

    private static async Task ExpectStatusAsync(HttpClient client, string path, HttpStatusCode status, string? credential = null,
        string scheme = "Bearer", bool remote = false)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, path);
        if (credential is not null) request.Headers.Authorization = new AuthenticationHeaderValue(scheme, credential);
        if (remote) request.Headers.Add("Synthetic-Remote", "https");
        using var response = await client.SendAsync(request);
        Check(response.StatusCode == status && response.Headers.CacheControl?.NoStore == true,
            $"Expected an uncached HTTP {(int)status} from the control endpoint, received {(int)response.StatusCode}.");
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException("Windows controls API test: " + message);
    }

    private sealed class ManualTime(DateTimeOffset utcNow) : TimeProvider
    {
        private long _ticks = utcNow.UtcTicks;
        public override DateTimeOffset GetUtcNow() => new(Interlocked.Read(ref _ticks), TimeSpan.Zero);
        internal void SetUtcNow(DateTimeOffset value) => Interlocked.Exchange(ref _ticks, value.UtcTicks);
    }
}
