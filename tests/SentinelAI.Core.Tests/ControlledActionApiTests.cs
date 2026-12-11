using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using SentinelAI.Contracts.Auditing;
using SentinelAI.Contracts.EndpointTelemetry;
using SentinelAI.Contracts.Enrollment;
using SentinelAI.Contracts.Inventory;
using SentinelAI.Contracts.Operations;
using SentinelAI.Contracts.WindowsControls;
using SentinelAI.Core;
using SentinelAI.Core.Backups;
using SentinelAI.Core.Operations;
using SentinelAI.Core.Persistence;
using SentinelAI.Core.Recovery;

internal static class ControlledActionApiTests
{
    private const string Route = "/api/admin/controlled-actions";
    private const string Reporting = OperationsContract.CheckReporting;
    private const string Controls = OperationsContract.CheckWindowsControls;
    private const string Collected = TelemetryAvailability.Collected;
    private const string Unavailable = TelemetryAvailability.Unavailable;

    internal static async Task RunAsync(string username, string password)
    {
        var directory = Directory.CreateTempSubdirectory("sentinelai-controlled-actions-");
        try
        {
            var clock = new TestClock(DateTimeOffset.UtcNow);
            await using var core = CoreHost.Build(
                [$"--SentinelAI:DataDirectory={directory.FullName}", "--SentinelAI:RiskScoring:InventoryFreshForHours=4"],
                false, builder =>
                {
                    builder.Logging.ClearProviders();
                    builder.Services.AddSingleton<TimeProvider>(clock);
                },
                configureBeforeAuthentication: application => application.Use((context, next) =>
                {
                    if (context.Request.Headers.ContainsKey("Synthetic-Remote"))
                    {
                        context.Connection.RemoteIpAddress = IPAddress.Parse("192.0.2.18");
                        context.Request.Scheme = "https";
                    }
                    return next(context);
                }));
            core.Urls.Clear();
            core.Urls.Add("http://127.0.0.1:0");
            await core.StartAsync();

            using var client = new HttpClient(new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false })
            {
                BaseAddress = new Uri(core.Urls.Single()), Timeout = TimeSpan.FromSeconds(30)
            };
            var enrollments = core.Services.GetRequiredService<EnrollmentStore>();
            var (installationId, endpoint, credential) = await EnrollAsync(enrollments);
            var (usernameToken, actor) = await LoginAsync(core, client, username, password);
            var admins = core.Services.GetRequiredService<AdminStore>();

            await VerifyAccessAndInputAsync(client, endpoint, credential, usernameToken);
            Check((await ReadPageAsync(client, usernameToken)).Items.Count == 0, "Invalid requests created an execution.");

            var reportingId = Guid.NewGuid();
            var reported = await RunCheckAsync(client, usernameToken, reportingId, endpoint, Reporting);
            Check(reported is { Status: "completed", Evidence: { State: "missing", HeartbeatUtc: null, InventoryUtc: null } },
                "A successful read of missing reporting evidence implied the endpoint was healthy.");
            Check(await RunCheckAsync(client, usernameToken, reportingId, endpoint, Reporting) == reported,
                "Replaying an action ID did not return the exact persisted result.");

            var controlsId = Guid.NewGuid();
            var absent = await RunCheckAsync(client, usernameToken, controlsId, endpoint, Controls);
            Check(absent is { Status: "completed", Evidence: { State: "missing", ControlsCollectedUtc: null, AvailableControls: null } },
                "Missing Windows controls were treated as evaluated source data.");
            await ExpectAsync(client, HttpMethod.Post, PathFor(reportingId), HttpStatusCode.Conflict,
                usernameToken, new ControlledActionRequest(endpoint, Controls));
            await ExpectAsync(client, HttpMethod.Post, PathFor(Guid.NewGuid()), HttpStatusCode.NotFound,
                usernameToken, new ControlledActionRequest(Guid.NewGuid(), Reporting));

            var heartbeat = clock.GetUtcNow().AddSeconds(-30);
            var inventory = clock.GetUtcNow().AddMinutes(-4);
            var telemetry = clock.GetUtcNow().AddMinutes(-2);
            await RecordEvidenceAsync(core, admins.DatabasePath, installationId, endpoint, heartbeat, inventory, telemetry);
            var current = await RunCheckAsync(client, usernameToken, Guid.NewGuid(), endpoint, Reporting);
            Check(current.Evidence is { State: "current" } && current.Evidence.HeartbeatUtc == heartbeat &&
                current.Evidence.InventoryUtc == inventory,
                "Reporting checks did not use the bounded recorded heartbeat and inventory timestamps.");
            var partial = await RunCheckAsync(client, usernameToken, Guid.NewGuid(), endpoint, Controls);
            Check(partial.Evidence is { State: "partial", AvailableControls: 3 } && partial.Evidence.ControlsCollectedUtc == telemetry,
                "The controls check confused a partial set of observations with full source coverage.");

            clock.Advance(TimeSpan.FromMinutes(6));
            var stale = await RunCheckAsync(client, usernameToken, Guid.NewGuid(), endpoint, Reporting);
            Check(stale.Evidence is { State: "stale" } && stale.Evidence.HeartbeatUtc == heartbeat,
                "A stale heartbeat should be visible with its original timestamp.");
            await VerifyConcurrentReplayAsync(client, usernameToken, endpoint);
            await VerifyAuditAsync(client, usernameToken, reportingId, actor);

            // Give this fixture a later timestamp than the preceding requests before selecting the newest row.
            clock.Advance(TimeSpan.FromTicks(1));
            var startedAt = clock.GetUtcNow();
            var overdueId = await SeedStartedAsync(admins.DatabasePath, endpoint, actor, startedAt);
            Check((await RunCheckAsync(client, usernameToken, overdueId, endpoint, Reporting, HttpStatusCode.Accepted)).Status == "started",
                "A pending replay started a second check or appeared complete.");
            clock.Advance(TimeSpan.FromMinutes(2));
            var latest = await ReadPageAsync(client, usernameToken, "?offset=0&limit=1");
            Check(latest is { Total: 7, Offset: 0, Limit: 1 } && latest.Items.Single() is
                { Status: "interrupted", Evidence: null } interrupted && interrupted.ActionId == overdueId &&
                interrupted.CompletedUtc == startedAt.AddMinutes(2),
                "A live abandoned action was not interrupted at its deadline.");
            Check(await RunCheckAsync(client, usernameToken, overdueId, endpoint, Reporting) == latest.Items[0],
                "A replay reran the interrupted operation.");
            Check((await ReadPageAsync(client, usernameToken, "?offset=7&limit=1")).Items.Count == 0,
                "Paging beyond the history count returned a phantom result.");

            var interruptedByRecovery = await SeedStartedAsync(admins.DatabasePath, endpoint, actor, clock.GetUtcNow());
            await VerifyRecoveryAsync(admins, directory.FullName, interruptedByRecovery, clock.GetUtcNow());
            Check(await enrollments.RemoveEndpointAsync(endpoint) == EndpointRemoval.Removed, "The synthetic endpoint could not be retired.");
            await ExpectAsync(client, HttpMethod.Post, PathFor(Guid.NewGuid()), HttpStatusCode.NotFound,
                usernameToken, new ControlledActionRequest(endpoint, Controls));
            Check(await RunCheckAsync(client, usernameToken, reportingId, endpoint, Reporting) == reported,
                "Retiring a device erased the durable receipt of a previous authorized check.");

            clock.Advance(TimeSpan.FromDays(OperationsContract.RetentionDays + 1));
            var (laterToken, _) = await LoginAsync(core, client, username, password);
            Check((await ReadPageAsync(client, laterToken)).Total == 0, "The action history returned records beyond its retention window.");
            await core.StopAsync();
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            directory.Delete(recursive: true);
        }
        Console.WriteLine("Controlled actions API tests passed (local access, closed catalog, evidence, replay, audit, recovery and retention).");
    }

    private static async Task VerifyAccessAndInputAsync(HttpClient client, Guid endpoint, string credential, string token)
    {
        await ExpectAsync(client, HttpMethod.Get, Route, HttpStatusCode.Unauthorized);
        await ExpectAsync(client, HttpMethod.Get, Route, HttpStatusCode.Unauthorized, credential, scheme: "SentinelAgent");
        await ExpectAsync(client, HttpMethod.Get, Route, HttpStatusCode.Forbidden, token, remote: true);
        var path = PathFor(Guid.NewGuid());
        var valid = new ControlledActionRequest(endpoint, Reporting);
        await ExpectAsync(client, HttpMethod.Post, path, HttpStatusCode.Unauthorized, body: valid);
        await ExpectAsync(client, HttpMethod.Post, path, HttpStatusCode.Forbidden, token, valid, remote: true);
        Check(!LocalNetworkRoutes.IsAllowed("GET", Route) && !LocalNetworkRoutes.IsAllowed("POST", path),
            "The Agent listener admitted a controlled action route.");
        foreach (var query in new[] { "?limit=0", "?limit=51", "?offset=-1", "?offset=10001", "?offset=0&offset=1", "?q=unused" })
            await ExpectAsync(client, HttpMethod.Get, Route + query, HttpStatusCode.BadRequest, token);
        await ExpectAsync(client, HttpMethod.Post, path, HttpStatusCode.BadRequest, token,
            new ControlledActionRequest(endpoint, "synthetic-unsupported-action"));
        await ExpectAsync(client, HttpMethod.Post, path, HttpStatusCode.BadRequest, token,
            new { endpointId = endpoint, kind = Reporting, extra = "synthetic-unknown-field" });
        await ExpectAsync(client, HttpMethod.Post, path + "?extra=1", HttpStatusCode.BadRequest, token, valid);

        using var duplicate = new StringContent(
            $"{{\"endpointId\":\"{endpoint:D}\",\"kind\":\"{Reporting}\",\"kind\":\"{Controls}\"}}", Encoding.UTF8, "application/json");
        using var request = new HttpRequestMessage(HttpMethod.Post, path) { Content = duplicate };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var response = await client.SendAsync(request);
        Check(response.StatusCode == HttpStatusCode.BadRequest, "Duplicate action properties were accepted.");
    }

    private static async Task VerifyConcurrentReplayAsync(HttpClient client, string token, Guid endpoint)
    {
        var id = Guid.NewGuid();
        var body = new ControlledActionRequest(endpoint, Reporting);
        using var requestA = Request(HttpMethod.Post, PathFor(id), token, body);
        using var requestB = Request(HttpMethod.Post, PathFor(id), token, body);
        var attempts = await Task.WhenAll(client.SendAsync(requestA), client.SendAsync(requestB));
        using var first = attempts[0];
        using var second = attempts[1];
        Check(attempts.All(item => item.StatusCode is HttpStatusCode.OK or HttpStatusCode.Accepted) &&
              attempts.Any(item => item.StatusCode == HttpStatusCode.OK), "Concurrent replay did not yield one terminal receipt.");
        var final = await RunCheckAsync(client, token, id, endpoint, Reporting);
        Check(final.Status == "completed" && (await ReadPageAsync(client, token)).Items.Count(item => item.ActionId == id) == 1,
            "Concurrent replay created more than one retained execution.");
    }

    private static async Task VerifyAuditAsync(HttpClient client, string token, Guid actionId, Guid actor)
    {
        using var request = Request(HttpMethod.Get, "/api/admin/audit?action=controlled-action.run", token);
        request.Headers.Add(AuditContract.CatalogHeader, AuditContract.ExtendedCatalog);
        request.Headers.Add(AuditContract.OperationsCatalogHeader, AuditContract.OperationsCatalog);
        using var response = await client.SendAsync(request);
        response.EnsureSuccessStatusCode();
        var page = await response.Content.ReadFromJsonAsync<AuditPage>();
        Check(page?.Items.Any(item => item is { Action: "controlled-action.run", TargetKind: "controlled-action", Outcome: "succeeded" } &&
            item.TargetId == actionId && item.Actor?.AccountId == actor) == true,
            "The authorized request was not associated with its action ID and authenticated operator in audit.");
    }

    private static async Task RecordEvidenceAsync(WebApplication core, string database, Guid installation, Guid endpoint,
        DateTimeOffset heartbeat, DateTimeOffset inventory, DateTimeOffset telemetry)
    {
        await using (var connection = await OpenAsync(database))
        await using (var command = connection.CreateCommand())
        {
            command.CommandText = """
                INSERT INTO Devices(InstallationId, LastSeenUtcTicks, HealthStatus, EnrollmentStatus)
                VALUES($installation, $heartbeat, 'reporting', 'enrolled')
                ON CONFLICT(InstallationId) DO UPDATE SET LastSeenUtcTicks = excluded.LastSeenUtcTicks;
                """;
            command.Parameters.AddWithValue("$installation", installation.ToString("D"));
            command.Parameters.AddWithValue("$heartbeat", heartbeat.UtcTicks);
            await command.ExecuteNonQueryAsync();
        }

        await core.Services.GetRequiredService<InventoryStore>().RecordLatestAsync(new InventoryReport(endpoint, inventory,
            "1.0-test", "synthetic-controlled-device", "Windows", "10.0", "x64",
            new CpuInventory("synthetic-cpu", 4), null, [], new SecurityPostureInventory(null, null, null)));

        await core.Services.GetRequiredService<EndpointTelemetryStore>().RecordLatestAsync(new EndpointTelemetryReport(
            EndpointTelemetryContract.CurrentSchemaVersion, endpoint, telemetry, new(Unavailable), new(Unavailable),
            new(Unavailable), new(Unavailable), new(Unavailable, Unavailable), new(Unavailable), new(Unavailable), new(Unavailable))
        {
            WindowsControls = new WindowsControlTelemetry(new(Unavailable), new(Collected, true), new(Collected, true, "2.0"),
                new(TelemetryAvailability.Unsupported), new(Collected, "1.411.1001.0", telemetry.AddHours(-2)))
        });
    }

    private static async Task<Guid> SeedStartedAsync(string database, Guid endpoint, Guid actor, DateTimeOffset requested)
    {
        var id = Guid.NewGuid();
        await using var connection = await OpenAsync(database);
        await using var insert = connection.CreateCommand();
        insert.CommandText = """
            INSERT INTO ControlledActions(ActionId, EndpointId, ActorId, Kind, Status, RequestedUtcTicks)
            VALUES($id, $endpoint, $actor, $kind, 'started', $requested);
            """;
        insert.Parameters.AddWithValue("$id", id.ToString("D"));
        insert.Parameters.AddWithValue("$endpoint", endpoint.ToString("D"));
        insert.Parameters.AddWithValue("$actor", actor.ToString("D"));
        insert.Parameters.AddWithValue("$kind", Reporting);
        insert.Parameters.AddWithValue("$requested", requested.UtcTicks);
        await insert.ExecuteNonQueryAsync();
        return id;
    }

    private static async Task VerifyRecoveryAsync(AdminStore admins, string directory, Guid id, DateTimeOffset now)
    {
        var current = Path.Combine(directory, "synthetic-action-snapshot.db");
        var old = Path.Combine(directory, "synthetic-legacy-snapshot.db");
        var damaged = Path.Combine(directory, "synthetic-damaged-action-snapshot.db");
        await new SqliteBackupSnapshotSource(admins).CreateAsync(current, default);
        await CoreBackupDatabase.InspectAsync(current);
        File.Copy(current, old);
        File.Copy(current, damaged);

        await using (var restored = await OpenAsync(current))
        using (var transaction = restored.BeginTransaction())
        {
            Check(!await ControlledActionStore.IsFreshMigrationTargetAsync(restored, transaction, default),
                "A target containing action history was treated as fresh for migration.");
            await ControlledActionStore.PrepareForRecoveryAsync(restored, transaction, now, default);
            await using var action = restored.CreateCommand();
            action.Transaction = transaction;
            action.CommandText = "SELECT Status FROM ControlledActions WHERE ActionId = $id;";
            action.Parameters.AddWithValue("$id", id.ToString("D"));
            Check(await action.ExecuteScalarAsync() is "interrupted", "Recovery did not interrupt a retained unfinished check.");
            transaction.Commit();
        }
        await using (var legacy = await OpenAsync(old))
        {
            await using var drop = legacy.CreateCommand();
            drop.CommandText = "DROP TABLE ControlledActions;";
            await drop.ExecuteNonQueryAsync();
            using var transaction = legacy.BeginTransaction();
            Check(await ControlledActionStore.IsFreshMigrationTargetAsync(legacy, transaction, default),
                "A pre-actions target was incompatible with migration.");
            await ControlledActionStore.PrepareForRecoveryAsync(legacy, transaction, now, default);
            transaction.Commit();
        }
        await CoreBackupDatabase.InspectAsync(old);

        await using (var invalid = await OpenAsync(damaged))
        await using (var mutate = invalid.CreateCommand())
        {
            mutate.CommandText = "UPDATE ControlledActions SET RequestedUtcTicks = zeroblob(16) WHERE ActionId = $id;";
            mutate.Parameters.AddWithValue("$id", id.ToString("D"));
            Check(await mutate.ExecuteNonQueryAsync() == 1, "Could not seed the malformed synthetic backup.");
        }
        try
        {
            await CoreBackupDatabase.InspectAsync(damaged);
            throw new InvalidOperationException("Backup inspection accepted a non-integer controlled action timestamp.");
        }
        catch (InvalidDataException) { }
    }

    private static async Task<(Guid Installation, Guid Endpoint, string Credential)> EnrollAsync(EnrollmentStore enrollments)
    {
        var installation = Guid.NewGuid();
        var ticket = await enrollments.IssueTokenAsync();
        var reply = (await enrollments.TryEnrollAsync(new EnrollmentRequest(installation, ticket.Token), overLocalNetwork: true)).Response
            ?? throw new InvalidOperationException("Synthetic controlled action enrollment failed.");
        return (installation, reply.EndpointId, $"{reply.EndpointId:D}.{reply.AgentCredential}");
    }

    private static async Task<(string Token, Guid Actor)> LoginAsync(WebApplication core, HttpClient client, string username, string password)
    {
        using var login = await client.PostAsJsonAsync("/api/auth/login", new { username, password });
        login.EnsureSuccessStatusCode();
        using var json = JsonDocument.Parse(await login.Content.ReadAsByteArrayAsync());
        var account = await core.Services.GetRequiredService<OperatorAccountStore>().FindByUsernameAsync(username)
            ?? throw new InvalidOperationException("The synthetic operator account is missing.");
        return (json.RootElement.GetProperty("accessToken").GetString()!, account.AccountId);
    }

    private static async Task<ControlledActionEntry> RunCheckAsync(HttpClient client, string token, Guid id, Guid endpoint,
        string kind, HttpStatusCode expected = HttpStatusCode.OK)
    {
        using var request = Request(HttpMethod.Post, PathFor(id), token, new ControlledActionRequest(endpoint, kind));
        using var response = await client.SendAsync(request);
        Check(response.StatusCode == expected && response.Headers.CacheControl?.NoStore == true,
            $"Expected uncached HTTP {(int)expected} from the action, received {(int)response.StatusCode}.");
        var entry = await response.Content.ReadFromJsonAsync<ControlledActionEntry>();
        Check(OperationsContract.IsValid(entry) && entry!.ActionId == id && entry.EndpointId == endpoint && entry.Kind == kind,
            "Core returned a malformed or unrelated action receipt.");
        return entry!;
    }

    private static async Task<ControlledActionPage> ReadPageAsync(HttpClient client, string token, string query = "")
    {
        using var request = Request(HttpMethod.Get, Route + query, token);
        using var response = await client.SendAsync(request);
        Check(response.StatusCode == HttpStatusCode.OK && response.Headers.CacheControl?.NoStore == true, "Expected private action history.");
        var page = await response.Content.ReadFromJsonAsync<ControlledActionPage>();
        Check(OperationsContract.IsValid(page), "Core returned an invalid action history page.");
        return page!;
    }

    private static async Task ExpectAsync(HttpClient client, HttpMethod method, string path, HttpStatusCode expected,
        string? token = null, object? body = null, bool remote = false, string scheme = "Bearer")
    {
        using var request = Request(method, path, token, body, scheme);
        if (remote) request.Headers.Add("Synthetic-Remote", "https");
        using var response = await client.SendAsync(request);
        Check(response.StatusCode == expected && response.Headers.CacheControl?.NoStore == true,
            $"Expected uncached HTTP {(int)expected} from {path}, received {(int)response.StatusCode}.");
    }

    private static HttpRequestMessage Request(HttpMethod method, string path, string? token, object? body = null, string scheme = "Bearer")
    {
        var request = new HttpRequestMessage(method, path);
        if (token is not null) request.Headers.Authorization = new AuthenticationHeaderValue(scheme, token);
        if (body is not null) request.Content = JsonContent.Create(body);
        return request;
    }

    private static string PathFor(Guid id) => $"{Route}/{id:D}";

    private static async Task<SqliteConnection> OpenAsync(string database)
    {
        var connection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = database, Mode = SqliteOpenMode.ReadWrite, Pooling = false, ForeignKeys = true
        }.ToString());
        await connection.OpenAsync();
        return connection;
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException("Controlled actions API test: " + message);
    }

    private sealed class TestClock(DateTimeOffset now) : TimeProvider
    {
        private long _ticks = now.UtcTicks;
        public override DateTimeOffset GetUtcNow() => new(Interlocked.Read(ref _ticks), TimeSpan.Zero);
        internal void Advance(TimeSpan span) => Interlocked.Add(ref _ticks, span.Ticks);
    }
}
