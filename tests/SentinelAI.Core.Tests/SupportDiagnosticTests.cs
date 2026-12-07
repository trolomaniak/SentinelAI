using System.IO.Compression;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using SentinelAI.Contracts.Auditing;
using SentinelAI.Contracts.OperatorAccess;
using SentinelAI.Contracts.SecurityEvents;
using SentinelAI.Core;
using SentinelAI.Core.Auditing;
using SentinelAI.Core.OperatorAccess;
using SentinelAI.Core.Persistence;

internal static class SupportDiagnosticTests
{
    private const string User = "synthetic-support-owner-14";
    private const string Password = "Synthetic-Operator-Secret-14!";
    private const string PrivateMarker = "synthetic-private-diagnostic-marker";
    private const string RemoteProbe = "X-SentinelAI-Test-Remote";
    private static readonly DateTimeOffset Now = DateTimeOffset.UtcNow;

    public static async Task RunAsync()
    {
        var directory = Path.Combine(Path.GetTempPath(), $"{PrivateMarker}-{Guid.NewGuid():N}");
        try
        {
            await using var app = Build(directory);
            var admins = app.Services.GetRequiredService<AdminStore>();
            await admins.InitializeWithCredentialsAsync(User, Password);
            app.Urls.Clear();
            app.Urls.Add("http://127.0.0.1:0");
            await app.StartAsync();
            using var client = new HttpClient(new HttpClientHandler { UseProxy = false })
            {
                BaseAddress = new Uri(app.Urls.Single()),
                Timeout = TimeSpan.FromSeconds(15)
            };

            var owner = await LoginOwnerAsync(client);
            var reader = await LoginReaderAsync(client, app.Services);
            using (var anonymous = await RequestAsync(client))
                Check(anonymous.StatusCode == HttpStatusCode.Unauthorized, "An unauthenticated request obtained diagnostics.");
            using (var denied = await RequestAsync(client, reader))
                Check(denied.StatusCode == HttpStatusCode.Forbidden, "A live read-only operator obtained diagnostics.");
            using (var remote = await RequestAsync(client, owner, remote: true))
                Check(remote.StatusCode == HttpStatusCode.Forbidden, "A remote authenticated request obtained diagnostics.");
            using (var body = await RequestAsync(client, owner, payload: true))
                Check(body.StatusCode == HttpStatusCode.BadRequest, "The diagnostics route accepted a request body.");

            var endpointIds = await SeedSourcesAsync(admins.DatabasePath);
            using (var response = await RequestAsync(client, owner))
            {
                Check(response.StatusCode == HttpStatusCode.OK && response.Headers.CacheControl?.NoStore == true &&
                      response.Content.Headers.ContentType?.MediaType == "application/zip" &&
                      response.Content.Headers.ContentDisposition?.FileName?.Trim('"') == SupportDiagnosticEndpoints.FileName,
                    "The diagnostics response had the wrong status or private download headers.");
                var files = ReadEntries(await response.Content.ReadAsByteArrayAsync());
                VerifyBundle(files, endpointIds, owner, reader);
            }
            await VerifySuccessfulExportAuditAsync(client, owner);

            var service = app.Services.GetRequiredService<SupportDiagnosticService>();
            await ExerciseCoverageLimitsAsync(admins.DatabasePath, service);
            await app.StopAsync();
            Console.WriteLine("Support diagnostics authorization, format, privacy and aggregation tests passed.");
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(directory)) Directory.Delete(directory, recursive: true);
        }
    }

    private static WebApplication Build(string directory) => CoreHost.Build(
        [$"--SentinelAI:DataDirectory={directory}"], isWindowsService: false,
        configureBuilder: builder =>
        {
            builder.Logging.ClearProviders();
            builder.Services.AddSingleton<TimeProvider>(new FixedClock());
            builder.Services.AddSingleton<IOperatorMfaSecretProtection, SyntheticMfaProtection>();
        },
        configureBeforeAuthentication: app => app.Use(async (context, next) =>
        {
            if (context.Request.Headers.ContainsKey(RemoteProbe))
                context.Connection.RemoteIpAddress = IPAddress.Parse("192.0.2.14");
            await next(context);
        }));

    private static async Task<string> LoginOwnerAsync(HttpClient client)
    {
        using var response = await client.PostAsJsonAsync("/api/auth/login", new { username = User, password = Password });
        return await AccessTokenAsync(response);
    }

    private static async Task<string> LoginReaderAsync(HttpClient client, IServiceProvider services)
    {
        const string username = "synthetic-support-reader-14";
        var store = services.GetRequiredService<OperatorAccountStore>();
        var passwords = services.GetRequiredService<OperatorPasswordVerifier>();
        var created = await store.CreateAsync(username, passwords.Hash(username, Password), OperatorAccessContract.Reader);
        var account = created.Account ?? throw new InvalidOperationException("The synthetic reader was not created.");
        var syntheticSecret = OperatorMfa.GenerateSecret();
        var code = OperatorMfa.GenerateRecoveryCodes()[0];
        try
        {
            Check(await store.EnrollMfaAsync(account.AccountId, account.SecurityVersion, syntheticSecret, 0, [code.Hash]) is not null,
                "The synthetic reader could not enroll MFA.");
            using var login = await client.PostAsJsonAsync("/api/auth/login", new { username, password = Password });
            Check(login.StatusCode == HttpStatusCode.Accepted, "The synthetic reader did not receive an MFA challenge.");
            var challenge = await login.Content.ReadFromJsonAsync<OperatorChallengeResponse>();
            Check(challenge is { Mode: "verify" }, "The synthetic reader challenge was invalid.");
            using var completed = await client.PostAsJsonAsync("/api/auth/mfa", new OperatorMfaSubmission(challenge!.ChallengeId, code.Code));
            return await AccessTokenAsync(completed);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(syntheticSecret);
            CryptographicOperations.ZeroMemory(code.Hash);
        }
    }

    private static async Task<string> AccessTokenAsync(HttpResponseMessage response)
    {
        Check(response.StatusCode == HttpStatusCode.OK, "The synthetic operator could not sign in.");
        using var json = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync());
        return json.RootElement.GetProperty("accessToken").GetString()!;
    }

    private static async Task<HttpResponseMessage> RequestAsync(HttpClient client, string? bearer = null, bool remote = false,
        bool payload = false)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, SupportDiagnosticEndpoints.Route);
        if (bearer is not null) request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
        if (remote) request.Headers.Add(RemoteProbe, "1");
        if (payload) request.Content = JsonContent.Create(new { data = PrivateMarker });
        return await client.SendAsync(request);
    }

    private static Dictionary<string, string> ReadEntries(byte[] archive)
    {
        Check(archive.Length is > 0 and <= AuditContract.MaximumDiagnosticBytes, "The diagnostics archive exceeded its wire bound.");
        using var stream = new MemoryStream(archive, writable: false);
        using var zip = new ZipArchive(stream, ZipArchiveMode.Read);
        Check(zip.Entries.Select(entry => entry.FullName).SequenceEqual(["core.json", "audit-summary.json"]) &&
              zip.Entries.Sum(entry => entry.Length) <= AuditContract.MaximumDiagnosticBytes,
            "The diagnostics archive did not match its exact entry allowlist.");
        return zip.Entries.ToDictionary(entry => entry.FullName, entry =>
        {
            Check(entry.Length is > 0 and <= AuditContract.MaximumDiagnosticBytes, "A diagnostic JSON entry exceeded its bound.");
            using var content = new StreamReader(entry.Open(), Encoding.UTF8);
            return content.ReadToEnd();
        }, StringComparer.Ordinal);
    }

    private static async Task VerifySuccessfulExportAuditAsync(HttpClient client, string owner)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        do
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, OperatorAuditEndpoints.Route + "?action=diagnostics.export");
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", owner);
            using var response = await client.SendAsync(request, deadline.Token);
            Check(response.StatusCode == HttpStatusCode.OK, "The operator could not verify the audit record for the export.");
            var page = await response.Content.ReadFromJsonAsync<AuditPage>(deadline.Token);
            if (page?.Items.Any(row => row is { Action: "diagnostics.export", Outcome: "succeeded", StatusCode: 200,
                    TargetKind: null, TargetId: null, Actor: { Username: User, Role: OperatorAccessContract.Administrator } }) == true)
            {
                return;
            }

            await Task.Delay(TimeSpan.FromMilliseconds(50), deadline.Token);
        } while (!deadline.IsCancellationRequested);
        throw new InvalidOperationException("The finished diagnostic export was not attributed to the authenticated operator.");
    }

    private static void VerifyBundle(Dictionary<string, string> files, IReadOnlyList<Guid> endpoints, string owner, string reader)
    {
        foreach (var text in files.Values)
        {
            Check(!text.Contains(User, StringComparison.Ordinal) && !text.Contains(Password, StringComparison.Ordinal) &&
                  !text.Contains(PrivateMarker, StringComparison.Ordinal) && !text.Contains(owner, StringComparison.Ordinal) &&
                  !text.Contains(reader, StringComparison.Ordinal) &&
                  endpoints.All(id => !text.Contains(id.ToString("D"), StringComparison.OrdinalIgnoreCase)),
                "A credential, account, endpoint, path or stored private value left Core.");
        }

        using var core = JsonDocument.Parse(files["core.json"]);
        var metadata = core.RootElement;
        Check(metadata.GetProperty("schemaVersion").GetInt32() == 1 &&
              metadata.GetProperty("generatedUtc").GetDateTimeOffset() == Now &&
              Version.TryParse(metadata.GetProperty("coreVersion").GetString(), out _) &&
              Version.TryParse(metadata.GetProperty("runtimeVersion").GetString(), out _) &&
              metadata.GetProperty("hostingMode").GetString() == "standalone" &&
              metadata.GetProperty("agentLanListener").GetString() == "notConfigured",
            "The diagnostics did not carry bounded Core version and configuration metadata.");
        var summary = metadata.GetProperty("coverage");
        Check(summary.GetProperty("availability").GetString() == "available" &&
              summary.GetProperty("activeAgents").GetInt64() == 4, "Active enrollment counts included a retired endpoint or missed an active one.");
        var sources = summary.GetProperty("sources");
        Check(sources.EnumerateArray().Select(source => source.GetProperty("source").GetString()).SequenceEqual(
            ["heartbeat", "inventory", "endpointTelemetry", "securityEventStatus", "windowsMaintenance"]),
            "The diagnostics did not use the fixed source identifiers.");
        foreach (var source in sources.EnumerateArray())
        {
            Check(source.GetProperty("freshWithinSeconds").GetInt32() > 0 &&
                  source.GetProperty("current").GetInt64() == 1 && source.GetProperty("stale").GetInt64() == 1 &&
                  source.GetProperty("missing").GetInt64() == 1 && source.GetProperty("unknown").GetInt64() == 1,
                "The source freshness summary conflated current, stale, missing or future observations.");
        }

        using var document = JsonDocument.Parse(files["audit-summary.json"]);
        var audit = document.RootElement;
        var groups = audit.GetProperty("groups");
        Check(audit.GetProperty("schemaVersion").GetInt32() == 1 && audit.GetProperty("availability").GetString() == "available" &&
              audit.GetProperty("fromUtc").GetDateTimeOffset() == Now.AddDays(-SupportDiagnosticService.AuditWindowDays) &&
              audit.GetProperty("throughUtc").GetDateTimeOffset() == Now &&
              groups.EnumerateArray().Any(group => group.GetProperty("action").GetString() == "auth.login") &&
              groups.EnumerateArray().All(group => AuditContract.IsAction(group.GetProperty("action").GetString()) &&
                                                   AuditContract.IsOutcome(group.GetProperty("outcome").GetString()) &&
                                                   group.GetProperty("count").GetInt32() > 0 &&
                                                   group.EnumerateObject().Count() == 3),
            "The audit file did not contain aggregated action and outcome counts for the declared time window.");
    }

    private static async Task<Guid[]> SeedSourcesAsync(string databasePath)
    {
        await using var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = databasePath }.ToString());
        await connection.OpenAsync();
        using var transaction = connection.BeginTransaction(deferred: false);
        var endpoints = new Guid[5];
        DateTimeOffset?[] observations = [Now.AddMinutes(-1), Now.AddDays(-2), Now.AddMinutes(1), null, Now];
        for (var index = 0; index < endpoints.Length; index++)
        {
            endpoints[index] = Guid.NewGuid();
            await using var command = connection.CreateCommand();
            command.Transaction = transaction;
            command.CommandText = """
                INSERT INTO EndpointEnrollments (InstallationId, EndpointId, CoreInstallationId, OrganizationId, CredentialHash, RemovedUtcTicks)
                VALUES ($install, $endpoint, $org, $org, $hash, $removed);
                """;
            if (observations[index] is { } time)
            {
                command.CommandText += """

                    INSERT INTO Devices (InstallationId, LastSeenUtcTicks, HealthStatus, EnrollmentStatus)
                    VALUES ($install, $at, 'reporting', 'enrolled');
                    INSERT INTO EndpointInventories (EndpointId, CollectedUtcTicks, ReportJson, ReceivedUtcTicks)
                    VALUES ($endpoint, $at, $json, $at);
                    INSERT INTO EndpointSecurityTelemetry (EndpointId, SchemaVersion, CollectedUtcTicks, ReceivedUtcTicks, ReportJson)
                    VALUES ($endpoint, 1, $at, $at, $json);
                    INSERT INTO EndpointWindowsMaintenance (EndpointId, CollectedUtcTicks, ReceivedUtcTicks, ReportJson)
                    VALUES ($endpoint, $at, $at, $json);
                    INSERT INTO SecurityEventSources (EndpointId, Channel, State, AgentVersion, AgentSentUtcTicks,
                        CountersSinceUtcTicks, ReceivedUtcTicks, StatusJson)
                    VALUES ($endpoint, $channel, 'error', '1.0.0', $at, $at, $at, $json);
                    """;
                command.Parameters.AddWithValue("$at", time.UtcTicks);
                command.Parameters.AddWithValue("$channel", SecurityEventChannels.System);
                command.Parameters.AddWithValue("$json", JsonSerializer.Serialize(new { value = PrivateMarker }));
            }
            command.Parameters.AddWithValue("$endpoint", endpoints[index].ToString("D"));
            command.Parameters.AddWithValue("$install", Guid.NewGuid().ToString("D"));
            command.Parameters.AddWithValue("$org", Guid.NewGuid().ToString("D"));
            command.Parameters.AddWithValue("$hash", Encoding.ASCII.GetBytes(PrivateMarker));
            command.Parameters.AddWithValue("$removed", index == endpoints.Length - 1 ? (object)Now.UtcTicks : DBNull.Value);
            await command.ExecuteNonQueryAsync();
        }
        transaction.Commit();
        return endpoints;
    }

    private static async Task ExerciseCoverageLimitsAsync(string databasePath, SupportDiagnosticService service)
    {
        await using var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = databasePath }.ToString());
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = """
            WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i < $limit)
            INSERT INTO EndpointEnrollments (InstallationId, EndpointId, CoreInstallationId, OrganizationId, CredentialHash)
            SELECT printf('10000000-0000-0000-0000-%012x', i), printf('20000000-0000-0000-0000-%012x', i),
                   '30000000-0000-0000-0000-000000000001', '30000000-0000-0000-0000-000000000002', zeroblob(32)
            FROM n;
            """;
        command.Parameters.AddWithValue("$limit", SupportDiagnosticCoverage.EndpointLimit);
        await command.ExecuteNonQueryAsync();
        await ConfirmPartialAsync(service, "limitExceeded");

        command.CommandText = "DROP TABLE EndpointWindowsMaintenance;";
        await command.ExecuteNonQueryAsync();
        await ConfirmPartialAsync(service, "unavailable");
    }

    private static async Task ConfirmPartialAsync(SupportDiagnosticService service, string availability)
    {
        var files = ReadEntries(await service.CreateAsync(default) ?? throw new InvalidOperationException("No partial diagnostic archive."));
        using var core = JsonDocument.Parse(files["core.json"]);
        using var audit = JsonDocument.Parse(files["audit-summary.json"]);
        var coverage = core.RootElement.GetProperty("coverage");
        Check(coverage.GetProperty("availability").GetString() == availability &&
              coverage.GetProperty("activeAgents").ValueKind == JsonValueKind.Null &&
              coverage.GetProperty("sources").GetArrayLength() == 0 &&
              audit.RootElement.GetProperty("availability").GetString() == "available",
            "An unavailable coverage source emitted partial counts or prevented the audit summary.");
    }

    private static void Check(bool success, string reason)
    {
        if (!success) throw new InvalidOperationException("Support diagnostics: " + reason);
    }

    private sealed class FixedClock : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed class SyntheticMfaProtection : IOperatorMfaSecretProtection
    {
        public bool IsSupported => true;
        public byte[] Protect(ReadOnlySpan<byte> value) => value.ToArray();
        public byte[] Unprotect(ReadOnlySpan<byte> value) => value.ToArray();
    }
}
