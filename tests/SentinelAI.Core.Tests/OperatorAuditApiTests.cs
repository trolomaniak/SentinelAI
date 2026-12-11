using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging;
using SentinelAI.Contracts.Auditing;
using SentinelAI.Contracts.Fleet;
using SentinelAI.Contracts.Operations;
using SentinelAI.Contracts.OperatorAccess;
using SentinelAI.Contracts.ResponseCases;
using SentinelAI.Core;

internal static class OperatorAuditApiTests
{
    private const string AuditRoute = "/api/admin/audit";
    private const string DiagnosticsRoute = "/api/admin/diagnostics";
    private const string AccountsRoute = "/api/admin/operators";
    private const string PasswordMarker = "Synthetic-audit-password-only-14!";
    private const string CaseTextMarker = "Synthetic private case description";
    private const string UnknownLoginMarker = "synthetic-unverified-login";
    private static int _checks;

    internal static async Task RunAsync(string username, string password)
    {
        var directory = Path.Combine(Path.GetTempPath(), "sentinelai-operator-audit-" + Guid.NewGuid().ToString("N"));
        try
        {
            await using var core = CoreHost.Build(["--SentinelAI:DataDirectory=" + directory], isWindowsService: false,
                configureBuilder: builder => builder.Logging.ClearProviders(), configureBeforeAuthentication: app =>
                {
                    app.Use(async (context, next) =>
                    {
                        if (context.Request.Headers.ContainsKey("Synthetic-Support-Remote"))
                            context.Connection.RemoteIpAddress = IPAddress.Parse("192.0.2.14");
                        await next();
                    });
                });
            core.Urls.Clear();
            core.Urls.Add("http://127.0.0.1:0");
            await core.StartAsync();
            using var client = new HttpClient(new HttpClientHandler { UseProxy = false })
                { BaseAddress = new Uri(core.Urls.Single()), Timeout = TimeSpan.FromSeconds(15) };

            await ExpectAsync(client, HttpMethod.Get, AuditRoute, HttpStatusCode.Unauthorized);
            await ExpectAsync(client, HttpMethod.Post, DiagnosticsRoute, HttpStatusCode.Unauthorized);
            Check(!LocalNetworkRoutes.IsAllowed("GET", AuditRoute) && !LocalNetworkRoutes.IsAllowed("POST", DiagnosticsRoute),
                "The Agent listener admitted audit or diagnostic operations.");
            await ExpectAsync(client, HttpMethod.Post, "/api/auth/login", HttpStatusCode.Unauthorized,
                body: new { username = UnknownLoginMarker, password = PasswordMarker });
            var admin = await LoginAsync(client, username, password);
            await ExpectAsync(client, HttpMethod.Get, AuditRoute, HttpStatusCode.Forbidden, admin, remote: true);
            await ExpectAsync(client, HttpMethod.Post, DiagnosticsRoute, HttpStatusCode.Forbidden, admin, remote: true);
            foreach (var invalid in new[] { "?limit=0", "?limit=101", "?before=-1", "?before=10&before=11", "?action=unrecognized", "?unknown=value" })
                await ExpectAsync(client, HttpMethod.Get, AuditRoute + invalid, HttpStatusCode.BadRequest, admin);

            using var create = await SendAsync(client, HttpMethod.Post, AccountsRoute, admin,
                new OperatorAccountCreate("synthetic-operator-audit", PasswordMarker, OperatorAccessContract.Reader));
            Check(create.StatusCode == HttpStatusCode.OK, "The audit test could not create an account.");
            var account = (await create.Content.ReadFromJsonAsync<OperatorAccountSummary>())!;
            await ExpectAsync(client, HttpMethod.Put, $"{AccountsRoute}/{account.AccountId:D}", HttpStatusCode.Conflict,
                admin, new OperatorAccountUpdate(account.Version + 1, OperatorAccessContract.Reader, false));
            await ExpectAsync(client, HttpMethod.Post, "/api/admin/response-cases", HttpStatusCode.OK, admin,
                new ResponseCaseCreate(Guid.NewGuid(), new(CaseTextMarker, null, null, "open")));

            var page = await WaitForAuditAsync(client, admin, "case.create");
            var logins = page.Items.Where(row => row.Action == "auth.login").ToArray();
            Check(logins.Length == 2 && logins[0] is { Actor: { AccountId: not null, Role: "administrator" } actor, Outcome: "succeeded", StatusCode: 200 } &&
                actor.Username == username && logins[1] is { Actor: null, Outcome: "rejected", StatusCode: 401 },
                "Authentication was not accurately attributed to verified identities only.");
            Check(page.Items.Any(row => row is { Action: "operator.access", TargetKind: "operator", Outcome: "rejected", StatusCode: 409 } &&
                row.TargetId == account.AccountId && row.Actor?.Username == username), "A rejected account change lost its actor or target.");
            Check(page.Items.Any(row => row is { Action: "operator.create", Outcome: "succeeded", StatusCode: 200 }) &&
                page.Items.All(row => row.Action != "diagnostics.export"),
                "The audit missed an admitted mutation or exposed its retention to anonymous diagnostics requests.");

            using (var response = await SendAsync(client, HttpMethod.Get, AuditRoute + "?limit=1&action=auth.login", admin))
            {
                Check(response.StatusCode == HttpStatusCode.OK && response.Headers.CacheControl?.NoStore == true, "The audit view was not private.");
                var json = await response.Content.ReadAsStringAsync();
                Check(!json.Contains(PasswordMarker, StringComparison.Ordinal) && !json.Contains(UnknownLoginMarker, StringComparison.Ordinal),
                    "Private submitted credentials were reflected in the audit.");
                var first = (await response.Content.ReadFromJsonAsync<AuditPage>())!;
                Check(first.Items is [{ Action: "auth.login", Outcome: "succeeded" }] && first.NextBefore == first.Items[0].Sequence,
                    "The action filter or next-page cursor was incorrect.");
                var second = await ReadPageAsync(client, admin, $"?limit=1&action=auth.login&before={first.NextBefore}");
                Check(second.Items is [{ Action: "auth.login", Outcome: "rejected" }] && second.NextBefore is null,
                    "Audit pagination repeated or omitted an older matching record.");
            }
            using (var response = await SendAsync(client, HttpMethod.Get, AuditRoute, admin))
            {
                var json = await response.Content.ReadAsStringAsync();
                Check(!json.Contains(CaseTextMarker, StringComparison.Ordinal) && !json.Contains(PasswordMarker, StringComparison.Ordinal) &&
                    !json.Contains(UnknownLoginMarker, StringComparison.Ordinal) && !json.Contains(admin, StringComparison.Ordinal),
                    "A free-text request or bearer leaked into audit records.");
            }

            await VerifyOperationsCatalogAsync(client, admin);
            await SetAuditWriteFailureAsync(directory);
            await ExpectAsync(client, HttpMethod.Post, AccountsRoute, HttpStatusCode.ServiceUnavailable, admin,
                new OperatorAccountCreate("synthetic-refused-account", PasswordMarker, OperatorAccessContract.Reader));
            using (var list = await SendAsync(client, HttpMethod.Get, AccountsRoute, admin))
                Check(!(await list.Content.ReadAsStringAsync()).Contains("synthetic-refused-account", StringComparison.Ordinal),
                    "A protected operation ran after audit admission failed.");
            await ExpectAsync(client, HttpMethod.Post, "/api/auth/logout", HttpStatusCode.NoContent, admin);
            await ExpectAsync(client, HttpMethod.Get, "/api/admin/me", HttpStatusCode.Unauthorized, admin);

            await core.StopAsync();
            Console.WriteLine($"Operator audit API tests passed ({_checks} assertions).");
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(directory)) Directory.Delete(directory, recursive: true);
        }
    }

    private static async Task VerifyOperationsCatalogAsync(HttpClient client, string bearer)
    {
        await ExpectAsync(client, HttpMethod.Post, "/api/admin/fleet/groups", HttpStatusCode.OK, bearer,
            new FleetGroupCreate("Synthetic audit group"));
        var actionId = Guid.NewGuid();
        await ExpectAsync(client, HttpMethod.Post, $"/api/admin/controlled-actions/{actionId:D}", HttpStatusCode.NotFound, bearer,
            new ControlledActionRequest(Guid.NewGuid(), OperationsContract.CheckReporting));

        var legacy = await ReadCatalogAsync(extended: false, operations: false);
        var fleet = await ReadCatalogAsync(extended: true, operations: false);
        var latest = await ReadCatalogAsync(extended: true, operations: true);
        Check(legacy.Items is [{ Action: "case.create" }] && fleet.Items is [{ Action: "fleet.group.create" }] &&
              latest.Items is [{ Action: "controlled-action.run", TargetKind: "controlled-action" }] && latest.Items[0].TargetId == actionId,
            "An audit catalog hid supported operations, exposed a newer operation or filtered only after pagination.");
        using var rejected = await CatalogRequestAsync("?action=controlled-action.run", extended: true, operations: false);
        Check(rejected.StatusCode == HttpStatusCode.BadRequest, "A legacy catalog accepted a filter for a hidden operation.");

        async Task<AuditPage> ReadCatalogAsync(bool extended, bool operations)
        {
            using var response = await CatalogRequestAsync("?limit=1", extended, operations);
            response.EnsureSuccessStatusCode();
            return (await response.Content.ReadFromJsonAsync<AuditPage>())!;
        }

        async Task<HttpResponseMessage> CatalogRequestAsync(string query, bool extended, bool operations)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, AuditRoute + query);
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
            if (extended) request.Headers.Add(AuditContract.CatalogHeader, AuditContract.ExtendedCatalog);
            if (operations) request.Headers.Add(AuditContract.OperationsCatalogHeader, AuditContract.OperationsCatalog);
            return await client.SendAsync(request);
        }
    }

    private static async Task<AuditPage> WaitForAuditAsync(HttpClient client, string bearer, string latestAction)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        while (true)
        {
            var page = await ReadPageAsync(client, bearer, string.Empty, timeout.Token);
            if (page.Items.Any(item => item.Action == latestAction && item.Outcome == "succeeded") &&
                page.Items.All(item => item.Outcome != "started")) return page;
            await Task.Delay(20, timeout.Token);
        }
    }

    private static async Task<AuditPage> ReadPageAsync(HttpClient client, string bearer, string query, CancellationToken token = default)
    {
        using var response = await SendAsync(client, HttpMethod.Get, AuditRoute + query, bearer, token: token);
        if (response.StatusCode != HttpStatusCode.OK) throw new InvalidOperationException("Could not read the operator audit page.");
        return (await response.Content.ReadFromJsonAsync<AuditPage>(token))!;
    }

    private static async Task<string> LoginAsync(HttpClient client, string username, string password)
    {
        using var response = await SendAsync(client, HttpMethod.Post, "/api/auth/login", body: new { username, password });
        Check(response.StatusCode == HttpStatusCode.OK, "The audit test administrator could not sign in.");
        return (await response.Content.ReadFromJsonAsync<LoginResponse>())!.AccessToken;
    }

    private static async Task ExpectAsync(HttpClient client, HttpMethod method, string path, HttpStatusCode status, string? bearer = null,
        object? body = null, bool remote = false)
    {
        using var response = await SendAsync(client, method, path, bearer, body, remote);
        Check(response.StatusCode == status, $"{method} {path} returned {(int)response.StatusCode}, expected {(int)status}.");
    }

    private static async Task<HttpResponseMessage> SendAsync(HttpClient client, HttpMethod method, string path, string? bearer = null,
        object? body = null, bool remote = false, CancellationToken token = default)
    {
        using var request = new HttpRequestMessage(method, path);
        if (bearer is not null) request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
        if (body is not null) request.Content = JsonContent.Create(body);
        if (remote) request.Headers.Add("Synthetic-Support-Remote", "1");
        return await client.SendAsync(request, token);
    }

    private static async Task SetAuditWriteFailureAsync(string directory)
    {
        await using var storage = new SqliteConnection(new SqliteConnectionStringBuilder
            { DataSource = Path.Combine(directory, "sentinelai.db"), Mode = SqliteOpenMode.ReadWrite }.ToString());
        await storage.OpenAsync();
        await using var command = storage.CreateCommand();
        command.CommandText = "CREATE TRIGGER SyntheticAuditFailure BEFORE INSERT ON OperatorAudit BEGIN SELECT RAISE(FAIL, 'fixture'); END;";
        await command.ExecuteNonQueryAsync();
    }

    private static void Check(bool condition, string message)
    {
        _checks++;
        if (!condition) throw new InvalidOperationException("Operator audit: " + message);
    }

    private sealed record LoginResponse(string AccessToken);
}
