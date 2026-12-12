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
using SentinelAI.Contracts.Operations;
using SentinelAI.Contracts.ResponseCases;
using SentinelAI.Core;
using SentinelAI.Core.Backups;
using SentinelAI.Core.Notifications;
using SentinelAI.Core.Operations;
using SentinelAI.Core.Persistence;
using SentinelAI.Core.Recovery;

internal static class TicketIntegrationTests
{
    private const string Route = "/api/admin/ticket-integration";
    private const string TestSecret = "synthetic-ticket-hmac-test-key-v";
    private const string LegacySecret = "synthetic-ticket-hmac-test-only";
    private const string TestDestination = "https://example.com/tickets?key=synthetic-ticket-route";
    private const string PrivateTitle = "Synthetic internal case title";
    private static readonly DateOnly DueDate = new(2031, 5, 23);

    internal static async Task VerifyAsync(string username, string password)
    {
        var directory = Directory.CreateTempSubdirectory("sentinelai-ticket-tests-");
        var sink = new SyntheticSink();
        try
        {
            await using var core = CoreHost.Build([$"--SentinelAI:DataDirectory={directory.FullName}"], false, builder =>
            {
                builder.Logging.ClearProviders();
                builder.Services.AddSingleton<INotificationCredentialProtection, SyntheticProtection>();
                builder.Services.AddSingleton<ITicketWebhookSender>(new NotificationSender(
                    static (_, _, _) => throw new InvalidOperationException("Real network is unavailable in this test."),
                    static (_, _, _) => throw new InvalidOperationException("Real TLS is unavailable in this test."),
                    () => new SyntheticHandler(sink)));
            }, configureBeforeAuthentication: app => app.Use((context, next) =>
            {
                if (context.Request.Headers.ContainsKey("Synthetic-Ticket-Remote"))
                    context.Connection.RemoteIpAddress = IPAddress.Parse("192.0.2.19");
                return next(context);
            }));
            core.Urls.Clear();
            core.Urls.Add("http://127.0.0.1:0");
            await core.StartAsync();
            using var client = new HttpClient(new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false })
            { BaseAddress = new Uri(core.Urls.Single()), Timeout = TimeSpan.FromSeconds(15) };

            using (var anonymous = await Request(client, HttpMethod.Get, Route))
                Check(anonymous.StatusCode == HttpStatusCode.Unauthorized && anonymous.Headers.CacheControl?.NoStore == true, "anonymous refused");
            using var login = await client.PostAsJsonAsync("/api/auth/login", new { username, password });
            using var loginBody = JsonDocument.Parse(await login.Content.ReadAsStringAsync());
            var bearer = loginBody.RootElement.GetProperty("accessToken").GetString()!;
            using (var remote = await Request(client, HttpMethod.Get, Route, bearer, remote: true))
                Check(remote.StatusCode == HttpStatusCode.Forbidden && remote.Headers.CacheControl?.NoStore == true, "remote refused");
            Check(!LocalNetworkRoutes.IsAllowed("POST", DeliveryPath(Guid.NewGuid())), "Agent listener refuses delivery");

            using (var disabled = await Request(client, HttpMethod.Get, Route, bearer))
                Check(await Read<TicketIntegrationSettings>(disabled) == new TicketIntegrationSettings(1, false, null, false), "defaults disabled");
            var admins = core.Services.GetRequiredService<AdminStore>();
            Check(await IsFreshMigrationTargetAsync(admins.DatabasePath), "untouched ticket settings allow migration");
            var badPolicies = new[]
            {
                new TicketIntegrationUpdate(1, true, TestDestination),
                new TicketIntegrationUpdate(1, true, TestDestination, LegacySecret),
                new TicketIntegrationUpdate(1, true, TestDestination, new string('ą', 257)),
                new TicketIntegrationUpdate(1, true, "http://example.com/tickets", TestSecret),
                new TicketIntegrationUpdate(1, true, "https://127.0.0.1/tickets", TestSecret),
                new TicketIntegrationUpdate(1, true, "https://example.com:8443/tickets", TestSecret),
                new TicketIntegrationUpdate(1, true, "https://user:pass@example.com/tickets", TestSecret)
            };
            foreach (var bad in badPolicies)
            {
                using var rejected = await Request(client, HttpMethod.Put, Route, bearer, JsonContent.Create(bad));
                Check(rejected.StatusCode == HttpStatusCode.BadRequest, "invalid policy refused");
            }
            using (var malformed = await Request(client, HttpMethod.Put, Route, bearer,
                new StringContent("{\"enabled\":false,\"expectedVersion\":1,\"enabled\":true}", Encoding.UTF8, "application/json")))
                Check(malformed.StatusCode == HttpStatusCode.BadRequest, "duplicate policy property refused");
            using (var malformed = await Request(client, HttpMethod.Put, Route, bearer,
                new StringContent("{\"enabled\":false,\"expectedVersion\":\"1\"}", Encoding.UTF8, "application/json")))
                Check(malformed.StatusCode == HttpStatusCode.BadRequest, "quoted policy version refused");
            var update = new TicketIntegrationUpdate(1, true, TestDestination, TestSecret);
            using (var saved = await Request(client, HttpMethod.Put, Route, bearer, JsonContent.Create(update)))
            {
                var text = await saved.Content.ReadAsStringAsync();
                Check(!text.Contains(TestSecret, StringComparison.Ordinal) && !text.Contains("synthetic-ticket-route", StringComparison.Ordinal), "response redacts credentials");
                Check(await Read<TicketIntegrationSettings>(saved) == new TicketIntegrationSettings(2, true, "https://example.com", true), "protected policy saved");
            }
            using (var stale = await Request(client, HttpMethod.Put, Route, bearer, JsonContent.Create(update)))
                Check(stale.StatusCode == HttpStatusCode.Conflict, "policy version required");
            Check(!await IsFreshMigrationTargetAsync(admins.DatabasePath), "configured integration prevents migration over the target");
            Check(sink.Count == 0, "policy save never dispatches");

            var cases = core.Services.GetRequiredService<ResponseCaseStore>();
            var firstCase = await CreateCase(cases);
            var secondCase = await CreateCase(cases);
            var input = new TicketDeliveryRequest(firstCase, 1, 2);
            await VerifyDispatchAsync(client, bearer, sink, input);
            var uncertainId = Guid.NewGuid();
            var uncertainInput = input with { CaseId = secondCase };
            // Simulate the protected key already stored by a version that accepted 31 UTF-8 bytes.
            await using (var live = await OpenAsync(admins.DatabasePath))
            await using (var seed = live.CreateCommand())
            {
                seed.CommandText = "UPDATE TicketIntegrationPolicy SET ProtectedSecret=$secret WHERE Singleton=1;";
                seed.Parameters.AddWithValue("$secret", new SyntheticProtection().Protect(Encoding.UTF8.GetBytes(LegacySecret)));
                Check(await seed.ExecuteNonQueryAsync() == 1, "staged previously accepted signing key");
            }
            await ExecAsync(admins.DatabasePath, "UPDATE TicketIntegrationPolicy SET DestinationOrigin='https://example.net';");
            using (var mismatch = await Request(client, HttpMethod.Post, DeliveryPath(uncertainId), bearer, JsonContent.Create(uncertainInput)))
                Check(mismatch.StatusCode == HttpStatusCode.ServiceUnavailable && sink.Count == 1, "a recipient different from the displayed origin never receives the case");
            await ExecAsync(admins.DatabasePath, "UPDATE TicketIntegrationPolicy SET DestinationOrigin='https://example.com';");
            using (var pending = await Request(client, HttpMethod.Post, DeliveryPath(uncertainId), bearer, JsonContent.Create(uncertainInput)))
                Check(await Read<TicketDeliveryView>(pending) is { Status: "unknown", HttpStatus: 503 }, "ambiguous HTTP outcomes retained");
            Check(sink.SecondSent is { } legacy && legacy.Signature == "sha256=" +
                Convert.ToHexStringLower(HMACSHA256.HashData(Encoding.UTF8.GetBytes(LegacySecret), legacy.Payload)),
                "previously stored signing key authenticates the unchanged payload");
            using (var duplicate = await Request(client, HttpMethod.Post, DeliveryPath(uncertainId), bearer, JsonContent.Create(uncertainInput)))
                Check(await Read<TicketDeliveryView>(duplicate) is { Status: "unknown", HttpStatus: 503 }, "ambiguous replay returns original result");
            Check(sink.Count == 2, "two explicit attempts and no automatic resend");

            // Simulate cancellation or failure of the final SQLite write after the network attempt ended.
            await using (var live = await OpenAsync(admins.DatabasePath)) await SeedInterruptedAsync(live, uncertainId);
            using (var history = await Request(client, HttpMethod.Get, Route + "/deliveries", bearer))
                Check((await Read<TicketDeliveryPage>(history)).Items.Single(item => item.DeliveryId == uncertainId) is
                    { Status: "unknown", HttpStatus: null, CompletedUtc: not null }, "history reconciles an orphaned admission while Core keeps running");
            await using (var live = await OpenAsync(admins.DatabasePath)) await SeedInterruptedAsync(live, uncertainId);
            using (var duplicate = await Request(client, HttpMethod.Post, DeliveryPath(uncertainId), bearer, JsonContent.Create(uncertainInput)))
                Check(await Read<TicketDeliveryView>(duplicate) is { Status: "unknown", HttpStatus: null }, "an orphaned replay returns unknown without resending");

            await VerifyRecoveryAsync(admins, directory.FullName, core.Services.GetRequiredService<TicketIntegrationStore>(), uncertainId);
            Check(sink.Count == 2, "recovery does not send anything");
            await core.StopAsync();
        }
        finally
        {
            sink.ReleaseFirst.TrySetResult();
            SqliteConnection.ClearAllPools();
            directory.Delete(recursive: true);
        }
        Console.WriteLine("Ticket integration tests passed (admin loopback, bounded settings, signing and redaction, durability and replay, backups; synthetic transport only).");
    }

    private static async Task<Guid> CreateCase(ResponseCaseStore cases)
    {
        var caseId = Guid.NewGuid();
        var result = await cases.CreateAsync(caseId, new(PrivateTitle, "Synthetic private owner", DueDate, "inProgress"), "synthetic-ticket-operator");
        Check(result.Detail?.Case.Version == 1, "synthetic case ready");
        return caseId;
    }

    private static async Task VerifyDispatchAsync(HttpClient client, string bearer, SyntheticSink sink, TicketDeliveryRequest input)
    {
        foreach (var malformed in new[] { input with { ExpectedCaseVersion = 2 }, input with { ExpectedPolicyVersion = 1 } })
        {
            using var invalid = await Request(client, HttpMethod.Post, DeliveryPath(Guid.NewGuid()), bearer, JsonContent.Create(malformed));
            Check(invalid.StatusCode == HttpStatusCode.Conflict && sink.Count == 0, "stale confirm does not send");
        }

        var id = Guid.NewGuid();
        var delivery = Request(client, HttpMethod.Post, DeliveryPath(id), bearer, JsonContent.Create(input));
        try
        {
            var captured = await sink.FirstSent.Task.WaitAsync(TimeSpan.FromSeconds(10));
            Check(captured.Destination?.AbsoluteUri == TestDestination && captured.Method == HttpMethod.Post,
                "explicit delivery targets configured receiver only");
            Check(captured.IdempotencyKey == input.CaseId.ToString("D") && captured.Signature == "sha256=" +
                Convert.ToHexStringLower(HMACSHA256.HashData(Encoding.UTF8.GetBytes(TestSecret), captured.Payload)),
                "stable receiver idempotency and body signature");
            using var json = JsonDocument.Parse(captured.Payload);
            var fields = json.RootElement;
            Check(fields.EnumerateObject().Select(field => field.Name).ToHashSet(StringComparer.Ordinal)
                    .SetEquals(["type", "deliveryId", "caseId", "caseVersion", "caseStatus", "dueDate"]) &&
                fields.GetProperty("type").GetString() == "ticket.create.v1" && fields.GetProperty("deliveryId").GetGuid() == id &&
                fields.GetProperty("caseId").GetGuid() == input.CaseId && fields.GetProperty("caseVersion").GetInt64() == 1 &&
                fields.GetProperty("caseStatus").GetString() == "inProgress" && fields.GetProperty("dueDate").GetString() == "2031-05-23",
                "payload limited to selected case projection");
            using (var history = await Request(client, HttpMethod.Get, Route + "/deliveries?offset=0&limit=1", bearer))
            {
                var page = await Read<TicketDeliveryPage>(history);
                Check(OperationsContract.IsValid(page) && page.Items.Single() is { Status: "sending", CompletedUtc: null } pending &&
                    pending.DeliveryId == id, "sending status committed before the transport completed");
            }
            using (var replay = await Request(client, HttpMethod.Post, DeliveryPath(id), bearer, JsonContent.Create(input)))
                Check(replay.StatusCode == HttpStatusCode.Accepted && (await Read<TicketDeliveryView>(replay)).DeliveryId == id,
                    "concurrent idempotent admission");
            using (var mutation = await Request(client, HttpMethod.Put, Route, bearer, JsonContent.Create(new TicketIntegrationUpdate(2, false))))
                Check(mutation.StatusCode == HttpStatusCode.Conflict, "configuration immutable during delivery");
        }
        finally { sink.ReleaseFirst.TrySetResult(); }
        using (var completed = await delivery)
            Check(await Read<TicketDeliveryView>(completed) is { Status: "delivered", HttpStatus: 204 }, "HTTP acknowledgement retained");
        using (var replay = await Request(client, HttpMethod.Post, DeliveryPath(id), bearer, JsonContent.Create(input)))
            Check((await Read<TicketDeliveryView>(replay)).Status == "delivered", "terminal replay retained");
        using (var different = await Request(client, HttpMethod.Post, DeliveryPath(Guid.NewGuid()), bearer, JsonContent.Create(input)))
            Check(different.StatusCode == HttpStatusCode.Conflict && sink.Count == 1, "same case and destination cannot be sent twice");
        using (var invalid = await Request(client, HttpMethod.Get, Route + "/deliveries?limit=51", bearer))
            Check(invalid.StatusCode == HttpStatusCode.BadRequest, "bounded delivery pagination");
        using (var legacyAudit = await Request(client, HttpMethod.Get, "/api/admin/audit?action=ticket.delivery.send", bearer))
            Check(legacyAudit.StatusCode == HttpStatusCode.BadRequest, "older audit clients retain their prior catalog");
        using (var audit = await Request(client, HttpMethod.Get, "/api/admin/audit?action=ticket.delivery.send", bearer, audit: true))
            Check((await Read<AuditPage>(audit)).Items.Any(item => item.TargetKind == "ticket-delivery" && item.TargetId == id),
                "operator audit is linked to delivery receipt");
    }

    private static async Task VerifyRecoveryAsync(AdminStore admins, string directory, TicketIntegrationStore store, Guid uncertainId)
    {
        await using (var live = await OpenAsync(admins.DatabasePath))
        await using (var command = live.CreateCommand())
        {
            command.CommandText = """
                SELECT ProtectedDestination, ProtectedSecret FROM TicketIntegrationPolicy WHERE Singleton=1;
                """;
            await using var row = await command.ExecuteReaderAsync();
            Check(await row.ReadAsync() && !Encoding.UTF8.GetString((byte[])row[0]).Contains("synthetic-ticket-route", StringComparison.Ordinal) &&
                !Encoding.UTF8.GetString((byte[])row[1]).Contains(LegacySecret, StringComparison.Ordinal), "database stores protected credentials");
        }
        await using (var live = await OpenAsync(admins.DatabasePath)) await SeedInterruptedAsync(live, uncertainId);
        await store.InitializeAsync(default);
        Check((await store.ListAsync(0, 25, default)).Items.Single(item => item.DeliveryId == uncertainId) is
            { Status: "unknown", CompletedUtc: not null, HttpStatus: null } && (await store.GetSettingsAsync(default)).Enabled,
            "startup marks interrupted transport outcome unknown without sending");

        var staged = Path.Combine(directory, "ticket-recovery.db");
        var legacy = Path.Combine(directory, "ticket-legacy.db");
        var malformed = Path.Combine(directory, "ticket-malformed.db");
        await new SqliteBackupSnapshotSource(admins).CreateAsync(staged, default);
        File.Copy(staged, legacy);
        File.Copy(staged, malformed);
        _ = await CoreBackupDatabase.InspectAsync(staged);
        await ExecAsync(legacy, "DROP TABLE TicketDeliveries; DROP TABLE TicketIntegrationPolicy;");
        _ = await CoreBackupDatabase.InspectAsync(legacy);
        Check(await IsFreshMigrationTargetAsync(legacy), "pre-ticket database allows migration");
        await ExecAsync(malformed, "UPDATE TicketDeliveries SET HttpStatus=200 WHERE Status='unknown';");
        try { _ = await CoreBackupDatabase.InspectAsync(malformed); throw new InvalidOperationException("Malformed receipt accepted."); }
        catch (InvalidDataException) { }

        await using var restored = await OpenAsync(staged);
        await SeedInterruptedAsync(restored, uncertainId);
        using (var transaction = restored.BeginTransaction())
        {
            await TicketIntegrationStore.PrepareForRecoveryAsync(restored, transaction, DateTimeOffset.UtcNow, default);
            await transaction.CommitAsync();
        }
        await using var count = restored.CreateCommand();
        count.CommandText = """
            SELECT COUNT(*) FROM TicketIntegrationPolicy WHERE Enabled=0 AND DestinationOrigin IS NULL
                AND ProtectedDestination IS NULL AND ProtectedSecret IS NULL AND Version=3;
            """;
        Check(await count.ExecuteScalarAsync() is 1L, "restoration clears outbound destination and protected secret");
        count.CommandText = "SELECT COUNT(*) FROM TicketDeliveries WHERE Status='unknown' AND HttpStatus IS NULL AND CompletedUtcTicks IS NOT NULL;";
        Check(await count.ExecuteScalarAsync() is 1L, "restoration preserves terminal receipt and resolves dropped transport");
        Check(!await IsFreshMigrationTargetAsync(staged), "receipts alone prevent migration over the target");
    }

    private static async Task<bool> IsFreshMigrationTargetAsync(string database)
    {
        await using var connection = await OpenAsync(database);
        using var transaction = connection.BeginTransaction(deferred: true);
        return await TicketIntegrationStore.IsFreshMigrationTargetAsync(connection, transaction, default);
    }

    private static async Task SeedInterruptedAsync(SqliteConnection connection, Guid id)
    {
        await using var command = connection.CreateCommand();
        command.CommandText = "UPDATE TicketDeliveries SET Status='sending', CompletedUtcTicks=NULL, HttpStatus=NULL WHERE DeliveryId=$id;";
        command.Parameters.AddWithValue("$id", id.ToString("D"));
        Check(await command.ExecuteNonQueryAsync() == 1, "staged interrupted receipt");
    }

    private static async Task ExecAsync(string path, string sql)
    {
        await using var connection = await OpenAsync(path);
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        await command.ExecuteNonQueryAsync();
    }

    private static async Task<SqliteConnection> OpenAsync(string path)
    {
        var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Pooling = false }.ToString());
        await connection.OpenAsync();
        return connection;
    }

    private static async Task<HttpResponseMessage> Request(HttpClient client, HttpMethod method, string path, string? bearer = null,
        HttpContent? body = null, bool remote = false, bool audit = false)
    {
        using var request = new HttpRequestMessage(method, path) { Content = body };
        if (bearer is not null) request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
        if (remote) request.Headers.Add("Synthetic-Ticket-Remote", "1");
        if (audit)
        {
            request.Headers.Add(AuditContract.CatalogHeader, AuditContract.ExtendedCatalog);
            request.Headers.Add(AuditContract.OperationsCatalogHeader, AuditContract.OperationsCatalog);
        }
        return await client.SendAsync(request);
    }

    private static string DeliveryPath(Guid id) => $"{Route}/deliveries/{id:D}";
    private static async Task<T> Read<T>(HttpResponseMessage response) where T : class
    {
        response.EnsureSuccessStatusCode();
        Check(response.Headers.CacheControl?.NoStore == true, "response no-store");
        return await response.Content.ReadFromJsonAsync<T>() ?? throw new InvalidDataException("Synthetic ticket response is missing.");
    }

    private static void Check(bool condition, string description)
    {
        if (!condition) throw new InvalidOperationException("Ticket integration test: " + description);
    }

    private sealed class SyntheticProtection : INotificationCredentialProtection
    {
        public bool IsSupported => true;
        public byte[] Protect(ReadOnlySpan<byte> value)
        {
            var result = value.ToArray();
            for (var index = 0; index < result.Length; index++) result[index] ^= 0x5a;
            return result;
        }
        public byte[] Unprotect(ReadOnlySpan<byte> value) => Protect(value);
    }

    private sealed class SyntheticSink
    {
        internal int Count;
        internal Captured? SecondSent;
        internal TaskCompletionSource<Captured> FirstSent { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal TaskCompletionSource ReleaseFirst { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    }

    private sealed record Captured(Uri? Destination, HttpMethod Method, string IdempotencyKey, string Signature, byte[] Payload);

    private sealed class SyntheticHandler(SyntheticSink sink) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            var attempt = Interlocked.Increment(ref sink.Count);
            var captured = new Captured(request.RequestUri, request.Method,
                request.Headers.GetValues("Idempotency-Key").Single(), request.Headers.GetValues("X-SentinelAI-Signature").Single(),
                await request.Content!.ReadAsByteArrayAsync(token));
            if (attempt != 1)
            {
                if (attempt == 2) sink.SecondSent = captured;
                return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
            }
            sink.FirstSent.TrySetResult(captured);
            await sink.ReleaseFirst.Task.WaitAsync(token);
            return new HttpResponseMessage(HttpStatusCode.NoContent);
        }
    }
}
