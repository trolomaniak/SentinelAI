using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Identity;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using SentinelAI.Contracts.OperatorAccess;
using SentinelAI.Core;
using SentinelAI.Core.OperatorAccess;
using SentinelAI.Core.Persistence;

internal static partial class OperatorAccessApiTests
{
    private const string Accounts = "/api/admin/operators";
    private const string SyntheticPassword = "Synthetic-Operator-Password-13!";
    private static int _checks;

    public static async Task RunAsync(string legacyUsername, string legacyPassword)
    {
        var directory = Path.Combine(Path.GetTempPath(), $"sentinelai-operator-api-{Guid.NewGuid():N}");
        var clock = new OperatorTestTime();
        try
        {
            string priorToken;
            await using (var app = Build(directory, clock))
            {
                using var client = await StartAsync(app);
                priorToken = await VerifyOperatorsAsync(client, clock, legacyUsername, legacyPassword);
                await app.StopAsync();
            }
            await using (var app = Build(directory, clock))
            {
                using var client = await StartAsync(app);
                await ExpectAsync(client, HttpMethod.Get, "/api/admin/me", HttpStatusCode.Unauthorized, priorToken);
                await VerifyOwnerMfaAsync(client, clock, legacyUsername, legacyPassword);
                await app.StopAsync();
            }
            await VerifyLegacyCredentialLengthsAsync(Path.Combine(directory, "legacy"), clock);
            Console.WriteLine($"Operator access API tests passed ({_checks} assertions).");
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(directory)) Directory.Delete(directory, recursive: true);
        }
    }

    private static async Task VerifyLegacyCredentialLengthsAsync(string directory, OperatorTestTime clock)
    {
        var username = "synthetic-legacy-" + new string('u', OperatorAccessContract.MaximumUsernameLength);
        var password = SyntheticPassword + new string('p', OperatorAccessContract.MaximumPasswordLength);
        await using var app = Build(directory, clock);
        var oldHasher = new PasswordHasher<AdminRecord>(Options.Create(new PasswordHasherOptions { IterationCount = 310_000 }));
        var oldStore = new AdminStore(app.Services.GetRequiredService<IConfiguration>(), oldHasher,
            app.Services.GetRequiredService<ILogger<AdminStore>>());
        const string bootstrap = "synthetic-bootstrap-fixture";
        await oldStore.InitializeWithCredentialsAsync(bootstrap, SyntheticPassword);
        const string shortUsername = "synthetic-legacy-short";
        const string shortPassword = "ShortLegacy1!";
        var oldHash = oldHasher.HashPassword(new(username, string.Empty), password);
        var shortHash = oldHasher.HashPassword(new(shortUsername, string.Empty), shortPassword);
        await using (var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = oldStore.DatabasePath }.ToString()))
        {
            await connection.OpenAsync();
            await using var insert = connection.CreateCommand();
            insert.CommandText = """
                UPDATE Administrators SET Username = $owner, PasswordHash = $ownerHash WHERE Username = $bootstrap;
                INSERT INTO Administrators (Username, PasswordHash) VALUES ($username, $hash);
                """;
            insert.Parameters.AddWithValue("$owner", username);
            insert.Parameters.AddWithValue("$ownerHash", oldHash);
            insert.Parameters.AddWithValue("$bootstrap", bootstrap);
            insert.Parameters.AddWithValue("$username", shortUsername);
            insert.Parameters.AddWithValue("$hash", shortHash);
            await insert.ExecuteNonQueryAsync();
        }
        using var client = await StartAsync(app);
        var store = app.Services.GetRequiredService<OperatorAccountStore>();
        var owner = (await store.FindByUsernameAsync(username))!;
        await ExpectAsync(client, HttpMethod.Post, "/api/auth/login", HttpStatusCode.Unauthorized, body:
            new { username, password = "Synthetic wrong password!" });
        Check(await store.FindAsync(owner.AccountId) == owner, "An invalid password changed the stored hash.");
        var token = await LoginAsync(client, username, password);
        var session = await ReadAsync<Session>(client, "/api/admin/me", token);
        Check(session.Username == username && session.Role == OperatorAccessContract.Administrator,
            "Login rejected legacy credentials that predate the new-account field limits.");
        var upgraded = (await store.FindAsync(owner.AccountId))!;
        var record = (await oldStore.FindByUsernameAsync(username))!;
        var currentHasher = app.Services.GetRequiredService<IPasswordHasher<AdminRecord>>();
        Check(upgraded.PasswordHash != owner.PasswordHash && upgraded.Version == owner.Version && upgraded.SecurityVersion == owner.SecurityVersion &&
              record.PasswordHash == upgraded.PasswordHash &&
              upgraded.PasswordHash.StartsWith("$argon2id$v=19$m=65536,t=3,p=4$", StringComparison.Ordinal) &&
              currentHasher.VerifyHashedPassword(record, record.PasswordHash, password) == PasswordVerificationResult.Success,
            "Login did not persist the Argon2id upgrade atomically in both owner records.");
        await LoginAsync(client, username, password);
        Check((await store.FindAsync(owner.AccountId))?.PasswordHash == upgraded.PasswordHash,
            "Login rewrote a hash already using the current parameters.");
        var challenge = await ChallengeAsync(client, shortUsername, shortPassword, "enroll", enrollMfa: true);
        var migrated = (await store.FindByUsernameAsync(shortUsername))!;
        Check(migrated is { IsOwner: false, SecurityVersion: 1, MfaState: "optional" } && migrated.PasswordHash != shortHash &&
              migrated.PasswordHash.StartsWith("$argon2id$v=19$m=65536,t=3,p=4$", StringComparison.Ordinal) &&
              (await oldStore.FindByUsernameAsync(shortUsername))?.PasswordHash == migrated.PasswordHash,
            "The password factor discarded a short legacy password or kept its weaker legacy copy.");
        await FinishAsync(client, challenge, Code(challenge.Secret!, clock.GetUtcNow()));
        await app.StopAsync();
    }

    private static async Task<string> VerifyOperatorsAsync(HttpClient client, OperatorTestTime clock, string username, string password)
    {
        await ExpectAsync(client, HttpMethod.Get, Accounts, HttpStatusCode.Unauthorized);
        var admin = await LoginAsync(client, username, password);
        var list = await ReadAsync<OperatorAccountList>(client, Accounts, admin);
        Check(list.Items is [var owner] && owner.Username == username && owner.IsOwner && owner.Enabled &&
              owner.Role == OperatorAccessContract.Administrator && owner.ActiveSessions == 1 && owner.LastSignInUtc is not null,
            "The migrated owner or session metadata was incorrect.");
        var primary = list.Items.Single();
        await ExpectAsync(client, HttpMethod.Put, $"{Accounts}/{primary.AccountId:D}", HttpStatusCode.Forbidden, admin,
            new OperatorAccountUpdate(primary.Version, OperatorAccessContract.Reader, true));

        var tech = await CreateAsync(client, admin, "synthetic-technician", OperatorAccessContract.Technician);
        var reader = await CreateAsync(client, admin, "synthetic-reader", OperatorAccessContract.Reader);
        Check(tech.MfaState == "enrollmentRequired" && reader.MfaState == "enrollmentRequired", "A new account opened without MFA enrollment.");
        await ExpectAsync(client, HttpMethod.Post, Accounts, HttpStatusCode.Conflict, admin,
            new OperatorAccountCreate("SYNTHETIC-TECHNICIAN", SyntheticPassword, OperatorAccessContract.Reader));

        var techChallenge = await ChallengeAsync(client, tech.Username, SyntheticPassword, "enroll");
        Check(techChallenge.RecoveryCodes is { Count: 10 } && techChallenge.Secret?.Length == 52 &&
              techChallenge.TotpProfile == "sha256-8", "Enrollment did not produce bounded credentials with the expected TOTP profile.");
        await ExpectAsync(client, HttpMethod.Post, "/api/auth/mfa", HttpStatusCode.Unauthorized, body:
            new OperatorMfaSubmission(techChallenge.ChallengeId, "not-a-code"));
        var techCode = Code(techChallenge.Secret!, clock.GetUtcNow());
        await ExpectAsync(client, HttpMethod.Post, "/api/auth/mfa", HttpStatusCode.Unauthorized, body:
            new OperatorMfaSubmission(techChallenge.ChallengeId, techCode[2..]));
        var techToken = await FinishAsync(client, techChallenge, techCode);
        await ExpectAsync(client, HttpMethod.Post, "/api/auth/mfa", HttpStatusCode.Gone, body:
            new OperatorMfaSubmission(techChallenge.ChallengeId, Code(techChallenge.Secret!, clock.GetUtcNow())));

        var readerChallenge = await ChallengeAsync(client, reader.Username, SyntheticPassword, "enroll");
        var readerToken = await FinishAsync(client, readerChallenge, Code(readerChallenge.Secret!, clock.GetUtcNow()));
        var readerSession = await ReadAsync<Session>(client, "/api/admin/me", readerToken);
        Check(readerSession.Username == reader.Username && readerSession.Role == "reader", "The session did not retain the named account and role.");
        foreach (var route in new[] { "/api/admin/devices", "/api/admin/alerts", "/api/admin/overview", "/api/windows-maintenance", "/api/admin/fleet" })
            await ExpectAsync(client, HttpMethod.Get, route, HttpStatusCode.OK, readerToken);
        await ExpectAsync(client, HttpMethod.Get, "/api/admin/tickets", HttpStatusCode.OK, techToken);
        await ExpectAsync(client, HttpMethod.Get, "/api/admin/tickets/automation", HttpStatusCode.Forbidden, techToken);
        await ExpectAsync(client, HttpMethod.Put, "/api/admin/tickets/automation", HttpStatusCode.Forbidden, techToken);
        await ExpectAsync(client, HttpMethod.Get, "/api/admin/tickets", HttpStatusCode.Forbidden, readerToken);
        await ExpectAsync(client, HttpMethod.Post, "/api/admin/tickets", HttpStatusCode.Forbidden, readerToken);
        await ExpectAsync(client, HttpMethod.Get, $"/api/admin/tickets/{Guid.NewGuid():D}/history", HttpStatusCode.Forbidden, readerToken);
        await ExpectAsync(client, HttpMethod.Get, "/api/admin/response-cases", HttpStatusCode.OK, techToken);
        await ExpectAsync(client, HttpMethod.Get, "/api/admin/response-cases", HttpStatusCode.Forbidden, readerToken);
        await ExpectAsync(client, HttpMethod.Put, $"/api/admin/alerts/{Guid.NewGuid():D}/status", HttpStatusCode.Forbidden,
            readerToken, new { status = "resolved", expectedVersion = 1 });
        foreach (var bearer in new[] { readerToken, techToken })
        {
            // Both members of the read policy reach the device lookup for an unknown endpoint.
            await ExpectAsync(client, HttpMethod.Get, $"/api/windows-controls/{Guid.NewGuid():D}", HttpStatusCode.NotFound, bearer);
            await ExpectAsync(client, HttpMethod.Get, Accounts, HttpStatusCode.Forbidden, bearer);
            await ExpectAsync(client, HttpMethod.Get, "/api/admin/audit", HttpStatusCode.Forbidden, bearer);
            await ExpectAsync(client, HttpMethod.Get, "/api/admin/controlled-actions", HttpStatusCode.Forbidden, bearer);
            await ExpectAsync(client, HttpMethod.Post, $"/api/admin/controlled-actions/{Guid.NewGuid():D}", HttpStatusCode.Forbidden, bearer, new { });
            await ExpectAsync(client, HttpMethod.Get, "/api/admin/ticket-integration", HttpStatusCode.Forbidden, bearer);
            await ExpectAsync(client, HttpMethod.Get, "/api/admin/security-profiles/policy", HttpStatusCode.Forbidden, bearer);
            await ExpectAsync(client, HttpMethod.Put, "/api/admin/security-profiles/policy", HttpStatusCode.Forbidden, bearer, new { });
            await ExpectAsync(client, HttpMethod.Put, "/api/admin/ticket-integration", HttpStatusCode.Forbidden, bearer, new { });
            await ExpectAsync(client, HttpMethod.Post, $"/api/admin/ticket-integration/deliveries/{Guid.NewGuid():D}",
                HttpStatusCode.Forbidden, bearer, new { });
            await ExpectAsync(client, HttpMethod.Post, "/api/admin/diagnostics", HttpStatusCode.Forbidden, bearer);
            await ExpectAsync(client, HttpMethod.Post, "/api/admin/fleet/groups", HttpStatusCode.Forbidden, bearer,
                new { name = "Synthetic denied group" });
            await ExpectAsync(client, HttpMethod.Post, "/api/admin/enrollment-codes", HttpStatusCode.Forbidden, bearer,
                new { count = 1, lifetimeHours = 24 });
        }

        await ExpectAsync(client, HttpMethod.Post, "/api/auth/logout", HttpStatusCode.NoContent, readerToken);
        await ExpectAsync(client, HttpMethod.Get, "/api/admin/me", HttpStatusCode.Unauthorized, readerToken);
        list = await ReadAsync<OperatorAccountList>(client, Accounts, admin);
        var technician = list.Items.Single(account => account.AccountId == tech.AccountId);
        Check(technician.MfaState == "configured" && technician.ActiveSessions == 1, "Account listing lost technician MFA or session state.");
        await ExpectAsync(client, HttpMethod.Put, $"{Accounts}/{tech.AccountId:D}", HttpStatusCode.Conflict, admin,
            new OperatorAccountUpdate(tech.Version, OperatorAccessContract.Reader, false));
        await ExpectAsync(client, HttpMethod.Put, $"{Accounts}/{tech.AccountId:D}", HttpStatusCode.OK, admin,
            new OperatorAccountUpdate(technician.Version, OperatorAccessContract.Reader, false));
        await ExpectAsync(client, HttpMethod.Get, "/api/admin/me", HttpStatusCode.Unauthorized, techToken);
        await ExpectAsync(client, HttpMethod.Post, "/api/auth/login", HttpStatusCode.Unauthorized, body:
            new { username = tech.Username, password = SyntheticPassword });
        return admin;
    }

    private static async Task VerifyOwnerMfaAsync(HttpClient client, OperatorTestTime clock, string username, string password)
    {
        var enrollment = await ChallengeAsync(client, username, password, "enroll", enrollMfa: true);
        var code = Code(enrollment.Secret!, clock.GetUtcNow());
        var token = await FinishAsync(client, enrollment, code);
        var pending = await ChallengeAsync(client, username, password, "verify");
        Check(pending.Secret is null && pending.RecoveryCodes is null && pending.TotpProfile is null, "Sign-in returned factor setup material.");
        await ExpectAsync(client, HttpMethod.Post, "/api/auth/mfa", HttpStatusCode.Unauthorized, body:
            new OperatorMfaSubmission(pending.ChallengeId, code[2..]));
        await ExpectAsync(client, HttpMethod.Post, "/api/auth/mfa", HttpStatusCode.Unauthorized, body:
            new OperatorMfaSubmission(pending.ChallengeId, code));
        var recoveredToken = await FinishAsync(client, pending, enrollment.RecoveryCodes![0]);

        var next = await ChallengeAsync(client, username, password, "verify");
        await ExpectAsync(client, HttpMethod.Post, "/api/auth/mfa", HttpStatusCode.Unauthorized, body:
            new OperatorMfaSubmission(next.ChallengeId, enrollment.RecoveryCodes[0]));
        var owner = (await ReadAsync<OperatorAccountList>(client, Accounts, recoveredToken)).Items.Single(account => account.IsOwner);
        await ExpectAsync(client, HttpMethod.Post, $"{Accounts}/{owner.AccountId:D}/sessions/revoke", HttpStatusCode.OK,
            recoveredToken, new OperatorAccountAction(owner.Version));
        foreach (var revoked in new[] { token, recoveredToken })
            await ExpectAsync(client, HttpMethod.Get, "/api/admin/me", HttpStatusCode.Unauthorized, revoked);
        await ExpectAsync(client, HttpMethod.Post, "/api/auth/mfa", HttpStatusCode.Gone, body:
            new OperatorMfaSubmission(next.ChallengeId, enrollment.RecoveryCodes[1]));

        var expiringChallenge = await ChallengeAsync(client, username, password, "verify");
        clock.Advance(TimeSpan.FromMinutes(6));
        await ExpectAsync(client, HttpMethod.Post, "/api/auth/mfa", HttpStatusCode.Gone, body:
            new OperatorMfaSubmission(expiringChallenge.ChallengeId, Code(enrollment.Secret!, clock.GetUtcNow())));
        var freshChallenge = await ChallengeAsync(client, username, password, "verify");
        var expiringSession = await FinishAsync(client, freshChallenge, Code(enrollment.Secret!, clock.GetUtcNow()));
        clock.Advance(TimeSpan.FromMinutes(15));
        await ExpectAsync(client, HttpMethod.Get, "/api/admin/me", HttpStatusCode.Unauthorized, expiringSession);
    }

    private static WebApplication Build(string directory, OperatorTestTime clock) =>
        CoreHost.Build(["--SentinelAI:DataDirectory=" + directory], configureBuilder: builder =>
        {
            builder.Logging.ClearProviders();
            builder.Services.AddSingleton<TimeProvider>(clock);
            if (!OperatingSystem.IsWindows())
                builder.Services.AddSingleton<IOperatorMfaSecretProtection, SyntheticMfaProtection>();
        });

    private static async Task<HttpClient> StartAsync(WebApplication app)
    {
        app.Urls.Clear();
        app.Urls.Add("http://127.0.0.1:0");
        await app.StartAsync();
        return new HttpClient(new HttpClientHandler { UseProxy = false })
        {
            BaseAddress = new Uri(app.Urls.Single()),
            Timeout = TimeSpan.FromSeconds(15)
        };
    }

    private static async Task<string> LoginAsync(HttpClient client, string username, string password)
    {
        using var response = await SendAsync(client, HttpMethod.Post, "/api/auth/login", body: new { username, password });
        return await AccessTokenAsync(response, HttpStatusCode.OK);
    }

    private static async Task<OperatorChallengeResponse> ChallengeAsync(HttpClient client, string username, string password,
        string mode, bool enrollMfa = false)
    {
        using var response = await SendAsync(client, HttpMethod.Post, "/api/auth/login", body: new { username, password, enrollMfa });
        Check(response.StatusCode == HttpStatusCode.Accepted && response.Headers.CacheControl?.NoStore == true, "Password response did not require a private MFA challenge.");
        var result = await response.Content.ReadFromJsonAsync<OperatorChallengeResponse>();
        Check(result is not null && result.ChallengeId != Guid.Empty && result.Mode == mode, "The MFA challenge was malformed.");
        return result!;
    }

    private static async Task<string> FinishAsync(HttpClient client, OperatorChallengeResponse challenge, string code)
    {
        using var response = await SendAsync(client, HttpMethod.Post, "/api/auth/mfa",
            body: new OperatorMfaSubmission(challenge.ChallengeId, code));
        return await AccessTokenAsync(response, HttpStatusCode.OK);
    }

    private static async Task<string> AccessTokenAsync(HttpResponseMessage response, HttpStatusCode status)
    {
        Check(response.StatusCode == status && response.Headers.CacheControl?.NoStore == true,
            $"A private session was not issued (HTTP {(int)response.StatusCode}).");
        using var json = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync());
        return json.RootElement.GetProperty("accessToken").GetString()!;
    }

    private static async Task<OperatorAccountSummary> CreateAsync(HttpClient client, string token, string username, string role)
    {
        using var response = await SendAsync(client, HttpMethod.Post, Accounts, token,
            new OperatorAccountCreate(username, SyntheticPassword, role));
        Check(response.StatusCode == HttpStatusCode.OK, "An administrator could not create a named account.");
        return (await response.Content.ReadFromJsonAsync<OperatorAccountSummary>())!;
    }

    private static async Task<T> ReadAsync<T>(HttpClient client, string path, string token) where T : class
    {
        using var response = await SendAsync(client, HttpMethod.Get, path, token);
        Check(response.StatusCode == HttpStatusCode.OK, $"The authenticated read failed at {path} (HTTP {(int)response.StatusCode}).");
        return (await response.Content.ReadFromJsonAsync<T>())!;
    }

    private static async Task ExpectAsync(HttpClient client, HttpMethod method, string path, HttpStatusCode expected,
        string? token = null, object? body = null)
    {
        using var response = await SendAsync(client, method, path, token, body);
        Check(response.StatusCode == expected, $"{method} {path} returned {(int)response.StatusCode}, expected {(int)expected}.");
    }

    private static async Task<HttpResponseMessage> SendAsync(HttpClient client, HttpMethod method, string path,
        string? token = null, object? body = null)
    {
        using var request = new HttpRequestMessage(method, path);
        if (token is not null) request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        if (body is not null) request.Content = JsonContent.Create(body);
        return await client.SendAsync(request);
    }

    private static string Code(string base32, DateTimeOffset now)
    {
        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        Span<byte> secret = stackalloc byte[32];
        var offset = 0;
        var bits = 0;
        var buffer = 0;
        foreach (var character in base32)
        {
            buffer = (buffer << 5) | alphabet.IndexOf(character, StringComparison.Ordinal);
            bits += 5;
            if (bits < 8) continue;
            bits -= 8;
            secret[offset++] = (byte)(buffer >> bits);
        }
        Span<byte> counter = stackalloc byte[8];
        BinaryPrimitives.WriteInt64BigEndian(counter, now.ToUnixTimeSeconds() / 30);
        var digest = HMACSHA256.HashData(secret, counter);
        var start = digest[^1] & 15;
        var value = BinaryPrimitives.ReadInt32BigEndian(digest.AsSpan(start)) & int.MaxValue;
        return (value % 100_000_000).ToString("D8", CultureInfo.InvariantCulture);
    }

    private static void Check(bool condition, string message)
    {
        _checks++;
        if (!condition) throw new InvalidOperationException("Operator access: " + message);
    }

    private sealed record Session(string Username, string Role);

    private sealed class OperatorTestTime : TimeProvider
    {
        private readonly DateTimeOffset _start = DateTimeOffset.UtcNow;
        private long _ticks;
        public override DateTimeOffset GetUtcNow() => _start.AddTicks(_ticks);
        public override long GetTimestamp() => _ticks;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public void Advance(TimeSpan span) => _ticks += span.Ticks;
    }

    private sealed class SyntheticMfaProtection : IOperatorMfaSecretProtection
    {
        public bool IsSupported => true;
        public byte[] Protect(ReadOnlySpan<byte> secret) => Transform(secret);
        public byte[] Unprotect(ReadOnlySpan<byte> secret) => Transform(secret);
        private static byte[] Transform(ReadOnlySpan<byte> value)
        {
            var result = value.ToArray();
            for (var index = 0; index < result.Length; index++) result[index] ^= 0x5a;
            return result;
        }
    }
}
