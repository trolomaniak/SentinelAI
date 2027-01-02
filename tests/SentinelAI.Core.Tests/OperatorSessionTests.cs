using System.Net;
using System.Net.Http.Json;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using SentinelAI.Contracts.OperatorAccess;
using SentinelAI.Core.Auditing;

internal static partial class OperatorAccessApiTests
{
    internal static async Task VerifySessionSecurityAsync(string username, string password)
    {
        const string sessions = "/api/auth/sessions";
        const string rotate = sessions + "/recovery-codes";
        const string revokeAll = sessions + "/revoke-all";
        const string mfa = "/api/auth/mfa";
        var directory = Path.Combine(Path.GetTempPath(), $"sentinelai-sessions-{Guid.NewGuid():N}");
        var clock = new OperatorTestTime();
        try
        {
            await using var app = Build(directory, clock);
            using var client = await StartAsync(app);
            try
            {
                await ExpectAsync(client, HttpMethod.Get, sessions, HttpStatusCode.Unauthorized);
                var enrollment = await ChallengeAsync(client, username, password, "enroll", enrollMfa: true);
                var owner = await FinishAsync(client, enrollment, Code(enrollment.Secret!, clock.GetUtcNow()));
                var first = await ReadAsync<OperatorSessionList>(client, sessions, owner);
                Check(first is { Recent: true, MfaConfigured: true } && first.Items.Single().Current, "No current session.");
                var request = new OperatorAccountAction(first.Version);
                using var rotated = await SendAsync(client, HttpMethod.Post, rotate, owner, request);
                Check(rotated.StatusCode == HttpStatusCode.OK && rotated.Headers.CacheControl?.NoStore == true,
                    "Recovery replacement did not use a private response.");
                var codes = (await rotated.Content.ReadFromJsonAsync<OperatorRecoverySet>())!.RecoveryCodes;
                Check(codes.Distinct().Count() == 10 && !codes.Intersect(enrollment.RecoveryCodes!).Any(),
                    "Replacement codes are incomplete or overlap the old set.");
                await ExpectAsync(client, HttpMethod.Post, rotate, HttpStatusCode.Conflict, owner, request);
                var challenge = await ChallengeAsync(client, username, password, "verify");
                await ExpectAsync(client, HttpMethod.Post, mfa, HttpStatusCode.Unauthorized,
                    body: new OperatorMfaSubmission(challenge.ChallengeId, enrollment.RecoveryCodes![0]));
                var second = await FinishAsync(client, challenge, codes[0]);
                var replay = await ChallengeAsync(client, username, password, "verify");
                await ExpectAsync(client, HttpMethod.Post, mfa, HttpStatusCode.Unauthorized,
                    body: new OperatorMfaSubmission(replay.ChallengeId, codes[0]));
                using var listing = await SendAsync(client, HttpMethod.Get, sessions, owner);
                var json = await listing.Content.ReadAsStringAsync();
                Check(!codes.Any(json.Contains) && !json.Contains("sessionId", StringComparison.OrdinalIgnoreCase) &&
                    !json.Contains(enrollment.Secret!, StringComparison.Ordinal), "Session listing disclosed credentials.");
                var current = (await listing.Content.ReadFromJsonAsync<OperatorSessionList>())!;
                var other = current.Items.Single(x => !x.Current).Reference;
                await ExpectAsync(client, HttpMethod.Post, $"{sessions}/{other:D}/revoke", HttpStatusCode.NoContent, owner);
                await ExpectAsync(client, HttpMethod.Get, sessions, HttpStatusCode.Unauthorized, second);
                await ExpectAsync(client, HttpMethod.Post, $"{sessions}/{other:D}/revoke", HttpStatusCode.NotFound, owner);
                var audit = await app.Services.GetRequiredService<OperatorAuditStore>().ReadAsync(10, null, "operator.recovery.rotate");
                Check(audit.Items.Any(x => x.Outcome == "succeeded" && x.Actor?.Username == username), "Rotation was not audited.");
                clock.Advance(TimeSpan.FromMinutes(5) - TimeSpan.FromTicks(1));
                Check((await ReadAsync<OperatorSessionList>(client, sessions, owner)).Recent, "Recent sign-in expired early.");
                clock.Advance(TimeSpan.FromTicks(1));
                Check(!(await ReadAsync<OperatorSessionList>(client, sessions, owner)).Recent, "Stale sign-in remained recent.");
                request = new(current.Version);
                await ExpectAsync(client, HttpMethod.Post, rotate, HttpStatusCode.PreconditionRequired, owner, request);
                await ExpectAsync(client, HttpMethod.Post, Accounts, HttpStatusCode.PreconditionRequired, owner,
                    new OperatorAccountCreate("blocked-reader", SyntheticPassword, OperatorAccessContract.Reader));
                await ExpectAsync(client, HttpMethod.Post, revokeAll, HttpStatusCode.NoContent, owner, request);
                await ExpectAsync(client, HttpMethod.Get, sessions, HttpStatusCode.Unauthorized, owner);

                var limited = await ChallengeAsync(client, username, password, "verify");
                for (int i = 0; i < 5; i++)
                    await ExpectAsync(client, HttpMethod.Post, mfa, HttpStatusCode.Unauthorized,
                        body: new OperatorMfaSubmission(limited.ChallengeId, "invalid"));
                await ExpectAsync(client, HttpMethod.Post, mfa, HttpStatusCode.Gone,
                    body: new OperatorMfaSubmission(limited.ChallengeId, codes[1]));
                var throttled = false;
                for (int i = 0; i < 16 && !throttled; i++)
                {
                    using var response = await SendAsync(client, HttpMethod.Post, mfa,
                        body: new OperatorMfaSubmission(Guid.NewGuid(), "invalid"));
                    throttled = response.StatusCode == HttpStatusCode.TooManyRequests;
                }
                Check(throttled, "The MFA rate limit did not apply.");
            }
            finally { await app.StopAsync(); }
            Console.WriteLine("Session security tests passed (rotation, replay, revocation, recent authentication and throttling).");
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(directory)) Directory.Delete(directory, recursive: true);
        }
    }
}
