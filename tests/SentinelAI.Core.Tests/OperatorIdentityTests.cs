using System.Net;
using System.Net.Http.Json;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using SentinelAI.Contracts.OperatorAccess;
using SentinelAI.Core.Auditing;
using SentinelAI.Core.Persistence;

internal static partial class OperatorAccessApiTests
{
    internal static async Task VerifyIdentityAsync(string username, string password)
    {
        const string login = "/api/auth/login";
        const string change = "/api/auth/change-password";
        const string temporary = "Synthetic-reset-password-76!";
        const string personal = "Synthetic-personal-password-76!";
        const string name = "synthetic-identity";
        var directory = Path.Combine(Path.GetTempPath(), $"sentinelai-identity-{Guid.NewGuid():N}");
        var clock = new OperatorTestTime();
        try
        {
            await using (var app = Build(directory, clock))
            {
                using var client = await StartAsync(app);
                var admin = await LoginAsync(client, username, password);
                var user = await CreateAsync(client, admin, name, OperatorAccessContract.Reader);
                var path = $"{Accounts}/{user.AccountId:D}";
                await ExpectAsync(client, HttpMethod.Put, path, HttpStatusCode.BadRequest, admin,
                    new OperatorAccountUpdate(user.Version, user.Role, true, "one\ntwo"));
                await ExpectAsync(client, HttpMethod.Put, path, HttpStatusCode.OK, admin,
                    new OperatorAccountUpdate(user.Version, user.Role, true, "Alex Kowalski"));
                await ExpectAsync(client, HttpMethod.Post, path + "/password", HttpStatusCode.OK, admin,
                    new OperatorPasswordReset(user.Version + 1, temporary));
                var updated = (await ReadAsync<OperatorAccountList>(client, Accounts, admin)).Items.Single(x => !x.IsOwner);
                Check(updated is { DisplayName: "Alex Kowalski", MustChangePassword: true, LastSignInUtc: null },
                    "A reset or profile edit was lost.");
                await ExpectAsync(client, HttpMethod.Post, login, HttpStatusCode.PreconditionRequired,
                    body: new { username = name, password = temporary });
                await ExpectAsync(client, HttpMethod.Post, change, HttpStatusCode.BadRequest,
                    body: new { username = name, password = temporary, newPassword = temporary });
                using var pending = await SendAsync(client, HttpMethod.Post, change,
                    body: new { username = name, password = temporary, newPassword = personal });
                var challenge = (await pending.Content.ReadFromJsonAsync<OperatorChallengeResponse>())!;
                Check(pending.StatusCode == HttpStatusCode.Accepted && challenge.Mode == "enroll",
                    "Password rotation skipped enrollment.");
                await ExpectAsync(client, HttpMethod.Post, "/api/auth/mfa", HttpStatusCode.Unauthorized,
                    body: new OperatorMfaSubmission(challenge.ChallengeId, "invalid"));
                var store = app.Services.GetRequiredService<OperatorAccountStore>();
                Check((await store.FindAsync(user.AccountId))!.MustChangePassword,
                    "An unverified factor completed the change.");
                var token = await FinishAsync(client, challenge, Code(challenge.Secret!, clock.GetUtcNow()));
                await ExpectAsync(client, HttpMethod.Get, "/api/admin/me", HttpStatusCode.OK, token);
                var changed = (await store.FindAsync(user.AccountId))!;
                Check(!changed.MustChangePassword && changed.LastSignInUtc.HasValue &&
                    changed.DisplayName == updated.DisplayName, "Verified rotation lost profile or sign-in metadata.");
                var audit = await app.Services.GetRequiredService<OperatorAuditStore>().ReadAsync(10, null, "operator.password");
                Check(audit.Items.Any(x => x.TargetId == user.AccountId && x.Actor?.AccountId == user.AccountId &&
                    x.Outcome == "succeeded"), "Self-service password change was not audited.");
                await ExpectAsync(client, HttpMethod.Post, login, HttpStatusCode.Unauthorized,
                    body: new { username = name, password = temporary });
                // A failed password on one account must never lock a different account.
                var owner = (await store.FindByUsernameAsync(username))!;
                for (int i = 0; i < 5; i++)
                    Check(!await store.AcceptPasswordResultAsync(owner, false, clock.GetUtcNow(), default),
                        "An invalid password passed.");
                await app.StopAsync();
            }
            await using (var app = Build(directory, clock))
            {
                using var client = await StartAsync(app);
                await ExpectAsync(client, HttpMethod.Post, login, HttpStatusCode.Unauthorized, body: new { username, password });
                await ChallengeAsync(client, name, personal, "verify");
                clock.Advance(TimeSpan.FromMinutes(5) - TimeSpan.FromTicks(1));
                await ExpectAsync(client, HttpMethod.Post, login, HttpStatusCode.Unauthorized, body: new { username, password });
                clock.Advance(TimeSpan.FromTicks(1));
                var oldToken = await LoginAsync(client, username, password);
                using var rotated = await SendAsync(client, HttpMethod.Post, change, body: new { username, password, newPassword = personal });
                var newToken = await AccessTokenAsync(rotated, HttpStatusCode.OK);
                await ExpectAsync(client, HttpMethod.Get, "/api/admin/me", HttpStatusCode.Unauthorized, oldToken);
                await ExpectAsync(client, HttpMethod.Get, "/api/admin/me", HttpStatusCode.OK, newToken);
                var store = app.Services.GetRequiredService<OperatorAccountStore>();
                var owner = (await store.FindByUsernameAsync(username))!;
                for (int i = 0; i < 4; i++)
                    await store.AcceptPasswordResultAsync(owner, false, clock.GetUtcNow(), default);
                clock.Advance(TimeSpan.FromMinutes(15));
                await store.AcceptPasswordResultAsync(owner, false, clock.GetUtcNow(), default);
                Check(await store.AcceptPasswordResultAsync(owner, true, clock.GetUtcNow(), default),
                    "Failures at the edge of a new window locked the account.");
                await app.StopAsync();
            }
            Console.WriteLine("Operator identity checks passed (reset, MFA, audit, display names, session revocation and lockout boundaries).");
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(directory)) Directory.Delete(directory, recursive: true);
        }
    }
}
