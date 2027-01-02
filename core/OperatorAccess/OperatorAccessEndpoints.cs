using System.Globalization;
using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.BearerToken;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using SentinelAI.Contracts.Auditing;
using SentinelAI.Contracts.OperatorAccess;
using SentinelAI.Core.Auditing;
using SentinelAI.Core.Persistence;

namespace SentinelAI.Core.OperatorAccess;

internal static partial class OperatorAccessEndpoints
{
    internal const string ReadPolicy = "operator-read";
    internal const string WorkPolicy = "operator-response";
    internal const string AccountRoute = "/api/admin/operators";
    private const string SessionClaim = "sentinelai:session";
    private const string AccountClaim = "sentinelai:account";
    private const string SecurityVersionClaim = "sentinelai:security-version";
    private sealed class PasswordChange;
    private const int AccountRequestLimit = 16 * 1024;

    internal static void MapOperatorAccess(this WebApplication app)
    {
        app.MapPost("/api/auth/login", SignInAsync).AllowAnonymous().RequireRateLimiting("login").WithAudit("auth.login")
            .WithMetadata(new RequestSizeLimitAttribute(AccountRequestLimit));
        app.MapPost("/api/auth/change-password", SignInAsync).AllowAnonymous().RequireRateLimiting("login").WithAudit("auth.login")
            .WithMetadata(new PasswordChange(), new RequestSizeLimitAttribute(AccountRequestLimit));
        app.MapPost("/api/auth/mfa", VerifyMfaAsync).AllowAnonymous().RequireRateLimiting("operator-mfa").WithAudit("auth.mfa")
            .WithMetadata(new RequestSizeLimitAttribute(2048));
        app.MapPost("/api/auth/logout", (ClaimsPrincipal user, OperatorSessionRegistry sessions) =>
        {
            if (TryReadIdentity(user, out var session, out _, out _)) sessions.Revoke(session);
            return Results.NoContent();
        }).RequireAuthorization(ReadPolicy).WithAudit("auth.logout").WithMetadata(new RequestSizeLimitAttribute(1024));

        app.MapGet("/api/admin/me", (ClaimsPrincipal user) => Results.Ok(new
        {
            username = user.Identity?.Name,
            role = user.FindFirstValue(ClaimTypes.Role)
        })).RequireAuthorization(ReadPolicy);

        MapSessionSecurity(app);
        var accounts = app.MapGroup(AccountRoute).RequireAuthorization();
        accounts.AddEndpointFilter(async (context, next) =>
        {
            var http = context.HttpContext;
            if (HttpMethods.IsGet(http.Request.Method) || http.GetEndpoint()?.Metadata.GetMetadata<RequireRecentSignIn>() is null)
                return await next(context);
            var sessions = http.RequestServices.GetRequiredService<OperatorSessionRegistry>();
            return TryReadIdentity(http.User, out var current, out _, out _) && sessions.IsRecent(current)
                ? await next(context) : Results.StatusCode(StatusCodes.Status428PreconditionRequired);
        });
        accounts.MapGet("", async (OperatorAccountStore store, OperatorSessionRegistry sessions, CancellationToken token) =>
            Results.Ok(new OperatorAccountList((await store.ListAsync(token)).Select(account => ToSummary(account, sessions)).ToArray())));

        accounts.MapPost("", CreateAccountAsync).WithMetadata(new RequireRecentSignIn()).WithAudit("operator.create", "operator")
            .WithMetadata(new RequestSizeLimitAttribute(AccountRequestLimit));
        accounts.MapPut("/{accountId:guid}", (Guid accountId, OperatorAccountUpdate? request, ClaimsPrincipal user,
            OperatorAccountStore store, OperatorSessionRegistry sessions, OperatorChallengeRegistry challenges, CancellationToken token) =>
        {
            if (request is not { ExpectedVersion: > 0, Enabled: { } enabled } || !OperatorAccessContract.IsRole(request.Role) ||
                !OperatorAccessContract.IsDisplayName(request.DisplayName))
                return Task.FromResult(Results.BadRequest());
            return ChangeAccountAsync(accountId, user, sessions, challenges,
                actor => store.UpdateAsync(accountId, request.ExpectedVersion, request.Role!, enabled, token, actor, request.DisplayName));
        }).WithMetadata(new RequireRecentSignIn()).WithAudit("operator.access", "operator", "accountId").WithMetadata(new RequestSizeLimitAttribute(1024));

        accounts.MapPost("/{accountId:guid}/password", ResetPasswordAsync).WithMetadata(new RequireRecentSignIn()).WithAudit("operator.password", "operator", "accountId")
            .WithMetadata(new RequestSizeLimitAttribute(AccountRequestLimit));
        accounts.MapPost("/{accountId:guid}/mfa/reset", (Guid accountId, OperatorAccountAction? request, ClaimsPrincipal user,
            OperatorAccountStore store, OperatorSessionRegistry sessions, OperatorChallengeRegistry challenges, CancellationToken token) =>
        {
            if (request is not { ExpectedVersion: > 0 }) return Task.FromResult(Results.BadRequest());
            return ChangeAccountAsync(accountId, user, sessions, challenges,
                actor => store.ResetMfaAsync(accountId, request.ExpectedVersion, token, actor));
        }).WithMetadata(new RequireRecentSignIn()).WithAudit("operator.mfa.reset", "operator", "accountId").WithMetadata(new RequestSizeLimitAttribute(1024));
        accounts.MapPost("/{accountId:guid}/sessions/revoke", (Guid accountId, OperatorAccountAction? request, ClaimsPrincipal user,
            OperatorAccountStore store, OperatorSessionRegistry sessions, OperatorChallengeRegistry challenges, CancellationToken token) =>
        {
            if (request is not { ExpectedVersion: > 0 }) return Task.FromResult(Results.BadRequest());
            return ChangeAccountAsync(accountId, user, sessions, challenges,
                actor => store.RevokeSessionsAsync(accountId, request.ExpectedVersion, token, actor));
        }).WithAudit("operator.sessions.revoke", "operator", "accountId").WithMetadata(new RequestSizeLimitAttribute(1024));
    }

    internal static AuditActor? ReadAuditActor(ClaimsPrincipal user) =>
        user.Identity?.IsAuthenticated == true && TryReadIdentity(user, out _, out var account, out _) &&
        user.FindFirstValue(ClaimTypes.Role) is { } role && OperatorAccessContract.IsRole(role)
            ? new AuditActor(account, user.Identity.Name, role) : null;

    internal static async Task ValidateSessionAsync(HttpContext context, Func<Task> next)
    {
        if (context.User.Identity?.IsAuthenticated == true)
        {
            var store = context.RequestServices.GetRequiredService<OperatorAccountStore>();
            var sessions = context.RequestServices.GetRequiredService<OperatorSessionRegistry>();
            if (!TryReadIdentity(context.User, out var session, out var accountId, out var securityVersion) ||
                !sessions.IsActive(session, accountId, securityVersion) ||
                await store.FindAsync(accountId, context.RequestAborted) is not { Enabled: true } account ||
                account.SecurityVersion != securityVersion || account.Role != context.User.FindFirstValue(ClaimTypes.Role))
            {
                context.User = new ClaimsPrincipal(new ClaimsIdentity());
                context.Features.Set<IAuthenticateResultFeature>(null);
            }
        }
        await next();
    }

    private static async Task<IResult> SignInAsync(OperatorLoginRequest? request, HttpContext context, OperatorAccountStore store,
        OperatorPasswordVerifier passwords, OperatorSessionRegistry sessions, OperatorChallengeRegistry challenges,
        IOperatorMfaSecretProtection protection, TimeProvider time, CancellationToken token)
    {
        var username = request?.Username?.Trim() ?? string.Empty;
        var password = request?.Password ?? string.Empty;
        // Existing bootstrap credentials predate the field limits for new accounts. Login is bounded by the request size.
        if (username.Length == 0 || password.Length == 0) return Results.Unauthorized();

        var account = await store.FindByUsernameAsync(username, token);
        var verification = passwords.Verify(account, password);
        if (account is not { Enabled: true } || !await store.AcceptPasswordResultAsync(account,
                verification != PasswordVerificationResult.Failed, time.GetUtcNow(), token))
            return Results.Unauthorized();

        string? replacement = null;
        if (context.GetEndpoint()?.Metadata.GetMetadata<PasswordChange>() is not null)
        {
            if (!OperatorAccessContract.IsNewPassword(request?.NewPassword) || password == request.NewPassword)
                return Results.BadRequest();
            replacement = passwords.Hash(account.Username, request.NewPassword);
        }
        else if (account.MustChangePassword)
            return Results.StatusCode(StatusCodes.Status428PreconditionRequired);
        if (verification == PasswordVerificationResult.SuccessRehashNeeded)
            await store.TryUpgradePasswordHashAsync(account, passwords.Hash(account.Username, password), token);
        OperatorAuditEndpoints.NoteVerifiedActor(context, new AuditActor(account.AccountId, account.Username, account.Role));

        if (account.ProtectedTotpSecret is not null)
        {
            var pending = challenges.TryCreate(account.AccountId, account.SecurityVersion, OperatorChallengeKind.Login,
                pendingPasswordHash: replacement);
            return pending is null ? Results.StatusCode(429) : Results.Json(
                new { ChallengeId = pending.Ticket, Mode = "verify", pending.ExpiresUtc }, statusCode: 202);
        }
        if (account.MfaEnrollmentRequired || request?.EnrollMfa == true)
        {
            if (!protection.IsSupported) return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
            return CreateEnrollmentChallenge(account, challenges, replacement);
        }

        if (replacement is not null)
        {
            var changed = await ChangeOwnPasswordAsync(context, store, sessions, challenges, account, replacement, time, token);
            if (changed is null) return Results.Unauthorized();
            account = changed;
        }
        return await IssueSessionAsync(account, store, sessions, time, token);
    }

    private static async Task<OperatorAccount?> ChangeOwnPasswordAsync(HttpContext context, OperatorAccountStore store,
        OperatorSessionRegistry sessions, OperatorChallengeRegistry challenges, OperatorAccount account,
        string replacement, TimeProvider time, CancellationToken token)
    {
        var audit = context.RequestServices.GetRequiredService<OperatorAuditStore>();
        var actor = new AuditActor(account.AccountId, account.Username, account.Role);
        var entry = await audit.BeginAsync("operator.password", "operator", account.AccountId, actor, token);
        var result = await store.ResetPasswordAsync(account.AccountId, account.Version, replacement, token,
            selfChangeUtc: time.GetUtcNow());
        var changed = result.Outcome == OperatorAccountWriteOutcome.Saved ? result.Account : null;
        if (changed is not null)
        {
            sessions.RevokeOlderOperatorVersions(account.AccountId, changed.SecurityVersion);
            challenges.RevokeOlderOperatorVersions(account.AccountId, changed.SecurityVersion);
        }
        await audit.CompleteAsync(entry, changed is null ? "rejected" : "succeeded", changed is null ? 401 : 200,
            actor, CancellationToken.None);
        return changed;
    }

    private static IResult CreateEnrollmentChallenge(OperatorAccount account, OperatorChallengeRegistry challenges, string? replacement)
    {
        var secret = OperatorMfa.GenerateSecret();
        var recoveryCodes = OperatorMfa.GenerateRecoveryCodes();
        var hashes = recoveryCodes.Select(item => item.Hash).ToArray();
        try
        {
            var pending = challenges.TryCreate(account.AccountId, account.SecurityVersion, OperatorChallengeKind.Enrollment, secret, hashes, replacement);
            return pending is null ? Results.StatusCode(429) : Results.Json(
                new OperatorChallengeResponse(pending.Ticket, "enroll", pending.ExpiresUtc, OperatorMfa.EncodeSecret(secret),
                    recoveryCodes.Select(item => item.Code).ToArray(), OperatorTotpContract.EnrollmentProfile), statusCode: 202);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
            foreach (var hash in hashes) CryptographicOperations.ZeroMemory(hash);
        }
    }

    private static async Task<IResult> VerifyMfaAsync(OperatorMfaSubmission? request, HttpContext context, OperatorAccountStore store,
        OperatorSessionRegistry sessions, OperatorChallengeRegistry challenges, TimeProvider time, CancellationToken token)
    {
        if (request is not { Code.Length: > 0 and <= 128 } || request.ChallengeId == Guid.Empty)
            return Results.Unauthorized();
        using var attempt = challenges.TryBeginAttempt(request.ChallengeId);
        if (attempt is null) return Results.StatusCode(StatusCodes.Status410Gone);
        var account = await store.FindAsync(attempt.AccountId, token);
        if (account is not { Enabled: true } || account.SecurityVersion != attempt.SecurityVersion)
        {
            attempt.TryConsume();
            return Results.StatusCode(StatusCodes.Status410Gone);
        }

        var enrolling = attempt.Kind == OperatorChallengeKind.Enrollment;
        var changes = (enrolling ? 1 : 0) + (attempt.PendingPasswordHash is null ? 0 : 1);
        if (account.SecurityVersion > long.MaxValue - changes || account.Version > long.MaxValue - changes)
            return Results.StatusCode(StatusCodes.Status410Gone);
        var session = sessions.TryCreate(account.AccountId, account.SecurityVersion + changes);
        if (session is null) return Results.StatusCode(StatusCodes.Status429TooManyRequests);

        var handedOff = false;
        try
        {
            var now = time.GetUtcNow();
            if (enrolling)
            {
                if (!OperatorMfa.TryVerifyTotp(attempt.PendingSecret.Span, request.Code, now, out var firstStep))
                    return Results.Unauthorized();
                if (!attempt.TryConsume()) return Results.StatusCode(StatusCodes.Status410Gone);
                var enrolled = await store.EnrollMfaAsync(account.AccountId, account.SecurityVersion, attempt.PendingSecret,
                    firstStep, attempt.PendingRecoveryHashes, token);
                if (enrolled is null) return Results.StatusCode(StatusCodes.Status410Gone);
                account = enrolled;
                sessions.RevokeOlderOperatorVersions(account.AccountId, account.SecurityVersion);
                challenges.RevokeOlderOperatorVersions(account.AccountId, account.SecurityVersion);
            }
            else if (!await VerifyConfiguredFactorAsync(account, request.Code, now, attempt, store, token))
            {
                return Results.Unauthorized();
            }

            OperatorAuditEndpoints.NoteVerifiedActor(context, new AuditActor(account.AccountId, account.Username, account.Role));
            if (attempt.PendingPasswordHash is { } replacement)
            {
                var changed = await ChangeOwnPasswordAsync(context, store, sessions, challenges, account, replacement, time, token);
                if (changed is null) return Results.StatusCode(StatusCodes.Status410Gone);
                account = changed;
            }
            handedOff = true;
            return await IssueSessionAsync(account, store, sessions, time, token, session);
        }
        finally
        {
            if (!handedOff) sessions.Revoke(session.SessionId);
        }
    }

    private static async Task<bool> VerifyConfiguredFactorAsync(OperatorAccount account, string code, DateTimeOffset now,
        OperatorChallengeAttempt attempt, OperatorAccountStore store, CancellationToken token)
    {
        if (OperatorMfa.TryHashRecoveryCode(code, out var recoveryHash))
        {
            try
            {
                return await store.TryConsumeRecoveryCodeAsync(account.AccountId, account.SecurityVersion,
                    recoveryHash!, token, attempt.TryConsume);
            }
            finally { CryptographicOperations.ZeroMemory(recoveryHash!); }
        }

        var secret = store.TryUnprotectMfaSecret(account);
        if (secret is null) return false;
        try
        {
            return OperatorMfa.TryVerifyTotp(secret, code, now, out var step) && step > account.LastTotpStep &&
                attempt.TryConsume() && await store.TryAcceptTotpAsync(account.AccountId, account.SecurityVersion, step, token);
        }
        finally { CryptographicOperations.ZeroMemory(secret); }
    }

    private static async Task<IResult> IssueSessionAsync(OperatorAccount account, OperatorAccountStore store,
        OperatorSessionRegistry sessions, TimeProvider time, CancellationToken token, OperatorSession? session = null)
    {
        session ??= sessions.TryCreate(account.AccountId, account.SecurityVersion);
        if (session is null) return Results.StatusCode(StatusCodes.Status429TooManyRequests);
        var issued = false;
        try
        {
            if (!await store.RecordSignInAsync(account.AccountId, account.SecurityVersion, time.GetUtcNow(), token))
                return Results.Unauthorized();
            var identity = new ClaimsIdentity(
                [new Claim(ClaimTypes.NameIdentifier, account.Username), new Claim(ClaimTypes.Name, account.Username),
                 new Claim(AccountClaim, account.AccountId.ToString("D")),
                 new Claim(ClaimTypes.Role, account.Role), new Claim(SessionClaim, session.SessionId.ToString("D")),
                 new Claim(SecurityVersionClaim, account.SecurityVersion.ToString(CultureInfo.InvariantCulture))],
                BearerTokenDefaults.AuthenticationScheme);
            var result = Results.SignIn(new ClaimsPrincipal(identity), authenticationScheme: BearerTokenDefaults.AuthenticationScheme);
            issued = true;
            return result;
        }
        finally
        {
            if (!issued) sessions.Revoke(session.SessionId);
        }
    }

    private static async Task<IResult> CreateAccountAsync(OperatorAccountCreate? request, ClaimsPrincipal user, OperatorAccountStore store,
        OperatorPasswordVerifier passwords, OperatorSessionRegistry sessions, CancellationToken token)
    {
        if (request is null || !OperatorAccessContract.IsNewUsername(request.Username) ||
            !OperatorAccessContract.IsNewPassword(request.Password) || !OperatorAccessContract.IsRole(request.Role))
            return Results.BadRequest();
        if (ReadMutationActor(user) is not { } actor) return Results.Unauthorized();
        var hash = passwords.Hash(request.Username!, request.Password!);
        var result = await store.CreateAsync(request.Username!, hash, request.Role!, token, actor);
        return WriteResult(result, sessions);
    }

    private static Task<IResult> ResetPasswordAsync(Guid accountId, OperatorPasswordReset? request, ClaimsPrincipal user,
        OperatorAccountStore store, OperatorPasswordVerifier passwords, OperatorSessionRegistry sessions,
        OperatorChallengeRegistry challenges, CancellationToken token)
    {
        if (request is not { ExpectedVersion: > 0 } || !OperatorAccessContract.IsNewPassword(request.Password))
            return Task.FromResult(Results.BadRequest());
        return ChangeAccountAsync(accountId, user, sessions, challenges,
            actor => store.ResetPasswordAsync(accountId, request.ExpectedVersion,
                passwords.Hash(accountId.ToString("D"), request.Password!), token, actor));
    }

    private static async Task<IResult> ChangeAccountAsync(Guid accountId, ClaimsPrincipal user,
        OperatorSessionRegistry sessions, OperatorChallengeRegistry challenges,
        Func<OperatorMutationActor, Task<OperatorAccountWriteResult>> mutation)
    {
        if (ReadMutationActor(user) is not { } actor) return Results.Unauthorized();
        var result = await mutation(actor);
        if (result is { Outcome: OperatorAccountWriteOutcome.Saved, Account: { } updated })
        {
            sessions.RevokeOlderOperatorVersions(accountId, updated.SecurityVersion);
            challenges.RevokeOlderOperatorVersions(accountId, updated.SecurityVersion);
        }
        return WriteResult(result, sessions);
    }

    private static IResult WriteResult(OperatorAccountWriteResult result, OperatorSessionRegistry sessions) => result.Outcome switch
    {
        OperatorAccountWriteOutcome.Saved => Results.Ok(ToSummary(result.Account!, sessions)),
        OperatorAccountWriteOutcome.NotFound => Results.NotFound(),
        OperatorAccountWriteOutcome.Rejected => Results.Forbid(),
        OperatorAccountWriteOutcome.Unauthorized => Results.Unauthorized(),
        _ => Results.Conflict()
    };

    private static OperatorAccountSummary ToSummary(OperatorAccount account, OperatorSessionRegistry sessions) =>
        new(account.AccountId, account.Username, account.Role, account.IsOwner, account.Enabled, account.MfaState, account.Version,
            sessions.CountActive(account.AccountId, account.SecurityVersion), account.LastSignInUtc,
            account.DisplayName, account.MustChangePassword);

    private static OperatorMutationActor? ReadMutationActor(ClaimsPrincipal user) =>
        TryReadIdentity(user, out _, out var account, out var version) ? new OperatorMutationActor(account, version) : null;

    private static bool TryReadIdentity(ClaimsPrincipal user, out Guid session, out Guid account, out long version)
    {
        var hasSession = Guid.TryParseExact(user.FindFirstValue(SessionClaim), "D", out session);
        var hasAccount = Guid.TryParseExact(user.FindFirstValue(AccountClaim), "D", out account);
        var hasVersion = long.TryParse(user.FindFirstValue(SecurityVersionClaim), NumberStyles.None, CultureInfo.InvariantCulture, out version);
        return hasSession && hasAccount && hasVersion;
    }

    private sealed record OperatorLoginRequest(string? Username, string? Password, bool EnrollMfa = false, string? NewPassword = null)
    {
        public override string ToString() => nameof(OperatorLoginRequest);
    }
}

internal sealed class OperatorPasswordVerifier(IPasswordHasher<AdminRecord> hasher)
{
    private static readonly AdminRecord UnknownAccount = new(string.Empty, string.Empty);
    private static readonly string UnknownHash = OperatorPasswordHasher.CreateDecoyHash();

    internal string Hash(string username, string password) => hasher.HashPassword(new AdminRecord(username, string.Empty), password);

    internal PasswordVerificationResult Verify(OperatorAccount? account, string password)
    {
        var record = account is null ? UnknownAccount : new AdminRecord(account.Username, account.PasswordHash);
        var result = hasher.VerifyHashedPassword(record, account?.PasswordHash ?? UnknownHash, password);
        return account is null ? PasswordVerificationResult.Failed : result;
    }
}
