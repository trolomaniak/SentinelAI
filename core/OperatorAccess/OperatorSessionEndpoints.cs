using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Mvc;
using SentinelAI.Contracts.OperatorAccess;
using SentinelAI.Core.Auditing;
using SentinelAI.Core.Persistence;

namespace SentinelAI.Core.OperatorAccess;

internal static partial class OperatorAccessEndpoints
{
    private sealed class RequireRecentSignIn;

    private static void MapSessionSecurity(WebApplication app)
    {
        var group = app.MapGroup("/api/auth/sessions").RequireAuthorization(ReadPolicy);
        group.MapGet("", async (ClaimsPrincipal user, OperatorAccountStore store,
            OperatorSessionRegistry sessions, CancellationToken token) =>
        {
            if (!TryReadIdentity(user, out var current, out var id, out var version) ||
                await store.FindAsync(id, token) is not { Enabled: true } account || account.SecurityVersion != version)
                return Results.Unauthorized();
            return Results.Ok(new OperatorSessionList(account.Version, account.ProtectedTotpSecret is not null,
                sessions.IsRecent(current), sessions.List(id, version, current)));
        });
        group.MapPost("/{reference:guid}/revoke", (Guid reference, ClaimsPrincipal user, OperatorSessionRegistry sessions) =>
        {
            if (!TryReadIdentity(user, out var current, out var id, out var version)) return Results.Unauthorized();
            return sessions.RevokeOther(id, version, current, reference) ? Results.NoContent() : Results.NotFound();
        }).WithAudit("operator.sessions.revoke", "operator");
        group.MapPost("/revoke-all", async (ClaimsPrincipal user, OperatorAccountAction request,
            OperatorAccountStore store, OperatorSessionRegistry sessions, OperatorChallengeRegistry challenges, CancellationToken token) =>
        {
            if (!TryReadIdentity(user, out _, out var id, out var version) ||
                await store.FindAsync(id, token) is not { Enabled: true } account || account.SecurityVersion != version)
                return Results.Unauthorized();
            if (account.Version != request.ExpectedVersion) return Results.Conflict();
            var result = await store.RevokeSessionsAsync(id, request.ExpectedVersion, token);
            if (result is not { Outcome: OperatorAccountWriteOutcome.Saved, Account: { } updated }) return Results.Conflict();
            sessions.RevokeOlderOperatorVersions(id, updated.SecurityVersion);
            challenges.RevokeOlderOperatorVersions(id, updated.SecurityVersion);
            return Results.NoContent();
        }).WithAudit("operator.sessions.revoke", "operator").WithMetadata(new RequestSizeLimitAttribute(1024));
        group.MapPost("/recovery-codes", RotateAsync).WithAudit("operator.recovery.rotate", "operator")
            .WithMetadata(new RequestSizeLimitAttribute(1024)).RequireRateLimiting("operator-mfa");
    }

    private static async Task<IResult> RotateAsync(ClaimsPrincipal user, OperatorAccountAction request,
        OperatorAccountStore store, OperatorSessionRegistry sessions, CancellationToken token)
    {
        if (!TryReadIdentity(user, out var current, out var id, out var version)) return Results.Unauthorized();
        if (!sessions.IsRecent(current)) return Results.StatusCode(StatusCodes.Status428PreconditionRequired);
        var codes = OperatorMfa.GenerateRecoveryCodes();
        try
        {
            if (!await store.RotateRecoveryCodesAsync(id, version, request.ExpectedVersion, codes, token))
                return Results.Conflict();
            return Results.Ok(new OperatorRecoverySet(codes.Select(item => item.Code).ToArray()));
        }
        finally
        {
            foreach (var item in codes) CryptographicOperations.ZeroMemory(item.Hash);
        }
    }
}
