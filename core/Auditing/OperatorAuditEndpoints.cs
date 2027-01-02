using System.Globalization;
using Microsoft.Data.Sqlite;
using SentinelAI.Contracts.Auditing;
using SentinelAI.Core.OperatorAccess;

namespace SentinelAI.Core.Auditing;

internal static class OperatorAuditEndpoints
{
    internal const string Route = "/api/admin/audit";
    private static readonly object VerifiedActorKey = new();
    private static readonly TimeSpan CompletionTimeout = TimeSpan.FromSeconds(3);

    internal static void MapOperatorAudit(this WebApplication app)
    {
        app.MapGet(Route, ReadAsync).RequireAuthorization();
    }

    internal static RouteHandlerBuilder WithAudit(this RouteHandlerBuilder builder, string action,
        string? targetKind = null, string? targetRouteKey = null)
    {
        if (!AuditContract.IsAction(action) || targetKind is not null && !AuditContract.IsTargetKind(targetKind) ||
            targetRouteKey is not null && targetKind is null)
            throw new ArgumentException("Invalid audit operation registration.", nameof(action));
        return builder.WithMetadata(new AuditOperation(action, targetKind, targetRouteKey));
    }

    internal static void NoteVerifiedActor(HttpContext context, AuditActor actor) => context.Items[VerifiedActorKey] = actor;

    internal static async Task RecordAsync(HttpContext context, Func<Task> next)
    {
        if (context.GetEndpoint()?.Metadata.GetMetadata<AuditOperation>() is not { } operation)
        {
            await next();
            return;
        }

        var authenticationAttempt = operation.Action is "auth.login" or "auth.mfa";
        var actor = authenticationAttempt ? null : OperatorAccessEndpoints.ReadAuditActor(context.User);
        if (actor is null && !authenticationAttempt)
        {
            // Unauthenticated access to ordinary routes cannot consume operator audit retention.
            await next();
            return;
        }

        var audit = context.RequestServices.GetRequiredService<OperatorAuditStore>();
        var logger = context.RequestServices.GetRequiredService<ILogger<OperatorAuditStore>>();
        Guid eventId;
        try
        {
            var targetId = operation.TargetRouteKey is { } key &&
                Guid.TryParse(context.Request.RouteValues[key]?.ToString(), out var id) && id != Guid.Empty ? id : (Guid?)null;
            eventId = await audit.BeginAsync(operation.Action, operation.TargetKind, targetId, actor, context.RequestAborted);
        }
        catch (Exception exception) when (IsAuditStorageFailure(exception))
        {
            logger.LogWarning("Unable to write the audit entry for operation {Action}.", operation.Action);
            if (operation.Action == "auth.logout") await next();
            else context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            return;
        }

        var outcome = "failed";
        int? status = null;
        try
        {
            await next();
            if (context.RequestAborted.IsCancellationRequested)
            {
                outcome = "interrupted";
            }
            else
            {
                status = context.Response.StatusCode;
                outcome = status switch
                {
                    StatusCodes.Status202Accepted => "accepted",
                    >= 200 and < 300 => "succeeded",
                    >= 400 and < 500 => "rejected",
                    _ => "failed"
                };
            }
        }
        catch (OperationCanceledException) when (context.RequestAborted.IsCancellationRequested)
        {
            outcome = "interrupted";
            throw;
        }
        finally
        {
            if (context.Items.TryGetValue(VerifiedActorKey, out var verified) && verified is AuditActor verifiedActor)
                actor = verifiedActor;
            using var timeout = new CancellationTokenSource(CompletionTimeout);
            try
            {
                if (!await audit.CompleteAsync(eventId, outcome, status, actor, timeout.Token))
                    logger.LogWarning("Unable to finalize the audit entry for operation {Action}.", operation.Action);
            }
            catch (Exception exception) when (IsAuditStorageFailure(exception) || exception is OperationCanceledException)
            {
                logger.LogWarning("Unable to finalize the audit entry for operation {Action}.", operation.Action);
            }
        }
    }

    private static async Task<IResult> ReadAsync(HttpContext context, OperatorAuditStore audit, CancellationToken token)
    {
        var includeExtended = context.Request.Headers.TryGetValue(AuditContract.CatalogHeader, out var catalog) &&
            catalog.Count == 1 && catalog[0] == AuditContract.ExtendedCatalog;
        var includePolicy = context.Request.Headers.TryGetValue(AuditContract.PolicyCatalogHeader, out var policy) &&
            policy.Count == 1 && policy[0] == "1";
        var includeOperations = includeExtended && context.Request.Headers.TryGetValue(AuditContract.OperationsCatalogHeader, out var operations) &&
            operations.Count == 1 && operations[0] == AuditContract.OperationsCatalog;
        var includeRecovery = context.Request.Headers.TryGetValue(AuditContract.RecoveryHeader, out var recovery) &&
            recovery.Count == 1 && recovery[0] == "1";
        var includeTickets = includeOperations && context.Request.Headers.TryGetValue(AuditContract.TicketPolicyHeader, out var tickets) &&
            tickets.Count == 1 && tickets[0] == "1";
        var query = context.Request.Query;
        if (query.Any(item => item.Key is not ("limit" or "before" or "action") || item.Value.Count != 1))
            return Results.BadRequest();

        var limit = AuditContract.DefaultPageSize;
        if (query.TryGetValue("limit", out var rawLimit) &&
            (!int.TryParse(rawLimit[0], NumberStyles.None, CultureInfo.InvariantCulture, out limit) ||
             limit is < 1 or > AuditContract.MaximumPageSize))
            return Results.BadRequest();

        long? before = null;
        if (query.TryGetValue("before", out var rawBefore))
        {
            if (!long.TryParse(rawBefore[0], NumberStyles.None, CultureInfo.InvariantCulture, out var cursor) || cursor <= 0)
                return Results.BadRequest();
            before = cursor;
        }

        string? action = null;
        if (query.TryGetValue("action", out var rawAction))
        {
            action = rawAction[0];
            if (!AuditContract.IsAction(action) || !includeRecovery && action == "operator.recovery.rotate" ||
                !includeTickets && action == "ticket.policy" ||
                !includePolicy && action == "risk.policy" || !includeExtended && AuditContract.IsExtendedAction(action!) ||
                !includeOperations && AuditContract.IsOperationsAction(action!)) return Results.BadRequest();
        }

        return Results.Ok(await audit.ReadAsync(limit, before, action, token, includeExtended, includeOperations, includePolicy, includeTickets, includeRecovery));
    }

    private static bool IsAuditStorageFailure(Exception exception) =>
        exception is SqliteException or IOException or InvalidOperationException or UnauthorizedAccessException;

    private sealed record AuditOperation(string Action, string? TargetKind, string? TargetRouteKey);
}
