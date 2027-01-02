using SentinelAI.Core.OperatorAccess;
using System.Globalization;
using System.Security.Claims;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.Sqlite;
using SentinelAI.Contracts.ResponseCases;
using SentinelAI.Contracts.SecurityEvents;
using SentinelAI.Core.Persistence;
using SentinelAI.Core.Auditing;

namespace SentinelAI.Core;

internal static class ResponseCaseEndpoints
{
    internal const string TicketRoute = "/api/admin/tickets";
    internal const string Route = "/api/admin/response-cases";
    private static readonly JsonSerializerOptions InputJson = new(JsonSerializerDefaults.Web)
    {
        AllowDuplicateProperties = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true,
        RespectNullableAnnotations = true,
        PropertyNameCaseInsensitive = false,
        NumberHandling = JsonNumberHandling.Strict,
        MaxDepth = 8
    };

    internal static void MapResponseCaseEndpoints(this WebApplication app)
    {
        MapWorkspace(app, legacy: true);
        MapWorkspace(app, legacy: false);
        var automation = app.MapGroup(TicketRoute + "/automation").RequireAuthorization();
        automation.MapGet("", (HttpContext context, ResponseCaseStore cases, CancellationToken token) =>
            context.Request.Query.Count == 0 ? ReadAsync(app.Logger, () => cases.GetPolicyAsync(token))
                : Task.FromResult<IResult>(Results.BadRequest()));
        automation.MapPut("", (HttpContext context, ResponseCaseStore cases, CancellationToken token) =>
            WriteResponseAsync<TicketAutomationPolicy>(context, app.Logger, async (input, _) =>
            {
                if (!input.IsValid()) return Results.BadRequest();
                var saved = await cases.SavePolicyAsync(input, token);
                return saved is null ? Results.Conflict() : Results.Ok(saved);
            }, token)).WithMetadata(new RequestSizeLimitAttribute(ResponseCaseContract.MaximumRequestBytes))
            .WithAudit("ticket.policy", "case");
    }

    private static void MapWorkspace(WebApplication app, bool legacy)
    {
        var group = app.MapGroup(legacy ? Route : TicketRoute).RequireAuthorization(OperatorAccessEndpoints.WorkPolicy);
        if (legacy)
        {
            group.AddEndpointFilter(async (context, next) =>
            {
                var result = await next(context);
                return (result as IValueHttpResult)?.Value switch
                {
                    ResponseCaseDetail detail => Results.Ok(LegacyDetail(detail)),
                    ResponseCaseVerificationWorkspace workspace =>
                        Results.Ok(workspace with { Detail = LegacyDetail(workspace.Detail) }),
                    _ => result
                };
            });
        }
        else
        {
            group.MapGet("/{caseId:guid}/history", async (Guid caseId, HttpContext context,
                ResponseCaseStore cases, CancellationToken token) =>
            {
                var query = context.Request.Query;
                long? before = null;
                if (caseId == Guid.Empty) return Results.BadRequest();
                if (query.Count != 0)
                {
                    if (query.Count != 1 || !query.TryGetValue("before", out var value) || value.Count != 1 ||
                        !long.TryParse(value[0], NumberStyles.None, CultureInfo.InvariantCulture, out var version) ||
                        version < 1) return Results.BadRequest();
                    before = version;
                }
                return await ReadAsync(app.Logger, () => cases.HistoryAsync(caseId, before, token));
            });
        }
        group.MapGet("", async (HttpContext context, ResponseCaseStore cases, CancellationToken cancellationToken) =>
        {
            if (!TryReadQuery(context.Request.Query, out var query) ||
                legacy && (query.Queue is not null || query.Priority is not null || query.Status is "waiting" or "resolved")) return Results.BadRequest();
            return await ReadAsync(app.Logger, () => cases.ListAsync(query.Search, query.Status, query.Overdue,
                query.Offset, query.Limit, cancellationToken, legacy, query.Priority, query.Queue,
                context.User.FindFirstValue(ClaimTypes.NameIdentifier)));
        });
        group.MapGet("/{caseId:guid}", async (Guid caseId, HttpContext context, ResponseCaseStore cases, CancellationToken cancellationToken) =>
        {
            if (caseId == Guid.Empty || context.Request.Query.Count != 0) return Results.BadRequest();
            return await ReadAsync(app.Logger, () => cases.FindAsync(caseId, cancellationToken));
        });

        var requestLimit = new RequestSizeLimitAttribute(ResponseCaseContract.MaximumRequestBytes);
        group.MapPost("", (HttpContext context, ResponseCaseStore cases, CancellationToken cancellationToken) =>
            WriteAsync<ResponseCaseCreate>(context, app.Logger, (input, actor) => input.CaseId != Guid.Empty && Prepare(input.Case, legacy) is { } data
                ? cases.CreateAsync(input.CaseId, data, actor, cancellationToken) : null, cancellationToken)).WithMetadata(requestLimit).WithAudit("case.create", "case");
        group.MapPut("/{caseId:guid}", (Guid caseId, HttpContext context, ResponseCaseStore cases, CancellationToken cancellationToken) =>
            WriteAsync<ResponseCaseUpdate>(context, app.Logger, (input, actor) => ValidVersion(caseId, input.ExpectedVersion) && Prepare(input.Case, legacy) is { } data
                ? cases.UpdateAsync(caseId, input.ExpectedVersion, data, actor, cancellationToken) : null, cancellationToken)).WithMetadata(requestLimit).WithAudit("case.edit", "case", "caseId");

        group.MapPost("/{caseId:guid}/tasks", (Guid caseId, HttpContext context, ResponseCaseStore cases, CancellationToken cancellationToken) =>
            WriteTaskAsync(caseId, null, context, cases, app.Logger, cancellationToken)).WithMetadata(requestLimit).WithAudit("case.task.create", "case", "caseId");
        group.MapPut("/{caseId:guid}/tasks/{taskId:guid}", (Guid caseId, Guid taskId, HttpContext context, ResponseCaseStore cases,
            CancellationToken cancellationToken) => WriteTaskAsync(caseId, taskId, context, cases, app.Logger, cancellationToken))
            .WithMetadata(requestLimit).WithAudit("case.task.edit", "case", "caseId");

        group.MapPost("/{caseId:guid}/comments", (Guid caseId, HttpContext context, ResponseCaseStore cases, CancellationToken cancellationToken) =>
            WriteAsync<ResponseCommentWrite>(context, app.Logger, (input, actor) => ValidVersion(caseId, input.ExpectedVersion) &&
                ResponseCaseContract.IsComment(input.Text)
                ? cases.CommentAsync(caseId, input.ExpectedVersion, input.Text!.ReplaceLineEndings("\n").Trim(), actor, cancellationToken)
                : null, cancellationToken)).WithMetadata(requestLimit).WithAudit("case.comment", "case", "caseId");
        group.MapPut("/{caseId:guid}/links", (Guid caseId, HttpContext context, ResponseCaseStore cases, CancellationToken cancellationToken) =>
            WriteAsync<ResponseLinkWrite>(context, app.Logger, (input, actor) => ValidVersion(caseId, input.ExpectedVersion) &&
                ResponseCaseContract.IsLinkKind(input.Kind) && input.TargetId != Guid.Empty && input.Linked is { } linked
                ? cases.SetLinkAsync(caseId, input.ExpectedVersion, input.Kind!, input.TargetId, linked, actor, cancellationToken)
                : null, cancellationToken)).WithMetadata(requestLimit).WithAudit("case.links", "case", "caseId");

        group.MapGet("/{caseId:guid}/verification", async (Guid caseId, HttpContext context, ResponseCaseStore cases, CancellationToken cancellationToken) =>
        {
            if (caseId == Guid.Empty || context.Request.Query.Count != 0) return Results.BadRequest();
            return await ReadAsync(app.Logger, () => cases.FindVerificationAsync(caseId, cancellationToken));
        });
        group.MapPost("/{caseId:guid}/verification", (Guid caseId, HttpContext context, ResponseCaseStore cases, CancellationToken cancellationToken) =>
            WriteResponseAsync<ResponseCaseVerificationRequest>(context, app.Logger, async (input, actor) =>
            {
                if (!ValidVersion(caseId, input.ExpectedVersion) || input.AlertId == Guid.Empty) return Results.BadRequest();
                var result = await cases.RequestVerificationAsync(caseId, input.ExpectedVersion, input.AlertId, actor, cancellationToken);
                return WriteResult(result.Outcome, result.Workspace);
            }, cancellationToken)).WithMetadata(requestLimit).WithAudit("case.verify", "case", "caseId");
    }

    private static Task<IResult> WriteTaskAsync(Guid caseId, Guid? taskId, HttpContext context, ResponseCaseStore cases,
        ILogger logger, CancellationToken cancellationToken) => WriteAsync<ResponseTaskWrite>(context, logger, (input, actor) =>
        taskId != Guid.Empty && ValidVersion(caseId, input.ExpectedVersion) && Prepare(input.Task) is { } data
            ? cases.WriteTaskAsync(caseId, taskId, input.ExpectedVersion, data, actor, cancellationToken) : null, cancellationToken);

    private static async Task<IResult> ReadAsync<T>(ILogger logger, Func<Task<T>> read)
    {
        try
        {
            var value = await read();
            return value is null ? Results.NotFound() : Results.Ok(value);
        }
        catch (Exception error) when (IsStoreError(error))
        {
            logger.LogWarning("Response case read failed ({ErrorType}).", error.GetType().Name);
            return Results.StatusCode(StatusCodes.Status500InternalServerError);
        }
    }

    private static Task<IResult> WriteAsync<T>(HttpContext context, ILogger logger,
        Func<T, string, Task<ResponseCaseWriteResult>?> write, CancellationToken cancellationToken) where T : class
        => WriteResponseAsync<T>(context, logger, async (input, actor) =>
        {
            if (write(input, actor) is not { } operation) return Results.BadRequest();
            var result = await operation;
            return WriteResult(result.Outcome, result.Detail);
        }, cancellationToken);

    private static async Task<IResult> WriteResponseAsync<T>(HttpContext context, ILogger logger,
        Func<T, string, Task<IResult>> write, CancellationToken cancellationToken) where T : class
    {
        if (context.Request.Query.Count != 0) return Results.BadRequest();
        var actor = context.User.FindFirstValue(ClaimTypes.NameIdentifier);
        if (string.IsNullOrWhiteSpace(actor)) return Results.Unauthorized();
        var (input, errorStatus) = await AgentJsonRequestReader.ReadAsync<T>(context.Request,
            ResponseCaseContract.MaximumRequestBytes, InputJson, cancellationToken);
        if (errorStatus is { } status) return Results.StatusCode(status);
        try
        {
            return await write(input!, actor);
        }
        catch (Exception error) when (IsStoreError(error))
        {
            logger.LogWarning("Response case write failed ({ErrorType}).", error.GetType().Name);
            return Results.StatusCode(StatusCodes.Status500InternalServerError);
        }
    }

    private static IResult WriteResult<T>(ResponseCaseWriteOutcome outcome, T? value) where T : class => outcome switch
    {
        ResponseCaseWriteOutcome.Saved when value is not null => Results.Ok(value),
        ResponseCaseWriteOutcome.NotFound => Results.NotFound(),
        ResponseCaseWriteOutcome.Conflict => Results.Conflict(),
        ResponseCaseWriteOutcome.Capacity or ResponseCaseWriteOutcome.MissingLink => Results.StatusCode(StatusCodes.Status422UnprocessableEntity),
        _ => Results.StatusCode(StatusCodes.Status500InternalServerError)
    };

    private static bool IsStoreError(Exception error) => error is SqliteException or JsonException or InvalidDataException or FormatException or OverflowException;
    private static bool ValidVersion(Guid id, long version) => id != Guid.Empty && version is > 0 and < long.MaxValue;

    private static ResponseCaseDetail LegacyDetail(ResponseCaseDetail detail)
    {
        var item = detail.Case;
        return detail with
        {
            Case = item with
            {
                Ticket = null, Status = ResponseCaseContract.LegacyStatus(item.Status),
                Overdue = item.Status != "closed" && (item.DueDate < detail.Today || detail.Tasks.Any(t => t.Overdue))
            }
        };
    }

    private static ResponseCaseInput? Prepare(ResponseCaseInput? input, bool legacy)
    {
        if (input is null || !ResponseCaseContract.IsCaseStatus(input.Status) ||
            legacy && (input.Ticket is not null || input.Status is "waiting" or "resolved") ||
            !ResponseCaseContract.ValidTicket(input.Ticket, input.DueDate) ||
            !TryReadLabels(input.Title, input.Owner, out var title, out var owner)) return null;
        var ticket = input.Ticket;
        if (ticket is not null)
            ticket = ticket with
            {
                Description = ticket.Description.ReplaceLineEndings("\n").Trim(),
                Tags = string.Join(", ", ticket.Tags.Split(',', StringSplitOptions.TrimEntries))
            };
        if (!ResponseCaseContract.ValidTicket(ticket, input.DueDate)) return null;
        return input with { Title = title, Owner = owner, Ticket = ticket };
    }

    private static ResponseTaskInput? Prepare(ResponseTaskInput? input) =>
        input is not null && ResponseCaseContract.IsTaskStatus(input.Status) &&
        TryReadLabels(input.Title, input.Owner, out var title, out var owner)
            ? input with { Title = title, Owner = owner } : null;

    private static bool TryReadLabels(string? rawTitle, string? rawOwner, out string? title, out string? owner)
    {
        title = rawTitle?.Trim();
        owner = string.IsNullOrWhiteSpace(rawOwner) ? null : rawOwner.Trim();
        return SecurityEventContract.IsBoundedText(title, ResponseCaseContract.MaximumTitleLength) &&
               (owner is null || SecurityEventContract.IsBoundedText(owner, ResponseCaseContract.MaximumOwnerLength));
    }

    private static bool TryReadQuery(IQueryCollection filters, out CaseQuery query)
    {
        query = new CaseQuery(string.Empty, null, false, 0, ResponseCaseContract.DefaultLimit);
        foreach (var (key, values) in filters)
        {
            if (values.Count != 1 || values[0] is not { } value) return false;
            switch (key)
            {
                case "q" when ResponseCaseContract.IsQuery(value): query = query with { Search = value.Trim() }; break;
                case "queue" when TicketAutomationPolicy.IsQueue(value): query = query with { Queue = value }; break;
                case "priority" when ResponseCaseContract.IsPriority(value): query = query with { Priority = value }; break;
                case "status" when ResponseCaseContract.IsCaseStatus(value): query = query with { Status = value }; break;
                case "overdue" when value is "true" or "false": query = query with { Overdue = value == "true" }; break;
                case "offset" when TryReadNumber(value, 0, ResponseCaseContract.MaximumCases, out var offset): query = query with { Offset = offset }; break;
                case "limit" when TryReadNumber(value, 1, ResponseCaseContract.MaximumLimit, out var limit): query = query with { Limit = limit }; break;
                default: return false;
            }
        }
        return true;
    }

    private static bool TryReadNumber(string value, int minimum, int maximum, out int parsed) =>
        int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out parsed) && parsed >= minimum && parsed <= maximum;

    private readonly record struct CaseQuery(string Search, string? Status, bool Overdue, int Offset, int Limit, string? Priority = null, string? Queue = null);
}
