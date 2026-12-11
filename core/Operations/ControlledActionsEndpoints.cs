using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.Sqlite;
using SentinelAI.Contracts.Operations;
using SentinelAI.Core.Auditing;
using SentinelAI.Core.OperatorAccess;

namespace SentinelAI.Core.Operations;

internal static class ControlledActionsEndpoints
{
    internal const string Route = "/api/admin/controlled-actions";
    private const int MaximumRequestBytes = 1024;
    private static readonly JsonSerializerOptions InputJson = new(JsonSerializerDefaults.Web)
    {
        AllowDuplicateProperties = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true,
        RespectNullableAnnotations = true,
        PropertyNameCaseInsensitive = false,
        MaxDepth = 3
    };

    internal static void MapControlledActions(this WebApplication app)
    {
        var actions = app.MapGroup(Route).RequireAuthorization();
        actions.MapGet("", ReadAsync);
        actions.MapPost("/{actionId:guid}", RunAsync)
            .WithMetadata(new RequestSizeLimitAttribute(MaximumRequestBytes))
            .WithAudit("controlled-action.run", "controlled-action", "actionId");
    }

    private static async Task<IResult> ReadAsync(HttpContext context, ControlledActionStore actions, CancellationToken token)
    {
        if (!TryReadPage(context.Request.Query, out var offset, out var limit)) return Results.BadRequest();
        try { return Results.Ok(await actions.ListAsync(offset, limit, token)); }
        catch (Exception exception) when (IsStorageFailure(exception)) { return Results.StatusCode(503); }
    }

    private static async Task<IResult> RunAsync(Guid actionId, HttpContext context, ControlledActionStore actions, CancellationToken token)
    {
        if (context.Request.Query.Count != 0 || actionId == Guid.Empty) return Results.BadRequest();
        if (OperatorAccessEndpoints.ReadAuditActor(context.User)?.AccountId is not { } accountId || accountId == Guid.Empty)
            return Results.Unauthorized();
        var (input, failure) = await AgentJsonRequestReader.ReadAsync<ControlledActionRequest>(context.Request, MaximumRequestBytes, InputJson, token);
        if (failure is { } status) return Results.StatusCode(status);
        if (input is null || input.EndpointId == Guid.Empty || !OperationsContract.IsKind(input.Kind)) return Results.BadRequest();

        try
        {
            var result = await actions.RunAsync(actionId, accountId, input, token);
            return result.Outcome switch
            {
                ControlledActionOutcome.NotFound => Results.NotFound(),
                ControlledActionOutcome.Conflict => Results.Conflict(),
                ControlledActionOutcome.Capacity => Results.StatusCode(StatusCodes.Status429TooManyRequests),
                _ when result.Entry?.Status == "started" => Results.Accepted(value: result.Entry),
                _ => Results.Ok(result.Entry)
            };
        }
        catch (Exception exception) when (IsStorageFailure(exception)) { return Results.StatusCode(503); }
        catch (OperationCanceledException) when (!token.IsCancellationRequested) { return Results.StatusCode(503); }
    }

    private static bool IsStorageFailure(Exception exception) =>
        exception is SqliteException or IOException or InvalidDataException or UnauthorizedAccessException or InvalidOperationException;

    private static bool TryReadPage(IQueryCollection filters, out int offset, out int limit)
    {
        offset = 0;
        limit = OperationsContract.DefaultPageSize;
        foreach (var (key, values) in filters)
        {
            if (values.Count != 1 || !int.TryParse(values[0], NumberStyles.None, CultureInfo.InvariantCulture, out var value)) return false;
            switch (key)
            {
                case "offset" when value >= 0 && value <= OperationsContract.MaximumOffset: offset = value; break;
                case "limit" when value >= 1 && value <= OperationsContract.MaximumPageSize: limit = value; break;
                default: return false;
            }
        }
        return true;
    }
}
