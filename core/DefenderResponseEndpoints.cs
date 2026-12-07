using SentinelAI.Core.OperatorAccess;
using System.Globalization;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Data.Sqlite;
using SentinelAI.Contracts.DefenderDetections;
using SentinelAI.Core.Persistence;
using SentinelAI.Core.Auditing;

namespace SentinelAI.Core;

internal static class DefenderResponseEndpoints
{
    internal const string Route = "/api/admin/defender-response";

    internal static void MapDefenderResponseEndpoints(this WebApplication app)
    {
        var group = app.MapGroup(Route).RequireAuthorization(OperatorAccessEndpoints.ReadPolicy);
        group.MapGet("/{endpointId:guid}/{detectionId:guid}", async (Guid endpointId, Guid detectionId, HttpContext context,
            DefenderResponseReadStore detections, CancellationToken cancellationToken) =>
        {
            if (endpointId == Guid.Empty || detectionId == Guid.Empty || !TryReadPage(context.Request.Query, out var offset, out var limit))
                return Results.BadRequest();

            try
            {
                var timeline = await detections.ReadAsync(endpointId, detectionId, offset, limit, cancellationToken);
                return timeline is null ? Results.NotFound() : Results.Ok(timeline);
            }
            catch (Exception error) when (error is SqliteException or JsonException or InvalidDataException or FormatException or OverflowException)
            {
                app.Logger.LogWarning("Defender timeline read failed ({ErrorType}).", error.GetType().Name);
                return Results.StatusCode(StatusCodes.Status500InternalServerError);
            }
        });

        group.MapPost("/{endpointId:guid}/{detectionId:guid}/case", async (Guid endpointId, Guid detectionId, HttpContext context,
            DefenderCaseStore cases, CancellationToken cancellationToken) =>
        {
            if (endpointId == Guid.Empty || detectionId == Guid.Empty || context.Request.Query.Count != 0 ||
                context.Features.Get<IHttpRequestBodyDetectionFeature>()?.CanHaveBody == true)
                return Results.BadRequest();
            var actor = context.User.FindFirstValue(ClaimTypes.NameIdentifier);
            if (string.IsNullOrWhiteSpace(actor)) return Results.Unauthorized();

            try
            {
                var created = await cases.CreateAsync(endpointId, detectionId, actor, cancellationToken);
                return created.Outcome switch
                {
                    DefenderCaseCreateOutcome.Created or DefenderCaseCreateOutcome.Existing => Results.Ok(created.Case),
                    DefenderCaseCreateOutcome.NotFound => Results.NotFound(),
                    DefenderCaseCreateOutcome.Capacity => Results.StatusCode(StatusCodes.Status422UnprocessableEntity),
                    _ => Results.StatusCode(StatusCodes.Status500InternalServerError)
                };
            }
            catch (Exception error) when (error is SqliteException or InvalidDataException or FormatException)
            {
                app.Logger.LogWarning("Defender case creation failed ({ErrorType}).", error.GetType().Name);
                return Results.StatusCode(StatusCodes.Status500InternalServerError);
            }
        }).RequireAuthorization(OperatorAccessEndpoints.WorkPolicy).WithAudit("case.defender", "device", "endpointId");
    }

    private static bool TryReadPage(IQueryCollection query, out int offset, out int limit)
    {
        offset = 0;
        limit = DefenderResponseContract.DefaultLimit;
        foreach (var (key, values) in query)
        {
            if (values.Count != 1 || !int.TryParse(values[0], NumberStyles.None, CultureInfo.InvariantCulture, out var value)) return false;
            switch (key)
            {
                case "offset" when value <= DefenderResponseContract.MaximumOffset: offset = value; break;
                case "limit" when value is >= 1 and <= DefenderResponseContract.MaximumLimit: limit = value; break;
                default: return false;
            }
        }
        return true;
    }
}
