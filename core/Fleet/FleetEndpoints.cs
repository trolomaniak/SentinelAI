using System.Globalization;
using Microsoft.AspNetCore.Mvc;
using SentinelAI.Contracts.Fleet;
using SentinelAI.Core.Auditing;
using SentinelAI.Core.OperatorAccess;
using SentinelAI.Core.Persistence;

namespace SentinelAI.Core.Fleet;

internal static class FleetEndpoints
{
    internal const string Route = "/api/admin/fleet";
    private static readonly RequestSizeLimitAttribute MutationLimit = new(4096);

    internal static void MapFleet(this WebApplication app)
    {
        var fleet = app.MapGroup(Route);
        fleet.MapGet("", ReadAsync).RequireAuthorization(OperatorAccessEndpoints.ReadPolicy);
        fleet.MapPost("/groups", CreateGroupAsync).RequireAuthorization().WithMetadata(MutationLimit)
            .WithAudit("fleet.group.create", "fleet-group");
        fleet.MapPut("/groups/{groupId:guid}", UpdateGroupAsync).RequireAuthorization().WithMetadata(MutationLimit)
            .WithAudit("fleet.group.rename", "fleet-group", "groupId");
        fleet.MapDelete("/groups/{groupId:guid}", DeleteGroupAsync).RequireAuthorization()
            .WithAudit("fleet.group.delete", "fleet-group", "groupId");
        fleet.MapPut("/devices/{endpointId:guid}", AssignDeviceAsync).RequireAuthorization().WithMetadata(MutationLimit)
            .WithAudit("fleet.device.assign", "device", "endpointId");
        fleet.MapPost("/enrollment-codes", PlanEnrollmentAsync).RequireAuthorization().WithMetadata(MutationLimit)
            .WithAudit("fleet.enrollment.issue", "enrollment-code");
    }

    private static async Task<IResult> ReadAsync(HttpContext context, FleetReadStore fleet, CancellationToken token)
    {
        var parameters = context.Request.Query;
        if (parameters.Any(parameter => parameter.Key is not ("q" or "group" or "criticality" or "deployment" or "offset" or "limit") ||
            parameter.Value.Count != 1)) return Results.BadRequest();

        var search = parameters["q"].ToString().Trim();
        if (search.Length > 0 && !FleetContract.IsText(search, FleetContract.MaximumQueryLength) ||
            !ReadPageNumber(parameters, "offset", 0, 0, FleetContract.MaximumOffset, out var offset) ||
            !ReadPageNumber(parameters, "limit", FleetContract.DefaultPageSize, 1, FleetContract.MaximumPageSize, out var limit))
            return Results.BadRequest();

        Guid? groupId = null;
        var ungrouped = false;
        if (parameters.TryGetValue("group", out var group))
        {
            ungrouped = group[0] == "unassigned";
            if (!ungrouped)
            {
                if (!Guid.TryParseExact(group[0], "D", out var id) || id == Guid.Empty) return Results.BadRequest();
                groupId = id;
            }
        }

        var criticality = parameters.TryGetValue("criticality", out var selectedCriticality) ? selectedCriticality[0] : null;
        var deployment = parameters.TryGetValue("deployment", out var selectedDeployment) ? selectedDeployment[0] : null;
        if (parameters.ContainsKey("criticality") && !FleetContract.IsCriticality(criticality) ||
            parameters.ContainsKey("deployment") && !FleetContract.IsDeploymentState(deployment)) return Results.BadRequest();

        return Results.Ok(await fleet.ListAsync(new FleetReadQuery(search, groupId, ungrouped, criticality,
            deployment, offset, limit), token));
    }

    private static async Task<IResult> CreateGroupAsync(FleetGroupCreate? request, FleetStore fleet, CancellationToken token)
    {
        var name = request?.Name?.Trim();
        if (!FleetContract.IsText(name, FleetContract.MaximumGroupNameLength)) return Results.BadRequest();
        var result = await fleet.CreateGroupAsync(Guid.NewGuid(), name!, token);
        return MutationResult(result.Outcome, result.Group);
    }

    private static async Task<IResult> UpdateGroupAsync(Guid groupId, FleetGroupUpdate? request, FleetStore fleet, CancellationToken token)
    {
        var name = request?.Name?.Trim();
        if (groupId == Guid.Empty || request is not { ExpectedVersion: > 0 and < long.MaxValue } ||
            !FleetContract.IsText(name, FleetContract.MaximumGroupNameLength)) return Results.BadRequest();
        var result = await fleet.UpdateGroupAsync(groupId, request.ExpectedVersion, name!, token);
        return MutationResult(result.Outcome, result.Group);
    }

    private static async Task<IResult> DeleteGroupAsync(Guid groupId, HttpContext context, FleetStore fleet, CancellationToken token)
    {
        if (groupId == Guid.Empty || context.Request.Query.Count != 1 ||
            !context.Request.Query.TryGetValue("expectedVersion", out var values) || values.Count != 1 ||
            !long.TryParse(values[0], NumberStyles.None, CultureInfo.InvariantCulture, out var version) || version is <= 0 or long.MaxValue)
            return Results.BadRequest();
        return MutationResult((await fleet.DeleteGroupAsync(groupId, version, token)).Outcome, null);
    }

    private static async Task<IResult> AssignDeviceAsync(Guid endpointId, FleetPlacementUpdate? request, FleetStore fleet, CancellationToken token)
    {
        if (endpointId == Guid.Empty || request is not { ExpectedVersion: >= 0 and < long.MaxValue } ||
            !FleetContract.IsPlacement(request.Placement)) return Results.BadRequest();
        var result = await fleet.SetDeviceMetadataAsync(endpointId, request.ExpectedVersion, request.Placement!, token);
        return MutationResult(result.Outcome, result.Metadata);
    }

    private static async Task<IResult> PlanEnrollmentAsync(FleetEnrollmentRequest? request, LocalNetworkState localNetwork,
        EnrollmentStore enrollments, CancellationToken token)
    {
        if (request is null || request.Count is < 1 or > EnrollmentStore.MaximumCodesPerBatch ||
            request.ValidityHours < EnrollmentStore.MinimumCodeLifetime.TotalHours ||
            request.ValidityHours > EnrollmentStore.MaximumCodeLifetime.TotalHours || !FleetContract.IsPlacement(request.Placement))
            return Results.BadRequest();

        var addresses = await EnrollmentCodeOptions.BuildAsync(localNetwork, token);
        if (!addresses.Available || localNetwork.Options is not { } network) return Results.Conflict();
        if (request.Address is null || !addresses.Addresses.Any(address => address.Value == request.Address)) return Results.BadRequest();

        var issued = await enrollments.IssuePlannedCodesAsync(request.Count, TimeSpan.FromHours(request.ValidityHours), request.Placement!, token);
        return issued is null ? Results.Conflict() : CoreHost.EnrollmentCodeResult(issued, request.Address, network);
    }

    private static IResult MutationResult(FleetWriteOutcome outcome, object? item) => outcome switch
    {
        FleetWriteOutcome.Saved => item is null ? Results.NoContent() : Results.Ok(item),
        FleetWriteOutcome.NotFound => Results.NotFound(),
        FleetWriteOutcome.Conflict or FleetWriteOutcome.InUse or FleetWriteOutcome.Capacity => Results.Conflict(),
        _ => Results.BadRequest()
    };

    private static bool ReadPageNumber(IQueryCollection query, string name, int fallback, int min, int max, out int result)
    {
        result = fallback;
        return !query.TryGetValue(name, out var values) ||
            int.TryParse(values[0], NumberStyles.None, CultureInfo.InvariantCulture, out result) && result >= min && result <= max;
    }
}
