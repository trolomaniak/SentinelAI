using System.Text.Json;
using SentinelAI.Contracts.Fleet;
using SentinelAI.Enrollment;

namespace SentinelAI.Desktop.Foundation;

public interface IFleetClient
{
    Task<DeviceReadResult<FleetPage>> GetFleetAsync(FleetReadQuery query, CancellationToken cancellationToken);
    Task<ComputerEnrollmentResult<FleetGroup>> CreateGroupAsync(FleetGroupCreate request, CancellationToken cancellationToken);
    Task<ComputerEnrollmentResult<FleetGroup>> UpdateGroupAsync(Guid groupId, FleetGroupUpdate request, CancellationToken cancellationToken);
    Task<ComputerEnrollmentOutcome> DeleteGroupAsync(Guid groupId, long expectedVersion, CancellationToken cancellationToken);
    Task<ComputerEnrollmentResult<FleetDeviceMetadata>> UpdateDeviceAsync(Guid endpointId, FleetPlacementUpdate request, CancellationToken cancellationToken);
    Task<ComputerEnrollmentResult<IReadOnlyList<IssuedComputerCode>>> IssueFleetCodesAsync(FleetEnrollmentRequest request, CancellationToken cancellationToken);
}

public sealed partial class HttpAuthenticationClient : IFleetClient
{
    private const string FleetPath = "api/admin/fleet";
    private const int MaximumFleetResponseBytes = 512 * 1024;
    private const int MaximumFleetWriteResponseBytes = 16 * 1024;
    private static readonly JsonSerializerOptions FleetJson = new(JsonSerializerDefaults.Web);

    public Task<DeviceReadResult<FleetPage>> GetFleetAsync(FleetReadQuery query, CancellationToken cancellationToken)
    {
        if (!IsFleetQuery(query)) return Task.FromResult(new DeviceReadResult<FleetPage>(DeviceReadOutcome.InvalidResponse));

        var path = FleetPath + FormattableString.Invariant($"?offset={query.Offset}&limit={query.Limit}");
        if (query.Search.Length > 0) path += "&q=" + Uri.EscapeDataString(query.Search);
        if (query.GroupId is { } groupId) path += "&group=" + groupId.ToString("D");
        else if (query.Ungrouped) path += "&group=unassigned";
        if (query.Criticality is not null) path += "&criticality=" + Uri.EscapeDataString(query.Criticality);
        if (query.DeploymentState is not null) path += "&deployment=" + Uri.EscapeDataString(query.DeploymentState);
        return ReadDeviceResourceAsync(path, MaximumFleetResponseBytes, root => ParseFleetPage(root, query),
            allowNotFound: false, cancellationToken);
    }

    private static bool IsFleetQuery(FleetReadQuery? query) => query is not null &&
        (query.Search == string.Empty || FleetContract.IsText(query.Search, FleetContract.MaximumQueryLength)) &&
        query.GroupId != Guid.Empty && !(query.Ungrouped && query.GroupId.HasValue) &&
        (query.Criticality is null || FleetContract.IsCriticality(query.Criticality)) &&
        (query.DeploymentState is null || FleetContract.IsDeploymentState(query.DeploymentState)) &&
        query.Offset is >= 0 and <= FleetContract.MaximumOffset && query.Limit is >= 1 and <= FleetContract.MaximumPageSize;

    public Task<ComputerEnrollmentResult<FleetGroup>> CreateGroupAsync(FleetGroupCreate request, CancellationToken cancellationToken) =>
        request is not null && FleetContract.IsText(request.Name, FleetContract.MaximumGroupNameLength)
        ? SendEnrollmentAsync(HttpMethod.Post, FleetPath + "/groups", JsonSerializer.SerializeToUtf8Bytes(request, FleetJson),
            MaximumFleetWriteResponseBytes, root => ReadSavedGroup(root, null, request.Name!, 1), cancellationToken)
        : RejectedFleetWrite<FleetGroup>();

    public Task<ComputerEnrollmentResult<FleetGroup>> UpdateGroupAsync(Guid groupId, FleetGroupUpdate request,
        CancellationToken cancellationToken) =>
        groupId != Guid.Empty && request is { ExpectedVersion: >= 1 } && FleetContract.IsText(request.Name, FleetContract.MaximumGroupNameLength)
        ? SendEnrollmentAsync(HttpMethod.Put, $"{FleetPath}/groups/{groupId:D}", JsonSerializer.SerializeToUtf8Bytes(request, FleetJson),
            MaximumFleetWriteResponseBytes, root => ReadSavedGroup(root, groupId, request.Name!, request.ExpectedVersion), cancellationToken)
        : RejectedFleetWrite<FleetGroup>();

    public async Task<ComputerEnrollmentOutcome> DeleteGroupAsync(Guid groupId, long expectedVersion, CancellationToken cancellationToken) =>
        groupId == Guid.Empty || expectedVersion < 1 ? ComputerEnrollmentOutcome.Rejected :
        (await SendEnrollmentAsync<object>(HttpMethod.Delete,
            FormattableString.Invariant($"{FleetPath}/groups/{groupId:D}?expectedVersion={expectedVersion}"),
            null, 0, null, cancellationToken).ConfigureAwait(false)).Outcome;

    public Task<ComputerEnrollmentResult<FleetDeviceMetadata>> UpdateDeviceAsync(Guid endpointId, FleetPlacementUpdate request,
        CancellationToken cancellationToken) =>
        endpointId != Guid.Empty && request is { ExpectedVersion: >= 0 } && FleetContract.IsPlacement(request.Placement)
        ? SendEnrollmentAsync(HttpMethod.Put, $"{FleetPath}/devices/{endpointId:D}", JsonSerializer.SerializeToUtf8Bytes(request, FleetJson),
            MaximumFleetWriteResponseBytes, root => ReadSavedDevice(root, endpointId, request), cancellationToken)
        : RejectedFleetWrite<FleetDeviceMetadata>();

    public Task<ComputerEnrollmentResult<IReadOnlyList<IssuedComputerCode>>> IssueFleetCodesAsync(FleetEnrollmentRequest request,
        CancellationToken cancellationToken) =>
        request is { Count: >= 1 and <= 50, ValidityHours: >= 1 and <= 168 } && EnrollmentCode.IsAddress(request.Address) &&
        FleetContract.IsPlacement(request.Placement)
        ? SendEnrollmentAsync(HttpMethod.Post, FleetPath + "/enrollment-codes", JsonSerializer.SerializeToUtf8Bytes(request, FleetJson),
            MaximumIssuedCodesBytes, root => ParseIssuedCodes(root, request.Count, request.Address!), cancellationToken)
        : RejectedFleetWrite<IReadOnlyList<IssuedComputerCode>>();

    private static Task<ComputerEnrollmentResult<T>> RejectedFleetWrite<T>() where T : class =>
        Task.FromResult(new ComputerEnrollmentResult<T>(ComputerEnrollmentOutcome.Rejected));

    private static FleetPage ParseFleetPage(JsonElement root, FleetReadQuery query)
    {
        var fields = CoverageFields(root, "agentOffer", "deploymentSummary", "groups", "devices", "total", "offset", "limit", "evaluatedUtc");
        var total = FleetNumber(fields, "total");
        var offset = CoverageNumber(fields, "offset", 0, FleetContract.MaximumOffset);
        var limit = CoverageNumber(fields, "limit", 1, FleetContract.MaximumPageSize);
        if (offset != query.Offset || limit != query.Limit) throw new InvalidResponseException();

        var groups = FleetArray(fields["groups"], FleetContract.MaximumGroups)
            .Select(FleetGroupValue).ToArray();
        if (groups.Select(group => group.GroupId).Distinct().Count() != groups.Length)
            throw new InvalidResponseException();
        var index = groups.ToDictionary(group => group.GroupId, group => group.Name);
        var devices = CoverageArray(fields["devices"], (int)Math.Min(limit, Math.Max(0, total - offset)))
            .Select(element => FleetDeviceValue(element, query, index)).ToArray();
        if (devices.Select(device => device.EndpointId).Distinct().Count() != devices.Length)
            throw new InvalidResponseException();

        var offer = FleetOfferValue(fields["agentOffer"]);
        var summary = FleetDeploymentSummaryValue(fields["deploymentSummary"]);
        if (total > summary.Total) throw new InvalidResponseException();
        return new(offer, summary, Array.AsReadOnly(groups), Array.AsReadOnly(devices), total, offset, limit,
            CoverageDate(fields, "evaluatedUtc"));
    }

    private static FleetAgentOffer FleetOfferValue(JsonElement root)
    {
        var fields = CoverageFields(root, "state", "version");
        var state = CoverageChoice(fields, "state", "offered", "notOffered", "unavailable");
        var version = FleetText(fields, "version", 128);
        if ((state == "offered") != (version is not null)) throw new InvalidResponseException();
        return new(state, version);
    }

    private static FleetDeploymentSummary FleetDeploymentSummaryValue(JsonElement root)
    {
        var fields = CoverageFields(root, "total", "neverReported", "waitingForInventory", "reporting", "stale", "unusedCodes");
        var total = FleetNumber(fields, "total");
        var never = FleetNumber(fields, "neverReported");
        var waiting = FleetNumber(fields, "waitingForInventory");
        var reporting = FleetNumber(fields, "reporting");
        var stale = FleetNumber(fields, "stale");
        if (checked(never + waiting + reporting + stale) != total) throw new InvalidResponseException();
        return new(total, never, waiting, reporting, stale, FleetNumber(fields, "unusedCodes"));
    }

    private static FleetGroup FleetGroupValue(JsonElement root)
    {
        var fields = CoverageFields(root, "groupId", "name", "version", "activeDevices", "unusedCodes");
        return new(FleetId(fields["groupId"]) ?? throw new InvalidResponseException(),
            FleetText(fields, "name", FleetContract.MaximumGroupNameLength) ?? throw new InvalidResponseException(),
            FleetVersion(fields, 1), FleetNumber(fields, "activeDevices"), FleetNumber(fields, "unusedCodes", FleetContract.MaximumPendingCodes));
    }

    private static FleetDeviceRow FleetDeviceValue(JsonElement root, FleetReadQuery query, IReadOnlyDictionary<Guid, string> groups)
    {
        var fields = CoverageFields(root, "endpointId", "name", "placement", "groupName", "version", "deploymentState",
            "updateState", "lastSeenUtc", "inventoryCollectedUtc", "agentVersion", "remote");
        var placement = FleetPlacementValue(fields["placement"]);
        var groupName = FleetText(fields, "groupName", FleetContract.MaximumGroupNameLength);
        var deployment = CoverageChoice(fields, "deploymentState", "neverReported", "waitingForInventory", "reporting", "stale");
        if (placement.GroupId is { } groupId ? !groups.TryGetValue(groupId, out var group) || groupName != group : groupName is not null)
            throw new InvalidResponseException();
        if (query.GroupId is { } selected && placement.GroupId != selected || query.Ungrouped && placement.GroupId.HasValue ||
            query.Criticality is { } criticality && placement.Criticality != criticality ||
            query.DeploymentState is { } state && deployment != state)
            throw new InvalidResponseException();
        return new(CoverageId(fields), FleetText(fields, "name", 256) ?? throw new InvalidResponseException(), placement,
            groupName, FleetVersion(fields, 0), deployment, CoverageChoice(fields, "updateState", "unknown", "current", "behind", "ahead", "notOffered"),
            OptionalDeviceDate(fields, "lastSeenUtc"), OptionalDeviceDate(fields, "inventoryCollectedUtc"),
            FleetText(fields, "agentVersion", 128), CoverageBoolean(fields, "remote"));
    }

    private static FleetPlacement FleetPlacementValue(JsonElement root)
    {
        var fields = CoverageFields(root, "groupId", "owner", "criticality");
        var placement = new FleetPlacement(FleetId(fields["groupId"]), FleetText(fields, "owner", FleetContract.MaximumOwnerLength),
            FleetText(fields, "criticality", 32));
        return FleetContract.IsPlacement(placement) ? placement : throw new InvalidResponseException();
    }

    private static FleetGroup ReadSavedGroup(JsonElement root, Guid? id, string name, long minimumVersion)
    {
        var group = FleetGroupValue(root);
        return (id is null || group.GroupId == id) && group.Name == name && group.Version >= minimumVersion
            ? group : throw new InvalidResponseException();
    }

    private static FleetDeviceMetadata ReadSavedDevice(JsonElement root, Guid endpointId, FleetPlacementUpdate request)
    {
        var fields = CoverageFields(root, "endpointId", "version", "placement");
        var id = CoverageId(fields);
        var version = FleetVersion(fields, request.ExpectedVersion);
        var placement = FleetPlacementValue(fields["placement"]);
        return id == endpointId && placement == request.Placement ? new(id, version, placement) : throw new InvalidResponseException();
    }

    private static long FleetVersion(Dictionary<string, JsonElement> fields, long minimum) =>
        OptionalDeviceInteger(fields, "version", minimum, long.MaxValue) ?? throw new InvalidResponseException();

    private static long FleetNumber(Dictionary<string, JsonElement> fields, string name, long maximum = long.MaxValue) =>
        OptionalDeviceInteger(fields, name, 0, maximum) ?? throw new InvalidResponseException();

    private static string? FleetText(Dictionary<string, JsonElement> fields, string name, int maximum)
    {
        if (fields[name].ValueKind == JsonValueKind.Null) return null;
        var text = OptionalDeviceText(fields, name, maximum);
        return FleetContract.IsText(text, maximum) ? text : throw new InvalidResponseException();
    }

    private static Guid? FleetId(JsonElement value) => value.ValueKind switch
    {
        JsonValueKind.Null => null,
        JsonValueKind.String when value.TryGetGuid(out var id) && id != Guid.Empty => id,
        _ => throw new InvalidResponseException()
    };

    private static JsonElement.ArrayEnumerator FleetArray(JsonElement value, int maximum) =>
        value.ValueKind == JsonValueKind.Array && value.GetArrayLength() <= maximum
            ? value.EnumerateArray() : throw new InvalidResponseException();
}
