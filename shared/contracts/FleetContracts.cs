using SentinelAI.Contracts.SecurityEvents;

namespace SentinelAI.Contracts.Fleet;

public static class FleetContract
{
    public const int DefaultPageSize = 25;
    public const int MaximumPageSize = 100;
    public const int MaximumOffset = 100_000;
    public const int MaximumQueryLength = 80;
    public const int MaximumGroups = 100;
    public const int MaximumGroupNameLength = 64;
    public const int MaximumOwnerLength = 96;
    public const int MaximumPendingCodes = 2_000;

    public static bool IsCriticality(string? value) => value is "low" or "standard" or "high" or "critical";
    public static bool IsDeploymentState(string? value) => value is "neverReported" or "waitingForInventory" or "reporting" or "stale";
    public static bool IsUpdateState(string? value) => value is "unknown" or "current" or "behind" or "ahead" or "notOffered";
    public static bool IsOfferState(string? value) => value is "offered" or "notOffered" or "unavailable";

    public static bool IsText(string? value, int maximum) => SecurityEventContract.IsBoundedText(value, maximum) &&
        value.AsSpan().IndexOfAny('\u2028', '\u2029') < 0;

    public static bool IsPlacement(FleetPlacement? placement) => placement is not null &&
        placement.GroupId != Guid.Empty && (placement.Owner is null || IsText(placement.Owner, MaximumOwnerLength)) &&
        (placement.Criticality is null || IsCriticality(placement.Criticality));
}

public sealed record FleetPlacement(Guid? GroupId = null, string? Owner = null, string? Criticality = null);
public sealed record FleetGroup(Guid GroupId, string Name, long Version, long ActiveDevices = 0, long UnusedCodes = 0);
public sealed record FleetDeviceMetadata(Guid EndpointId, long Version, FleetPlacement Placement);

public sealed record FleetReadQuery(string Search, Guid? GroupId, bool Ungrouped, string? Criticality,
    string? DeploymentState, int Offset, int Limit);
public sealed record FleetAgentOffer(string State, string? Version);
public sealed record FleetDeploymentSummary(long Total, long NeverReported, long WaitingForInventory,
    long Reporting, long Stale, long UnusedCodes);
public sealed record FleetDeviceRow(Guid EndpointId, string Name, FleetPlacement Placement, string? GroupName, long Version,
    string DeploymentState, string UpdateState, DateTimeOffset? LastSeenUtc, DateTimeOffset? InventoryCollectedUtc,
    string? AgentVersion, bool Remote);
public sealed record FleetPage(FleetAgentOffer AgentOffer, FleetDeploymentSummary DeploymentSummary,
    IReadOnlyList<FleetGroup> Groups, IReadOnlyList<FleetDeviceRow> Devices, long Total, int Offset, int Limit,
    DateTimeOffset EvaluatedUtc);

public sealed record FleetGroupCreate(string? Name);
public sealed record FleetGroupUpdate(string? Name, long ExpectedVersion);
public sealed record FleetPlacementUpdate(long ExpectedVersion, FleetPlacement? Placement);
public sealed record FleetEnrollmentRequest(int Count, int ValidityHours, string? Address, FleetPlacement? Placement);
