using System.Globalization;
using SentinelAI.Contracts.Fleet;
using static SentinelAI.Localization.Localizer;

namespace SentinelAI.Desktop.Foundation;

public sealed record FleetGroupChoice(Guid? Id, string Label, bool Ungrouped = false);
public sealed record FleetCriticalityChoice(string? Code, string Label);
public sealed record FleetDeploymentChoice(string? Code, string Label);

public sealed record FleetGroupRow(FleetGroup Group)
{
    public string Name => Group.Name;
    public string SummaryText => F("{0} assigned computers · {1} unused enrollment codes", Group.ActiveDevices, Group.UnusedCodes);
    public bool CanDelete => Group.ActiveDevices == 0 && Group.UnusedCodes == 0;
}

public sealed record FleetDeviceItem(FleetDeviceRow Device)
{
    public string Name => Device.Name;
    public string PlacementText => F("{0} · owner {1} · criticality {2}", Device.GroupName ?? T("Unassigned"),
        Device.Placement.Owner ?? T("No owner"), FleetPresentation.CriticalityLabel(Device.Placement.Criticality));
    public string DeploymentText => F("{0} · {1}", FleetPresentation.DeploymentLabel(Device.DeploymentState),
        Device.Remote ? T("Remote Agent") : T("Local Agent"));
    public string AgentText => F("Reported Agent version {0} · {1}", Device.AgentVersion ?? T("Unknown"),
        FleetPresentation.UpdateLabel(Device.UpdateState));
    public string EvidenceText => F("Last heartbeat {0} · inventory collected {1}",
        FleetPresentation.Timestamp(Device.LastSeenUtc), FleetPresentation.Timestamp(Device.InventoryCollectedUtc));
}

internal static class FleetPresentation
{
    internal static string Summary(FleetDeploymentSummary summary) =>
        F("{0} active computers · {1} awaiting first heartbeat · {2} awaiting inventory · {3} reporting · {4} stale · {5} unused enrollment codes",
            summary.Total, summary.NeverReported, summary.WaitingForInventory, summary.Reporting, summary.Stale, summary.UnusedCodes);

    internal static string Offer(FleetAgentOffer offer) => offer.State switch
    {
        "offered" => F("Agent version offered by Core · {0}", offer.Version ?? T("Unknown")),
        "notOffered" => T("Core is not offering an Agent update."),
        _ => T("The Agent update offer could not be checked.")
    };

    internal static string CriticalityLabel(string? code) => code switch
    {
        "low" => T("Low"),
        "standard" => T("Standard"),
        "high" => T("High"),
        "critical" => T("Critical"),
        _ => T("Not specified")
    };

    internal static string DeploymentLabel(string code) => code switch
    {
        "neverReported" => T("Awaiting first heartbeat"),
        "waitingForInventory" => T("Awaiting inventory"),
        "reporting" => T("Reporting"),
        "stale" => T("Stale deployment evidence"),
        _ => T("Unknown")
    };

    internal static string UpdateLabel(string code) => code switch
    {
        "current" => T("Matches offered version"),
        "behind" => T("Below offered version"),
        "ahead" => T("Above offered version"),
        "notOffered" => T("No update offered"),
        _ => T("Version comparison unavailable")
    };

    internal static string Timestamp(DateTimeOffset? value) =>
        value?.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture) ?? T("Unknown");
}
