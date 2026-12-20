using System.Globalization;
using SentinelAI.Rules;
using SentinelAI.Scoring;

namespace SentinelAI.Core.Reports;

/// <summary>Inclusive UTC calendar dates; report intervals are bounded to 366 days.</summary>
public sealed record ReportPeriod(DateOnly From, DateOnly To)
{
    public bool IsValid => From <= To && To < DateOnly.MaxValue && To.DayNumber - From.DayNumber < 366;
    public DateTimeOffset StartUtc => new(From.ToDateTime(TimeOnly.MinValue, DateTimeKind.Utc));
    public DateTimeOffset EndExclusiveUtc => new(To.AddDays(1).ToDateTime(TimeOnly.MinValue, DateTimeKind.Utc));

    public static bool TryParse(string? from, string? to, out ReportPeriod? period)
    {
        period = null;
        if (from is not { Length: 10 } || to is not { Length: 10 } ||
            !DateOnly.TryParseExact(from, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var start) ||
            !DateOnly.TryParseExact(to, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var end)) return false;
        var candidate = new ReportPeriod(start, end);
        if (!candidate.IsValid) return false;
        period = candidate;
        return true;
    }
}

public sealed class ReportCapacityException : InvalidOperationException
{
    public ReportCapacityException() : base("The local report capacity is exceeded. Reports support at most 1000 enrolled endpoints and 13000 tracked alerts.") { }
}

public sealed record ReportHealthSummary(int Healthy, int Warning, int Offline, int Unknown);
public sealed record ReportSeverityCount(string Severity, int AssociatedAlerts, int NewAlerts);
public sealed record ReportActivitySummary(int AssociatedAlertCount, int NewAlertCount, int ResolvedAlertCount,
    IReadOnlyList<ReportSeverityCount> SeverityCounts);
public sealed record ReportEndpoint(Guid EndpointId, string EndpointName, string Health,
    DateTimeOffset? LastSeenUtc, EndpointRiskDetail CurrentRisk);
public sealed record ReportIncident(Guid AlertId, Guid EndpointId, string EndpointName, string RuleId,
    string Title, string Severity, string CurrentStatus, DateTimeOffset FirstObservedUtc,
    DateTimeOffset LastObservedUtc, string Reason, IReadOnlyList<RuleEvidence> Evidence,
    string RecommendedAction, bool FirstObservedInPeriod, bool LastObservedInPeriod,
    long StatusChangesInPeriod, long ResolutionsInPeriod, DateTimeOffset? LatestResolutionInPeriodUtc,
    bool ReopenedAfterPeriodResolution, decimal CurrentRiskContribution);
public sealed record ReportPriorityAction(string Priority, string RuleId, string Action,
    int AffectedEndpointCount, string Reason, decimal CurrentRiskContribution);
public sealed record ReportProfileException(Guid EndpointId, string RuleId, DateOnly ExpiresOn);
public sealed record ReportRiskMeasurement(DateTimeOffset CapturedUtc, int Score, decimal RawScore,
    string PolicyVersion, string PolicyFingerprint);

/// <summary>Period activity and current evaluated state remain explicitly separate.</summary>
public sealed record SecurityReport(ReportPeriod Period, DateTimeOffset GeneratedAtUtc,
    OrganizationRiskScore OrganizationRisk, ReportHealthSummary Health, ReportActivitySummary Activity,
    IReadOnlyList<ReportEndpoint> Endpoints, IReadOnlyList<ReportIncident> PeriodIncidents,
    IReadOnlyList<ReportIncident> MajorPostureFindings, IReadOnlyList<ReportPriorityAction> PriorityActions,
    ScoringPolicySnapshot Policy, int InventoryFreshForHours)
{
    public IReadOnlyList<ReportProfileException> ActiveExceptions { get; init; } = [];
    /// <summary>Retained organization measurements, or null when history is excluded from the export.</summary>
    public IReadOnlyList<ReportRiskMeasurement>? OrganizationRiskHistory { get; init; } = [];
    public const int DetailedItemLimit = 200;
    public const string ChronologyCaution = "Period activity uses retained first/latest observations and all stored status transitions. " +
        "SentinelAI stores only the latest inventory and heartbeat and one alert per endpoint/rule, not a complete observation history. " +
        "An alert observed only between its retained first/latest timestamps may be absent from this period. " +
        "Activity counts are distinct retained alerts, not detection-event totals or proof of historical posture. " +
        "Current risk, health, status and technical evidence use the latest stored state evaluated at report generation.";

    // Fixed texts Core stores in the report; the renderer translates them by their exact English text.
    public const string UnsupportedRuleTitle = "Unsupported stored rule";
    public const string UnsupportedRuleReason = "Technical details are unavailable for this stored rule.";
    public const string UnsupportedRuleAction = "Review this stored incident locally; no supported deterministic recommendation is available.";
    public const string EventFindingsReason = "Tracked unresolved runtime event detections; confirm the recorded activity on the endpoint before approved changes.";
    public const string TelemetryFindingsReason = "Tracked unresolved endpoint telemetry findings; verify the current state on the endpoint before approved changes.";
    public const string VulnerabilityFindingsReason = "Tracked unresolved vulnerability findings; verify the installed and fixed versions against the identified vulnerability feed before approved updates.";
    public const string ConfigurationFindingsReason = "Tracked unresolved configuration findings; verify current configuration before approved changes.";
    public const string CoverageAction = "Refresh missing, stale or future-dated inventories and investigate unknown supported configuration signals.";
    public const string CoverageReason = "Unknown observations can conceal risks and do not contribute a score.";
    public const string HealthAction = "Check Agent connectivity and heartbeat freshness on endpoints that are warning, offline or unknown.";
    public const string HealthReason = "Heartbeat health describes reporting freshness, not endpoint safety.";
}
