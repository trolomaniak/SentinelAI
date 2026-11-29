namespace SentinelAI.Contracts.DefenderDetections;

public static class DefenderResponseContract
{
    public const int DefaultLimit = DefenderDetectionContract.DefaultLimit;
    public const int MaximumLimit = DefenderDetectionContract.MaximumLimit;
    public const int MaximumOffset = DefenderDetectionContract.MaximumOffset;
    public const int MaximumAlerts = 2;
    public const int MaximumCases = 10_000;
    public const int MaximumResponseBytes = 512 * 1024;
}

public sealed record DefenderDetectionTimeline(Guid EndpointId, Guid DetectionId, DateTimeOffset GeneratedUtc,
    int RetentionDays, int Offset, int Limit, int TotalCount, IReadOnlyList<DefenderDetection> Events,
    IReadOnlyList<DefenderAlertReference> Alerts, DefenderCaseReference? Case)
{
    public override string ToString() => nameof(DefenderDetectionTimeline);
}

public sealed record DefenderAlertReference(Guid AlertId, string RuleId, string Status, DateTimeOffset LastObservedUtc);

public sealed record DefenderCaseReference(Guid CaseId, DateTimeOffset CreatedUtc);
