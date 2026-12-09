namespace SentinelAI.Core.Reports;

internal sealed record PilotOutcomeReport(DateTimeOffset GeneratedUtc, PilotReportWindow Baseline,
    PilotReportWindow Comparison, PilotRiskComparison Risk)
{
    internal const int MaximumTechnicalRows = 200;
    internal DateTimeOffset? LatestRestoreUtc { get; init; }
}

internal sealed record PilotReportWindow(ReportPeriod Period, int CaptureCount, PilotRiskCapture? LatestCapture,
    PilotVerificationSummary Verification);

internal sealed record PilotRiskCapture(DateTimeOffset CapturedUtc, int EndpointCount, int Score, decimal RawScore,
    string PolicyVersion, string PolicyFingerprint);

internal sealed record PilotRiskComparison(string Status, DateTimeOffset? RestoreUtc, int? SharedEndpointCount,
    int? BaselineOnlyCount, int? ComparisonOnlyCount, decimal? BaselineMaximumRawScore, decimal? ComparisonMaximumRawScore,
    int? LowerCount, int? EqualCount, int? HigherCount, IReadOnlyList<PilotRiskPair> Pairs);

internal sealed record PilotRiskPair(Guid EndpointId, decimal BaselineRawScore, decimal ComparisonRawScore);

internal sealed record PilotVerificationSummary(int Verified, int Detected, int Waiting, int Stale, int Unknown,
    int Unavailable, int Unsupported, IReadOnlyList<PilotVerificationRow> Details)
{
    internal int Total => Verified + Detected + Waiting + Stale + Unknown + Unavailable + Unsupported;
}

internal sealed record PilotVerificationRow(Guid AlertId, Guid? EndpointId, string? RuleId, string Status,
    DateTimeOffset RequestedUtc, DateTimeOffset? CollectedUtc, DateTimeOffset? ReceivedUtc);
