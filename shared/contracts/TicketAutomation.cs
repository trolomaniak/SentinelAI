using SentinelAI.Contracts.SecurityEvents;

namespace SentinelAI.Contracts.ResponseCases;

public sealed record TicketAutomationPolicy(long Version, bool Enabled, string MinimumSeverity, string? DefaultAssignee,
    int ResponseMinutes, int ResolutionMinutes, bool GroupByEndpoint, bool Reopen, bool Escalate)
{
    public static TicketAutomationPolicy Default { get; } = new(1, false, "high", null, 60, 1440, false, true, true);

    public bool IsValid() => Version is > 0 and < long.MaxValue && SeverityRank(MinimumSeverity) >= 0 &&
        (DefaultAssignee is null || SecurityEventContract.IsBoundedText(DefaultAssignee, ResponseCaseContract.MaximumOwnerLength)) &&
        ResponseMinutes is >= 1 and <= 43200 && ResolutionMinutes >= ResponseMinutes && ResolutionMinutes <= 43200;

    public static int SeverityRank(string severity) => severity switch
    {
        "info" => 0, "low" => 1, "medium" => 2, "high" => 3, "critical" => 4, _ => -1
    };

    public static bool IsQueue(string? value) => value is "all" or "mine" or "unassigned" or "overdue" or "atRisk" or "assigned" or "high";

    public static bool IsManual(string? tags) =>
        tags?.Split(',', StringSplitOptions.TrimEntries).Contains("manual", StringComparer.OrdinalIgnoreCase) == true;
}

public sealed record TicketNotices(int NewlyAssigned, int HighPriority);

public sealed record TicketSla(DateTimeOffset StartedUtc, DateTimeOffset ResponseDueUtc, DateTimeOffset ResolutionDueUtc,
    DateTimeOffset? RespondedUtc, DateTimeOffset? EscalatedUtc, string State)
{
    public static TicketSla Evaluate(DateTimeOffset now, DateTimeOffset start, DateTimeOffset response,
        DateTimeOffset resolution, DateTimeOffset? responded, DateTimeOffset? escalated, string status)
    {
        var due = responded.HasValue ? resolution : response;
        var state = status is "closed" or "resolved" ? "complete" :
            now >= due ? "overdue" : now >= due - (due - start) / 5 ? "atRisk" : "onTrack";
        return new(start, response, resolution, responded, escalated, state);
    }
}
