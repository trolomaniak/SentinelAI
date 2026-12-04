namespace SentinelAI.Contracts.WindowsMaintenance;

public static class WindowsMaintenanceReadContract
{
    public const int DefaultPageSize = 25;
    public const int MaximumPageSize = 50;
    public const int MaximumOffset = 100_000;
    public const int MaximumQueryLength = 128;
    public const int MaximumResponseBytes = 256 * 1024;
    public const int MaximumRelatedCases = 10;
    public const int ReportFreshHours = 18;
    public const int UpdatesFreshHours = 18;
    public const int CatalogFreshHours = 24;
}

public sealed record WindowsMaintenanceEndpointSummary(
    Guid EndpointId, string Name, string ReportFreshness, DateTimeOffset? CollectedUtc, DateTimeOffset? ReceivedUtc,
    string? MissingAvailability, string CatalogFreshness, DateTimeOffset? CatalogLastSearchUtc, int? MissingTotalCount,
    string? FailureAvailability, int? FailureCount, bool? FailuresTruncated,
    string? RestartAvailability, string RestartStatus, string? BootAvailability, DateTimeOffset? LastBootUtc,
    DateTimeOffset? UpdatesCollectedUtc, string UpdatesFreshness);

public sealed record WindowsMaintenancePage(DateTimeOffset GeneratedUtc, int Offset, int Limit, int Total,
    IReadOnlyList<WindowsMaintenanceEndpointSummary> Items);

public sealed record WindowsMaintenancePlanCase(Guid CaseId, string Title, string? Owner, DateOnly? DueDate,
    string Status, int OpenTaskCount);

public sealed record WindowsMaintenanceDetail(DateTimeOffset GeneratedUtc, WindowsMaintenanceEndpointSummary Endpoint,
    WindowsMaintenanceReport? Report, IReadOnlyList<string> Actions, IReadOnlyList<WindowsMaintenancePlanCase> Cases,
    bool MoreCases);
