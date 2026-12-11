namespace SentinelAI.Contracts.Operations;

public sealed record ControlledActionRequest(Guid EndpointId, string Kind);

public sealed record ControlledActionEntry(Guid ActionId, Guid EndpointId, string Kind, string Status,
    DateTimeOffset RequestedUtc, DateTimeOffset? CompletedUtc, ControlledActionEvidence? Evidence);

public sealed record ControlledActionEvidence(DateTimeOffset EvaluatedUtc, string State,
    DateTimeOffset? HeartbeatUtc, DateTimeOffset? InventoryUtc, DateTimeOffset? ControlsCollectedUtc, int? AvailableControls);

public sealed record ControlledActionPage(IReadOnlyList<ControlledActionEntry> Items, long Total, int Offset, int Limit);

public sealed record TicketIntegrationSettings(long Version, bool Enabled, string? DestinationOrigin, bool HasSecret);

public sealed record TicketIntegrationUpdate(long ExpectedVersion, bool Enabled, string? Destination = null,
    string? Secret = null, bool ClearDestination = false, bool ClearSecret = false)
{
    public override string ToString() => nameof(TicketIntegrationUpdate);
}

public sealed record TicketDeliveryRequest(Guid CaseId, long ExpectedCaseVersion, long ExpectedPolicyVersion);

public sealed record TicketDeliveryView(Guid DeliveryId, Guid CaseId, long CaseVersion, long PolicyVersion,
    string Status, DateTimeOffset RequestedUtc, DateTimeOffset? CompletedUtc, int? HttpStatus);

public sealed record TicketDeliveryPage(IReadOnlyList<TicketDeliveryView> Items, long Total, int Offset, int Limit);

public static class OperationsContract
{
    public const string CheckReporting = "check-reporting";
    public const string CheckWindowsControls = "check-windows-controls";
    public const int DefaultPageSize = 25;
    public const int MaximumPageSize = 50;
    public const int MaximumOffset = 10_000;
    public const int MaximumHistoryEntries = 2_000;
    public const int RetentionDays = 30;

    public static bool IsKind(string? kind) => kind is CheckReporting or CheckWindowsControls;
    public static bool IsActionStatus(string? status) => status is "started" or "completed" or "failed" or "interrupted";
    public static bool IsEvidenceState(string? state) => state is "current" or "partial" or "stale" or "future" or "missing";
    public static bool IsTicketStatus(string? status) => status is "sending" or "delivered" or "failed" or "unknown";
    public static bool IsPage(int offset, int limit) => offset is >= 0 and <= MaximumOffset && limit is >= 1 and <= MaximumPageSize;

    public static bool IsValid(ControlledActionEntry? entry)
    {
        if (entry is null || entry.ActionId == Guid.Empty || entry.EndpointId == Guid.Empty || !IsKind(entry.Kind) ||
            !IsActionStatus(entry.Status) || !IsUtc(entry.RequestedUtc) ||
            (entry.Status == "started") != (entry.CompletedUtc is null) ||
            entry.CompletedUtc is { } completed && (!IsUtc(completed) || completed < entry.RequestedUtc))
            return false;

        if (entry.Status != "completed") return entry.Evidence is null;
        return entry.Evidence is { } evidence && entry.CompletedUtc is { } finished && IsEvidenceState(evidence.State) &&
            IsUtc(evidence.EvaluatedUtc) && evidence.EvaluatedUtc >= entry.RequestedUtc && evidence.EvaluatedUtc <= finished &&
            IsOptionalUtc(evidence.HeartbeatUtc) && IsOptionalUtc(evidence.InventoryUtc) && IsOptionalUtc(evidence.ControlsCollectedUtc) &&
            (entry.Kind == CheckReporting
                ? evidence.ControlsCollectedUtc is null && evidence.AvailableControls is null
                : evidence.HeartbeatUtc is null && evidence.InventoryUtc is null && (evidence.State == "missing"
                    ? evidence.ControlsCollectedUtc is null && evidence.AvailableControls is null
                    : evidence.ControlsCollectedUtc is not null && evidence.AvailableControls is >= 0 and <= 5));
    }

    public static bool IsValid(TicketIntegrationSettings? settings) => settings is not null && settings.Version > 0 &&
        (settings.DestinationOrigin is null || IsHttpsOrigin(settings.DestinationOrigin)) &&
        (!settings.Enabled || settings.DestinationOrigin is not null && settings.HasSecret);

    public static bool IsValid(TicketDeliveryView? delivery)
    {
        if (delivery is null || delivery.DeliveryId == Guid.Empty || delivery.CaseId == Guid.Empty ||
            delivery.CaseVersion <= 0 || delivery.PolicyVersion <= 0 || !IsTicketStatus(delivery.Status) || !IsUtc(delivery.RequestedUtc) ||
            (delivery.Status == "sending") != (delivery.CompletedUtc is null) ||
            delivery.CompletedUtc is { } completed && (!IsUtc(completed) || completed < delivery.RequestedUtc))
            return false;

        return delivery.Status switch
        {
            "delivered" => delivery.HttpStatus is >= 200 and <= 299,
            "failed" => delivery.HttpStatus is null or (>= 300 and <= 499 and not 408),
            "unknown" => delivery.HttpStatus is null or 408 or (>= 500 and <= 599),
            _ => delivery.HttpStatus is null
        };
    }

    public static bool IsValid(ControlledActionPage? page) => page is { Items: { } items } &&
        IsPage(page.Offset, page.Limit, page.Total, items.Count) && items.All(IsValid) &&
        items.Select(item => item.ActionId).Distinct().Count() == items.Count;

    public static bool IsValid(TicketDeliveryPage? page) => page is { Items: { } items } &&
        IsPage(page.Offset, page.Limit, page.Total, items.Count) && items.All(IsValid) &&
        items.Select(item => item.DeliveryId).Distinct().Count() == items.Count;

    private static bool IsPage(int offset, int limit, long total, int count) => IsPage(offset, limit) &&
        total is >= 0 and <= MaximumHistoryEntries && count == Math.Min(limit, Math.Max(total - offset, 0));
    private static bool IsUtc(DateTimeOffset time) => time.Offset == TimeSpan.Zero && time > DateTimeOffset.UnixEpoch;
    private static bool IsOptionalUtc(DateTimeOffset? time) => time is not { } value || IsUtc(value);
    private static bool IsHttpsOrigin(string origin) => origin.Length <= 256 &&
        Uri.TryCreate(origin, UriKind.Absolute, out var uri) && uri.Scheme == "https" && uri.IsDefaultPort &&
        string.IsNullOrEmpty(uri.UserInfo) && uri.GetLeftPart(UriPartial.Authority) == origin;
}
