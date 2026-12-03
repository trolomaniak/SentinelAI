using System.Text.Json;
using System.Text.Json.Serialization;
using SentinelAI.Contracts.EndpointTelemetry;
using SentinelAI.Contracts.SecurityEvents;

namespace SentinelAI.Contracts.WindowsMaintenance;

public sealed record WindowsMaintenanceReport(
    int SchemaVersion,
    Guid EndpointId,
    DateTimeOffset CollectedUtc,
    MissingWindowsUpdates MissingUpdates,
    WindowsUpdateFailures Failures,
    WindowsRestartObservation Restart,
    DateTimeOffset? UpdatesCollectedUtc = null)
{
    public override string ToString() => nameof(WindowsMaintenanceReport);
}

public sealed record WindowsMaintenanceUpdateSnapshot(
    int SchemaVersion,
    DateTimeOffset CollectedUtc,
    MissingWindowsUpdates MissingUpdates,
    WindowsUpdateFailures Failures)
{
    public override string ToString() => nameof(WindowsMaintenanceUpdateSnapshot);
}

public sealed record MissingWindowsUpdates(
    string Availability,
    DateTimeOffset? CatalogLastSearchUtc = null,
    int? TotalCount = null,
    IReadOnlyList<MissingWindowsUpdate>? Updates = null);

public sealed record MissingWindowsUpdate(Guid UpdateId, int Revision, string Title, IReadOnlyList<string> KbIds)
{
    public override string ToString() => nameof(MissingWindowsUpdate);
}

public sealed record WindowsUpdateFailures(
    string Availability,
    IReadOnlyList<WindowsUpdateFailure>? Items = null,
    bool? Truncated = null);

public sealed record WindowsUpdateFailure(DateTimeOffset OccurredUtc, string Title, string? ErrorCode = null)
{
    public override string ToString() => nameof(WindowsUpdateFailure);
}

public sealed record WindowsRestartObservation(
    string Availability,
    string BootAvailability,
    DateTimeOffset? LastBootUtc = null,
    bool? ComponentServicing = null,
    bool? WindowsUpdate = null,
    bool? PendingFileRename = null);

public static class WindowsMaintenanceContract
{
    public const int CurrentSchemaVersion = 1;
    public const string SnapshotDirectoryName = "WindowsMaintenance";
    public const string SnapshotFileName = "observation.json";
    public const int MaximumRequestBytes = 256 * 1024;
    public const int MaxMissingUpdates = 64;
    public const int MaxFailures = 40;
    public const int MaxTitleLength = 256;
    public const int MaxKbIds = 8;
    public static TimeSpan FailureHistoryWindow { get; } = TimeSpan.FromDays(30);
    public static TimeSpan MaxClockSkew { get; } = TimeSpan.FromMinutes(5);
    public static JsonSerializerOptions Json { get; } = CreateJson();

    public static bool IsSupportedVersion(int version) => version == CurrentSchemaVersion;

    public static bool IsValid(WindowsMaintenanceReport? report, DateTimeOffset now) =>
        IsValidIgnoringClock(report) && report!.CollectedUtc - now <= MaxClockSkew;

    public static bool IsValidIgnoringClock(WindowsMaintenanceReport? report) =>
        report is not null && IsSupportedVersion(report.SchemaVersion) && report.EndpointId != Guid.Empty &&
        IsUtc(report.CollectedUtc) &&
        (report.UpdatesCollectedUtc is not { } updates || IsObservedUtc(updates, report.CollectedUtc)) &&
        IsValid(report.MissingUpdates, report.UpdatesCollectedUtc ?? report.CollectedUtc) &&
        IsValid(report.Failures, report.UpdatesCollectedUtc ?? report.CollectedUtc) &&
        IsValid(report.Restart, report.CollectedUtc);

    public static bool IsValidUpdateSnapshot(WindowsMaintenanceUpdateSnapshot? snapshot) =>
        snapshot is not null && IsSupportedVersion(snapshot.SchemaVersion) && IsUtc(snapshot.CollectedUtc) &&
        IsValid(snapshot.MissingUpdates, snapshot.CollectedUtc) && IsValid(snapshot.Failures, snapshot.CollectedUtc);

    public static DateTimeOffset? GetUpdatesCollectedUtc(WindowsMaintenanceReport report)
    {
        if (report.UpdatesCollectedUtc is { } collected) return collected;

        // Earlier Agents collected Windows Update alongside restart evidence and sent one timestamp.
        return report.MissingUpdates.Availability == TelemetryAvailability.Collected ||
               report.Failures.Availability == TelemetryAvailability.Collected ? report.CollectedUtc : null;
    }

    public static bool IsValid(MissingWindowsUpdates? section, DateTimeOffset collectedUtc)
    {
        if (section is null || !HasAvailability(section.Availability))
        {
            return false;
        }

        if (section.Availability != TelemetryAvailability.Collected)
        {
            return section.CatalogLastSearchUtc is null && section.TotalCount is null && section.Updates is null;
        }

        return (section.CatalogLastSearchUtc is not { } search || IsObservedUtc(search, collectedUtc)) &&
               section.Updates is { Count: <= MaxMissingUpdates } items && section.TotalCount >= items.Count &&
               items.All(IsValid) && items.Select(item => item.UpdateId).Distinct().Count() == items.Count;
    }

    public static bool IsValid(WindowsUpdateFailures? section, DateTimeOffset collectedUtc)
    {
        if (section is null || !HasAvailability(section.Availability))
        {
            return false;
        }

        if (section.Availability != TelemetryAvailability.Collected)
        {
            return section.Items is null && section.Truncated is null;
        }

        if (section.Items is not { Count: <= MaxFailures } items || section.Truncated is null)
        {
            return false;
        }

        var previous = collectedUtc;
        foreach (var item in items)
        {
            if (item is null || !IsObservedUtc(item.OccurredUtc, previous) ||
                collectedUtc - item.OccurredUtc > FailureHistoryWindow ||
                !SecurityEventContract.IsBoundedText(item.Title, MaxTitleLength) ||
                (item.ErrorCode is not null && !IsValidErrorCode(item.ErrorCode)))
            {
                return false;
            }

            previous = item.OccurredUtc;
        }

        return true;
    }

    public static bool IsValid(WindowsRestartObservation? section, DateTimeOffset collectedUtc)
    {
        if (section is null || !HasAvailability(section.Availability) || !HasAvailability(section.BootAvailability))
        {
            return false;
        }

        var hasMarkers = section.ComponentServicing.HasValue || section.WindowsUpdate.HasValue ||
                         section.PendingFileRename.HasValue;
        return hasMarkers == (section.Availability == TelemetryAvailability.Collected) &&
               (section.BootAvailability == TelemetryAvailability.Collected
                   ? section.LastBootUtc is { } boot && IsObservedUtc(boot, collectedUtc)
                   : section.LastBootUtc is null);
    }

    public static bool IsValidKbId(string? value) =>
        value is { Length: >= 3 and <= 12 } && value.StartsWith("KB", StringComparison.Ordinal) &&
        value.AsSpan(2).IndexOfAnyExceptInRange('0', '9') < 0;

    private static bool IsValid(MissingWindowsUpdate? item) =>
        item is not null && item.UpdateId != Guid.Empty && item.Revision >= 0 &&
        SecurityEventContract.IsBoundedText(item.Title, MaxTitleLength) &&
        item.KbIds is { Count: <= MaxKbIds } ids && ids.All(IsValidKbId) &&
        ids.Distinct(StringComparer.Ordinal).Count() == ids.Count;

    private static bool IsValidErrorCode(string value) =>
        value.Length == 10 && value.StartsWith("0x", StringComparison.Ordinal) && value != "0x00000000" &&
        value.AsSpan(2).IndexOfAnyExcept("0123456789ABCDEF") < 0;

    private static bool HasAvailability(string? availability) =>
        TelemetryAvailability.All.Contains(availability, StringComparer.Ordinal);

    private static bool IsUtc(DateTimeOffset value) => value.Offset == TimeSpan.Zero && value > DateTimeOffset.UnixEpoch;

    private static bool IsObservedUtc(DateTimeOffset value, DateTimeOffset collectedUtc) =>
        IsUtc(value) && value <= collectedUtc;

    private static JsonSerializerOptions CreateJson()
    {
        var options = new JsonSerializerOptions(JsonSerializerDefaults.Web)
        {
            NumberHandling = JsonNumberHandling.Strict,
            AllowDuplicateProperties = false,
            RespectNullableAnnotations = true,
            RespectRequiredConstructorParameters = true,
            UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
            DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
            MaxDepth = 8
        };
        options.MakeReadOnly(populateMissingResolver: true);
        return options;
    }
}
