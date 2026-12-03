using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using SentinelAI.Contracts.EndpointTelemetry;
using SentinelAI.Contracts.SecurityEvents;
using SentinelAI.Contracts.WindowsMaintenance;

namespace SentinelAI.Agent;

[SupportedOSPlatform("windows")]
public sealed class WindowsMaintenanceSource(WindowsEndpointTelemetrySource telemetry) : IWindowsMaintenanceSource
{
    // Use the configured default update source. In offline mode WUA reads its local catalog without
    // contacting that source. Include only visible software with an installation deployment.
    private const string MissingCriteria = "IsInstalled=0 and IsHidden=0 and Type='Software' and DeploymentAction='Installation'";
    private const int Succeeded = 2;
    private const int Failed = 4;
    private const int Installation = 1;
    private const int MaxHistoryScanned = 512;
    private const int MaxKbScanned = 32;

    public MissingWindowsUpdates ReadMissingUpdates(DateTimeOffset collectedUtc)
    {
        // Keep the last automatic scan timestamp separate from the time of this local catalog query.
        var catalogLastSearch = ReadCatalogLastSearch(collectedUtc);
        using var scope = new ComScope();
        var searcher = OpenSearcher(scope);
        ComAutomation.Set(searcher, "CanAutomaticallyUpgradeService", false);
        ComAutomation.Set(searcher, "Online", false);
        var results = scope.Take(ComAutomation.Call(searcher, "Search", MissingCriteria));
        if (ComAutomation.Get(results, "ResultCode") is not int code || code != Succeeded)
        {
            return new MissingWindowsUpdates(TelemetryAvailability.Unavailable);
        }

        var collection = scope.Take(ComAutomation.Get(results, "Updates"));
        var total = ReadCount(collection);
        var updates = new List<MissingWindowsUpdate>();
        var ids = new HashSet<Guid>();
        for (var index = 0; index < Math.Min(total, WindowsMaintenanceContract.MaxMissingUpdates); index++)
        {
            using var item = new ComScope();
            var update = item.Take(ComAutomation.Get(collection, "Item", index));
            var identity = item.Take(ComAutomation.Get(update, "Identity"));
            if (ComAutomation.Get(identity, "UpdateID") is not string idText || !Guid.TryParse(idText, out var id) ||
                id == Guid.Empty || ComAutomation.Get(identity, "RevisionNumber") is not int revision || revision < 0 ||
                ReadTitle(update) is not { } title || !ids.Add(id))
            {
                continue;
            }

            var kbIds = item.Take(ComAutomation.Get(update, "KBArticleIDs"));
            updates.Add(new MissingWindowsUpdate(id, revision, title, ReadKbIds(kbIds)));
        }

        var sorted = updates.OrderBy(update => update.Title, StringComparer.Ordinal).ThenBy(update => update.UpdateId).ToArray();
        return new MissingWindowsUpdates(TelemetryAvailability.Collected, catalogLastSearch, total, sorted);
    }

    public WindowsUpdateFailures ReadFailures(DateTimeOffset collectedUtc)
    {
        using var scope = new ComScope();
        var searcher = OpenSearcher(scope);
        if (ComAutomation.Call(searcher, "GetTotalHistoryCount") is not int total || total < 0)
        {
            return new WindowsUpdateFailures(TelemetryAvailability.Unavailable);
        }

        if (total == 0)
        {
            return new WindowsUpdateFailures(TelemetryAvailability.Collected, [], false);
        }

        // QueryHistory returns entries newest first. Bound the raw rows read even if none are failed installs.
        var requested = Math.Min(total, MaxHistoryScanned);
        var history = scope.Take(ComAutomation.Call(searcher, "QueryHistory", 0, requested));
        var count = ReadCount(history);
        var complete = count == total && count == requested;
        var omitted = count != requested;
        var failures = new List<WindowsUpdateFailure>();
        for (var index = 0; index < Math.Min(count, requested); index++)
        {
            using var item = new ComScope();
            var entry = item.Take(ComAutomation.Get(history, "Item", index));
            var date = EndpointTelemetryNormalizer.UpdateResultDate(ComAutomation.Get(entry, "Date"), collectedUtc);
            if (date is { } time && collectedUtc - time > WindowsMaintenanceContract.FailureHistoryWindow)
            {
                complete = true;
                break;
            }

            if (ComAutomation.Get(entry, "Operation") is not int operation ||
                ComAutomation.Get(entry, "ResultCode") is not int result)
            {
                omitted = true;
                continue;
            }

            if (operation != Installation || result != Failed)
            {
                continue;
            }

            if (date is null || date > collectedUtc || ReadTitle(entry) is not { } title ||
                ComAutomation.Get(entry, "HResult") is not int hresult)
            {
                omitted = true;
                continue;
            }

            if (failures.Count == WindowsMaintenanceContract.MaxFailures)
            {
                omitted = true;
                break;
            }

            failures.Add(new WindowsUpdateFailure(date.Value, title, hresult == 0 ? null : $"0x{unchecked((uint)hresult):X8}"));
        }

        return new WindowsUpdateFailures(TelemetryAvailability.Collected,
            failures.OrderByDescending(item => item.OccurredUtc).ToArray(), omitted || !complete);
    }

    public PendingRebootTelemetry ReadRestartMarkers() => telemetry.ReadPendingReboot();

    public WindowsBootObservation ReadLastBoot(DateTimeOffset collectedUtc)
    {
        var rows = WmiQuery.Run(@"root\CIMV2", "SELECT LastBootUpTime FROM Win32_OperatingSystem",
            ["LastBootUpTime"], maximumRows: 1, packetPrivacy: false);
        var boot = rows.Count == 1 ? ParseBootTime(rows[0]["LastBootUpTime"]) : null;
        return boot is { } value && value > DateTimeOffset.UnixEpoch && value <= collectedUtc
            ? new WindowsBootObservation(TelemetryAvailability.Collected, value)
            : new WindowsBootObservation(TelemetryAvailability.Unavailable);
    }

    internal static DateTimeOffset? ParseBootTime(object? value)
    {
        // DMTF timestamp: local date and time, microseconds, then a signed UTC offset in minutes.
        if (value is not string { Length: 25 } text || text[21] is not ('+' or '-') ||
            !DateTime.TryParseExact(text.AsSpan(0, 21), "yyyyMMddHHmmss.ffffff", CultureInfo.InvariantCulture,
                DateTimeStyles.None, out var clock) ||
            !int.TryParse(text.AsSpan(22), NumberStyles.None, CultureInfo.InvariantCulture, out var minutes) || minutes > 14 * 60)
        {
            return null;
        }

        var offset = TimeSpan.FromMinutes(text[21] == '-' ? -minutes : minutes);
        try
        {
            return new DateTimeOffset(clock, offset).ToUniversalTime();
        }
        catch (ArgumentOutOfRangeException)
        {
            return null;
        }
    }

    private static DateTimeOffset? ReadCatalogLastSearch(DateTimeOffset collectedUtc)
    {
        try
        {
            using var scope = new ComScope();
            var automatic = scope.Take(ComAutomation.Create("Microsoft.Update.AutoUpdate"));
            var results = scope.Take(ComAutomation.Get(automatic, "Results"));
            var date = EndpointTelemetryNormalizer.UpdateResultDate(ComAutomation.Get(results, "LastSearchSuccessDate"), collectedUtc);
            return date <= collectedUtc ? date : null;
        }
        catch (Exception exception) when (exception is COMException or PlatformNotSupportedException or
                                           UnauthorizedAccessException or System.Reflection.TargetInvocationException)
        {
            return null;
        }
    }

    // The WUA searcher supports standalone activation with the configured default source.
    // Collection does not need a session for update downloads or installations.
    private static object OpenSearcher(ComScope scope) =>
        scope.Take(ComAutomation.Create("Microsoft.Update.Searcher"));

    private static string? ReadTitle(object source)
    {
        var title = (ComAutomation.Get(source, "Title") as string)?.Trim();
        return SecurityEventContract.IsBoundedText(title, WindowsMaintenanceContract.MaxTitleLength) ? title : null;
    }

    private static string[] ReadKbIds(object collection)
    {
        var kbIds = new HashSet<string>(StringComparer.Ordinal);
        var count = Math.Min(ReadCount(collection), MaxKbScanned);
        for (var index = 0; index < count && kbIds.Count < WindowsMaintenanceContract.MaxKbIds; index++)
        {
            if (ComAutomation.Get(collection, "Item", index) is string value &&
                WindowsMaintenanceContract.IsValidKbId("KB" + value))
            {
                kbIds.Add("KB" + value);
            }
        }

        return kbIds.Order(StringComparer.Ordinal).ToArray();
    }

    private static int ReadCount(object collection) =>
        ComAutomation.Get(collection, "Count") is int count && count >= 0
            ? count : throw new InvalidOperationException("Windows Update returned an invalid collection count.");

    private sealed class ComScope : IDisposable
    {
        private readonly Stack<object> _objects = new();

        public object Take(object? value)
        {
            if (value is null)
            {
                throw new InvalidOperationException("Windows returned an empty automation object.");
            }

            _objects.Push(value);
            return value;
        }

        public void Dispose()
        {
            while (_objects.TryPop(out var value))
            {
                ComAutomation.Release(value);
            }
        }
    }
}
