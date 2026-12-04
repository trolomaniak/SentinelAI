using System.Globalization;
using System.Text.Json;
using SentinelAI.Contracts.EndpointTelemetry;
using SentinelAI.Contracts.ResponseCases;
using SentinelAI.Contracts.SecurityEvents;
using SentinelAI.Contracts.WindowsMaintenance;

namespace SentinelAI.Desktop.Foundation;

public interface IWindowsMaintenanceClient
{
    Task<DeviceReadResult<WindowsMaintenancePage>> GetWindowsMaintenancePageAsync(string query, int offset, int limit,
        CancellationToken cancellationToken);
    Task<DeviceReadResult<WindowsMaintenanceDetail>> GetWindowsMaintenanceDetailAsync(Guid endpointId,
        CancellationToken cancellationToken);
}

public sealed partial class HttpAuthenticationClient : IWindowsMaintenanceClient
{
    private const string WindowsMaintenancePath = "api/windows-maintenance";

    public Task<DeviceReadResult<WindowsMaintenancePage>> GetWindowsMaintenancePageAsync(string query, int offset, int limit,
        CancellationToken cancellationToken)
    {
        if (!IsWindowsMaintenanceQuery(query) || offset is < 0 or > WindowsMaintenanceReadContract.MaximumOffset ||
            limit is < 1 or > WindowsMaintenanceReadContract.MaximumPageSize)
            return Task.FromResult(new DeviceReadResult<WindowsMaintenancePage>(DeviceReadOutcome.InvalidResponse));

        var path = WindowsMaintenancePath + FormattableString.Invariant($"?offset={offset}&limit={limit}");
        if (query.Length > 0) path += "&q=" + Uri.EscapeDataString(query);
        return ReadDeviceResourceAsync(path, WindowsMaintenanceReadContract.MaximumResponseBytes,
            root => ParseWindowsMaintenancePage(root, offset, limit), allowNotFound: false, cancellationToken);
    }

    public Task<DeviceReadResult<WindowsMaintenanceDetail>> GetWindowsMaintenanceDetailAsync(Guid endpointId,
        CancellationToken cancellationToken)
    {
        if (endpointId == Guid.Empty)
            return Task.FromResult(new DeviceReadResult<WindowsMaintenanceDetail>(DeviceReadOutcome.InvalidResponse));

        return ReadDeviceResourceAsync($"{WindowsMaintenancePath}/{endpointId:D}", WindowsMaintenanceReadContract.MaximumResponseBytes,
            root => ParseWindowsMaintenanceDetail(root, endpointId), allowNotFound: true, cancellationToken);
    }

    internal static bool IsWindowsMaintenanceQuery(string? query) =>
        query is { Length: <= WindowsMaintenanceReadContract.MaximumQueryLength } &&
        SecurityEventContract.IsBoundedText("[" + query + "]", WindowsMaintenanceReadContract.MaximumQueryLength + 2);

    private static WindowsMaintenancePage ParseWindowsMaintenancePage(JsonElement root, int offset, int limit)
    {
        var fields = CoverageFields(root, "generatedUtc", "offset", "limit", "total", "items");
        var total = CoverageNumber(fields, "total", 0, int.MaxValue);
        if (CoverageNumber(fields, "offset", 0, WindowsMaintenanceReadContract.MaximumOffset) != offset ||
            CoverageNumber(fields, "limit", 1, WindowsMaintenanceReadContract.MaximumPageSize) != limit)
            throw new InvalidResponseException();

        var items = CoverageArray(fields["items"], Math.Min(limit, Math.Max(0, total - offset)))
            .Select(ParseWindowsMaintenanceSummary).ToArray();
        if (items.Select(item => item.EndpointId).Distinct().Count() != items.Length)
            throw new InvalidResponseException();

        return new(CoverageDate(fields, "generatedUtc"), offset, limit, total, Array.AsReadOnly(items));
    }

    private static WindowsMaintenanceEndpointSummary ParseWindowsMaintenanceSummary(JsonElement root)
    {
        var fields = CoverageFields(root, "endpointId", "name", "reportFreshness", "collectedUtc", "receivedUtc", "missingAvailability",
            "catalogFreshness", "catalogLastSearchUtc", "missingTotalCount", "failureAvailability", "failureCount", "failuresTruncated",
            "restartAvailability", "restartStatus", "bootAvailability", "lastBootUtc", "updatesCollectedUtc", "updatesFreshness");
        var name = OptionalDeviceText(fields, "name", 256);
        if (!SecurityEventContract.IsBoundedText(name, 256)) throw new InvalidResponseException();

        var freshness = WindowsMaintenanceFreshness(fields, "reportFreshness");
        var collected = OptionalDeviceDate(fields, "collectedUtc");
        var received = OptionalDeviceDate(fields, "receivedUtc");
        var missing = WindowsMaintenanceAvailability(fields, "missingAvailability");
        var catalogFreshness = WindowsMaintenanceFreshness(fields, "catalogFreshness");
        var lastSearch = OptionalDeviceDate(fields, "catalogLastSearchUtc");
        var missingCount = (int?)OptionalDeviceInteger(fields, "missingTotalCount", 0, int.MaxValue);
        var failure = WindowsMaintenanceAvailability(fields, "failureAvailability");
        var failureCount = (int?)OptionalDeviceInteger(fields, "failureCount", 0, WindowsMaintenanceContract.MaxFailures);
        var truncated = OptionalDeviceBoolean(fields, "failuresTruncated");
        var restart = WindowsMaintenanceAvailability(fields, "restartAvailability");
        var restartStatus = CoverageChoice(fields, "restartStatus", "pending", "clear", "unknown");
        var boot = WindowsMaintenanceAvailability(fields, "bootAvailability");
        var lastBoot = OptionalDeviceDate(fields, "lastBootUtc");
        var updatesCollected = OptionalDeviceDate(fields, "updatesCollectedUtc");
        var updatesFreshness = WindowsMaintenanceFreshness(fields, "updatesFreshness");

        var hasReport = freshness != "missing";
        if (hasReport != collected.HasValue || hasReport != received.HasValue || hasReport != (missing is not null) ||
            hasReport != (failure is not null) || hasReport != (restart is not null) || hasReport != (boot is not null) ||
            (updatesFreshness != "missing") != updatesCollected.HasValue || updatesCollected.HasValue && !hasReport ||
            updatesCollected > collected || (missingCount.HasValue || failureCount.HasValue) && !updatesCollected.HasValue ||
            (catalogFreshness != "missing") != lastSearch.HasValue || lastSearch > updatesCollected || lastBoot > collected ||
            (missing == TelemetryAvailability.Collected) != missingCount.HasValue || lastSearch.HasValue && !missingCount.HasValue ||
            (failure == TelemetryAvailability.Collected) != failureCount.HasValue || failureCount.HasValue != truncated.HasValue ||
            restart != TelemetryAvailability.Collected && restartStatus != "unknown" ||
            (boot == TelemetryAvailability.Collected) != lastBoot.HasValue)
            throw new InvalidResponseException();

        return new(CoverageId(fields), name!, freshness, collected, received, missing, catalogFreshness, lastSearch, missingCount,
            failure, failureCount, truncated, restart, restartStatus, boot, lastBoot, updatesCollected, updatesFreshness);
    }

    private static WindowsMaintenanceDetail ParseWindowsMaintenanceDetail(JsonElement root, Guid endpointId)
    {
        var fields = CoverageFields(root, "generatedUtc", "endpoint", "report", "actions", "cases", "moreCases");
        var endpoint = ParseWindowsMaintenanceSummary(fields["endpoint"]);
        if (endpoint.EndpointId != endpointId) throw new InvalidResponseException();

        var report = fields["report"].Deserialize<WindowsMaintenanceReport>(WindowsMaintenanceContract.Json);
        if (report is null ? endpoint.ReportFreshness != "missing" : !MatchesWindowsMaintenanceReport(endpoint, report))
            throw new InvalidResponseException();

        var actions = BoundedMaintenanceArray(fields["actions"], 5).Select(ParseWindowsMaintenanceAction).ToArray();
        var cases = BoundedMaintenanceArray(fields["cases"], WindowsMaintenanceReadContract.MaximumRelatedCases)
            .Select(ParseWindowsMaintenanceCase).ToArray();
        if (actions.Distinct(StringComparer.Ordinal).Count() != actions.Length ||
            cases.Select(item => item.CaseId).Distinct().Count() != cases.Length)
            throw new InvalidResponseException();

        return new(CoverageDate(fields, "generatedUtc"), endpoint, report, Array.AsReadOnly(actions), Array.AsReadOnly(cases),
            CoverageBoolean(fields, "moreCases"));
    }

    private static bool MatchesWindowsMaintenanceReport(WindowsMaintenanceEndpointSummary endpoint, WindowsMaintenanceReport report)
    {
        if (!WindowsMaintenanceContract.IsValidIgnoringClock(report)) return false;

        var restart = report.Restart;
        var markers = new[] { restart.ComponentServicing, restart.WindowsUpdate, restart.PendingFileRename };
        var restartStatus = markers.Contains(true) ? "pending" : markers.All(marker => marker == false) ? "clear" : "unknown";
        return endpoint.EndpointId == report.EndpointId && endpoint.CollectedUtc == report.CollectedUtc &&
            endpoint.UpdatesCollectedUtc == WindowsMaintenanceContract.GetUpdatesCollectedUtc(report) &&
            endpoint.MissingAvailability == report.MissingUpdates.Availability &&
            endpoint.CatalogLastSearchUtc == report.MissingUpdates.CatalogLastSearchUtc &&
            endpoint.MissingTotalCount == report.MissingUpdates.TotalCount &&
            endpoint.FailureAvailability == report.Failures.Availability && endpoint.FailureCount == report.Failures.Items?.Count &&
            endpoint.FailuresTruncated == report.Failures.Truncated &&
            endpoint.RestartAvailability == restart.Availability && endpoint.RestartStatus == restartStatus &&
            endpoint.BootAvailability == restart.BootAvailability && endpoint.LastBootUtc == restart.LastBootUtc;
    }

    private static WindowsMaintenancePlanCase ParseWindowsMaintenanceCase(JsonElement root)
    {
        var fields = CoverageFields(root, "caseId", "title", "owner", "dueDate", "status", "openTaskCount");
        var title = OptionalDeviceText(fields, "title", ResponseCaseContract.MaximumTitleLength);
        var owner = OptionalDeviceText(fields, "owner", ResponseCaseContract.MaximumOwnerLength);
        if (!SecurityEventContract.IsBoundedText(title, ResponseCaseContract.MaximumTitleLength) ||
            owner is not null && !SecurityEventContract.IsBoundedText(owner, ResponseCaseContract.MaximumOwnerLength))
            throw new InvalidResponseException();

        var id = fields["caseId"].ValueKind == JsonValueKind.String && fields["caseId"].TryGetGuid(out var caseId) && caseId != Guid.Empty
            ? caseId : throw new InvalidResponseException();
        var date = fields["dueDate"] switch
        {
            { ValueKind: JsonValueKind.Null } => (DateOnly?)null,
            { ValueKind: JsonValueKind.String } element when DateOnly.TryParseExact(element.GetString(), "yyyy-MM-dd",
                CultureInfo.InvariantCulture, DateTimeStyles.None, out var day) => day,
            _ => throw new InvalidResponseException()
        };
        return new(id, title!, owner, date, CoverageChoice(fields, "status", "open", "inProgress"),
            CoverageNumber(fields, "openTaskCount", 0, ResponseCaseContract.MaximumTasks));
    }

    private static string ParseWindowsMaintenanceAction(JsonElement value) =>
        value.ValueKind == JsonValueKind.String && value.GetString() is
            ("checkTelemetry" or "refreshCatalog" or "reviewFailures" or "planUpdates" or "planRestart") and var action
            ? action : throw new InvalidResponseException();

    private static JsonElement.ArrayEnumerator BoundedMaintenanceArray(JsonElement value, int limit) =>
        value.ValueKind == JsonValueKind.Array && value.GetArrayLength() <= limit
            ? value.EnumerateArray() : throw new InvalidResponseException();

    private static string WindowsMaintenanceFreshness(Dictionary<string, JsonElement> fields, string name) =>
        CoverageChoice(fields, name, "missing", "fresh", "stale");

    private static string? WindowsMaintenanceAvailability(Dictionary<string, JsonElement> fields, string name) =>
        fields[name].ValueKind == JsonValueKind.Null ? null : TelemetryAvailabilityOf(fields, name);
}
