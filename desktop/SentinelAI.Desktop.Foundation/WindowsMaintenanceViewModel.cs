using System.ComponentModel;
using System.Globalization;
using SentinelAI.Contracts.EndpointTelemetry;
using SentinelAI.Contracts.WindowsMaintenance;
using static SentinelAI.Localization.Localizer;

namespace SentinelAI.Desktop.Foundation;

public sealed record WindowsMaintenanceDeviceRow(Guid EndpointId, string Name, string Report, string UpdatesStatus, string Missing,
    string Failures, string Restart);
public sealed record WindowsMaintenanceEvidenceRow(string Title, string Evidence);
public sealed record WindowsMaintenanceCaseRow(Guid CaseId, string Title, string Evidence);

public sealed class WindowsMaintenanceViewModel(IWindowsMaintenanceClient client) : INotifyPropertyChanged, IDisposable
{
    private const int PageSize = WindowsMaintenanceReadContract.DefaultPageSize;
    private readonly object _gate = new();
    private bool _active;
    private bool _disposed;
    private bool _invalidQuery;
    private string _searchText = string.Empty;
    private string _query = string.Empty;
    private int _offset;
    private CancellationTokenSource? _read;
    private DeviceReadOutcome? _outcome;
    private WindowsMaintenancePage? _page;
    private IReadOnlyList<WindowsMaintenanceDeviceRow> _devices = [];
    private WindowsMaintenanceDeviceRow? _selected;
    private WindowsMaintenanceDetail? _detail;

    public event PropertyChangedEventHandler? PropertyChanged;
    public event EventHandler? SessionExpired;

    public string SearchText
    {
        get { lock (_gate) return _searchText; }
        set
        {
            lock (_gate)
            {
                if (!_active || _searchText == value) return;
                _searchText = value;
                _invalidQuery = false;
                Notify(nameof(SearchText));
                Notify(nameof(StatusText));
            }
        }
    }

    public IReadOnlyList<WindowsMaintenanceDeviceRow> Devices { get { lock (_gate) return _devices; } }
    public WindowsMaintenanceDetail? Detail { get { lock (_gate) return _detail; } }
    public bool HasSelection { get { lock (_gate) return _selected is not null; } }
    public bool HasDetail { get { lock (_gate) return _detail is not null; } }
    public string SelectedName { get { lock (_gate) return _detail?.Endpoint.Name ?? _selected?.Name ?? string.Empty; } }
    public bool CanRefresh { get { lock (_gate) return _active && _read is null; } }
    public bool CanPrevious { get { lock (_gate) return _read is null && _selected is null && _page is { Offset: > 0 }; } }
    public bool CanNext
    {
        get
        {
            lock (_gate)
                return _read is null && _selected is null && _page is { } page &&
                    page.Offset + PageSize < page.Total && page.Offset + PageSize <= WindowsMaintenanceReadContract.MaximumOffset;
        }
    }

    public string PageText
    {
        get
        {
            lock (_gate)
            {
                if (_page is not { Total: > 0 } page) return string.Empty;
                var rows = page.Items.Count == 0 ? "0" : F("{0}–{1}", page.Offset + 1, page.Offset + page.Items.Count);
                return F("Computers {0} of {1}", rows, page.Total);
            }
        }
    }

    public string StatusText
    {
        get
        {
            lock (_gate)
            {
                if (_invalidQuery) return T("Enter a valid computer name.");
                if (_read is not null)
                    return _selected is null ? T("Reading Windows maintenance observations…") : T("Reading computer maintenance details…");
                if (_outcome == DeviceReadOutcome.UntrustedConnection) return T("The local Core connection could not be trusted.");
                if (_outcome == DeviceReadOutcome.NotFound) return T("This computer is no longer available.");
                if (_outcome is not (null or DeviceReadOutcome.Success or DeviceReadOutcome.Unauthenticated))
                    return T("Windows maintenance data is unavailable. Refresh to try again.");
                return _selected is not null ? string.Empty : _page switch
                {
                    { Total: 0 } when _query.Length > 0 => T("No computers match this search."),
                    { Total: 0 } => T("No active computers are enrolled."),
                    { Items.Count: 0 } => T("This page is empty. Use Previous or Refresh."),
                    _ => string.Empty
                };
            }
        }
    }

    public string ReportStatus => Detail is { } detail ? ReportLabel(detail.Endpoint) : string.Empty;
    public string UpdatesStatus => Detail is { } detail ? UpdatesLabel(detail.Endpoint) : string.Empty;
    public string MissingStatus => Detail is { } detail ? MissingLabel(detail.Endpoint, detail.Report?.MissingUpdates.Updates?.Count) : string.Empty;
    public string FailureStatus => Detail is { } detail ? FailureLabel(detail.Endpoint) : string.Empty;
    public string RestartState => Detail is { } detail ? RestartLabel(detail.Endpoint) : string.Empty;
    public string RestartMarkers => Detail?.Report?.Restart is { } restart
        ? F("Restart indicators: servicing · {0}; Windows Update · {1}; file operations · {2}.",
            Marker(restart.ComponentServicing), Marker(restart.WindowsUpdate), Marker(restart.PendingFileRename))
        : string.Empty;

    public IReadOnlyList<WindowsMaintenanceEvidenceRow> Updates { get; private set; } = [];
    public IReadOnlyList<WindowsMaintenanceEvidenceRow> Failures { get; private set; } = [];
    public IReadOnlyList<string> Actions { get; private set; } = [];
    public IReadOnlyList<WindowsMaintenanceCaseRow> Cases { get; private set; } = [];

    public string ActionStatus => HasDetail && Actions.Count == 0 ? T("Current observations suggest no immediate maintenance work.") : string.Empty;
    public string CaseStatus => Detail switch
    {
        { MoreCases: true } => T("More linked cases are available in Cases and tasks."),
        { Cases.Count: 0 } => T("No active cases are linked to this computer. Use Cases and tasks to record maintenance work."),
        _ => string.Empty
    };

    public Task RefreshAsync()
    {
        lock (_gate)
        {
            if (_disposed || _read is not null) return Task.CompletedTask;
            _active = true;
            return _selected is { } row ? LoadDetail(row) : LoadPage(_offset);
        }
    }

    public Task ApplySearchAsync()
    {
        lock (_gate)
        {
            if (!_active || _selected is not null) return Task.CompletedTask;
            if (!HttpAuthenticationClient.IsWindowsMaintenanceQuery(_searchText))
            {
                _invalidQuery = true;
                Notify(nameof(StatusText));
                return Task.CompletedTask;
            }

            _query = _searchText.Trim();
            _searchText = _query;
            return LoadPage(0);
        }
    }

    public Task PreviousAsync()
    {
        lock (_gate) return CanPrevious ? LoadPage(Math.Max(0, _page!.Offset - PageSize)) : Task.CompletedTask;
    }

    public Task NextAsync()
    {
        lock (_gate) return CanNext ? LoadPage(_page!.Offset + PageSize) : Task.CompletedTask;
    }

    public Task OpenAsync(WindowsMaintenanceDeviceRow row)
    {
        lock (_gate)
            return _active && _devices.Any(item => ReferenceEquals(item, row)) ? LoadDetail(row) : Task.CompletedTask;
    }

    public void Back()
    {
        lock (_gate)
        {
            if (_selected is null) return;
            CancelRead();
            _selected = null;
            ResetDetail();
            Notify();
        }
    }

    public void Clear()
    {
        lock (_gate)
        {
            _active = false;
            Reset();
            Notify();
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            _active = false;
            Reset();
        }
    }

    private Task LoadPage(int offset)
    {
        var query = _query;
        _offset = offset;
        _invalidQuery = false;
        _page = null;
        _devices = [];
        return ReadAsync(token => client.GetWindowsMaintenancePageAsync(query, offset, PageSize, token), page =>
        {
            if (page.Offset != offset || page.Limit != PageSize) return false;
            _page = page;
            _devices = Array.AsReadOnly(page.Items.Select(DeviceRow).ToArray());
            return true;
        });
    }

    private Task LoadDetail(WindowsMaintenanceDeviceRow row)
    {
        _selected = row;
        ResetDetail();
        return ReadAsync(token => client.GetWindowsMaintenanceDetailAsync(row.EndpointId, token), detail =>
        {
            if (detail.Endpoint.EndpointId != row.EndpointId) return false;
            _detail = detail;
            Updates = Array.AsReadOnly((detail.Report?.MissingUpdates.Updates ?? []).Select(item =>
                new WindowsMaintenanceEvidenceRow(item.Title, item.KbIds.Count != 0
                    ? string.Join(" · ", item.KbIds)
                    : F("Update ID {0} · revision {1}", item.UpdateId, item.Revision))).ToArray());
            Failures = Array.AsReadOnly((detail.Report?.Failures.Items ?? []).Select(item =>
                new WindowsMaintenanceEvidenceRow(item.Title, item.ErrorCode is { } code
                    ? F("{0} · error {1}", Timestamp(item.OccurredUtc), code)
                    : F("{0} · no error code reported", Timestamp(item.OccurredUtc)))).ToArray());
            Actions = Array.AsReadOnly(detail.Actions.Select(ActionLabel).ToArray());
            Cases = Array.AsReadOnly(detail.Cases.Select(CaseRow).ToArray());
            return true;
        });
    }

    private async Task ReadAsync<TValue>(Func<CancellationToken, Task<DeviceReadResult<TValue>>> request, Func<TValue, bool> publish)
        where TValue : class
    {
        CancelRead();
        using var operation = new CancellationTokenSource();
        _read = operation;
        Notify();
        if (_read != operation) return;

        DeviceReadResult<TValue> result;
        try { result = await request(operation.Token); }
        catch (Exception) { result = new(DeviceReadOutcome.Unavailable); }

        lock (_gate)
        {
            if (_read != operation) return;
            _read = null;
            if (result.Outcome is DeviceReadOutcome.Unauthenticated or DeviceReadOutcome.UntrustedConnection)
            {
                Reset();
                if (result.Outcome == DeviceReadOutcome.Unauthenticated) _active = false;
            }
            _outcome = result.Outcome;
            if (result.Outcome == DeviceReadOutcome.Success && (result.Value is not { } value || !publish(value)))
                _outcome = DeviceReadOutcome.InvalidResponse;
            Notify();
            if (result.Outcome == DeviceReadOutcome.Unauthenticated) SessionExpired?.Invoke(this, EventArgs.Empty);
        }
    }

    private void Reset()
    {
        CancelRead();
        _searchText = _query = string.Empty;
        _offset = 0;
        _invalidQuery = false;
        _page = null;
        _devices = [];
        _selected = null;
        ResetDetail();
    }

    private void ResetDetail()
    {
        _detail = null;
        Updates = [];
        Failures = [];
        Actions = [];
        Cases = [];
    }

    private void CancelRead()
    {
        var previous = _read;
        _read = null;
        _outcome = null;
        previous?.Cancel();
    }

    private void Notify(string name = "") => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));

    private static WindowsMaintenanceDeviceRow DeviceRow(WindowsMaintenanceEndpointSummary item) =>
        new(item.EndpointId, item.Name, ReportLabel(item), UpdatesLabel(item), MissingLabel(item), FailureLabel(item), RestartLabel(item));

    private static string ReportLabel(WindowsMaintenanceEndpointSummary item) => item.ReportFreshness == "missing"
        ? T("No Windows maintenance report received.")
        : F("Agent maintenance report · {0} · collected {1} · received {2}",
            Freshness(item.ReportFreshness), Timestamp(item.CollectedUtc), Timestamp(item.ReceivedUtc));

    private static string UpdatesLabel(WindowsMaintenanceEndpointSummary item) => item.UpdatesCollectedUtc is { } time
        ? F("Windows Update observation · {0} · collected {1}", Freshness(item.UpdatesFreshness), Timestamp(time))
        : T("No Windows Update observation received.");

    private static string MissingLabel(WindowsMaintenanceEndpointSummary item, int? visibleCount = null)
    {
        if (item.MissingTotalCount is not { } count)
            return F("Missing updates · {0}", Availability(item.MissingAvailability));

        var catalog = item.CatalogLastSearchUtc is { } scan
            ? F("Last catalog scan · {0} · {1}", Timestamp(scan), Freshness(item.CatalogFreshness))
            : T("Last catalog scan time unknown.");
        string updates;
        if (visibleCount is { } listed && listed < count)
            updates = F("Applicable updates found in the local catalog: {0} (showing {1}).", count, listed);
        else if (count == 0 && item.UpdatesFreshness == "fresh" && item.CatalogFreshness == "fresh")
            updates = T("No applicable missing updates found in the local catalog.");
        else if (count == 0)
            updates = T("Current missing-update status is unknown. The last cached result contained no applicable updates.");
        else
            updates = F("Applicable updates found in the local catalog: {0}.", count);
        return updates + " " + catalog;
    }

    private static string FailureLabel(WindowsMaintenanceEndpointSummary item)
    {
        if (item.FailureCount is not { } count)
            return F("Update installation errors · {0}", Availability(item.FailureAvailability));

        var days = (int)WindowsMaintenanceContract.FailureHistoryWindow.TotalDays;
        return item.FailuresTruncated == true
            ? F("Showing {1} installation errors from the {0} days before the Windows Update observation. History is partial.", days, count)
            : F("Installation errors in the {0} days before the Windows Update observation · {1}", days, count);
    }

    private static string RestartLabel(WindowsMaintenanceEndpointSummary item)
    {
        var state = item.RestartStatus switch
        {
            "pending" => T("Restart pending at collection"),
            "clear" => T("No restart indicators at collection"),
            _ => F("Restart pending status unknown · {0}", item.RestartAvailability == TelemetryAvailability.Collected
                ? T("Some indicators could not be read") : Availability(item.RestartAvailability))
        };
        var boot = item.LastBootUtc is { } lastBoot && item.CollectedUtc is { } collected && collected >= lastBoot
            ? F("Last startup {0} · time since startup at collection: {1}", Timestamp(lastBoot), Duration(collected - lastBoot))
            : F("Last startup · {0}", Availability(item.BootAvailability));
        return F("{0} · {1}", state, boot);
    }

    private static WindowsMaintenanceCaseRow CaseRow(WindowsMaintenancePlanCase item) =>
        new(item.CaseId, item.Title, F("{0} · owner: {1} · due: {2} · open tasks: {3}",
            item.Status == "inProgress" ? T("In progress") : T("Open"), item.Owner ?? T("No owner"),
            item.DueDate?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) ?? T("No due date"), item.OpenTaskCount));

    private static string ActionLabel(string action) => action switch
    {
        "checkTelemetry" => T("Check Agent connectivity and access to the Windows maintenance sources."),
        "refreshCatalog" => T("Ask the operator to refresh the Windows Update catalog through the configured update service."),
        "reviewFailures" => T("Review recent installation errors and verify whether a later installation resolved them."),
        "planUpdates" => T("Confirm the missing updates in Windows Update and schedule installation."),
        "planRestart" => T("Arrange a restart during an approved maintenance window."),
        _ => T("Unknown")
    };

    private static string Availability(string? value) => value switch
    {
        TelemetryAvailability.Collected => T("Collected"),
        TelemetryAvailability.Unsupported => T("Unsupported"),
        TelemetryAvailability.AccessDenied => T("Access denied"),
        TelemetryAvailability.Unavailable => T("Unavailable"),
        _ => T("Missing")
    };

    private static string Freshness(string value) => value switch
    {
        "fresh" => T("Current"),
        "stale" => T("Stale"),
        _ => T("Missing")
    };

    private static string Marker(bool? value) => value switch
    {
        true => T("Yes"),
        false => T("No"),
        _ => T("Unknown")
    };

    private static string Timestamp(DateTimeOffset? value) =>
        value?.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture) ?? T("Unknown");

    private static string Duration(TimeSpan elapsed) => elapsed.TotalDays >= 1
        ? F("{0} d {1} h {2} min", elapsed.Days, elapsed.Hours, elapsed.Minutes)
        : F("{0} h {1} min", elapsed.Hours, elapsed.Minutes);
}
