using System.ComponentModel;
using SentinelAI.Contracts.Fleet;
using SentinelAI.Contracts.Operations;
using SentinelAI.Contracts.ResponseCases;
using static SentinelAI.Localization.Localizer;

namespace SentinelAI.Desktop.Foundation;

public sealed partial class OperationsViewModel(IControlledOperationsClient client, IFleetClient fleet, IResponseCasesClient cases)
    : INotifyPropertyChanged, IDisposable
{
    private const int PageSize = OperationsContract.DefaultPageSize;
    private readonly object _gate = new();
    private CancellationTokenSource? _operation;
    private bool _active;
    private bool _disposed;
    private DirectoryPage _devicePage;
    private DirectoryPage _casePage;
    private ControlledActionPage? _actions;
    private TicketDeliveryPage? _deliveries;
    private TicketIntegrationSettings? _ticketSettings;
    private TicketDeliveryView? _lastDelivery;
    private (Guid Id, ControlledActionRequest Request)? _actionRetry;
    private (Guid Id, TicketDeliveryRequest Request)? _ticketRetry;
    private string _deviceSearch = string.Empty;
    private string _caseSearch = string.Empty;
    private OperationsTargetChoice? _selectedDevice;
    private OperationsTargetChoice? _selectedCase;
    private OperationsKindChoice? _selectedAction;
    private bool _ticketEnabled;
    private bool _clearTicketDestination;
    private bool _clearTicketSecret;

    public event PropertyChangedEventHandler? PropertyChanged;
    public event EventHandler? SessionExpired;

    public IReadOnlyList<OperationsTargetChoice> Devices { get; private set; } = [];
    public IReadOnlyList<OperationsTargetChoice> Cases { get; private set; } = [];
    public IReadOnlyList<OperationsHistoryRow> ActionHistory { get; private set; } = [];
    public IReadOnlyList<OperationsHistoryRow> DeliveryHistory { get; private set; } = [];
    public IReadOnlyList<OperationsKindChoice> ActionKinds { get; } = Array.AsReadOnly(new[]
    {
        new OperationsKindChoice(OperationsContract.CheckReporting, OperationsPresentation.Kind(OperationsContract.CheckReporting)),
        new OperationsKindChoice(OperationsContract.CheckWindowsControls, OperationsPresentation.Kind(OperationsContract.CheckWindowsControls))
    });

    public string StatusText { get; private set; } = string.Empty;
    public string ErrorText { get; private set; } = string.Empty;
    public bool CanRefresh { get { lock (_gate) return _active && !_disposed && _operation is null; } }
    public bool CanRunAction => CanRefresh && _actions is not null && _selectedDevice is not null && _selectedAction is not null;
    public bool CanSaveTicketSettings => CanRefresh && _ticketSettings is not null;

    public bool CanSendTicket
    {
        get
        {
            if (!CanRefresh || TicketRequest() is not { } request) return false;
            return _ticketRetry?.Request == request || !KnownDelivery(_lastDelivery, request) &&
                !(_deliveries?.Items.Any(item => KnownDelivery(item, request)) ?? false);
        }
    }

    public string TicketPreview => TicketRequest() is not null
        ? OperationsPresentation.Preview(_selectedCase!, _ticketSettings!) : string.Empty;
    public long? TicketPolicyVersion => _ticketSettings?.Version;
    public string TicketDestinationOrigin => _ticketSettings?.DestinationOrigin ?? T("No destination configured");
    public string TicketSecretStatus => _ticketSettings?.HasSecret == true ? T("Webhook secret saved.") : T("No webhook secret saved.");
    public bool CanPreviousDevices => CanRefresh && _devicePage.Offset > 0;
    public bool CanPreviousCases => CanRefresh && _casePage.Offset > 0;
    public bool CanPreviousActions => CanRefresh && _actions is { Offset: > 0 };
    public bool CanPreviousDeliveries => CanRefresh && _deliveries is { Offset: > 0 };
    public bool CanNextDevices => CanRefresh && HasNext(_devicePage.Offset, _devicePage.Total, FleetContract.MaximumOffset);
    public bool CanNextCases => CanRefresh && HasNext(_casePage.Offset, _casePage.Total, ResponseCaseContract.MaximumCases);
    public bool CanNextActions => CanRefresh && _actions is { } page && HasNext(page.Offset, page.Total, OperationsContract.MaximumOffset);
    public bool CanNextDeliveries => CanRefresh && _deliveries is { } page && HasNext(page.Offset, page.Total, OperationsContract.MaximumOffset);

    public string DeviceSearch { get => _deviceSearch; set => Edit(ref _deviceSearch, value ?? string.Empty); }
    public string CaseSearch { get => _caseSearch; set => Edit(ref _caseSearch, value ?? string.Empty); }
    public OperationsTargetChoice? SelectedDevice
    {
        get => _selectedDevice;
        set { if (value is null || Devices.Contains(value)) Edit(ref _selectedDevice, value); }
    }
    public OperationsTargetChoice? SelectedCase
    {
        get => _selectedCase;
        set { if (value is null || Cases.Contains(value)) Edit(ref _selectedCase, value); }
    }
    public OperationsKindChoice? SelectedAction
    {
        get => _selectedAction;
        set { if (value is null || ActionKinds.Contains(value)) Edit(ref _selectedAction, value); }
    }
    public bool TicketEnabled { get => _ticketEnabled; set => Edit(ref _ticketEnabled, value); }
    public bool ClearTicketDestination { get => _clearTicketDestination; set => Edit(ref _clearTicketDestination, value); }
    public bool ClearTicketSecret { get => _clearTicketSecret; set => Edit(ref _clearTicketSecret, value); }

    public Task RefreshAsync()
    {
        lock (_gate)
        {
            if (_disposed || _operation is not null) return Task.CompletedTask;
            _active = true;
            return BeginAsync(T("Loading actions and tickets…"), operation => Task.WhenAll(
                ReadDevicesAsync(_devicePage.Search ?? string.Empty, _devicePage.Offset, operation),
                ReadCasesAsync(_casePage.Search ?? string.Empty, _casePage.Offset, operation),
                ReadActionsAsync(_actions?.Offset ?? 0, operation), ReadDeliveriesAsync(_deliveries?.Offset ?? 0, operation),
                ReadTicketSettingsAsync(operation)));
        }
    }

    public Task SearchDevicesAsync()
    {
        lock (_gate)
        {
            if (!CanRefresh) return Task.CompletedTask;
            var search = _deviceSearch.Trim();
            return search.Length == 0 || FleetContract.IsText(search, FleetContract.MaximumQueryLength)
                ? BeginAsync(T("Reading fleet information…"), operation => ReadDevicesAsync(search, 0, operation))
                : Reject(T("Enter a valid computer or owner search."));
        }
    }

    public Task SearchCasesAsync()
    {
        lock (_gate)
        {
            if (!CanRefresh) return Task.CompletedTask;
            var search = _caseSearch.Trim();
            return ResponseCaseContract.IsQuery(search)
                ? BeginAsync(T("Reading cases…"), operation => ReadCasesAsync(search, 0, operation))
                : Reject(T("Enter a valid case search."));
        }
    }

    public Task PreviousDevicesAsync() => ReadPage(() => CanPreviousDevices,
        operation => ReadDevicesAsync(_devicePage.Search!, _devicePage.Offset - PageSize, operation));
    public Task NextDevicesAsync() => ReadPage(() => CanNextDevices,
        operation => ReadDevicesAsync(_devicePage.Search!, _devicePage.Offset + PageSize, operation));
    public Task PreviousCasesAsync() => ReadPage(() => CanPreviousCases,
        operation => ReadCasesAsync(_casePage.Search!, _casePage.Offset - PageSize, operation));
    public Task NextCasesAsync() => ReadPage(() => CanNextCases,
        operation => ReadCasesAsync(_casePage.Search!, _casePage.Offset + PageSize, operation));
    public Task PreviousActionsAsync() => ReadPage(() => CanPreviousActions,
        operation => ReadActionsAsync(_actions!.Offset - PageSize, operation));
    public Task NextActionsAsync() => ReadPage(() => CanNextActions,
        operation => ReadActionsAsync(_actions!.Offset + PageSize, operation));
    public Task PreviousDeliveriesAsync() => ReadPage(() => CanPreviousDeliveries,
        operation => ReadDeliveriesAsync(_deliveries!.Offset - PageSize, operation));
    public Task NextDeliveriesAsync() => ReadPage(() => CanNextDeliveries,
        operation => ReadDeliveriesAsync(_deliveries!.Offset + PageSize, operation));

    public Task RunActionAsync()
    {
        lock (_gate)
        {
            if (!CanRunAction) return Task.CompletedTask;
            var request = new ControlledActionRequest(_selectedDevice!.Id, _selectedAction!.Kind);
            var id = _actionRetry is { } retry && retry.Request == request ? retry.Id : Guid.NewGuid();
            _actionRetry = (id, request);
            return BeginAsync(T("Submitting the check…"), operation => RunActionAsync(id, request, operation));
        }
    }

    public Task SendTicketAsync()
    {
        lock (_gate)
        {
            if (!CanSendTicket || TicketRequest() is not { } request) return Task.CompletedTask;
            var id = _ticketRetry is { } retry && retry.Request == request ? retry.Id : Guid.NewGuid();
            _ticketRetry = (id, request);
            return BeginAsync(T("Submitting the ticket delivery…"), operation => SendTicketAsync(id, request, operation));
        }
    }

    public Task SaveTicketSettingsAsync(ReadOnlyMemory<char> destination, ReadOnlyMemory<char> secret)
    {
        lock (_gate)
        {
            if (!CanSaveTicketSettings || _ticketSettings is not { } settings) return Task.CompletedTask;
            if (!TicketInput.IsDestination(destination.Span) || !TicketInput.IsSecret(secret.Span) ||
                _clearTicketDestination && (!destination.IsEmpty || !secret.IsEmpty) || _clearTicketSecret && !secret.IsEmpty)
                return Reject(T("Use valid protected inputs or the clear choices."));
            if (_ticketEnabled && (_clearTicketDestination || _clearTicketSecret ||
                settings.DestinationOrigin is null && destination.IsEmpty || (!settings.HasSecret || !destination.IsEmpty) && secret.IsEmpty))
                return Reject(T("Enabling ticket delivery requires a webhook destination and secret."));

            var update = new TicketIntegrationUpdate(settings.Version, _ticketEnabled,
                ClearDestination: _clearTicketDestination, ClearSecret: _clearTicketSecret);
            // The transport serializes the native buffers before returning a pending task.
            return BeginAsync(T("Saving ticket settings…"), operation => CompleteTicketSettingsAsync(
                client.SaveTicketSettingsAsync(update, destination, secret, operation.Token), operation));
        }
    }

    public void CloseWorkspace()
    {
        lock (_gate)
        {
            if (_disposed) return;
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
            Reset();
        }
    }

    private static bool HasNext(int offset, long total, int maximum) => offset + PageSize < total && offset + PageSize <= maximum;
    private static bool KnownDelivery(TicketDeliveryView? entry, TicketDeliveryRequest request) =>
        entry is not null && entry.CaseId == request.CaseId && entry.PolicyVersion == request.ExpectedPolicyVersion;

    private TicketDeliveryRequest? TicketRequest() => _selectedCase is { } selected &&
        _ticketSettings is { Enabled: true, DestinationOrigin: not null, HasSecret: true } settings &&
        _ticketEnabled && !_clearTicketDestination && !_clearTicketSecret
        ? new TicketDeliveryRequest(selected.Id, selected.Version, settings.Version) : null;

    private Task ReadPage(Func<bool> permitted, Func<CancellationTokenSource, Task> read)
    {
        lock (_gate) return permitted() ? BeginAsync(T("Loading actions and tickets…"), read) : Task.CompletedTask;
    }

    private void Edit<T>(ref T field, T value)
    {
        lock (_gate)
        {
            if (!CanRefresh || EqualityComparer<T>.Default.Equals(field, value)) return;
            field = value;
            Notify();
        }
    }

    private Task Reject(string error)
    {
        StatusText = string.Empty;
        ErrorText = error;
        Notify();
        return Task.CompletedTask;
    }

    private Task BeginAsync(string status, Func<CancellationTokenSource, Task> work)
    {
        var operation = new CancellationTokenSource();
        _operation = operation;
        StatusText = status;
        ErrorText = string.Empty;
        Notify();
        return FinishAsync(operation, status, work);
    }

    private async Task FinishAsync(CancellationTokenSource operation, string status, Func<CancellationTokenSource, Task> work)
    {
        try
        {
            if (!operation.IsCancellationRequested) await work(operation);
        }
        catch (OperationCanceledException) when (operation.IsCancellationRequested) { }
        catch (Exception)
        {
            lock (_gate)
                if (IsCurrent(operation)) ErrorText = T("The operation could not be finished. Refresh this page to review its status.");
        }
        finally
        {
            lock (_gate)
            {
                if (ReferenceEquals(_operation, operation))
                {
                    _operation = null;
                    if (StatusText == status) StatusText = string.Empty;
                    Notify();
                }
                operation.Dispose();
            }
        }
    }

    private bool IsCurrent(CancellationTokenSource operation) =>
        _active && !_disposed && ReferenceEquals(_operation, operation) && !operation.IsCancellationRequested;

    private void EndSession()
    {
        Reset();
        Notify();
        SessionExpired?.Invoke(this, EventArgs.Empty);
    }

    private void Reset()
    {
        _active = false;
        var previous = _operation;
        _operation = null;
        previous?.Cancel();
        _devicePage = _casePage = default;
        _deviceSearch = _caseSearch = string.Empty;
        Devices = Cases = [];
        _selectedDevice = _selectedCase = null;
        _selectedAction = null;
        _actions = null;
        _deliveries = null;
        _actionRetry = null;
        _ticketRetry = null;
        _lastDelivery = null;
        ActionHistory = DeliveryHistory = [];
        SetTicketSettings(null);
        StatusText = ErrorText = string.Empty;
    }

    private void Notify() => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(null));
    private readonly record struct DirectoryPage(string? Search, int Offset, long Total);
}
