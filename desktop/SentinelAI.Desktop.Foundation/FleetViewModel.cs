using System.ComponentModel;
using SentinelAI.Contracts.Fleet;
using static SentinelAI.Localization.Localizer;

namespace SentinelAI.Desktop.Foundation;

public sealed class FleetViewModel : INotifyPropertyChanged, IDisposable
{
    private static readonly FleetReadQuery DefaultQuery = new(string.Empty, null, false, null, null, 0, FleetContract.DefaultPageSize);
    private readonly object _gate = new();
    private readonly IFleetClient _client;
    private readonly FleetGroupChoice _noGroup = new(null, T("Unassigned"));
    private readonly FleetGroupChoice _allGroups = new(null, T("All groups"));
    private readonly FleetGroupChoice _ungrouped = new(null, T("Unassigned"), Ungrouped: true);
    private FleetReadQuery _query = DefaultQuery;
    private FleetPage? _page;
    private CancellationTokenSource? _operation;
    private bool _active;
    private bool _canAdminister;
    private bool _disposed;
    private string _searchText = string.Empty;
    private FleetGroupChoice? _groupFilter;
    private FleetCriticalityChoice? _criticalityFilter;
    private FleetDeploymentChoice? _deploymentFilter;
    private FleetGroupRow? _editingGroup;
    private FleetDeviceItem? _editingDevice;
    private string _groupName = string.Empty;
    private FleetGroupChoice? _deviceGroup;
    private string _deviceOwner = string.Empty;
    private FleetCriticalityChoice? _deviceCriticality;
    private FleetGroupChoice? _deploymentGroup;
    private string _deploymentOwner = string.Empty;
    private FleetCriticalityChoice? _deploymentCriticality;
    private long _deploymentGeneration;

    public FleetViewModel(IFleetClient client, IComputerEnrollmentClient enrollment)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(enrollment);
        _client = client;
        Enrollment = new ComputerEnrollmentViewModel(enrollment);
        Enrollment.SessionExpired += OnEnrollmentSessionExpired;
        Enrollment.PropertyChanged += OnEnrollmentChanged;
        SetGroups([]);
        var criticalities = new[] { "low", "standard", "high", "critical" }
            .Select(code => new FleetCriticalityChoice(code, FleetPresentation.CriticalityLabel(code))).ToArray();
        CriticalityChoices = Array.AsReadOnly(new[] { new FleetCriticalityChoice(null, T("Not specified")) }.Concat(criticalities).ToArray());
        CriticalityFilterChoices = Array.AsReadOnly(new[] { new FleetCriticalityChoice(null, T("All criticalities")) }.Concat(criticalities).ToArray());
        DeploymentFilterChoices = Array.AsReadOnly(new[] { new FleetDeploymentChoice(null, T("All deployment states")) }
            .Concat(new[] { "neverReported", "waitingForInventory", "reporting", "stale" }
                .Select(code => new FleetDeploymentChoice(code, FleetPresentation.DeploymentLabel(code)))).ToArray());
    }

    public event PropertyChangedEventHandler? PropertyChanged;
    public event EventHandler? SessionExpired;

    public ComputerEnrollmentViewModel Enrollment { get; }
    public IReadOnlyList<FleetDeviceItem> Rows { get; private set; } = [];
    public IReadOnlyList<FleetGroupRow> Groups { get; private set; } = [];
    public IReadOnlyList<FleetGroupChoice> GroupChoices { get; private set; } = [];
    public IReadOnlyList<FleetGroupChoice> GroupFilterChoices { get; private set; } = [];
    public IReadOnlyList<FleetCriticalityChoice> CriticalityChoices { get; }
    public IReadOnlyList<FleetCriticalityChoice> CriticalityFilterChoices { get; }
    public IReadOnlyList<FleetDeploymentChoice> DeploymentFilterChoices { get; }

    public bool CanAdminister { get { lock (_gate) return _active && !_disposed && _canAdminister; } }
    public bool CanRefresh { get { lock (_gate) return _active && !_disposed && _operation is null; } }
    public bool CanManage { get { lock (_gate) return CanAdminister && CanRefresh && !Enrollment.IsBusy; } }
    public bool CanPrevious { get { lock (_gate) return CanRefresh && _page is { Offset: > 0 }; } }
    public bool CanNext
    {
        get
        {
            lock (_gate)
                return CanRefresh && _page is { } page && page.Offset + page.Limit < page.Total &&
                    page.Offset + page.Limit <= FleetContract.MaximumOffset;
        }
    }

    public string SearchText
    {
        get => _searchText;
        set => EditField(ref _searchText, value ?? string.Empty);
    }
    public FleetGroupChoice GroupFilter
    {
        get => _groupFilter ?? _allGroups;
        set { if (GroupFilterChoices.Contains(value)) EditField(ref _groupFilter, value); }
    }
    public FleetCriticalityChoice CriticalityFilter
    {
        get => _criticalityFilter ?? CriticalityFilterChoices[0];
        set { if (CriticalityFilterChoices.Contains(value)) EditField(ref _criticalityFilter, value); }
    }
    public FleetDeploymentChoice DeploymentFilter
    {
        get => _deploymentFilter ?? DeploymentFilterChoices[0];
        set { if (DeploymentFilterChoices.Contains(value)) EditField(ref _deploymentFilter, value); }
    }

    public string PageText => _page is { } page
        ? F("Computers {0} of {1}", page.Devices.Count == 0 ? "0" : F("{0}–{1}", page.Offset + 1, page.Offset + page.Devices.Count), page.Total)
        : string.Empty;
    public string FleetSummaryText => _page is { } page ? FleetPresentation.Summary(page.DeploymentSummary) : string.Empty;
    public string AgentOfferText => _page is { } page ? FleetPresentation.Offer(page.AgentOffer) : string.Empty;
    public string StatusText { get; private set; } = string.Empty;
    public string EditStatusText { get; private set; } = string.Empty;
    public bool IsEditingGroup { get; private set; }
    public bool IsEditingDevice => _editingDevice is not null;
    public string EditingGroupName => _editingGroup?.Name ?? string.Empty;
    public string EditingDeviceName => _editingDevice?.Name ?? string.Empty;
    public bool CanSaveGroup => CanManage && IsEditingGroup && FleetContract.IsText(GroupName.Trim(), FleetContract.MaximumGroupNameLength);
    public bool CanSaveDevice => CanManage && IsEditingDevice && FleetContract.IsPlacement(DevicePlacement());

    public string GroupName
    {
        get => _groupName;
        set => EditField(ref _groupName, value ?? string.Empty, adminOnly: true);
    }
    public FleetGroupChoice DeviceGroup
    {
        get => _deviceGroup ?? _noGroup;
        set { if (GroupChoices.Contains(value)) EditField(ref _deviceGroup, value, adminOnly: true); }
    }
    public string DeviceOwner
    {
        get => _deviceOwner;
        set => EditField(ref _deviceOwner, value ?? string.Empty, adminOnly: true);
    }
    public FleetCriticalityChoice DeviceCriticality
    {
        get => _deviceCriticality ?? CriticalityChoices[0];
        set { if (CriticalityChoices.Contains(value)) EditField(ref _deviceCriticality, value, adminOnly: true); }
    }

    public bool IsDeploymentOpen { get; private set; }
    public bool CanEditPlacement => CanManage && IsDeploymentOpen;
    public bool CanIssueDeploymentCodes => CanEditPlacement && Enrollment.CanIssue &&
        FleetContract.IsPlacement(DeploymentPlacement());
    public FleetGroupChoice DeploymentGroup
    {
        get => _deploymentGroup ?? _noGroup;
        set { if (GroupChoices.Contains(value)) EditField(ref _deploymentGroup, value, adminOnly: true, placement: true); }
    }
    public string DeploymentOwner
    {
        get => _deploymentOwner;
        set => EditField(ref _deploymentOwner, value ?? string.Empty, adminOnly: true, placement: true);
    }
    public FleetCriticalityChoice DeploymentCriticality
    {
        get => _deploymentCriticality ?? CriticalityChoices[0];
        set { if (CriticalityChoices.Contains(value)) EditField(ref _deploymentCriticality, value, adminOnly: true, placement: true); }
    }

    public Task RefreshAsync(bool canAdminister)
    {
        lock (_gate)
        {
            if (_disposed) return Task.CompletedTask;
            if (_active && _canAdminister != canAdminister) Reset();
            _active = true;
            _canAdminister = canAdminister;
            return RefreshAsync();
        }
    }

    public Task RefreshAsync()
    {
        lock (_gate) return CanRefresh ? StartRead(_query) : Task.CompletedTask;
    }

    public Task ApplySearchAsync()
    {
        lock (_gate)
        {
            if (!CanRefresh) return Task.CompletedTask;
            var search = SearchText.Trim();
            if (search.Length != 0 && !FleetContract.IsText(search, FleetContract.MaximumQueryLength))
            {
                StatusText = T("Enter a valid computer or owner search.");
                Notify();
                return Task.CompletedTask;
            }

            return StartRead(new FleetReadQuery(search, GroupFilter.Id, GroupFilter.Ungrouped, CriticalityFilter.Code,
                DeploymentFilter.Code, 0, FleetContract.DefaultPageSize));
        }
    }

    public Task PreviousAsync()
    {
        lock (_gate) return CanPrevious ? StartRead(_query with { Offset = Math.Max(0, _page!.Offset - _page.Limit) }) : Task.CompletedTask;
    }

    public Task NextAsync()
    {
        lock (_gate) return CanNext ? StartRead(_query with { Offset = _page!.Offset + _page.Limit }) : Task.CompletedTask;
    }

    private Task StartRead(FleetReadQuery query)
    {
        StatusText = T("Reading fleet information…");
        return RunAsync(operation => ReadAsync(operation, query));
    }

    private async Task ReadAsync(CancellationTokenSource operation, FleetReadQuery query)
    {
        while (true)
        {
            var result = await _client.GetFleetAsync(query, operation.Token);
            lock (_gate)
            {
                if (!IsCurrent(operation)) return;
                if (result.Outcome is DeviceReadOutcome.Unauthenticated or DeviceReadOutcome.UntrustedConnection)
                {
                    EndSession();
                    return;
                }
                if (result is not { Outcome: DeviceReadOutcome.Success, Value: { } page } || page.Offset != query.Offset || page.Limit != query.Limit)
                {
                    StatusText = T("Fleet information could not be loaded.");
                    return;
                }

                if (query.GroupId is { } groupId && !page.Groups.Any(group => group.GroupId == groupId))
                {
                    // The group list is independent of the device filters. Read the first page without the deleted group.
                    _query = query = query with { GroupId = null, Offset = 0 };
                    ClearPage();
                    SetGroups(page.Groups);
                    Notify();
                    continue;
                }

                _query = query;
                _page = page;
                SetGroups(page.Groups);
                Rows = Array.AsReadOnly(page.Devices.Select(device => new FleetDeviceItem(device)).ToArray());
                StatusText = page.Total == 0 ? T("No computers match these filters.")
                    : Rows.Count == 0 ? T("This page is empty. Use Previous or Refresh.") : string.Empty;
                return;
            }
        }
    }

    public void BeginNewGroup()
    {
        lock (_gate)
        {
            if (!CanManage || Groups.Count >= FleetContract.MaximumGroups) return;
            BeginGroupEdit(null);
        }
    }

    public void EditGroup(FleetGroupRow group)
    {
        lock (_gate)
        {
            if (!CanManage || !Groups.Any(row => ReferenceEquals(row, group))) return;
            BeginGroupEdit(group);
        }
    }

    private void BeginGroupEdit(FleetGroupRow? group)
    {
        CloseDeploymentCore();
        ClearEditor();
        _editingGroup = group;
        _groupName = group?.Name ?? string.Empty;
        IsEditingGroup = true;
        Notify();
    }

    public void EditDevice(FleetDeviceItem device)
    {
        lock (_gate)
        {
            if (!CanManage || !Rows.Any(row => ReferenceEquals(row, device))) return;
            CloseDeploymentCore();
            ClearEditor();
            _editingDevice = device;
            var placement = device.Device.Placement;
            _deviceGroup = GroupChoices.FirstOrDefault(choice => choice.Id == placement.GroupId);
            _deviceOwner = placement.Owner ?? string.Empty;
            _deviceCriticality = CriticalityChoices.FirstOrDefault(choice => choice.Code == placement.Criticality);
            Notify();
        }
    }

    public void CancelEdit()
    {
        lock (_gate)
        {
            if (!CanManage) return;
            ClearEditor();
            Notify();
        }
    }

    public Task SaveGroupAsync()
    {
        lock (_gate)
        {
            if (!CanSaveGroup) return Task.CompletedTask;
            var name = GroupName.Trim();
            var group = _editingGroup?.Group;
            return RunAsync(operation => WriteAsync(operation, async token =>
                group is null ? (await _client.CreateGroupAsync(new(name), token)).Outcome :
                    (await _client.UpdateGroupAsync(group.GroupId, new(name, group.Version), token)).Outcome));
        }
    }

    public Task SaveDeviceAsync()
    {
        lock (_gate)
        {
            if (!CanSaveDevice || _editingDevice is not { } item) return Task.CompletedTask;
            var request = new FleetPlacementUpdate(item.Device.Version, DevicePlacement());
            return RunAsync(operation => WriteAsync(operation, async token =>
                (await _client.UpdateDeviceAsync(item.Device.EndpointId, request, token)).Outcome));
        }
    }

    public Task DeleteGroupAsync(FleetGroupRow group)
    {
        lock (_gate)
        {
            if (!CanManage || !group.CanDelete || !Groups.Any(row => ReferenceEquals(row, group))) return Task.CompletedTask;

            return RunAsync(operation => WriteAsync(operation,
                token => _client.DeleteGroupAsync(group.Group.GroupId, group.Group.Version, token), group.Group.GroupId));
        }
    }

    private async Task WriteAsync(CancellationTokenSource operation, Func<CancellationToken, Task<ComputerEnrollmentOutcome>> write,
        Guid? removedGroup = null)
    {
        FleetReadQuery query;
        try
        {
            var outcome = await write(operation.Token);
            lock (_gate)
            {
                if (!IsCurrent(operation)) return;
                if (outcome is ComputerEnrollmentOutcome.Unauthenticated or ComputerEnrollmentOutcome.UntrustedConnection)
                {
                    EndSession();
                    return;
                }
                if (outcome != ComputerEnrollmentOutcome.Success)
                {
                    EditStatusText = outcome is ComputerEnrollmentOutcome.Conflict or ComputerEnrollmentOutcome.NotFound
                        ? T("Fleet data changed or the group is in use. Refresh and review it before trying again.")
                        : T("The fleet change could not be saved.");
                    StatusText = EditStatusText;
                    return;
                }

                ClearEditor();
                if (removedGroup is { } groupId)
                {
                    if (_query.GroupId == groupId) _query = _query with { GroupId = null, Offset = 0 };
                    SetGroupFilterChoices(GroupFilterChoices.Where(choice => choice.Id != groupId).ToArray());
                }
                query = _query;
                StatusText = T("Reading fleet information…");
                // Do not allow another edit with an obsolete version if the refresh fails.
                ClearPage();
                SetGroups([], preserveGroupFilters: true);
                Notify();
            }
        }
        catch (Exception)
        {
            lock (_gate)
                if (IsCurrent(operation)) StatusText = EditStatusText = T("The fleet change could not be saved.");
            return;
        }

        await ReadAsync(operation, query);
    }

    public Task OpenDeploymentAsync()
    {
        lock (_gate)
        {
            if (!CanManage || IsDeploymentOpen) return Task.CompletedTask;
            ClearEditor();
            IsDeploymentOpen = true;
            _deploymentGeneration++;
            Notify();
            return Enrollment.LoadAsync();
        }
    }

    public void CloseDeployment()
    {
        lock (_gate)
        {
            CloseDeploymentCore();
            Notify();
        }
    }

    public async Task IssueDeploymentCodesAsync()
    {
        long generation;
        Task issue;
        lock (_gate)
        {
            if (!CanIssueDeploymentCodes) return;
            generation = _deploymentGeneration;
            var placement = DeploymentPlacement();
            Enrollment.ForgetIssuedCodes();
            issue = Enrollment.IssueAsync((count, hours, address, token) =>
                _client.IssueFleetCodesAsync(new FleetEnrollmentRequest(count, hours, address, placement), token));
        }

        await issue;
        Task read;
        lock (_gate)
        {
            if (_deploymentGeneration != generation || !IsDeploymentOpen || Enrollment.IssuedCodes.Count == 0) return;
            read = RefreshAsync();
        }
        await read;
    }

    private FleetPlacement DevicePlacement() => new(DeviceGroup.Id, OptionalLabel(DeviceOwner), DeviceCriticality.Code);
    private FleetPlacement DeploymentPlacement() => new(DeploymentGroup.Id, OptionalLabel(DeploymentOwner), DeploymentCriticality.Code);
    private static string? OptionalLabel(string text) => text.Trim() is { Length: > 0 } trimmed ? trimmed : null;

    private void EditField<T>(ref T field, T value, bool adminOnly = false, bool placement = false)
    {
        lock (_gate)
        {
            if (!CanRefresh || adminOnly && !CanManage || placement && !IsDeploymentOpen ||
                EqualityComparer<T>.Default.Equals(field, value)) return;
            field = value;
            if (placement) Enrollment.ForgetIssuedCodes();
            Notify();
        }
    }

    private void ClearPage()
    {
        Rows = [];
        _page = null;
    }

    private void SetGroups(IReadOnlyList<FleetGroup> groups, bool preserveGroupFilters = false)
    {
        Groups = Array.AsReadOnly(groups.Select(group => new FleetGroupRow(group)).ToArray());
        var choices = groups.Select(group => new FleetGroupChoice(group.GroupId, group.Name)).ToArray();
        GroupChoices = Array.AsReadOnly(new[] { _noGroup }.Concat(choices).ToArray());
        if (!preserveGroupFilters) SetGroupFilterChoices(new[] { _allGroups, _ungrouped }.Concat(choices).ToArray());
        _deviceGroup = GroupChoices.FirstOrDefault(choice => choice.Id == DeviceGroup.Id);
        var deploymentGroup = GroupChoices.FirstOrDefault(choice => choice.Id == DeploymentGroup.Id);
        if (deploymentGroup is null && _deploymentGroup is not null) Enrollment.ForgetIssuedCodes();
        _deploymentGroup = deploymentGroup;
    }

    private void SetGroupFilterChoices(FleetGroupChoice[] choices)
    {
        var selected = GroupFilter;
        GroupFilterChoices = Array.AsReadOnly(choices);
        _groupFilter = choices.FirstOrDefault(choice => choice.Id == selected.Id && choice.Ungrouped == selected.Ungrouped)
            ?? choices.FirstOrDefault(choice => choice.Id == _query.GroupId && choice.Ungrouped == _query.Ungrouped);
    }

    private Task RunAsync(Func<CancellationTokenSource, Task> work)
    {
        var operation = new CancellationTokenSource();
        _operation = operation;
        Notify();
        return CompleteAsync(operation, work);
    }

    private async Task CompleteAsync(CancellationTokenSource operation, Func<CancellationTokenSource, Task> work)
    {
        try
        {
            if (!operation.IsCancellationRequested) await work(operation);
        }
        catch (Exception)
        {
            lock (_gate)
                if (IsCurrent(operation)) StatusText = T("Fleet information could not be loaded.");
        }
        finally
        {
            lock (_gate)
            {
                var current = ReferenceEquals(_operation, operation);
                if (current) _operation = null;
                operation.Dispose();
                if (current && !_disposed) Notify();
            }
        }
    }

    private bool IsCurrent(CancellationTokenSource operation) =>
        _active && !_disposed && ReferenceEquals(_operation, operation) && !operation.IsCancellationRequested;

    private void ClearEditor()
    {
        _editingDevice = null;
        _editingGroup = null;
        IsEditingGroup = false;
        _groupName = string.Empty;
        _deviceOwner = string.Empty;
        _deviceGroup = null;
        _deviceCriticality = null;
        EditStatusText = string.Empty;
    }

    private void CloseDeploymentCore()
    {
        IsDeploymentOpen = false;
        _deploymentGeneration++;
        _deploymentGroup = null;
        _deploymentOwner = string.Empty;
        _deploymentCriticality = null;
        Enrollment.Clear();
    }

    private void OnEnrollmentChanged(object? sender, PropertyChangedEventArgs args) => Notify();

    private void OnEnrollmentSessionExpired(object? sender, EventArgs args)
    {
        lock (_gate)
            if (_active && !_disposed) EndSession();
    }

    private void EndSession()
    {
        Reset();
        Notify();
        SessionExpired?.Invoke(this, EventArgs.Empty);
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
            Enrollment.SessionExpired -= OnEnrollmentSessionExpired;
            Enrollment.PropertyChanged -= OnEnrollmentChanged;
            _disposed = true;
            Reset();
            Enrollment.Dispose();
        }
    }

    private void Reset()
    {
        _active = _canAdminister = false;
        var previous = _operation;
        _operation = null;
        previous?.Cancel();
        _page = null;
        _query = DefaultQuery;
        _searchText = string.Empty;
        _groupFilter = null;
        _criticalityFilter = null;
        _deploymentFilter = null;
        Rows = [];
        StatusText = string.Empty;
        ClearEditor();
        CloseDeploymentCore();
        SetGroups([]);
    }

    private void Notify() => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(null));
}
