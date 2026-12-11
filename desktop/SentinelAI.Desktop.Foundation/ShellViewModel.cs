using System.ComponentModel;
using System.Windows.Input;
using static SentinelAI.Localization.Localizer;

namespace SentinelAI.Desktop.Foundation;

public sealed class ShellViewModel : INotifyPropertyChanged, IDisposable
{
    private readonly object _gate = new();
    private readonly ICoreClient _client;
    private readonly CancellationTokenSource _lifetime = new();
    private readonly RefreshCommand _refreshCommand;
    private readonly NavigationCommand _navigateCommand;
    private readonly IReadOnlyList<NavigationPage> _allPages;
    private IReadOnlyList<NavigationPage> _pages;
    private OperatorRole? _workspaceRole;
    private NavigationPage _currentPage;
    private string _coreStatusText = T("Core status not checked");
    private bool _isCheckingCore;
    private bool _disposed;
    private Task? _pendingRefresh;

    public ShellViewModel(ICoreClient client, string version)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentException.ThrowIfNullOrWhiteSpace(version);
        _client = client;
        Version = version;
        _allPages = Array.AsReadOnly(new[]
        {
            new NavigationPage(PageId.Overview, T("Overview"), T("Your local security workspace.")),
            new NavigationPage(PageId.Devices, T("Devices"), T("Endpoint inventory and connection health.")),
            new NavigationPage(PageId.SecurityProfiles, T("Security profiles"), T("Computer requirements, assessment results and exceptions.")),
            new NavigationPage(PageId.Fleet, T("Fleet"), T("Organize computers and review Agent deployment and versions.")),
            new NavigationPage(PageId.SoftwareCatalog, T("Software catalog"), T("Reported Windows applications, versions and changes.")),
            new NavigationPage(PageId.VulnerabilityCenter, T("Vulnerability center"), T("Fleet findings, affected computers and update guidance.")),
            new NavigationPage(PageId.WindowsMaintenance, T("Updates and restarts"), T("Windows Update observations and maintenance planning.")),
            new NavigationPage(PageId.Alerts, T("Alerts"), T("Security alerts and incident review.")),
            new NavigationPage(PageId.ResponseCases, T("Cases and tasks"), T("Track response cases and remediation tasks.")),
            new NavigationPage(PageId.Risk, T("Risk"), T("Organization and endpoint risk.")),
            new NavigationPage(PageId.RiskRegister, T("Risk Register"), T("Business risks, owners, treatment and reviews.")),
            new NavigationPage(PageId.Reports, T("Reports"), T("Local security reports.")),
            new NavigationPage(PageId.Notifications, T("Notifications"), T("Local security notifications and optional delivery.")),
            new NavigationPage(PageId.MonitoringCoverage, T("Monitoring coverage"), T("Endpoint data freshness, source availability and continuity.")),
            new NavigationPage(PageId.Settings, T("Settings"), T("Local application settings and licensing.")),
            new NavigationPage(PageId.AccountsSessions, T("Accounts and sessions"), T("Manage operators, roles and sessions.")),
            new NavigationPage(PageId.AuditDiagnostics, T("Audit and diagnostics"), T("Review administrative activity and save a support package.")),
            new NavigationPage(PageId.Operations, T("Actions and tickets"), T("Run local evidence checks and hand off cases to a ticketing system."))
        });
        _pages = _allPages;
        _currentPage = Pages.Single(page => page.Id == PageId.Devices);
        _refreshCommand = new RefreshCommand(this);
        _navigateCommand = new NavigationCommand(this);
    }

    public string Title => T("SentinelAI");
    public string Version { get; }
    public IReadOnlyList<NavigationPage> Pages { get { lock (_gate) return _pages; } }
    public bool CanAdminister { get { lock (_gate) return _workspaceRole is null or OperatorRole.Administrator; } }
    public bool CanEditTriage { get { lock (_gate) return _workspaceRole != OperatorRole.Reader; } }
    public ICommand RefreshCoreCommand => _refreshCommand;
    public ICommand NavigateCommand => _navigateCommand;
    public event PropertyChangedEventHandler? PropertyChanged;

    public void SetWorkspaceRole(OperatorRole? role)
    {
        if (role is { } value && !Enum.IsDefined(value)) throw new ArgumentOutOfRangeException(nameof(role));
        lock (_gate)
        {
            if (_disposed || _workspaceRole == role) return;
            _workspaceRole = role;
            _pages = CanAdminister ? _allPages : Array.AsReadOnly(_allPages.Where(page =>
                page.Id is PageId.Overview or PageId.Devices or PageId.Fleet or PageId.Alerts or PageId.Risk or PageId.MonitoringCoverage or
                    PageId.SoftwareCatalog or PageId.VulnerabilityCenter or PageId.WindowsMaintenance ||
                role == OperatorRole.Technician && page.Id == PageId.ResponseCases).ToArray());
            if (!_pages.Contains(_currentPage)) _currentPage = _pages.Single(page => page.Id == PageId.Devices);
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(Pages)));
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(CurrentPage)));
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(CanAdminister)));
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(CanEditTriage)));
            _navigateCommand.RaiseCanExecuteChanged();
        }
    }

    public NavigationPage CurrentPage
    {
        get { lock (_gate) return _currentPage; }
        set
        {
            ArgumentNullException.ThrowIfNull(value);
            lock (_gate)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                if (!Pages.Any(page => ReferenceEquals(page, value)))
                    throw new ArgumentException("Select a page from the application navigation.", nameof(value));
                if (ReferenceEquals(_currentPage, value))
                    return;
                _currentPage = value;
                PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(CurrentPage)));
            }
        }
    }

    public string CoreStatusText { get { lock (_gate) return _coreStatusText; } }
    public bool IsCheckingCore { get { lock (_gate) return _isCheckingCore; } }

    public Task InitializeAsync() => RefreshCoreStatusAsync();

    public Task RefreshCoreStatusAsync()
    {
        lock (_gate)
        {
            if (_disposed)
                return Task.CompletedTask;
            if (_pendingRefresh is not null)
                return _pendingRefresh;

            var completion = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            _pendingRefresh = completion.Task;
            SetCoreState(T("Checking local Core…"), true);
            _ = CompleteRefreshAsync(completion, _lifetime.Token);
            return completion.Task;
        }
    }

    private async Task CompleteRefreshAsync(TaskCompletionSource completion, CancellationToken cancellationToken)
    {
        var result = CoreHealth.Unavailable;
        try
        {
            result = await _client.CheckHealthAsync(cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // Application shutdown owns this cancellation and does not surface an error.
        }
        catch (Exception)
        {
            // Transport failures and service errors become a generic availability state.
        }

        lock (_gate)
        {
            _pendingRefresh = null;
            if (!_disposed)
                SetCoreState(result == CoreHealth.Available ? T("Local Core available") : T("Local Core unavailable"), false);
            else
                _lifetime.Dispose();
            completion.TrySetResult();
        }
    }

    private void SetCoreState(string status, bool checking)
    {
        var statusChanged = _coreStatusText != status;
        var checkingChanged = _isCheckingCore != checking;
        _coreStatusText = status;
        _isCheckingCore = checking;
        if (statusChanged)
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(CoreStatusText)));
        if (checkingChanged)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(IsCheckingCore)));
            _refreshCommand.RaiseCanExecuteChanged();
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed)
                return;
            _disposed = true;
            _navigateCommand.RaiseCanExecuteChanged();
            SetCoreState(_coreStatusText, false);
            _refreshCommand.RaiseCanExecuteChanged();
            _lifetime.Cancel();
            _client.Dispose();
            if (_pendingRefresh is null)
                _lifetime.Dispose();
        }
    }

    private sealed class NavigationCommand(ShellViewModel owner) : ICommand
    {
        public event EventHandler? CanExecuteChanged;
        public bool CanExecute(object? parameter)
        {
            lock (owner._gate) return !owner._disposed && parameter is PageId id && owner.Pages.Any(page => page.Id == id);
        }

        public void Execute(object? parameter)
        {
            lock (owner._gate)
                if (CanExecute(parameter)) owner.CurrentPage = owner.Pages.Single(page => page.Id == (PageId)parameter!);
        }

        public void RaiseCanExecuteChanged() => CanExecuteChanged?.Invoke(this, EventArgs.Empty);
    }

    private sealed class RefreshCommand(ShellViewModel owner) : ICommand
    {
        public event EventHandler? CanExecuteChanged;
        public bool CanExecute(object? parameter)
        {
            lock (owner._gate) return !owner._disposed && !owner._isCheckingCore;
        }

        public void Execute(object? parameter)
        {
            if (CanExecute(parameter))
                _ = owner.RefreshCoreStatusAsync();
        }

        public void RaiseCanExecuteChanged() => CanExecuteChanged?.Invoke(this, EventArgs.Empty);
    }
}
