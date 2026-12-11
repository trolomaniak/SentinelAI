using System.Windows;
using System.Windows.Controls;
using System.ComponentModel;
using System.Threading;
using System.Windows.Threading;
using SentinelAI.Desktop.Foundation;
using SentinelAI.Desktop.Services;

namespace SentinelAI.Desktop;

public partial class MainWindow : Window
{
    private readonly ShellViewModel _viewModel;
    private readonly AuthenticationViewModel? _authentication;
    private readonly DispatcherTimer? _sessionTimer;
    // The pilot can end while Desktop stays open on one page.
    private readonly DispatcherTimer _pilotTimer = new() { Interval = TimeSpan.FromHours(1) };
    public OperationsOverviewViewModel? Overview { get; }
    public DevicesViewModel? Devices { get; }
    public SecurityProfilesViewModel? SecurityProfiles { get; }
    public AlertsViewModel? Alerts { get; }
    public RiskViewModel? Risk { get; }
    public RiskRegisterViewModel? RiskRegister { get; }
    public LanguageSettingsViewModel? LanguageSettings { get; }
    public ReportsViewModel? Reports { get; }
    public LicenseViewModel? License { get; }
    public LocalNetworkViewModel? LocalNetwork { get; }
    public ComputerEnrollmentViewModel? ComputerEnrollment { get; }
    public PilotLicenseViewModel? Pilot { get; }
    public CentralUpdateViewModel? CentralUpdate { get; }
    public VulnerabilityFeedViewModel? VulnerabilityFeed { get; }
    public DeviceVulnerabilitiesViewModel? DeviceVulnerabilities { get; }
    public DefenderDetectionsViewModel? DefenderDetections { get; }
    public BackupViewModel? Backups { get; }
    public NotificationsViewModel? Notifications { get; }
    public MonitoringCoverageViewModel? MonitoringCoverage { get; }
    public SoftwareCatalogViewModel? SoftwareCatalog { get; }
    public VulnerabilityCenterViewModel? VulnerabilityCenter { get; }
    public WindowsMaintenanceViewModel? WindowsMaintenance { get; }
    public AccountsSessionsViewModel? AccountsSessions { get; }
    public AuditViewModel? Audit { get; }
    public OperationsViewModel? Operations { get; }
    public FleetViewModel? Fleet { get; }
    public bool CanOpenMaintenanceCase => ResponseCases is not null;
    public ResponseCasesViewModel? ResponseCases { get; }
    public AiExplanationViewModel? AiExplanation { get; }
    public DesktopIntegrationViewModel? DesktopIntegration { get; }
    public WindowsServiceStatusModel? ServiceStatus { get; }
    public WindowsDesktopTray? DesktopTray { get; set; }
    private bool _closed;
    private bool _workspaceAuthorized;
    private bool _changingWorkspaceAccess;
    private long _workspaceSessionGeneration;
    private Guid? _pendingResponseCaseId;

    public MainWindow(ShellViewModel viewModel) : this(viewModel, null) { }

    public MainWindow(ShellViewModel viewModel, AuthenticationViewModel? authentication) : this(viewModel, authentication, null) { }

    public MainWindow(ShellViewModel viewModel, AuthenticationViewModel? authentication, DevicesViewModel? devices) : this(viewModel, authentication, devices, null) { }

    public MainWindow(ShellViewModel viewModel, AuthenticationViewModel? authentication, DevicesViewModel? devices, AlertsViewModel? alerts)
        : this(viewModel, authentication, devices, alerts, null, null) { }

    public MainWindow(ShellViewModel viewModel, AuthenticationViewModel? authentication, DevicesViewModel? devices,
        AlertsViewModel? alerts, RiskViewModel? risk, ReportsViewModel? reports)
        : this(viewModel, authentication, devices, alerts, risk, reports, null, null) { }

    public MainWindow(ShellViewModel viewModel, AuthenticationViewModel? authentication, DevicesViewModel? devices,
        AlertsViewModel? alerts, RiskViewModel? risk, ReportsViewModel? reports,
        LicenseViewModel? license, AiExplanationViewModel? aiExplanation)
        : this(viewModel, authentication, devices, alerts, risk, reports, license, aiExplanation, null, null) { }

    public MainWindow(ShellViewModel viewModel, AuthenticationViewModel? authentication, DevicesViewModel? devices,
        AlertsViewModel? alerts, RiskViewModel? risk, ReportsViewModel? reports,
        LicenseViewModel? license, AiExplanationViewModel? aiExplanation,
        DesktopIntegrationViewModel? desktopIntegration, WindowsServiceStatusModel? serviceStatus,
        LocalNetworkViewModel? localNetwork = null, ComputerEnrollmentViewModel? computerEnrollment = null,
        PilotLicenseViewModel? pilot = null, CentralUpdateViewModel? centralUpdate = null,
        VulnerabilityFeedViewModel? vulnerabilityFeed = null, DeviceVulnerabilitiesViewModel? deviceVulnerabilities = null,
        RiskRegisterViewModel? riskRegister = null, LanguageSettingsViewModel? language = null,
        DefenderDetectionsViewModel? defenderDetections = null, BackupViewModel? backups = null,
        NotificationsViewModel? notifications = null, MonitoringCoverageViewModel? monitoringCoverage = null,
        OperationsOverviewViewModel? overview = null, SoftwareCatalogViewModel? softwareCatalog = null,
        VulnerabilityCenterViewModel? vulnerabilityCenter = null, ResponseCasesViewModel? responseCases = null,
        SecurityProfilesViewModel? securityProfiles = null, WindowsMaintenanceViewModel? windowsMaintenance = null,
        AccountsSessionsViewModel? accountsSessions = null, AuditViewModel? audit = null, FleetViewModel? fleet = null,
        OperationsViewModel? operations = null)
    {
        ArgumentNullException.ThrowIfNull(viewModel);
        InitializeComponent();
        _viewModel = viewModel;
        _authentication = authentication;
        Overview = overview;
        Devices = devices;
        SecurityProfiles = securityProfiles;
        Alerts = alerts;
        Risk = risk;
        RiskRegister = riskRegister;
        LanguageSettings = language;
        Reports = reports;
        License = license;
        LocalNetwork = localNetwork;
        ComputerEnrollment = computerEnrollment;
        Pilot = pilot;
        CentralUpdate = centralUpdate;
        VulnerabilityFeed = vulnerabilityFeed;
        DeviceVulnerabilities = deviceVulnerabilities;
        DefenderDetections = defenderDetections;
        Backups = backups;
        Notifications = notifications;
        MonitoringCoverage = monitoringCoverage;
        SoftwareCatalog = softwareCatalog;
        VulnerabilityCenter = vulnerabilityCenter;
        WindowsMaintenance = windowsMaintenance;
        AccountsSessions = accountsSessions;
        Audit = audit;
        Operations = operations;
        Fleet = fleet;
        ResponseCases = responseCases;
        AiExplanation = aiExplanation;
        DesktopIntegration = desktopIntegration;
        ServiceStatus = serviceStatus;
        _viewModel.PropertyChanged += OnShellPageChanged;
        if (overview is not null) overview.SessionExpired += OnWorkspaceSessionExpired;
        if (devices is not null) devices.SessionExpired += OnWorkspaceSessionExpired;
        if (securityProfiles is not null) securityProfiles.SessionExpired += OnWorkspaceSessionExpired;
        if (alerts is not null) alerts.SessionExpired += OnWorkspaceSessionExpired;
        if (risk is not null) risk.SessionExpired += OnWorkspaceSessionExpired;
        if (riskRegister is not null) riskRegister.SessionExpired += OnWorkspaceSessionExpired;
        if (language is not null) language.SessionExpired += OnWorkspaceSessionExpired;
        if (reports is not null) reports.SessionExpired += OnWorkspaceSessionExpired;
        if (license is not null)
        {
            license.SessionExpired += OnWorkspaceSessionExpired;
            license.PropertyChanged += OnLicenseChanged;
        }
        if (aiExplanation is not null) aiExplanation.SessionExpired += OnWorkspaceSessionExpired;
        if (localNetwork is not null) localNetwork.SessionExpired += OnWorkspaceSessionExpired;
        if (computerEnrollment is not null) computerEnrollment.SessionExpired += OnWorkspaceSessionExpired;
        if (centralUpdate is not null) centralUpdate.SessionExpired += OnWorkspaceSessionExpired;
        if (vulnerabilityFeed is not null) vulnerabilityFeed.SessionExpired += OnWorkspaceSessionExpired;
        if (deviceVulnerabilities is not null) deviceVulnerabilities.SessionExpired += OnWorkspaceSessionExpired;
        if (defenderDetections is not null) defenderDetections.SessionExpired += OnWorkspaceSessionExpired;
        if (backups is not null) backups.SessionExpired += OnWorkspaceSessionExpired;
        if (notifications is not null) notifications.SessionExpired += OnWorkspaceSessionExpired;
        if (monitoringCoverage is not null) monitoringCoverage.SessionExpired += OnWorkspaceSessionExpired;
        if (softwareCatalog is not null) softwareCatalog.SessionExpired += OnWorkspaceSessionExpired;
        if (vulnerabilityCenter is not null) vulnerabilityCenter.SessionExpired += OnWorkspaceSessionExpired;
        if (windowsMaintenance is not null) windowsMaintenance.SessionExpired += OnWorkspaceSessionExpired;
        if (accountsSessions is not null) accountsSessions.SessionExpired += OnWorkspaceSessionExpired;
        if (audit is not null) audit.SessionExpired += OnWorkspaceSessionExpired;
        if (operations is not null) operations.SessionExpired += OnWorkspaceSessionExpired;
        if (fleet is not null) fleet.SessionExpired += OnWorkspaceSessionExpired;
        if (responseCases is not null) responseCases.SessionExpired += OnWorkspaceSessionExpired;
        if (pilot is not null)
        {
            pilot.SessionExpired += OnWorkspaceSessionExpired;
            _pilotTimer.Tick += OnPilotTick;
        }
        if (alerts is not null) alerts.PropertyChanged += OnAlertsChanged;
        AuthenticationPanel.DataContext = authentication;
        DataContext = viewModel;
        if (authentication is not null)
        {
            AuthenticationPanel.Visibility = Visibility.Visible;
            authentication.PropertyChanged += OnAuthenticationChanged;
            _sessionTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(5) };
            _sessionTimer.Tick += OnSessionTick;
            SetWorkspaceAccess();
        }
        Loaded += OnLoaded;
        SetPagePresentation();
    }

    private async void OnLoaded(object sender, RoutedEventArgs e)
    {
        // Core availability never delays the native window opening.
        await _viewModel.InitializeAsync();
        if (!_closed && Pilot is not null) _pilotTimer.Start();
        if (!_closed && _authentication is not null)
        {
            await _authentication.InitializeAsync();
            if (!_closed) _sessionTimer?.Start();
        }
    }

    private async void OnSessionTick(object? sender, EventArgs e)
    {
        if (!_closed && _authentication is not null) await _authentication.CheckSessionAsync();
    }

    private void OnAuthenticationChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName != nameof(AuthenticationViewModel.IsSignedIn)) return;
        // Dispose retained report bytes before accepting the next UI operation.
        if (Dispatcher.CheckAccess()) SetWorkspaceAccess();
        else Dispatcher.InvokeAsync(SetWorkspaceAccess);
    }

    private void SetWorkspaceAccess()
    {
        var authorized = _authentication?.IsSignedIn ?? true;
        var authorizationChanged = authorized != _workspaceAuthorized;
        if (authorizationChanged) Interlocked.Increment(ref _workspaceSessionGeneration);
        _workspaceAuthorized = authorized;
        _changingWorkspaceAccess = true;
        try { _viewModel.SetWorkspaceRole(_authentication?.Role); }
        finally { _changingWorkspaceAccess = false; }
        NavigationList.IsEnabled = authorized;
        PageContent.Visibility = authorized ? Visibility.Visible : Visibility.Collapsed;
        AuthenticationRow.Height = authorized ? GridLength.Auto : new GridLength(1, GridUnitType.Star);
        PageRow.Height = authorized ? new GridLength(1, GridUnitType.Star) : new GridLength(0);
        if (!authorized)
        {
            Overview?.Clear();
            AiExplanation?.Clear(); License?.Clear(); LocalNetwork?.Clear(); ComputerEnrollment?.Clear(); Pilot?.Clear(); CentralUpdate?.Clear();
            VulnerabilityFeed?.Clear(); DeviceVulnerabilities?.Clear(); DefenderDetections?.Clear(); Backups?.Clear();
            Notifications?.Clear();
            MonitoringCoverage?.Clear();
            SoftwareCatalog?.Clear();
            VulnerabilityCenter?.Clear();
            WindowsMaintenance?.Clear();
            AccountsSessions?.CloseWorkspace();
            Audit?.CloseWorkspace();
            Operations?.CloseWorkspace();
            Fleet?.CloseWorkspace();
            _pendingResponseCaseId = null;
            ResponseCases?.Clear();
            SecurityProfiles?.Clear();
            Devices?.Clear(); Alerts?.Clear(); Risk?.Clear(); RiskRegister?.Clear(); Reports?.Clear();
        }
        else if (authorizationChanged)
        {
            RefreshCurrentPage();
            if (_viewModel.CanAdminister && License is not null && _viewModel.CurrentPage.Id is not (PageId.Settings or PageId.Alerts))
                _ = License.RefreshAsync();
        }
    }

    private void OnNavigationSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_changingWorkspaceAccess || !ReferenceEquals(e.Source, sender) || DataContext is not ShellViewModel model ||
            sender is not ListBox { SelectedItem: NavigationPage page } || !model.Pages.Contains(page)) return;
        model.CurrentPage = page;
    }

    private void OnShellPageChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (!_closed && e.PropertyName == nameof(ShellViewModel.CurrentPage))
        {
            if (_viewModel.CurrentPage.Id != PageId.Overview) Overview?.Clear();
            if (_viewModel.CurrentPage.Id != PageId.Settings) Backups?.Clear();
            if (_viewModel.CurrentPage.Id != PageId.Notifications) Notifications?.Clear();
            if (_viewModel.CurrentPage.Id != PageId.MonitoringCoverage) MonitoringCoverage?.Clear();
            if (_viewModel.CurrentPage.Id != PageId.SoftwareCatalog) SoftwareCatalog?.Clear();
            if (_viewModel.CurrentPage.Id != PageId.VulnerabilityCenter) VulnerabilityCenter?.Clear();
            if (_viewModel.CurrentPage.Id != PageId.WindowsMaintenance) WindowsMaintenance?.Clear();
            if (_viewModel.CurrentPage.Id != PageId.AccountsSessions) AccountsSessions?.CloseWorkspace();
            if (_viewModel.CurrentPage.Id != PageId.AuditDiagnostics) Audit?.CloseWorkspace();
            if (_viewModel.CurrentPage.Id != PageId.Operations) Operations?.CloseWorkspace();
            if (_viewModel.CurrentPage.Id != PageId.Fleet) Fleet?.CloseWorkspace();
            if (_viewModel.CurrentPage.Id != PageId.ResponseCases)
            {
                _pendingResponseCaseId = null;
                ResponseCases?.Clear();
            }
            if (_viewModel.CurrentPage.Id != PageId.Reports) Reports?.Clear();
            if (_viewModel.CurrentPage.Id != PageId.SecurityProfiles) SecurityProfiles?.Clear();
            if (_viewModel.CurrentPage.Id != PageId.Risk) Risk?.LeaveHistory();
            if (_viewModel.CurrentPage.Id != PageId.Devices)
            {
                if (Devices is { IsShowingDetail: true } devices) devices.CloseDetail();
                DefenderDetections?.Clear();
            }
            if (_viewModel.CurrentPage.Id != PageId.Alerts) AiExplanation?.SetAlert(null);
            SetPagePresentation();
            if (!_changingWorkspaceAccess) RefreshCurrentPage();
        }
    }

    private void SetPagePresentation() => PageContent.ContentTemplate = (DataTemplate)FindResource(
        _viewModel.CurrentPage.Id == PageId.Overview ? "OverviewTemplate" :
        Devices is not null && _viewModel.CurrentPage.Id == PageId.Devices ? "DevicesTemplate" :
        Fleet is not null && _viewModel.CurrentPage.Id == PageId.Fleet ? "FleetTemplate" :
        SecurityProfiles is not null && _viewModel.CurrentPage.Id == PageId.SecurityProfiles ? "SecurityProfilesTemplate" :
        SoftwareCatalog is not null && _viewModel.CurrentPage.Id == PageId.SoftwareCatalog ? "SoftwareCatalogTemplate" :
        VulnerabilityCenter is not null && _viewModel.CurrentPage.Id == PageId.VulnerabilityCenter ? "VulnerabilityCenterTemplate" :
        WindowsMaintenance is not null && _viewModel.CurrentPage.Id == PageId.WindowsMaintenance ? "WindowsMaintenanceTemplate" :
        Alerts is not null && _viewModel.CurrentPage.Id == PageId.Alerts ? "AlertsTemplate" :
        ResponseCases is not null && _viewModel.CurrentPage.Id == PageId.ResponseCases ? "ResponseCasesTemplate" :
        Risk is not null && _viewModel.CurrentPage.Id == PageId.Risk ? "RiskTemplate" :
        RiskRegister is not null && _viewModel.CurrentPage.Id == PageId.RiskRegister ? "RiskRegisterTemplate" :
        Reports is not null && _viewModel.CurrentPage.Id == PageId.Reports ? "ReportsTemplate" :
        Notifications is not null && _viewModel.CurrentPage.Id == PageId.Notifications ? "NotificationsTemplate" :
        MonitoringCoverage is not null && _viewModel.CurrentPage.Id == PageId.MonitoringCoverage ? "MonitoringCoverageTemplate" :
        AccountsSessions is not null && _viewModel.CurrentPage.Id == PageId.AccountsSessions ? "AccountsSessionsTemplate" :
        Audit is not null && _viewModel.CurrentPage.Id == PageId.AuditDiagnostics ? "AuditDiagnosticsTemplate" :
        Operations is not null && _viewModel.CanAdminister && _viewModel.CurrentPage.Id == PageId.Operations ? "OperationsTemplate" :
        License is not null && _viewModel.CurrentPage.Id == PageId.Settings ? "SettingsTemplate" : "PlaceholderTemplate");

    private async void RefreshCurrentPage()
    {
        if (_closed || !(_authentication?.IsSignedIn ?? true)) return;
        // License availability never delays the local security pages.
        if (_viewModel.CanAdminister && License is not null && _viewModel.CurrentPage.Id is (PageId.Settings or PageId.Alerts))
            _ = License.RefreshAsync();
        if (LocalNetwork is not null && _viewModel.CurrentPage.Id == PageId.Settings) _ = LocalNetwork.RefreshAsync();
        if (CentralUpdate is not null && _viewModel.CurrentPage.Id == PageId.Settings) _ = CentralUpdate.RefreshAsync();
        if (VulnerabilityFeed is not null && _viewModel.CurrentPage.Id == PageId.Settings) _ = VulnerabilityFeed.RefreshAsync();
        if (Backups is not null && _viewModel.CurrentPage.Id == PageId.Settings) _ = Backups.RefreshAsync();
        // The pilot notice belongs to every page; Core reads the key offline, so this stays local and cheap.
        if (_viewModel.CanAdminister && Pilot is not null) _ = Pilot.RefreshAsync();
        if (Overview is not null && _viewModel.CurrentPage.Id == PageId.Overview) await Overview.RefreshAsync();
        else if (Devices is not null && _viewModel.CurrentPage.Id == PageId.Devices) await Devices.RefreshAsync();
        else if (Fleet is not null && _viewModel.CurrentPage.Id == PageId.Fleet) await Fleet.RefreshAsync(_viewModel.CanAdminister);
        else if (SecurityProfiles is not null && _viewModel.CurrentPage.Id == PageId.SecurityProfiles) await SecurityProfiles.RefreshAsync();
        else if (SoftwareCatalog is not null && _viewModel.CurrentPage.Id == PageId.SoftwareCatalog) await SoftwareCatalog.RefreshAsync();
        else if (VulnerabilityCenter is not null && _viewModel.CurrentPage.Id == PageId.VulnerabilityCenter) await VulnerabilityCenter.RefreshAsync();
        else if (WindowsMaintenance is not null && _viewModel.CurrentPage.Id == PageId.WindowsMaintenance) await WindowsMaintenance.RefreshAsync();
        else if (Alerts is not null && _viewModel.CurrentPage.Id == PageId.Alerts) await Alerts.RefreshAsync();
        else if (ResponseCases is not null && _viewModel.CurrentPage.Id == PageId.ResponseCases)
        {
            var caseId = _pendingResponseCaseId;
            _pendingResponseCaseId = null;
            if (caseId is { } id) await ResponseCases.OpenCaseAsync(id);
            else await ResponseCases.RefreshAsync();
        }
        else if (Risk is not null && _viewModel.CurrentPage.Id == PageId.Risk) await Risk.RefreshAsync();
        else if (RiskRegister is not null && _viewModel.CurrentPage.Id == PageId.RiskRegister) await RiskRegister.RefreshAsync();
        else if (Notifications is not null && _viewModel.CurrentPage.Id == PageId.Notifications) await Notifications.RefreshAsync();
        else if (MonitoringCoverage is not null && _viewModel.CurrentPage.Id == PageId.MonitoringCoverage) await MonitoringCoverage.RefreshAsync();
        else if (AccountsSessions is not null && _viewModel.CurrentPage.Id == PageId.AccountsSessions)
            await AccountsSessions.RefreshAsync(_authentication?.DisplayName);
        else if (Audit is not null && _viewModel.CanAdminister && _viewModel.CurrentPage.Id == PageId.AuditDiagnostics)
            await Audit.RefreshAsync();
        else if (Operations is not null && _viewModel.CanAdminister && _viewModel.CurrentPage.Id == PageId.Operations)
            await Operations.RefreshAsync();
    }

    internal void OpenDefenderResponseCase(Guid caseId)
    {
        if (_closed || !(_authentication?.IsSignedIn ?? true) || !_viewModel.CanEditTriage || ResponseCases is null ||
            _viewModel.CurrentPage.Id != PageId.Devices || caseId == Guid.Empty || DefenderDetections?.ResponseCaseId != caseId) return;

        _pendingResponseCaseId = caseId;
        _viewModel.CurrentPage = _viewModel.Pages.Single(page => page.Id == PageId.ResponseCases);
    }

    internal void OpenWindowsMaintenanceCase(Guid caseId)
    {
        if (_closed || !(_authentication?.IsSignedIn ?? true) || !_viewModel.CanEditTriage || ResponseCases is null ||
            _viewModel.CurrentPage.Id != PageId.WindowsMaintenance ||
            WindowsMaintenance?.Cases.Any(item => item.CaseId == caseId) != true) return;

        _pendingResponseCaseId = caseId;
        _viewModel.CurrentPage = _viewModel.Pages.Single(page => page.Id == PageId.ResponseCases);
    }

    private void OnLicenseChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName != nameof(LicenseViewModel.Status)) return;
        DispatchWorkspaceUpdate(() =>
        {
            var status = License?.Status;
            AiExplanation?.SetAvailability(status is null ? null :
                status.Capabilities.PremiumFeatures && status.EnabledFeatures.Contains("cloud_ai", StringComparer.Ordinal));
        });
    }

    private void OnAlertsChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is not (nameof(AlertsViewModel.Detail) or nameof(AlertsViewModel.DetailState) or
            nameof(AlertsViewModel.NeedsDetailRefresh))) return;
        DispatchWorkspaceUpdate(() => AiExplanation?.SetAlert(
            _viewModel.CanAdminister && _viewModel.CurrentPage.Id == PageId.Alerts && Alerts is { DetailState: AlertDetailState.Ready, NeedsDetailRefresh: false }
                ? Alerts.Detail?.Detail : null));
    }

    private void DispatchWorkspaceUpdate(Action update)
    {
        // Worker notifications must not acquire another view model's gate.
        void Apply() { if (!_closed && _workspaceAuthorized) update(); }
        if (Dispatcher.CheckAccess()) Apply();
        else Dispatcher.InvokeAsync(Apply);
    }

    private void OnPilotTick(object? sender, EventArgs e)
    {
        if (!_closed && _workspaceAuthorized && _viewModel.CanAdminister && Pilot is not null) _ = Pilot.RefreshAsync();
    }

    private void OnHidePilotNotice(object sender, RoutedEventArgs e) => Pilot?.HideNotice();

    private void OnUninstallSentinelAi(object sender, RoutedEventArgs e) => Pilot?.StartUninstall();

    private void OnWorkspaceSessionExpired(object? sender, EventArgs e)
    {
        if (_closed) return;
        var generation = Interlocked.Read(ref _workspaceSessionGeneration);
        void ExpireCurrentSession()
        {
            if (!_closed && generation == Interlocked.Read(ref _workspaceSessionGeneration) && _authentication?.IsSignedIn == true)
                _authentication.SignOut();
        }
        if (Dispatcher.CheckAccess()) ExpireCurrentSession();
        else Dispatcher.InvokeAsync(ExpireCurrentSession);
    }

    protected override void OnClosed(EventArgs e)
    {
        DesktopTray?.Dispose();
        ServiceStatus?.Dispose();
        _closed = true;
        Loaded -= OnLoaded;
        _viewModel.PropertyChanged -= OnShellPageChanged;
        if (Overview is not null) { Overview.SessionExpired -= OnWorkspaceSessionExpired; Overview.Dispose(); }
        if (Devices is not null) { Devices.SessionExpired -= OnWorkspaceSessionExpired; Devices.Dispose(); }
        if (SecurityProfiles is not null) { SecurityProfiles.SessionExpired -= OnWorkspaceSessionExpired; SecurityProfiles.Dispose(); }
        if (Alerts is not null)
        {
            Alerts.PropertyChanged -= OnAlertsChanged;
            Alerts.SessionExpired -= OnWorkspaceSessionExpired; Alerts.Dispose();
        }
        if (Risk is not null) { Risk.SessionExpired -= OnWorkspaceSessionExpired; Risk.Dispose(); }
        if (RiskRegister is not null) { RiskRegister.SessionExpired -= OnWorkspaceSessionExpired; RiskRegister.Dispose(); }
        if (Reports is not null) { Reports.SessionExpired -= OnWorkspaceSessionExpired; Reports.Dispose(); }
        if (License is not null)
        {
            License.PropertyChanged -= OnLicenseChanged;
            License.SessionExpired -= OnWorkspaceSessionExpired; License.Dispose();
        }
        if (AiExplanation is not null) { AiExplanation.SessionExpired -= OnWorkspaceSessionExpired; AiExplanation.Dispose(); }
        if (LocalNetwork is not null) { LocalNetwork.SessionExpired -= OnWorkspaceSessionExpired; LocalNetwork.Dispose(); }
        if (ComputerEnrollment is not null) { ComputerEnrollment.SessionExpired -= OnWorkspaceSessionExpired; ComputerEnrollment.Dispose(); }
        if (CentralUpdate is not null) { CentralUpdate.SessionExpired -= OnWorkspaceSessionExpired; CentralUpdate.Dispose(); }
        if (VulnerabilityFeed is not null) { VulnerabilityFeed.SessionExpired -= OnWorkspaceSessionExpired; VulnerabilityFeed.Dispose(); }
        if (DeviceVulnerabilities is not null) { DeviceVulnerabilities.SessionExpired -= OnWorkspaceSessionExpired; DeviceVulnerabilities.Dispose(); }
        if (DefenderDetections is not null) { DefenderDetections.SessionExpired -= OnWorkspaceSessionExpired; DefenderDetections.Dispose(); }
        if (Backups is not null) { Backups.SessionExpired -= OnWorkspaceSessionExpired; Backups.Dispose(); }
        if (Notifications is not null) { Notifications.SessionExpired -= OnWorkspaceSessionExpired; Notifications.Dispose(); }
        if (MonitoringCoverage is not null) { MonitoringCoverage.SessionExpired -= OnWorkspaceSessionExpired; MonitoringCoverage.Dispose(); }
        if (SoftwareCatalog is not null) { SoftwareCatalog.SessionExpired -= OnWorkspaceSessionExpired; SoftwareCatalog.Dispose(); }
        if (VulnerabilityCenter is not null) { VulnerabilityCenter.SessionExpired -= OnWorkspaceSessionExpired; VulnerabilityCenter.Dispose(); }
        if (WindowsMaintenance is not null) { WindowsMaintenance.SessionExpired -= OnWorkspaceSessionExpired; WindowsMaintenance.Dispose(); }
        if (AccountsSessions is not null) { AccountsSessions.SessionExpired -= OnWorkspaceSessionExpired; AccountsSessions.Dispose(); }
        if (Audit is not null) { Audit.SessionExpired -= OnWorkspaceSessionExpired; Audit.Dispose(); }
        if (Operations is not null) { Operations.SessionExpired -= OnWorkspaceSessionExpired; Operations.Dispose(); }
        if (Fleet is not null) { Fleet.SessionExpired -= OnWorkspaceSessionExpired; Fleet.Dispose(); }
        if (ResponseCases is not null) { ResponseCases.SessionExpired -= OnWorkspaceSessionExpired; ResponseCases.Dispose(); }
        _pilotTimer.Stop();
        _pilotTimer.Tick -= OnPilotTick;
        if (Pilot is not null) { Pilot.SessionExpired -= OnWorkspaceSessionExpired; Pilot.Dispose(); }
        _sessionTimer?.Stop();
        if (_sessionTimer is not null) _sessionTimer.Tick -= OnSessionTick;
        if (_authentication is not null)
        {
            _authentication.PropertyChanged -= OnAuthenticationChanged;
            _authentication.Dispose();
        }
        _viewModel.Dispose();
        base.OnClosed(e);
    }
}
