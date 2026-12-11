using System.Globalization;
using System.IO;
using System.Reflection;
using System.Windows;
using SentinelAI.Desktop.Foundation;
using SentinelAI.Desktop.Services;
using SentinelAI.Localization;
using static SentinelAI.Localization.Localizer;

namespace SentinelAI.Desktop;

public partial class App : Application
{
    private ShellViewModel? _shell;
    private AuthenticationViewModel? _authentication;
    private OperationsOverviewViewModel? _overview;
    private DevicesViewModel? _devices;
    private SecurityProfilesViewModel? _securityProfiles;
    private AlertsViewModel? _alerts;
    private RiskViewModel? _risk;
    private ReportsViewModel? _reports;
    private LicenseViewModel? _license;
    private LocalNetworkViewModel? _localNetwork;
    private ComputerEnrollmentViewModel? _computerEnrollment;
    private PilotLicenseViewModel? _pilot;
    private CentralUpdateViewModel? _centralUpdate;
    private VulnerabilityFeedViewModel? _vulnerabilityFeed;
    private DeviceVulnerabilitiesViewModel? _deviceVulnerabilities;
    private DefenderDetectionsViewModel? _defenderDetections;
    private BackupViewModel? _backups;
    private NotificationsViewModel? _notifications;
    private MonitoringCoverageViewModel? _monitoringCoverage;
    private SoftwareCatalogViewModel? _softwareCatalog;
    private VulnerabilityCenterViewModel? _vulnerabilityCenter;
    private WindowsMaintenanceViewModel? _windowsMaintenance;
    private AccountsSessionsViewModel? _accountsSessions;
    private AuditViewModel? _audit;
    private OperationsViewModel? _operations;
    private FleetViewModel? _fleet;
    private ResponseCasesViewModel? _responseCases;
    private RiskRegisterViewModel? _riskRegister;
    private LanguageSettingsViewModel? _language;
    private AiExplanationViewModel? _aiExplanation;
    private WindowsDesktopInstance? _instance;
    private WindowsServiceStatusModel? _serviceStatus;
    private WindowsDesktopTray? _tray;

    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        ICoreClient? client = null;
        // The installation language, before any window: Core's answer, else the last one seen, else Windows' language.
        var languageCache = new WindowsLanguageCache();
        using (var languageSource = new HttpCoreClient())
            Localizer.Use(await DesktopLanguage.ResolveAsync(languageSource.GetLanguageAsync, languageCache, CultureInfo.CurrentUICulture, CancellationToken.None));
        try
        {
            if (e.Args.Length != 0)
            {
                if (e.Args.Length == 1 && e.Args[0] == "--recover-core")
                {
                    if (!WindowsBackupRecoveryLauncher.IsElevated() || !string.Equals(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "SentinelAI.Desktop.exe")), Path.GetFullPath(WindowsInstallationTrust.InstalledDesktopPath), StringComparison.OrdinalIgnoreCase)) throw new InvalidOperationException();
                    using (WindowsInstallationTrust.ValidateInstalledDesktop()) { }
                    MainWindow = new BackupRecoveryWindow();
                    MainWindow.Show();
                    return;
                }
                if (e.Args.Length != 1 || e.Args[0] != "--setup-administrator") throw new InvalidOperationException();
                MainWindow = new SetupWindow(new WindowsCoreServices().CreateAdministratorSetupClient());
                MainWindow.Show();
                return;
            }
            _instance = WindowsDesktopInstance.AcquireForCurrentSession();
            if (!_instance.IsPrimary)
            {
                if (await _instance.ActivateExistingAsync()) Shutdown();
                else
                {
                    MessageBox.Show(T("SentinelAI is already running, but its window could not be opened. Wait for it to respond or close it, then try again."),
                        "SentinelAI", MessageBoxButton.OK, MessageBoxImage.Information);
                    Shutdown(1);
                }
                return;
            }
            _instance.StartListening(OpenSentinelAi);
            client = new HttpCoreClient();
            var coreServices = new WindowsCoreServices();
            var authenticationClient = coreServices.CreateAuthenticationClient();
            _authentication = new AuthenticationViewModel(authenticationClient, coreServices.CreateAdministratorSetupClient());
            _overview = new OperationsOverviewViewModel((IOperationsOverviewClient)authenticationClient);
            _devices = new DevicesViewModel((IDevicesClient)authenticationClient);
            _securityProfiles = new SecurityProfilesViewModel((ISecurityProfilesClient)authenticationClient);
            _alerts = new AlertsViewModel((IAlertsClient)authenticationClient, (IDevicesClient)authenticationClient);
            _risk = new RiskViewModel((IRiskClient)authenticationClient, (IRiskHistoryClient)authenticationClient);
            var fileSaver = new WindowsReportSaveService(() => MainWindow);
            _reports = new ReportsViewModel((IReportsClient)authenticationClient, fileSaver);
            _license = new LicenseViewModel((ILicenseClient)authenticationClient);
            _localNetwork = new LocalNetworkViewModel((ILocalNetworkClient)authenticationClient);
            _computerEnrollment = new ComputerEnrollmentViewModel((IComputerEnrollmentClient)authenticationClient);
            _pilot = new PilotLicenseViewModel((IPilotLicenseClient)authenticationClient, new WindowsSetupUninstallLauncher());
            // Setup refuses to uninstall while Desktop runs; monitoring continues in the services meanwhile.
            _pilot.ExitRequested += (_, _) => Dispatcher.BeginInvoke(() => Shutdown());
            // MVP-7: Setup refuses to upgrade while Desktop runs; Install now closes Desktop once the verified Setup started.
            _centralUpdate = new CentralUpdateViewModel((ICentralUpdateClient)authenticationClient, new WindowsCentralUpdateInstaller());
            _centralUpdate.ExitRequested += (_, _) => Dispatcher.BeginInvoke(() => Shutdown());
            // TASK-030: Core verifies every vulnerability feed; Desktop shows the result and sends a file the administrator selects.
            _vulnerabilityFeed = new VulnerabilityFeedViewModel((IVulnerabilityClient)authenticationClient, new WindowsVulnerabilityFeedPicker());
            _deviceVulnerabilities = new DeviceVulnerabilitiesViewModel((IVulnerabilityClient)authenticationClient);
            _defenderDetections = new DefenderDetectionsViewModel((IDefenderDetectionsClient)authenticationClient);
            _backups = new BackupViewModel((IBackupClient)authenticationClient, new WindowsBackupFileService(() => MainWindow), new WindowsBackupRecoveryLauncher());
            _notifications = new NotificationsViewModel((INotificationsClient)authenticationClient);
            _monitoringCoverage = new MonitoringCoverageViewModel((IMonitoringCoverageClient)authenticationClient);
            _softwareCatalog = new SoftwareCatalogViewModel((ISoftwareCatalogClient)authenticationClient);
            _vulnerabilityCenter = new VulnerabilityCenterViewModel((IVulnerabilityCenterClient)authenticationClient);
            _windowsMaintenance = new WindowsMaintenanceViewModel((IWindowsMaintenanceClient)authenticationClient);
            _accountsSessions = new AccountsSessionsViewModel((IAccountsSessionsClient)authenticationClient);
            _audit = new AuditViewModel((IAuditClient)authenticationClient, fileSaver);
            _operations = new OperationsViewModel((IControlledOperationsClient)authenticationClient, (IFleetClient)authenticationClient,
                (IResponseCasesClient)authenticationClient);
            _fleet = new FleetViewModel((IFleetClient)authenticationClient, (IComputerEnrollmentClient)authenticationClient);
            _responseCases = new ResponseCasesViewModel((IResponseCasesClient)authenticationClient);
            // TASK-032: business risks; Core validates, versions and keeps their history.
            _riskRegister = new RiskRegisterViewModel((IRiskRegisterClient)authenticationClient, (IDevicesClient)authenticationClient,
                (IAlertsClient)authenticationClient);
            _language = new LanguageSettingsViewModel((ILanguageSettingsClient)authenticationClient, languageCache, Localizer.Current);
            _aiExplanation = new AiExplanationViewModel((IAiExplanationClient)authenticationClient);
            var assembly = typeof(App).Assembly;
            var version = assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()
                ?.InformationalVersion.Split('+')[0]
                ?? assembly.GetName().Version?.ToString(3)
                ?? "Unknown";
            _shell = new ShellViewModel(client, version);
            var integration = new DesktopIntegrationViewModel(new WindowsDesktopPreferences());
            _serviceStatus = new WindowsServiceStatusModel();
            var window = new MainWindow(_shell, _authentication, _devices, _alerts, _risk, _reports, _license, _aiExplanation,
                integration, _serviceStatus, _localNetwork, _computerEnrollment, _pilot, _centralUpdate, _vulnerabilityFeed, _deviceVulnerabilities,
                _riskRegister, _language, _defenderDetections, _backups, _notifications, _monitoringCoverage, _overview, _softwareCatalog,
                _vulnerabilityCenter, _responseCases, _securityProfiles, _windowsMaintenance, _accountsSessions, _audit, _fleet, _operations);
            MainWindow = window;
            _tray = new WindowsDesktopTray(window, integration, _serviceStatus, OpenSentinelAi, () => Shutdown());
            window.DesktopTray = _tray;
            _serviceStatus.Start();
            MainWindow.Show();
        }
        catch (Exception)
        {
            if (_shell is not null)
                _shell.Dispose();
            else
                client?.Dispose();
            MessageBox.Show(T("SentinelAI could not start. Close the application and try again."),
                "SentinelAI", MessageBoxButton.OK, MessageBoxImage.Error);
            Shutdown(1);
        }
    }

    /// <summary>Shared native activation action for a duplicate launch and tray.</summary>
    public void OpenSentinelAi()
    {
        if (Dispatcher.HasShutdownStarted || Dispatcher.HasShutdownFinished) return;
        if (!Dispatcher.CheckAccess())
        {
            _ = Dispatcher.BeginInvoke(OpenSentinelAi);
            return;
        }
        if (MainWindow is not { } window) return;
        window.Show();
        if (window.WindowState == WindowState.Minimized) window.WindowState = WindowState.Normal;
        _ = window.Activate();
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _tray?.Dispose();
        _serviceStatus?.Dispose();
        _shell?.Dispose();
        _overview?.Dispose();
        _devices?.Dispose();
        _securityProfiles?.Dispose();
        _alerts?.Dispose();
        _risk?.Dispose();
        _reports?.Dispose();
        _license?.Dispose();
        _localNetwork?.Dispose();
        _computerEnrollment?.Dispose();
        _pilot?.Dispose();
        _centralUpdate?.Dispose();
        _vulnerabilityFeed?.Dispose();
        _deviceVulnerabilities?.Dispose();
        _defenderDetections?.Dispose();
        _backups?.Dispose();
        _notifications?.Dispose();
        _monitoringCoverage?.Dispose();
        _softwareCatalog?.Dispose();
        _vulnerabilityCenter?.Dispose();
        _windowsMaintenance?.Dispose();
        _accountsSessions?.Dispose();
        _audit?.Dispose();
        _operations?.Dispose();
        _fleet?.Dispose();
        _responseCases?.Dispose();
        _riskRegister?.Dispose();
        _aiExplanation?.Dispose();
        _authentication?.Dispose();
        _instance?.Dispose();
        base.OnExit(e);
    }
}
