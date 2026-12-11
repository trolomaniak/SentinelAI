using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Automation.Peers;
using System.Windows.Automation.Provider;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Threading;
using SentinelAI.Desktop;
using SentinelAI.Desktop.Foundation;
using SentinelAI.Desktop.Views;

internal static partial class Program
{
    private static int _assertions;

    [STAThread]
    private static int Main()
    {
        if (!OperatingSystem.IsWindows())
        {
            Console.Error.WriteLine("These tests require an interactive native Windows desktop.");
            return 1;
        }

        var app = new TestApp();
        app.ShutdownMode = ShutdownMode.OnExplicitShutdown;
        var dispatcher = Dispatcher.CurrentDispatcher;
        SynchronizationContext.SetSynchronizationContext(new DispatcherSynchronizationContext(dispatcher));
        try
        {
            // Load real production dictionaries by their owning assembly. The
            // published-GUI acceptance separately verifies App's composition.
            foreach (var resource in new[] { "Themes/Light.xaml", "Themes/Controls.xaml" })
            {
                app.Resources.MergedDictionaries.Add(new ResourceDictionary
                {
                    Source = new Uri($"pack://application:,,,/SentinelAI.Desktop;component/{resource}", UriKind.Absolute)
                });
            }
            // TestApp suppresses the startup callback scheduled by Application's
            // constructor, while retaining the production XAML resources.
            var tests = RunAsync(app);
            var frame = new DispatcherFrame();
            _ = tests.ContinueWith(_ => dispatcher.BeginInvoke(() => frame.Continue = false),
                CancellationToken.None, TaskContinuationOptions.None, TaskScheduler.Default);
            Dispatcher.PushFrame(frame);
            tests.GetAwaiter().GetResult();
            Console.WriteLine($"Native Windows desktop tests passed ({_assertions} assertions).");
            return 0;
        }
        catch (Exception exception)
        {
            Console.Error.WriteLine(exception);
            return 1;
        }
        finally
        {
            app.Shutdown();
        }
    }

    private static async Task RunAsync(Application app)
    {
        using var bindings = new BindingTrace();
        var bindingSource = PresentationTraceSources.DataBindingSource;
        var originalLevel = bindingSource.Switch.Level;
        bindingSource.Switch.Level = SourceLevels.Warning;
        bindingSource.Listeners.Add(bindings);
        using var client = new FakeCoreClient();
        using var model = new ShellViewModel(client, "1.2.3-test");
        var window = new MainWindow(model);
        try
        {
            Ensure(window.WindowStyle != WindowStyle.None, "The shell must retain native window chrome.");
            Ensure(window.MinWidth > 0 && window.MinHeight > 0, "The responsive shell requires explicit minimum dimensions.");
            window.Show();
            await FlushAsync();
            Ensure(app.Windows.Count == 1 && ReferenceEquals(app.Windows[0], window),
                "The test unexpectedly created another application window.");
            var handle = new WindowInteropHelper(window).Handle;
            Ensure(handle != IntPtr.Zero && NativeMethods.IsWindowVisible(handle), "The WPF shell did not create a visible native HWND.");
            Ensure(NativeMethods.AreDpiAwarenessContextsEqual(NativeMethods.GetWindowDpiAwarenessContext(handle), new IntPtr(-4)),
                "The native window must use PerMonitorV2 DPI awareness.");
            var physicalDpi = NativeMethods.GetDpiForWindow(handle);
            Ensure(physicalDpi > 0, "The actual window DPI was unavailable.");
            var wpfDpi = VisualTreeHelper.GetDpi(window);
            Ensure(Math.Abs(wpfDpi.PixelsPerInchX - physicalDpi) < 1 && Math.Abs(wpfDpi.PixelsPerInchY - physicalDpi) < 1,
                "WPF layout and native window DPI disagree.");
            Console.WriteLine($"Verified real HWND at {physicalDpi} DPI ({wpfDpi.DpiScaleX:P0} scale). Resize checks use layout units; they do not emulate physical monitor DPI.");

            Ensure(window.Title == model.Title, "The native title is not bound to the shell title.");
            Ensure(Descendants<TextBlock>(window).Any(text => text.Text.Contains(model.Version, StringComparison.Ordinal)),
                "The application version is not displayed.");
            foreach (var key in new[] { "WindowBackgroundBrush", "SurfaceBrush", "PrimaryTextBrush", "SecondaryTextBrush", "AccentBrush", "BorderBrush", "NavigationBackgroundBrush", "NavigationForegroundBrush", "NavigationSelectedBrush" })
            {
                Ensure(app.TryFindResource(key) is Brush, $"The semantic theme resource {key} is missing.");
            }

            var navigation = RequireControl<ListBox>(window, "NavigationList");
            var content = RequireControl<ContentControl>(window, "PageContent");
            var refresh = RequireControl<Button>(window, "RefreshCoreButton");
            Ensure(navigation.Items.Count == model.Pages.Count && navigation.Items.Count > 1, "The native navigation is not bound to all placeholder pages.");
            Ensure(Keyboard.Focus(navigation) is not null && navigation.IsKeyboardFocusWithin, "Keyboard users cannot focus navigation.");
            Ensure(model.CurrentPage.Id == PageId.Devices, "Desktop did not start in the implemented Devices workspace.");

            foreach (var size in new[] { new Size(window.MinWidth, window.MinHeight), new Size(window.Width, window.Height), new Size(1480, 960) })
            {
                window.Width = size.Width;
                window.Height = size.Height;
                await FlushAsync();
                Ensure(window.ActualWidth >= window.MinWidth && window.ActualHeight >= window.MinHeight, "Window resizing ignored the minimum layout size.");
                AssertInsideWindow(window, navigation);
                AssertInsideWindow(window, content);
                for (var index = 0; index < model.Pages.Count; index++)
                {
                    navigation.SelectedIndex = index;
                    navigation.ScrollIntoView(model.Pages[index]);
                    await FlushAsync();
                    var item = navigation.ItemContainerGenerator.ContainerFromIndex(index) as ListBoxItem;
                    Ensure(item is not null, "A navigation item did not create a native container.");
                    var itemPeer = UIElementAutomationPeer.CreatePeerForElement(item!);
                    Ensure(itemPeer is not null && itemPeer.GetName() == model.Pages[index].Title,
                        "Assistive technology did not receive the page title as the native navigation label.");
                    Ensure(ReferenceEquals(navigation.SelectedItem, model.CurrentPage), "Navigation did not update the current view model page.");
                    Ensure(ReferenceEquals(content.Content, model.CurrentPage), "The content presenter did not follow current navigation.");
                    Ensure(Descendants<TextBlock>(content).Any(text => text.Text == model.CurrentPage.Title), "A selected placeholder heading was not rendered.");
                    Ensure(Descendants<ScrollViewer>(content).Any(scroll => scroll.ViewportWidth > 0 && scroll.ViewportHeight > 0),
                        "The page has no usable scroll viewport at the tested size.");
                }
            }

            foreach (var (id, target) in new[]
            {
                ("OverviewDevicesButton", PageId.Devices), ("OverviewAlertsButton", PageId.Alerts),
                ("OverviewRiskButton", PageId.Risk), ("OverviewReportsButton", PageId.Reports)
            })
            {
                model.CurrentPage = model.Pages.Single(page => page.Id == PageId.Overview);
                await FlushAsync();
                Ensure(Descendants<OverviewView>(content).Count() == 1 && !Descendants<PlaceholderPage>(content).Any(),
                    "Overview displayed a placeholder instead of the native summary.");
                var shortcut = Descendants<Button>(content).Single(button => System.Windows.Automation.AutomationProperties.GetAutomationId(button) == id);
                Ensure(shortcut.IsEnabled && shortcut.Command?.CanExecute(shortcut.CommandParameter) == true,
                    "An Overview shortcut was not bound to the shell navigation command.");
                var peer = new ButtonAutomationPeer(shortcut);
                ((IInvokeProvider)peer.GetPattern(PatternInterface.Invoke)).Invoke();
                await FlushAsync();
                Ensure(model.CurrentPage.Id == target && ReferenceEquals(navigation.SelectedItem, model.CurrentPage),
                    "A native Overview shortcut did not select its corresponding workspace.");
            }

            await WaitForAsync(() => !model.IsCheckingCore && client.Calls > 0, "Startup Core check did not complete.");
            Ensure(Descendants<TextBlock>(window).Any(text => text.Text == model.CoreStatusText), "The Core status is not displayed through a binding.");
            client.Health = CoreHealth.Unavailable;
            var previousCalls = client.Calls;
            var refreshPeer = UIElementAutomationPeer.CreatePeerForElement(refresh) ?? new ButtonAutomationPeer(refresh);
            Ensure(refreshPeer.GetPattern(PatternInterface.Invoke) is IInvokeProvider, "The refresh control has no accessible native invoke pattern.");
            ((IInvokeProvider)refreshPeer.GetPattern(PatternInterface.Invoke)).Invoke();
            await WaitForAsync(() => client.Calls > previousCalls && !model.IsCheckingCore, "The native refresh button did not complete a Core check.");
            await FlushAsync();
            Ensure(model.CoreStatusText.Contains("unavailable", StringComparison.OrdinalIgnoreCase), "An unavailable Core did not produce the offline status.");
            Ensure(Descendants<TextBlock>(window).Any(text => text.Text == model.CoreStatusText), "An offline status update did not reach the native view.");

            window.Close();
            await FlushAsync();
            Ensure(!NativeMethods.IsWindow(handle), "Graceful close left the native window alive.");
            Ensure(client.Disposed, "Graceful close did not release the Core client.");
            Ensure(bindings.Messages.Count == 0, $"Native shell binding warnings/errors: {string.Join(Environment.NewLine, bindings.Messages)}");
        }
        finally
        {
            if (window.IsVisible)
            {
                window.Close();
            }
            bindingSource.Listeners.Remove(bindings);
            bindingSource.Switch.Level = originalLevel;
        }
        await AuthenticationViewsAsync();
        await OperatorAuthenticationViewsAsync();
        await DevicesViewsAsync();
        await WindowsControlsViewsAsync();
        await AlertsViewsAsync();
        await RiskReportsViewsAsync();
        await RiskHistoryViewsAsync();
        await AiLicenseSettingsViewsAsync();
        await LocalNetworkSettingsViewsAsync();
        await ComputerEnrollmentViewsAsync();
        await PilotLicenseViewsAsync();
        await CentralUpdateViewsAsync();
        await VulnerabilityViewsAsync();
        await DefenderDetectionViewsAsync();
        await BackupViewsAsync();
        await NotificationsViewsAsync();
        await MonitoringCoverageViewsAsync();
        await SoftwareCatalogViewsAsync();
        await VulnerabilityCenterViewsAsync();
        await OperationsOverviewViewsAsync();
        await RiskRegisterViewsAsync();
        await ResponseCasesViewsAsync();
        await SecurityProfilesViewsAsync();
        await WindowsMaintenanceViewsAsync();
        await AccountsSessionsViewsAsync();
        await AuditDiagnosticsViewsAsync();
        await ControlledOperationsViewsAsync();
        await FleetViewsAsync();
        await PolishViewsAsync();
        await BrowserlessViewsAsync();
        await LocalServiceStatusAsync();
        await DesktopActivationAsync();
    }

    private static async Task AuthenticationViewsAsync()
    {
        using var health = new FakeCoreClient();
        using var shell = new ShellViewModel(health, "auth-test");
        var client = new FakeAuthenticationClient();
        var setup = new FakeAdministratorSetup();
        using var model = new AuthenticationViewModel(client, setup);
        var window = new MainWindow(shell, model);
        try
        {
            window.Show();
            await WaitForAsync(() => model.State == AuthenticationState.SetupRequired, "Fresh native Desktop did not offer administrator creation.");
            var panel = RequireControl<AuthenticationView>(window, "AuthenticationPanel");
            var credentials = (StackPanel)panel.FindName("CredentialPanel");
            var username = (TextBox)panel.FindName("UsernameInput");
            var password = (PasswordBox)panel.FindName("PasswordInput");
            var create = (Button)panel.FindName("CreateAdministratorButton");
            var signin = (Button)panel.FindName("SignInButton");
            var navigation = RequireControl<ListBox>(window, "NavigationList");
            Ensure(!navigation.IsEnabled && create.IsVisible && !signin.IsVisible, "First-run navigation was not protected.");
            model.Username = "wpf-admin";
            password.Password = "Wpf-Test-Only-Secret!";
            var passwordPeer = new System.Windows.Automation.Peers.PasswordBoxAutomationPeer(password);
            Ensure(passwordPeer.IsPassword(), "Native password input was not marked protected for accessibility.");
            if (passwordPeer.GetPattern(System.Windows.Automation.Peers.PatternInterface.Value) is System.Windows.Automation.Provider.IValueProvider value)
                Ensure(string.IsNullOrEmpty(value.Value), "Native password input exposed its secret through accessibility.");
            create.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            Ensure(password.Password.Length == 0, "Bootstrap submission retained the native password input.");
            await WaitForAsync(() => model.State == AuthenticationState.SignedOut, "Native bootstrap did not return to sign-in.");
            Ensure(setup.Created && !client.SignedIn, "Bootstrap bypassed Core's separate authentication boundary.");
            var pendingSignIn = new TaskCompletionSource<AuthenticationResult>(TaskCreationOptions.RunContinuationsAsynchronously);
            client.NextSignIn = pendingSignIn.Task;
            password.Password = "wrong-test-password";
            signin.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            await FlushAsync();
            Ensure(model.IsBusy && !credentials.IsEnabled && !username.IsEnabled && !password.IsEnabled && !signin.IsEnabled,
                "Pending authentication allowed native credential entry before completion.");
            Ensure(password.Password.Length == 0 && client.SignInCalls == 1,
                "Pending authentication retained input or submitted more than once.");
            pendingSignIn.SetResult(new AuthenticationResult(AuthenticationOutcome.InvalidCredentials));
            await WaitForAsync(() => !model.IsBusy && credentials.IsEnabled && username.IsEnabled && password.IsEnabled && signin.IsEnabled,
                "Completed native sign-in did not restore credential input readiness.");
            Ensure(!model.IsSignedIn && model.ErrorText == "The username or password is incorrect." && password.Password.Length == 0,
                "Invalid native credentials were not handled safely.");
            Ensure(client.SignInCalls == 1, "Failed native sign-in retried automatically.");
            client.AllowSignIn = true;
            password.Password = "Wpf-Test-Only-Secret!";
            await FlushAsync();
            Ensure(password.Password == "Wpf-Test-Only-Secret!", "Authentication completion erased credentials entered after input became ready.");
            signin.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            await WaitForAsync(() => model.IsSignedIn && navigation.IsEnabled, "Authenticated native navigation did not become available.");
            Ensure(password.Password.Length == 0 && !signin.IsVisible, "Signed-in native UI retained credential entry.");
            client.Session = SessionStatus.Expired;
            var stateInputWrites = 0;
            var signedInNotifications = 0;
            var retainedInputThroughSignedIn = false;
            System.ComponentModel.PropertyChangedEventHandler enterAfterState = (_, args) =>
            {
                if (args.PropertyName == nameof(AuthenticationViewModel.State) && model.State == AuthenticationState.SignedOut)
                {
                    // Deliberately inject input reentrantly between notifications;
                    // the next IsSignedIn notification must not clear it again.
                    stateInputWrites++;
                    password.Password = "Wpf-Test-Only-Secret!";
                }
                else if (args.PropertyName == nameof(AuthenticationViewModel.IsSignedIn))
                {
                    signedInNotifications++;
                    retainedInputThroughSignedIn = password.Password == "Wpf-Test-Only-Secret!";
                }
            };
            model.PropertyChanged += enterAfterState;
            try { await model.CheckSessionAsync(); }
            finally { model.PropertyChanged -= enterAfterState; }
            Ensure(stateInputWrites == 1 && signedInNotifications == 1 && retainedInputThroughSignedIn,
                "A second notification in the same state update erased fresh native credentials.");
            Ensure(password.Password == "Wpf-Test-Only-Secret!", "Session expiry erased credentials entered after its state notification.");
            // Enter new credentials before draining dispatcher work to ensure
            // an old expiry notification cannot clear the reconnect password.
            model.Username = "wpf-admin";
            password.Password = "Wpf-Test-Only-Secret!";
            await FlushAsync();
            Ensure(!model.IsSignedIn && !navigation.IsEnabled && signin.IsVisible, "Expired native session left workspace access available.");
            Ensure(password.Password == "Wpf-Test-Only-Secret!", "A deferred expiry notification erased newly entered reconnect credentials.");
            signin.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            await WaitForAsync(() => model.IsSignedIn, "Explicit native reconnect failed.");
            Ensure(client.LastPasswordLength == "Wpf-Test-Only-Secret!".Length && password.Password.Length == 0,
                "Native reconnect did not submit the new password and clear its input.");
            model.SignOut();
            await FlushAsync();
            Ensure(model.Username.Length == 0 && password.Password.Length == 0 && !navigation.IsEnabled, "Native sign-out retained local authentication material.");
            window.Close();
            Ensure(client.Disposed && setup.Disposed, "Native close did not release authentication adapters.");
        }
        finally { if (window.IsVisible) window.Close(); }
    }

    private sealed class FakeAuthenticationClient : IAuthenticationClient
    {
        private SessionResult _identity = new(SessionStatus.SignedOut);
        public bool AllowSignIn, Disposed;
        public OperatorRole Role { get; set; } = OperatorRole.Administrator;
        public bool SignedIn => _identity.Status == SessionStatus.Authenticated;
        public int LastPasswordLength, SignInCalls;
        public Task<AuthenticationResult>? NextSignIn;
        public SessionStatus Session = SessionStatus.Authenticated;
        public async Task<AuthenticationResult> SignInAsync(string username, ReadOnlyMemory<char> password, CancellationToken token)
        {
            SignInCalls++;
            LastPasswordLength = password.Length;
            var next = NextSignIn;
            NextSignIn = null;
            var result = next is not null ? await next : AllowSignIn
                ? new AuthenticationResult(AuthenticationOutcome.Authenticated, username, Role)
                : new AuthenticationResult(AuthenticationOutcome.InvalidCredentials);
            _identity = result is { Outcome: AuthenticationOutcome.Authenticated, Username: { } authenticatedUsername }
                ? new(SessionStatus.Authenticated, authenticatedUsername, result.Role)
                : new(SessionStatus.SignedOut);
            if (SignedIn) Session = SessionStatus.Authenticated;
            return result;
        }
        public Task<SessionResult> ValidateSessionAsync(CancellationToken token) =>
            Task.FromResult(Session == SessionStatus.Authenticated ? _identity : new SessionResult(Session));
        public void SignOut() => _identity = new(SessionStatus.SignedOut);
        public void Dispose() { Disposed = true; SignOut(); }
    }
    private sealed class FakeAdministratorSetup : IAdministratorSetupClient
    {
        public bool Created, Disposed;
        public Task<AdministratorSetupState> GetStateAsync(CancellationToken token) => Task.FromResult(Created ? AdministratorSetupState.Initialized : AdministratorSetupState.Required);
        public Task<AdministratorSetupResult> InitializeAsync(string username, ReadOnlyMemory<char> password, CancellationToken token) { Created = true; return Task.FromResult(AdministratorSetupResult.Created); }
        public void Dispose() => Disposed = true;
    }

    private static T RequireControl<T>(Window window, string name) where T : FrameworkElement
    {
        var control = window.FindName(name) as T;
        Ensure(control is not null, $"The native shell control {name} is missing.");
        return control!;
    }

    private static void AssertInsideWindow(Window window, FrameworkElement element)
    {
        Ensure(element.ActualWidth > 0 && element.ActualHeight > 0, "A shell region has no usable layout area.");
        var bounds = element.TransformToAncestor(window).TransformBounds(new Rect(element.RenderSize));
        Ensure(bounds.Left >= -1 && bounds.Top >= -1 && bounds.Right <= window.ActualWidth + 1 && bounds.Bottom <= window.ActualHeight + 1,
            "A shell region extends beyond the window at the tested size.");
    }

    private static IEnumerable<T> Descendants<T>(DependencyObject parent) where T : DependencyObject
    {
        for (var index = 0; index < VisualTreeHelper.GetChildrenCount(parent); index++)
        {
            var child = VisualTreeHelper.GetChild(parent, index);
            if (child is T match)
            {
                yield return match;
            }
            foreach (var descendant in Descendants<T>(child))
            {
                yield return descendant;
            }
        }
    }

    private static async Task FlushAsync()
    {
        await Dispatcher.CurrentDispatcher.InvokeAsync(() => { }, DispatcherPriority.ApplicationIdle);
    }

    private static async Task WaitForAsync(Func<bool> predicate, string failure)
    {
        var deadline = Stopwatch.StartNew();
        while (!predicate() && deadline.Elapsed < TimeSpan.FromSeconds(5))
        {
            await Task.Delay(20);
        }
        Ensure(predicate(), failure);
    }

    private static void Ensure(bool condition, string message)
    {
        _assertions++;
        if (!condition)
        {
            throw new InvalidOperationException(message);
        }
    }

    private sealed class FakeCoreClient : ICoreClient
    {
        public CoreHealth Health { get; set; } = CoreHealth.Available;
        public int Calls { get; private set; }
        public bool Disposed { get; private set; }
        public Task<CoreHealth> CheckHealthAsync(CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Calls++;
            return Task.FromResult(Health);
        }
        public void Dispose() => Disposed = true;
    }

    private sealed class TestApp : Application
    {
        protected override void OnStartup(StartupEventArgs e)
        {
            // This separate test executable injects its own fake client and
            // creates exactly one tested window rather than running the host.
        }
    }

    private sealed class BindingTrace : TraceListener
    {
        public List<string> Messages { get; } = [];
        public override void Write(string? message)
        {
            if (!string.IsNullOrWhiteSpace(message))
            {
                Messages.Add(message);
            }
        }
        public override void WriteLine(string? message) => Write(message);
    }

    private static class NativeMethods
    {
        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool IsWindowVisible(IntPtr handle);
        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool IsWindow(IntPtr handle);
        [DllImport("user32.dll")]
        internal static extern IntPtr GetWindowDpiAwarenessContext(IntPtr handle);
        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool AreDpiAwarenessContextsEqual(IntPtr first, IntPtr second);
        [DllImport("user32.dll")]
        internal static extern uint GetDpiForWindow(IntPtr handle);
    }
}
