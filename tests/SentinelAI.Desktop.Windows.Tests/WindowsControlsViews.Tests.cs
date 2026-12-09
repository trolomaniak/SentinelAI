using System.Diagnostics;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Data;
using SentinelAI.Contracts.EndpointTelemetry;
using SentinelAI.Contracts.WindowsControls;
using SentinelAI.Desktop;
using SentinelAI.Desktop.Foundation;
using SentinelAI.Desktop.Views;
using SentinelAI.Localization;

internal static partial class Program
{
    private static async Task WindowsControlsViewsAsync()
    {
        var previousLanguage = Localizer.Current;
        try
        {
            foreach (var language in new[] { UiLanguage.English, UiLanguage.Polish })
            {
                Localizer.Use(language);
                await WindowsControlsViewAsync(language);
            }
        }
        finally { Localizer.Use(previousLanguage); }
    }

    private static async Task WindowsControlsViewAsync(UiLanguage language)
    {
        using var health = new FakeCoreClient();
        using var shell = new ShellViewModel(health, "windows-controls-native-test");
        using var auth = new AuthenticationViewModel(new FakeAuthenticationClient { AllowSignIn = true },
            new FakeAdministratorSetup { Created = true });
        var client = new NativeWindowsControlsClient();
        using var devices = new DevicesViewModel(client);
        var source = PresentationTraceSources.DataBindingSource;
        var previousLevel = source.Switch.Level;
        using var trace = new BindingTrace();
        source.Switch.Level = SourceLevels.Warning;
        source.Listeners.Add(trace);
        var window = new MainWindow(shell, auth, devices) { Width = 640, Height = 480 };
        try
        {
            window.Show();
            await WaitForAsync(() => auth.State == AuthenticationState.SignedOut, "Windows controls did not reach sign-in.");
            shell.CurrentPage = shell.Pages.Single(page => page.Id == PageId.Devices);
            Ensure(client.Reads.Count == 0, "Windows controls requested data before authentication.");
            auth.Username = "native-controls-admin";
            await auth.SignInAsync("Synthetic-Wpf-Windows-Controls!".AsMemory());
            await WaitForAsync(() => devices.ListState == DeviceListState.Ready, "Native device list did not load for Windows controls.");
            await FlushAsync();

            var view = Descendants<DevicesView>(window).Single();
            var grid = (DataGrid)view.FindName("DevicesGrid");
            await OpenAsync(client.CurrentEndpoint);
            await WaitForAsync(() => devices.WindowsControls?.Changes.Count == 25 && devices.CanNextWindowsControlsPage,
                "Windows control observations and the first membership changes page did not load.");
            var panel = WindowsControlsElement<Expander>(view, "WindowsControlsPanel");
            var expectedHeading = language == UiLanguage.Polish ? "Kontrole Windows" : "Windows controls";
            Ensure(panel.IsVisible && Equals(panel.Header, expectedHeading) && AutomationProperties.GetName(panel) == expectedHeading,
                "The Windows controls expander did not expose a localized name.");
            panel.BringIntoView();
            panel.SetCurrentValue(Expander.IsExpandedProperty, true);
            await FlushAsync();

            var refresh = DeviceButton(view, "RefreshWindowsControls");
            refresh.BringIntoView();
            await FlushAsync();
            AssertInsideWindow(window, refresh);
            var facts = WindowsControlsElement<ItemsControl>(view, "WindowsControlFacts");
            var status = WindowsControlsElement<TextBlock>(view, "WindowsControlsStatus");
            var coverage = WindowsControlsElement<TextBlock>(view, "LocalAdministratorChangesCoverage");
            var wholeReport = devices.WindowsControls!;
            var displayedFacts = Descendants<TextBlock>(facts).Select(text => text.Text).ToHashSet(StringComparer.Ordinal);
            var expectedFacts = new[] { Localizer.T("Block mode"), Localizer.T("Audit mode"), Localizer.T("Warn mode"),
                Localizer.T("Enabled"), "2.0", Localizer.T("Configured"), Localizer.T("Not running"),
                Localizer.T("Reported current"), NativeWindowsControlsClient.DefinitionVersion };
            Ensure(facts.Items.Cast<DisplayFact>().SequenceEqual(wholeReport.Facts) && expectedFacts.All(displayedFacts.Contains),
                "Windows controls lost an ASR, Secure Boot, TPM, Credential Guard or Defender value in native bindings.");
            Ensure(status.Text == Localizer.T("Windows controls observation is current.") &&
                coverage.Text == Localizer.T("The latest local Administrators snapshots were comparable."),
                "Native Windows controls lost current observation and comparable history states.");
            Ensure(client.Reads.SequenceEqual([(client.CurrentEndpoint, 0, 25)]),
                "Native Windows controls did not request exactly the selected endpoint and first bounded page.");

            var changes = WindowsControlsElement<ItemsControl>(view, "LocalAdministratorChanges");
            var next = DeviceButton(view, "NextLocalAdministratorChanges");
            var previous = DeviceButton(view, "PreviousLocalAdministratorChanges");
            next.BringIntoView();
            await FlushAsync();
            AssertInsideWindow(window, next);
            await ExpandFirstChangeAsync();
            Ensure(changes.Items.Count == 25 && next.IsEnabled && !previous.IsEnabled &&
                Descendants<TextBlock>(changes).Any(text => text.Text.Contains(NativeWindowsControlsClient.Sid(0), StringComparison.Ordinal)) &&
                Descendants<TextBlock>(changes).Any(text => text.Text.Contains(NativeWindowsControlsClient.Sid(100), StringComparison.Ordinal)) &&
                Descendants<TextBlock>(changes).Any(text => text.Text == Localizer.T("Added members")) &&
                Descendants<TextBlock>(changes).Any(text => text.Text == Localizer.T("Removed members")) &&
                Descendants<TextBlock>(changes).Any(text => text.Text == wholeReport.Changes[0].ObservationText) &&
                Descendants<TextBlock>(changes).Any(text => text.Text == wholeReport.Changes[0].ReceivedText),
                "The first native membership page lost the SID, observation interval or receipt date.");
            next.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            await WaitForAsync(() => client.Reads.Last().Offset == 25 && devices.WindowsControls?.Changes.Count == 1,
                "Native controls did not request the second membership changes page.");
            await FlushAsync();
            await ExpandFirstChangeAsync();
            Ensure(changes.Items.Count == 1 && !next.IsEnabled && previous.IsEnabled &&
                Descendants<TextBlock>(changes).Any(text => text.Text.Contains(NativeWindowsControlsClient.Sid(25), StringComparison.Ordinal)) &&
                WindowsControlsElement<TextBlock>(view, "LocalAdministratorChangesPage").Text == devices.WindowsControls!.PageText,
                "Native next-page results or pagination controls were not rendered.");
            previous.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            await WaitForAsync(() => client.Reads.Last().Offset == 0 && devices.WindowsControls?.Changes.Count == 25,
                "Native controls did not return to the first changes page.");

            // Hold a refresh until after navigation to exercise the exact async response that must be discarded.
            var late = new TaskCompletionSource<DeviceReadResult<WindowsControlView>>(TaskCreationOptions.RunContinuationsAsynchronously);
            client.Pending = late;
            refresh.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            await WaitForAsync(() => client.Pending is null, "The native controls Refresh button did not request a new read.");
            DeviceButton(view, "BackToDevicesButton").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            await FlushAsync();
            Ensure(client.PendingCancellation.IsCancellationRequested && devices.WindowsControls is null && changes.Items.Count == 0 && !panel.IsVisible,
                "Returning to Devices kept the prior endpoint's controls or membership history.");

            await OpenAsync(client.StaleEndpoint);
            await WaitForAsync(() => client.Reads.Last().EndpointId == client.StaleEndpoint && devices.WindowsControls is not null,
                "Stale controls for the newly selected device did not render.");
            var staleDisplay = devices.WindowsControls!;
            late.SetResult(client.Response(client.CurrentEndpoint, 0, 25));
            await FlushAsync();
            Ensure(ReferenceEquals(staleDisplay, devices.WindowsControls) && changes.Items.Count == 0 &&
                status.Text == Localizer.T("Windows controls observation is stale.") &&
                coverage.Text == Localizer.T("Local Administrators history has gaps or is waiting for comparable snapshots.") &&
                Descendants<TextBlock>(facts).Any(text => text.Text == Localizer.T("Access denied")),
                "A late read replaced stale data, or stale source and partial history were not shown distinctly.");

            DeviceButton(view, "BackToDevicesButton").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            await OpenAsync(client.MissingEndpoint);
            await WaitForAsync(() => client.Reads.Last().EndpointId == client.MissingEndpoint && devices.WindowsControls is not null,
                "Native controls could not show an endpoint with missing observations.");
            await FlushAsync();
            Ensure(changes.Items.Count == 0 && status.Text == Localizer.T("Waiting for a Windows controls report from the Agent.") &&
                coverage.Text == Localizer.T("Waiting for a local Administrators snapshot.") &&
                !Descendants<TextBlock>(facts).Any(text => text.Text == NativeWindowsControlsClient.DefinitionVersion),
                "Missing observations or history displayed evidence from a previously selected machine.");

            var pendingOnLeave = new TaskCompletionSource<DeviceReadResult<WindowsControlView>>(TaskCreationOptions.RunContinuationsAsynchronously);
            client.Pending = pendingOnLeave;
            refresh.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            await WaitForAsync(() => client.Pending is null, "The Windows controls read to be cancelled on navigation did not start.");
            shell.CurrentPage = shell.Pages.Single(page => page.Id == PageId.Risk);
            await FlushAsync();
            pendingOnLeave.SetResult(client.Response(client.MissingEndpoint, 0, 25));
            await FlushAsync();
            Ensure(client.PendingCancellation.IsCancellationRequested && devices.Detail is null && devices.WindowsControls is null && !view.IsVisible,
                "Leaving Devices kept an open detail or published the late Windows controls read.");
            auth.SignOut();
            await FlushAsync();
            Ensure(devices.WindowsControls is null && !view.IsVisible &&
                trace.Messages.Count == 0, "Native Windows controls retained data or produced WPF binding warnings after sign-out: " +
                string.Join(Environment.NewLine, trace.Messages));

            async Task ExpandFirstChangeAsync()
            {
                var change = Descendants<Expander>(changes).First();
                change.SetCurrentValue(Expander.IsExpandedProperty, true);
                await FlushAsync();
            }

            async Task OpenAsync(Guid endpointId)
            {
                grid.SelectedItem = devices.VisibleDevices.Single(row => row.EndpointId == endpointId);
                await FlushAsync();
                DeviceButton(view, "OpenDeviceButton").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                await WaitForAsync(() => devices.Detail?.EndpointId == endpointId, "The selected native device detail did not open.");
                await FlushAsync();
            }
        }
        finally
        {
            if (window.IsVisible) window.Close();
            source.Listeners.Remove(trace);
            source.Switch.Level = previousLevel;
        }
    }

    private static T WindowsControlsElement<T>(DevicesView view, string id) where T : FrameworkElement => Descendants<T>(view)
        .Single(control => AutomationProperties.GetAutomationId(control) == id);

    private sealed class NativeWindowsControlsClient : IDevicesClient, IWindowsControlsClient
    {
        public const string DefinitionVersion = "1.401.100.0";
        private static readonly DateTimeOffset Anchor = new(2026, 12, 8, 12, 0, 0, TimeSpan.Zero);
        private readonly NativeDeviceClient _devices = new();
        public NativeWindowsControlsClient() => _devices.Items = _devices.Items.Take(3).ToArray();
        public Guid CurrentEndpoint => _devices.Items[0].EndpointId;
        public Guid StaleEndpoint => _devices.Items[1].EndpointId;
        public Guid MissingEndpoint => _devices.Items[2].EndpointId;
        public List<(Guid EndpointId, int Offset, int Limit)> Reads { get; } = [];
        public TaskCompletionSource<DeviceReadResult<WindowsControlView>>? Pending { get; set; }
        public CancellationToken PendingCancellation { get; private set; }
        public static string Sid(int index) => $"S-1-5-21-1000-1100-1200-{1500 + index}";

        public Task<DeviceReadResult<IReadOnlyList<DeviceSummary>>> GetDevicesAsync(CancellationToken token) => _devices.GetDevicesAsync(token);
        public Task<DeviceReadResult<EndpointDetail>> GetDeviceDetailAsync(Guid endpointId, CancellationToken token) => _devices.GetDeviceDetailAsync(endpointId, token);
        public Task<DeviceReadResult<WindowsControlView>> GetWindowsControlsAsync(Guid endpointId, int offset, int limit, CancellationToken cancellationToken)
        {
            Reads.Add((endpointId, offset, limit));
            var pending = Pending;
            Pending = null;
            if (pending is not null) PendingCancellation = cancellationToken;
            return pending?.Task ?? Task.FromResult(Response(endpointId, offset, limit));
        }

        public DeviceReadResult<WindowsControlView> Response(Guid endpointId, int offset, int limit)
        {
            if (endpointId == MissingEndpoint)
                return new(DeviceReadOutcome.Success, new(endpointId, Anchor, "missing", null, null, null, "missing", [], 0, offset, limit));
            const string collected = TelemetryAvailability.Collected;
            var stale = endpointId == StaleEndpoint;
            var collectedUtc = stale ? Anchor.AddHours(-5) : Anchor.AddMinutes(-3);
            var receiveUtc = collectedUtc.AddMinutes(1);
            var controls = new WindowsControlTelemetry(
                new(collected, WindowsControlContract.SelectedAsrRuleIds.Select((ruleId, index) =>
                    new AsrRuleObservation(ruleId, index switch { 0 => "block", 1 => "audit", _ => "warn" })).ToArray()),
                new(stale ? TelemetryAvailability.AccessDenied : collected, stale ? null : true),
                new(collected, true, "2.0"), new(collected, true, false),
                new(collected, DefinitionVersion, collectedUtc.AddDays(-1), 1, "normal", OutOfDate: false));
            const int total = 26;
            LocalAdministratorChange[] changes = stale ? [] : Enumerable.Range(offset, Math.Min(limit, total - offset)).Select(index =>
            {
                var at = collectedUtc.AddHours(-index);
                return new LocalAdministratorChange(at.AddHours(-1), at, at.AddMinutes(1), [Sid(index)], [Sid(index + 100)]);
            }).ToArray();
            return new(DeviceReadOutcome.Success, new(endpointId, Anchor, stale ? "stale" : "current",
                collectedUtc, receiveUtc, controls, stale ? "partial" : "continuous", changes, stale ? 0 : total, offset, limit));
        }
    }
}
