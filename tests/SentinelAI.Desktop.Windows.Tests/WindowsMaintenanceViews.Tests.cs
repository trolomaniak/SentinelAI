using System.Diagnostics;
using System.Globalization;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Automation.Peers;
using System.Windows.Automation.Provider;
using System.Windows.Controls;
using SentinelAI.Contracts.EndpointTelemetry;
using SentinelAI.Contracts.WindowsMaintenance;
using SentinelAI.Desktop;
using SentinelAI.Desktop.Foundation;
using SentinelAI.Desktop.Views;
using SentinelAI.Localization;

internal static partial class Program
{
    private static async Task WindowsMaintenanceViewsAsync()
    {
        var previous = Localizer.Current;
        try
        {
            foreach (var language in new[] { UiLanguage.English, UiLanguage.Polish })
            {
                Localizer.Use(language);
                await WindowsMaintenanceViewAsync(language);
            }
        }
        finally { Localizer.Use(previous); }
    }

    private static async Task WindowsMaintenanceViewAsync(UiLanguage language)
    {
        using var shell = new ShellViewModel(new FakeCoreClient(), "windows-maintenance-test");
        using var auth = new AuthenticationViewModel(new FakeAuthenticationClient { AllowSignIn = true },
            new FakeAdministratorSetup { Created = true });
        var client = new NativeWindowsMaintenanceClient();
        var caseClient = new NativeResponseCasesClient(NativeWindowsMaintenanceClient.DeviceId);
        using var model = new WindowsMaintenanceViewModel(client);
        using var cases = new ResponseCasesViewModel(caseClient);
        var bindingSource = PresentationTraceSources.DataBindingSource;
        var previousLevel = bindingSource.Switch.Level;
        using var bindings = new BindingTrace();
        bindingSource.Switch.Level = SourceLevels.Warning;
        bindingSource.Listeners.Add(bindings);
        var window = new MainWindow(shell, auth, null, null, null, null, null, null, null, null,
            responseCases: cases, windowsMaintenance: model)
        {
            Width = 640,
            Height = 480
        };
        try
        {
            window.Show();
            await WaitForAsync(() => auth.State == AuthenticationState.SignedOut, "The maintenance view fixture did not reach sign-in.");
            var page = shell.Pages.Single(item => item.Id == PageId.WindowsMaintenance);
            shell.CurrentPage = page;
            var content = RequireControl<ContentControl>(window, "PageContent");
            await FlushAsync();
            Ensure(client.PageReads == 0 && !content.IsVisible, "The maintenance workspace exposed data before sign-in.");

            auth.Username = "native-maintenance-admin";
            await auth.SignInAsync("Synthetic-Maintenance-Admin!".AsMemory());
            await WaitForAsync(() => client.PageReads > 0, "The maintenance workspace did not load after sign-in.");
            await FlushAsync();
            var view = Descendants<WindowsMaintenanceView>(window).Single();
            var heading = MaintenanceControl<TextBlock>(view, "PageHeading");
            var title = language == UiLanguage.Polish ? "Aktualizacje i restarty" : "Updates and restarts";
            Ensure(heading.IsVisible && heading.Text == title && page.Title == title &&
                UIElementAutomationPeer.CreatePeerForElement(heading)?.GetName() == title,
                "The maintenance view did not expose a localized and accessible heading.");
            var scroll = MaintenanceControl<ScrollViewer>(view, "WindowsMaintenanceScroll");
            Ensure(scroll.ViewportWidth > 0 && scroll.ViewportHeight > 0 && scroll.ScrollableWidth == 0,
                $"The maintenance view overflowed its 640×480 viewport in {language}.");

            var search = MaintenanceControl<TextBox>(view, "WindowsMaintenanceSearch");
            Ensure(search.MaxLength == WindowsMaintenanceReadContract.MaximumQueryLength &&
                !string.IsNullOrWhiteSpace(UIElementAutomationPeer.CreatePeerForElement(search)?.GetName()),
                "The computer search was unbounded or lacked an accessible name.");
            search.SetCurrentValue(TextBox.TextProperty, NativeWindowsMaintenanceClient.ComputerName);
            search.GetBindingExpression(TextBox.TextProperty)?.UpdateSource();
            await InvokeMaintenanceButtonAsync(window, view, "WindowsMaintenanceSearchButton");
            var devices = MaintenanceControl<ItemsControl>(view, "WindowsMaintenanceDevices");
            Ensure(devices.Items.Count == 1 && client.LastQuery == NativeWindowsMaintenanceClient.ComputerName &&
                client.LastOffset == 0, "Searching did not display the matching computer on the first page.");

            await InvokeMaintenanceButtonAsync(window, view, "WindowsMaintenanceOpen");
            await WaitForAsync(() => model.Detail is not null, "The maintenance detail did not open.");
            await FlushAsync();
            Ensure(client.LastDevice == NativeWindowsMaintenanceClient.DeviceId, "Opening the matching device lost its identity.");
            var updates = MaintenanceControl<ItemsControl>(view, "WindowsMaintenanceUpdates");
            Ensure(updates.IsVisible && updates.Items.Count == 1 &&
                MaintenanceTextContains(updates, NativeWindowsMaintenanceClient.UpdateTitle) &&
                MaintenanceTextContains(updates, NativeWindowsMaintenanceClient.Kb),
                "The maintenance detail omitted the missing update title or KB identifier.");
            var failures = MaintenanceControl<ItemsControl>(view, "WindowsMaintenanceFailures");
            Ensure(failures.IsVisible && failures.Items.Count == 1 &&
                MaintenanceTextContains(failures, NativeWindowsMaintenanceClient.FailureTitle) &&
                MaintenanceTextContains(failures, NativeWindowsMaintenanceClient.ErrorCode),
                "The maintenance detail omitted the failed installation or its error code.");
            var restart = MaintenanceControl<TextBlock>(view, "WindowsMaintenanceRestartState");
            Ensure(restart.IsVisible && restart.Text.Contains(Localizer.T("Restart pending at collection"), StringComparison.Ordinal) &&
                restart.Text.Contains(Localizer.F("{0} d {1} h {2} min", 3, 4, 0), StringComparison.Ordinal),
                "The maintenance detail omitted the pending restart or age at collection.");
            var reportStatus = MaintenanceControl<TextBlock>(view, "WindowsMaintenanceReportStatus");
            var updatesStatus = MaintenanceControl<TextBlock>(view, "WindowsMaintenanceUpdatesStatus");
            var missingStatus = MaintenanceControl<TextBlock>(view, "WindowsMaintenanceMissingStatus");
            Ensure(reportStatus.IsVisible && reportStatus.Text.Contains("UTC", StringComparison.Ordinal) &&
                reportStatus.Text.Contains(Localizer.T("Current"), StringComparison.OrdinalIgnoreCase) &&
                updatesStatus.IsVisible && updatesStatus.Text.Contains(Localizer.T("Stale"), StringComparison.OrdinalIgnoreCase) &&
                updatesStatus.Text.Contains(NativeWindowsMaintenanceClient.UpdatesCollected.ToString("yyyy-MM-dd HH:mm:ss 'UTC'",
                    CultureInfo.InvariantCulture), StringComparison.Ordinal) &&
                missingStatus.IsVisible && missingStatus.Text.Contains(Localizer.T("Current"), StringComparison.OrdinalIgnoreCase),
                "The maintenance detail did not distinguish the stale Windows Update observation from the fresh restart report and catalog.");
            var actions = MaintenanceControl<ItemsControl>(view, "WindowsMaintenanceActions");
            Ensure(actions.IsVisible && actions.Items.Count == 2 && Descendants<TextBlock>(actions)
                .Count(text => !string.IsNullOrWhiteSpace(text.Text)) >= 2 &&
                MaintenanceTextContains(actions, Localizer.T("Arrange a restart during an approved maintenance window.")),
                "The maintenance detail omitted the suggested work plan.");

            await InvokeMaintenanceButtonAsync(window, view, "WindowsMaintenanceCase");
            await WaitForAsync(() => shell.CurrentPage.Id == PageId.ResponseCases &&
                cases.Detail?.Case.CaseId == NativeResponseCasesClient.ManualCaseId && caseClient.CreatedCase is null,
                "The maintenance work plan did not open its linked case.");
            Ensure(model.Detail is null && !model.HasSelection, "Leaving maintenance retained the selected device data.");

            shell.CurrentPage = page;
            await FlushAsync();
            view = Descendants<WindowsMaintenanceView>(window).Single();
            await InvokeMaintenanceButtonAsync(window, view, "WindowsMaintenanceOpen");
            await WaitForAsync(() => model.Detail is not null, "The maintenance detail did not reopen.");
            auth.SignOut();
            await FlushAsync();
            Ensure(!content.IsVisible && model.Detail is null && !model.HasSelection,
                "The maintenance workspace retained selected data after sign-out.");
            Ensure(bindings.Messages.Count == 0, "Native maintenance bindings produced warnings/errors: " +
                string.Join(Environment.NewLine, bindings.Messages));
        }
        finally
        {
            bindingSource.Listeners.Remove(bindings);
            bindingSource.Switch.Level = previousLevel;
            if (window.IsVisible) window.Close();
        }
    }

    private static T MaintenanceControl<T>(DependencyObject view, string id) where T : FrameworkElement =>
        Descendants<T>(view).Single(control => AutomationProperties.GetAutomationId(control) == id);

    private static bool MaintenanceTextContains(DependencyObject view, string value) =>
        Descendants<TextBlock>(view).Any(text => text.Text.Contains(value, StringComparison.Ordinal));

    private static async Task InvokeMaintenanceButtonAsync(Window window, FrameworkElement view, string id)
    {
        var button = MaintenanceControl<Button>(view, id);
        button.BringIntoView();
        await FlushAsync();
        AssertInsideWindow(window, button);
        var peer = UIElementAutomationPeer.CreatePeerForElement(button);
        Ensure(button.IsVisible && button.IsEnabled && peer is not null && !string.IsNullOrWhiteSpace(peer.GetName()) &&
            peer.GetPattern(PatternInterface.Invoke) is IInvokeProvider,
            "A maintenance action was unavailable or lacked an accessible name: " + id);
        ((IInvokeProvider)peer!.GetPattern(PatternInterface.Invoke)).Invoke();
        await FlushAsync();
    }

    private sealed class NativeWindowsMaintenanceClient : IWindowsMaintenanceClient
    {
        public const string ComputerName = "synthetic-maintenance-01";
        public const string UpdateTitle = "Synthetic cumulative update";
        public const string Kb = "KB9999999";
        public const string FailureTitle = "Synthetic failed update";
        public const string ErrorCode = "0x80070005";
        public static readonly Guid DeviceId = Guid.Parse("d8e461c9-32c3-4f5b-9524-f811b8745ef3");
        private static readonly DateTimeOffset Now = new(2099, 1, 10, 10, 0, 0, TimeSpan.Zero);
        private static readonly DateTimeOffset Collected = Now.AddMinutes(-3);
        public static readonly DateTimeOffset UpdatesCollected = Now.AddHours(-20);
        private static readonly DateTimeOffset CatalogSearch = Now.AddHours(-22);
        private static readonly DateTimeOffset LastBoot = Collected.AddDays(-3).AddHours(-4);
        private static readonly WindowsMaintenanceEndpointSummary Device = new(
            EndpointId: DeviceId, Name: ComputerName, ReportFreshness: "fresh", CollectedUtc: Collected, ReceivedUtc: Now.AddMinutes(-2),
            MissingAvailability: TelemetryAvailability.Collected, CatalogFreshness: "fresh", CatalogLastSearchUtc: CatalogSearch,
            MissingTotalCount: 1, FailureAvailability: TelemetryAvailability.Collected, FailureCount: 1, FailuresTruncated: false,
            RestartAvailability: TelemetryAvailability.Collected, BootAvailability: TelemetryAvailability.Collected,
            RestartStatus: "pending", LastBootUtc: LastBoot, UpdatesCollectedUtc: UpdatesCollected, UpdatesFreshness: "stale");

        public int PageReads { get; private set; }
        public string? LastQuery { get; private set; }
        public int LastOffset { get; private set; }
        public Guid LastDevice { get; private set; }

        public Task<DeviceReadResult<WindowsMaintenancePage>> GetWindowsMaintenancePageAsync(string query, int offset, int limit,
            CancellationToken cancellationToken)
        {
            PageReads++;
            LastQuery = query;
            LastOffset = offset;
            return Reply(new WindowsMaintenancePage(Now, offset, limit, 1, [Device]));
        }

        public Task<DeviceReadResult<WindowsMaintenanceDetail>> GetWindowsMaintenanceDetailAsync(Guid endpointId,
            CancellationToken cancellationToken)
        {
            LastDevice = endpointId;
            var report = new WindowsMaintenanceReport(WindowsMaintenanceContract.CurrentSchemaVersion, DeviceId, Collected,
                new(TelemetryAvailability.Collected, CatalogSearch, 1,
                    [new(Guid.Parse("9d79c32d-98a4-4a14-8342-a8dbff99beb2"), 2, UpdateTitle, [Kb])]),
                new(TelemetryAvailability.Collected, [new(UpdatesCollected.AddDays(-1), FailureTitle, ErrorCode)], false),
                new(TelemetryAvailability.Collected, TelemetryAvailability.Collected, LastBoot, false, true, false), UpdatesCollected);
            var linkedCase = new WindowsMaintenancePlanCase(NativeResponseCasesClient.ManualCaseId,
                NativeResponseCasesClient.ManualTitle, "Service desk", DateOnly.FromDateTime(Now.UtcDateTime).AddDays(2), "open", 1);
            return Reply(new WindowsMaintenanceDetail(Now, Device, report,
                ["checkTelemetry", "planRestart"], [linkedCase], false));
        }

        private static Task<DeviceReadResult<T>> Reply<T>(T value) =>
            Task.FromResult(new DeviceReadResult<T>(DeviceReadOutcome.Success, value));
    }
}
