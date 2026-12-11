using System.Diagnostics;
using System.Globalization;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Automation.Peers;
using System.Windows.Automation.Provider;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using SentinelAI.Contracts.Operations;
using SentinelAI.Desktop;
using SentinelAI.Desktop.Foundation;
using SentinelAI.Desktop.Views;
using SentinelAI.Localization;

internal static partial class Program
{
    private static async Task ControlledOperationsViewsAsync()
    {
        var previous = Localizer.Current;
        try
        {
            foreach (var (language, restricted) in new[]
            {
                (UiLanguage.English, OperatorRole.Technician),
                (UiLanguage.Polish, OperatorRole.Reader)
            })
            {
                Localizer.Use(language);
                await ControlledOperationsViewAsync(language, restricted);
            }
        }
        finally { Localizer.Use(previous); }
    }

    private static async Task ControlledOperationsViewAsync(UiLanguage language, OperatorRole restricted)
    {
        using var shell = new ShellViewModel(new FakeCoreClient(), "synthetic-operations");
        var authentication = new FakeAuthenticationClient { AllowSignIn = true };
        using var auth = new AuthenticationViewModel(authentication, new FakeAdministratorSetup { Created = true });
        var client = new NativeControlledOperationsClient();
        using var operations = new OperationsViewModel(client, new NativeFleetClient(), new NativeResponseCasesClient(Guid.NewGuid()));
        var window = new MainWindow(shell, auth, null, null, null, null, null, null, null, null, operations: operations)
        {
            Width = 640, Height = 480
        };
        var bindingSource = PresentationTraceSources.DataBindingSource;
        var previousLevel = bindingSource.Switch.Level;
        using var bindings = new BindingTrace();
        bindingSource.Switch.Level = SourceLevels.Warning;
        bindingSource.Listeners.Add(bindings);
        try
        {
            window.Show();
            await WaitForAsync(() => auth.State == AuthenticationState.SignedOut, "The operations fixture did not reach sign-in.");
            var page = shell.Pages.Single(item => item.Id == PageId.Operations);
            shell.CurrentPage = page;
            var content = RequireControl<ContentControl>(window, "PageContent");
            await FlushAsync();
            Ensure(client.PageReads == 0 && !content.IsVisible, "The operations workspace exposed data before sign-in.");

            auth.Username = "synthetic-native-operations-admin";
            await auth.SignInAsync("Synthetic-Native-Operations!".AsMemory());
            await WaitForAsync(() => operations.Devices.Count > 1 && operations.CanRefresh, "The administrator operations workspace did not load.");
            await FlushAsync();
            var view = Descendants<OperationsView>(content).Single();
            var title = language == UiLanguage.Polish ? "Działania i zgłoszenia" : "Actions and tickets";
            var heading = OperationsControl<TextBlock>(view, "PageHeading");
            Ensure(heading.IsVisible && heading.Text == title && page.Title == title &&
                UIElementAutomationPeer.CreatePeerForElement(heading)?.GetName() == title,
                "The operations workspace lacked a localized navigation item or accessible heading.");
            Ensure(shell.Pages[^2].Id == PageId.AuditDiagnostics && shell.Pages[^1].Id == PageId.Operations,
                "Operations changed the relative order of existing administrator workspaces.");
            VerifyOperationsViewport(view, "OperationsChecksScroll");

            var device = operations.Devices.Single(item => item.Label.Contains(NativeFleetClient.ComputerName, StringComparison.Ordinal));
            var reporting = operations.ActionKinds.Single(item => item.Kind == OperationsContract.CheckReporting);
            var windowsControls = operations.ActionKinds.Single(item => item.Kind == OperationsContract.CheckWindowsControls);
            SelectOperation(OperationsControl<ComboBox>(view, "OperationsDevice"), device);
            SelectOperation(OperationsControl<ComboBox>(view, "OperationsActionKind"), reporting);
            await InvokeOperationsButtonAsync(window, view, "OperationsReviewAction");
            Ensure(client.ActionRequests.Count == 0 && OperationsControl<Border>(view, "OperationsActionConfirmation").IsVisible &&
                Descendants<TextBlock>(view).Any(text => text.IsVisible && text.Text == Localizer.F("Run {0} for {1}?", reporting.Label, device.Label)),
                "Reviewing a check ran it or omitted the chosen kind and device.");
            SelectOperation(OperationsControl<ComboBox>(view, "OperationsActionKind"), windowsControls);
            await FlushAsync();
            Ensure(client.ActionRequests.Count == 0 && !OperationsControl<Border>(view, "OperationsActionConfirmation").IsVisible,
                "Changing the kind reused confirmation for a previous check.");

            SelectOperation(OperationsControl<ComboBox>(view, "OperationsActionKind"), reporting);
            await InvokeOperationsButtonAsync(window, view, "OperationsReviewAction");
            await InvokeOperationsButtonAsync(window, view, "OperationsCancelAction");
            Ensure(client.ActionRequests.Count == 0 && !OperationsControl<Border>(view, "OperationsActionConfirmation").IsVisible,
                "Cancelling review ran the check.");
            await InvokeOperationsButtonAsync(window, view, "OperationsReviewAction");
            await InvokeOperationsButtonAsync(window, view, "OperationsConfirmAction");
            await WaitForAsync(() => operations.ActionHistory.Count == 1, "The native operations workspace omitted the confirmed check receipt.");
            Ensure(client.ActionRequests is [{ EndpointId: var chosen, Kind: OperationsContract.CheckReporting }] &&
                chosen == device.Id && OperationsControl<ItemsControl>(view, "OperationsActionHistory").Items.Count == 1,
                "The check sent an unexpected action or did not render its receipt.");
            Ensure(operations.ActionHistory[0].Status == Localizer.F("Check completed. Evidence was {0}.", Localizer.T("stale")) &&
                operations.ActionHistory[0].Details.Contains("2026-12-09 11:18:00 UTC", StringComparison.Ordinal),
                "The receipt omitted the stale evidence status or the time of the last stored heartbeat.");

            client.HoldAction = true;
            SelectOperation(OperationsControl<ComboBox>(view, "OperationsActionKind"), windowsControls);
            await InvokeOperationsButtonAsync(window, view, "OperationsReviewAction");
            await InvokeOperationsButtonAsync(window, view, "OperationsConfirmAction");
            await WaitForAsync(() => client.PendingAction is not null, "The pending check fixture did not start.");
            shell.CurrentPage = shell.Pages.Single(item => item.Id == PageId.Devices);
            await FlushAsync();
            Ensure(client.ActionCancellation.IsCancellationRequested && operations.ActionHistory.Count == 0 && operations.SelectedDevice is null,
                "Leaving the workspace retained the pending check or its results.");
            client.CompletePendingAction();
            await FlushAsync();
            Ensure(operations.ActionHistory.Count == 0, "A late check response repopulated a closed workspace.");

            shell.CurrentPage = page;
            await WaitForAsync(() => operations.Cases.Count > 0 && operations.CanRefresh, "The operations workspace did not reload.");
            await FlushAsync();
            view = Descendants<OperationsView>(content).Single();
            SelectOperation(OperationsControl<TabControl>(view, "OperationsTabs"),
                OperationsControl<TabItem>(view, "OperationsTicketsTab"));
            await FlushAsync();
            VerifyOperationsViewport(view, "OperationsTicketsScroll");
            await VerifyOperationsTicketAsync(window, view, client, operations);

            auth.SignOut();
            await FlushAsync();
            var reads = client.PageReads;
            Ensure(!content.IsVisible && operations.ActionHistory.Count == 0 && operations.DeliveryHistory.Count == 0 &&
                operations.SelectedCase is null, "Signing out retained the operations workspace or its receipts.");
            authentication.Role = restricted;
            auth.Username = "synthetic-native-operations-restricted";
            await auth.SignInAsync("Synthetic-Native-Operations-Restricted!".AsMemory());
            await WaitForAsync(() => auth.IsSignedIn, "The restricted operations fixture did not sign in.");
            await FlushAsync();
            Ensure(shell.Pages.All(item => item.Id != PageId.Operations) && !shell.NavigateCommand.CanExecute(PageId.Operations) &&
                !Descendants<OperationsView>(content).Any() && client.PageReads == reads,
                "A nonadministrator could open or query the operations workspace.");
            Ensure(bindings.Messages.Count == 0, "Native operations bindings produced warnings/errors: " + string.Join(Environment.NewLine, bindings.Messages));
        }
        finally
        {
            bindingSource.Listeners.Remove(bindings);
            bindingSource.Switch.Level = previousLevel;
            if (window.IsVisible) window.Close();
        }
    }

    private static async Task VerifyOperationsTicketAsync(Window window, OperationsView view, NativeControlledOperationsClient client,
        OperationsViewModel operations)
    {
        var settings = OperationsControl<Expander>(view, "OperationsTicketSettings");
        settings.IsExpanded = true;
        await FlushAsync();
        var destination = OperationsControl<PasswordBox>(view, "OperationsTicketDestination");
        var secret = OperationsControl<PasswordBox>(view, "OperationsTicketSecret");
        foreach (var input in new[] { destination, secret })
        {
            var peer = UIElementAutomationPeer.CreatePeerForElement(input);
            Ensure(peer is not null && peer.IsPassword() && !string.IsNullOrWhiteSpace(peer.GetName()),
                "A protected ticket configuration field was not exposed as a named password input.");
        }

        destination.Password = NativeControlledOperationsClient.Destination;
        secret.Password = NativeControlledOperationsClient.Secret;
        settings.IsExpanded = false;
        await FlushAsync();
        Ensure(ProtectedInputIsEmpty(destination) && ProtectedInputIsEmpty(secret), "Collapsing ticket settings retained protected inputs.");
        settings.IsExpanded = true;
        await FlushAsync();
        destination = OperationsControl<PasswordBox>(view, "OperationsTicketDestination");
        secret = OperationsControl<PasswordBox>(view, "OperationsTicketSecret");
        destination.Password = NativeControlledOperationsClient.Destination;
        secret.Password = NativeControlledOperationsClient.Secret;
        var enable = OperationsControl<CheckBox>(view, "OperationsTicketEnabled");
        enable.SetCurrentValue(ToggleButton.IsCheckedProperty, true);
        enable.GetBindingExpression(ToggleButton.IsCheckedProperty)?.UpdateSource();
        await InvokeOperationsButtonAsync(window, view, "OperationsSaveTicketSettings");
        await WaitForAsync(() => operations.TicketPolicyVersion == 2, "Saving the ticket policy did not return its new version.");
        Ensure(client.SettingsWrites == 1 && client.ProtectedInputsMatched && ProtectedInputIsEmpty(destination) &&
            ProtectedInputIsEmpty(secret) && OperationsControl<TextBlock>(view, "OperationsSavedOrigin").Text == NativeControlledOperationsClient.Origin &&
            !Descendants<TextBlock>(view).Any(text => text.Text.Contains(NativeControlledOperationsClient.Destination, StringComparison.Ordinal) ||
                text.Text.Contains(NativeControlledOperationsClient.Secret, StringComparison.Ordinal)),
            "The native ticket settings did not consume, clear and mask the protected fields.");

        settings.IsExpanded = false;
        await FlushAsync();
        var responseCase = operations.Cases.Single(item => item.Id == NativeResponseCasesClient.ManualCaseId);
        SelectOperation(OperationsControl<ComboBox>(view, "OperationsCase"), responseCase);
        await InvokeOperationsButtonAsync(window, view, "OperationsReviewTicket");
        var preview = OperationsControl<TextBlock>(view, "OperationsTicketPreview");
        Ensure(client.TicketRequests.Count == 0 && preview.IsVisible &&
            preview.Text.Contains(NativeControlledOperationsClient.Origin, StringComparison.Ordinal) &&
            preview.Text.Contains(responseCase.Id.ToString("D"), StringComparison.Ordinal) &&
            preview.Text.Contains(Localizer.F("Case status {0}", Localizer.T("Open")), StringComparison.Ordinal) &&
            preview.Text.Contains(responseCase.DueDate!.Value.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture), StringComparison.Ordinal) &&
            !preview.Text.Contains(NativeResponseCasesClient.ManualTitle, StringComparison.Ordinal) &&
            !preview.Text.Contains("Service desk", StringComparison.Ordinal),
            "Reviewing a ticket sent it or disclosed data excluded from the fixed payload.");
        await InvokeOperationsButtonAsync(window, view, "OperationsCancelTicket");
        Ensure(client.TicketRequests.Count == 0 && !OperationsControl<Border>(view, "OperationsTicketConfirmation").IsVisible,
            "Cancelling the ticket preview sent a request.");
        await InvokeOperationsButtonAsync(window, view, "OperationsReviewTicket");
        await InvokeOperationsButtonAsync(window, view, "OperationsConfirmTicket");
        await WaitForAsync(() => operations.DeliveryHistory.Count == 1, "The native workspace omitted the ticket receipt.");
        Ensure(client.TicketRequests is [{ CaseId: var caseId, ExpectedCaseVersion: var version, ExpectedPolicyVersion: 2 }] &&
            caseId == responseCase.Id && version == responseCase.Version &&
            OperationsControl<ItemsControl>(view, "OperationsDeliveryHistory").Items.Count == 1,
            "The ticket did not use the exact case and policy versions that were reviewed.");
        Ensure(operations.DeliveryHistory[0].Status == Localizer.F("{0} · HTTP {1}",
            Localizer.T("Webhook accepted the delivery."), "202"), "The native receipt did not report the webhook response.");

        settings.IsExpanded = true;
        await FlushAsync();
        destination = OperationsControl<PasswordBox>(view, "OperationsTicketDestination");
        secret = OperationsControl<PasswordBox>(view, "OperationsTicketSecret");
        destination.Password = NativeControlledOperationsClient.Destination;
        secret.Password = NativeControlledOperationsClient.Secret;
        SelectOperation(OperationsControl<TabControl>(view, "OperationsTabs"),
            OperationsControl<TabItem>(view, "OperationsChecksTab"));
        await FlushAsync();
        Ensure(ProtectedInputIsEmpty(destination) && ProtectedInputIsEmpty(secret) && client.SettingsWrites == 1,
            "Leaving the ticket tab retained or saved unsubmitted protected fields.");
    }

    private static bool ProtectedInputIsEmpty(PasswordBox box)
    {
        using var password = box.SecurePassword;
        return password.Length == 0;
    }

    private static void VerifyOperationsViewport(OperationsView view, string id)
    {
        var scroll = OperationsControl<ScrollViewer>(view, id);
        Ensure(scroll.ViewportWidth > 0 && scroll.ViewportHeight > 0 && scroll.ScrollableHeight > 0 && scroll.ScrollableWidth == 0,
            "The operations workspace lacked a bounded native scroll viewport at 640×480.");
    }

    private static void SelectOperation(Selector selector, object item)
    {
        selector.SetCurrentValue(Selector.SelectedItemProperty, item);
        selector.GetBindingExpression(Selector.SelectedItemProperty)?.UpdateSource();
    }

    private static T OperationsControl<T>(DependencyObject view, string id) where T : FrameworkElement =>
        Descendants<T>(view).Single(control => AutomationProperties.GetAutomationId(control) == id);

    private static async Task InvokeOperationsButtonAsync(Window window, OperationsView view, string id)
    {
        var button = OperationsControl<Button>(view, id);
        button.BringIntoView();
        await FlushAsync();
        AssertInsideWindow(window, button);
        var peer = UIElementAutomationPeer.CreatePeerForElement(button);
        Ensure(button.IsVisible && button.IsEnabled && peer is not null && !string.IsNullOrWhiteSpace(peer.GetName()) &&
            peer.GetPattern(PatternInterface.Invoke) is IInvokeProvider,
            "An operations control lacked a usable accessible invoke pattern: " + id);
        ((IInvokeProvider)peer!.GetPattern(PatternInterface.Invoke)).Invoke();
        await FlushAsync();
    }

    private sealed class NativeControlledOperationsClient : IControlledOperationsClient
    {
        public const string Origin = "https://tickets.example.test";
        public const string Destination = Origin + "/synthetic-private-path";
        public const string Secret = "synthetic-webhook-secret-for-native-tests";
        private static readonly DateTimeOffset Anchor = new(2026, 12, 9, 12, 0, 0, TimeSpan.Zero);

        private TicketIntegrationSettings _settings = new(1, false, null, false);
        private readonly List<ControlledActionEntry> _actions = [];
        private readonly List<TicketDeliveryView> _deliveries = [];
        private ControlledActionEntry? _heldEntry;
        public List<ControlledActionRequest> ActionRequests { get; } = [];
        public List<TicketDeliveryRequest> TicketRequests { get; } = [];
        public int PageReads { get; private set; }
        public int SettingsWrites { get; private set; }
        public bool ProtectedInputsMatched { get; private set; }
        public bool HoldAction { get; set; }
        public TaskCompletionSource<ComputerEnrollmentResult<ControlledActionEntry>>? PendingAction { get; private set; }
        public CancellationToken ActionCancellation { get; private set; }

        public Task<ComputerEnrollmentResult<ControlledActionPage>> GetActionsAsync(int offset, int limit, CancellationToken token)
        {
            PageReads++;
            return Success(new ControlledActionPage(_actions.Skip(offset).Take(limit).ToArray(), _actions.Count, offset, limit));
        }

        public Task<ComputerEnrollmentResult<ControlledActionEntry>> RunActionAsync(Guid actionId, ControlledActionRequest request,
            CancellationToken token)
        {
            ActionRequests.Add(request);
            ControlledActionEvidence evidence = request.Kind == OperationsContract.CheckReporting
                ? new(Anchor, "stale", Anchor.AddMinutes(-42), Anchor.AddHours(-2), null, null)
                : new(Anchor, "current", null, null, Anchor.AddMinutes(-12), 5);
            var entry = new ControlledActionEntry(actionId, request.EndpointId, request.Kind, "completed", Anchor, Anchor, evidence);
            if (HoldAction)
            {
                ActionCancellation = token;
                _heldEntry = entry;
                PendingAction = new(TaskCreationOptions.RunContinuationsAsynchronously);
                return PendingAction.Task;
            }
            _actions.Insert(0, entry);
            return Success(entry);
        }

        public void CompletePendingAction()
        {
            PendingAction!.SetResult(new(ComputerEnrollmentOutcome.Success, _heldEntry));
            HoldAction = false;
        }

        public Task<ComputerEnrollmentResult<TicketIntegrationSettings>> GetTicketSettingsAsync(CancellationToken token)
        {
            PageReads++;
            return Success(_settings);
        }

        public Task<ComputerEnrollmentResult<TicketIntegrationSettings>> SaveTicketSettingsAsync(TicketIntegrationUpdate update,
            ReadOnlyMemory<char> destination, ReadOnlyMemory<char> secret, CancellationToken token)
        {
            SettingsWrites++;
            ProtectedInputsMatched = update is { ExpectedVersion: 1, Enabled: true, Destination: null, Secret: null,
                    ClearDestination: false, ClearSecret: false } &&
                destination.Span.SequenceEqual(Destination.AsSpan()) && secret.Span.SequenceEqual(Secret.AsSpan());
            _settings = new(2, update.Enabled, Origin, true);
            return Success(_settings);
        }

        public Task<ComputerEnrollmentResult<TicketDeliveryPage>> GetDeliveriesAsync(int offset, int limit, CancellationToken token)
        {
            PageReads++;
            return Success(new TicketDeliveryPage(_deliveries.Skip(offset).Take(limit).ToArray(), _deliveries.Count, offset, limit));
        }

        public Task<ComputerEnrollmentResult<TicketDeliveryView>> SendTicketAsync(Guid deliveryId, TicketDeliveryRequest request,
            CancellationToken token)
        {
            TicketRequests.Add(request);
            var delivery = new TicketDeliveryView(deliveryId, request.CaseId, request.ExpectedCaseVersion,
                request.ExpectedPolicyVersion, "delivered", Anchor, Anchor.AddSeconds(1), 202);
            _deliveries.Insert(0, delivery);
            return Success(delivery);
        }

        private static Task<ComputerEnrollmentResult<T>> Success<T>(T value) where T : class =>
            Task.FromResult(new ComputerEnrollmentResult<T>(ComputerEnrollmentOutcome.Success, value));
    }
}
