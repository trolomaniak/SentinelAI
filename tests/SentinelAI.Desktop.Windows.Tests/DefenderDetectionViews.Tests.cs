using System.Diagnostics;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using SentinelAI.Contracts.DefenderDetections;
using SentinelAI.Contracts.SecurityEvents;
using SentinelAI.Desktop;
using SentinelAI.Desktop.Foundation;
using SentinelAI.Desktop.Views;
using SentinelAI.Localization;

internal static partial class Program
{
    private static async Task DefenderDetectionViewsAsync()
    {
        var previous = Localizer.Current;
        try
        {
            foreach (var language in new[] { UiLanguage.English, UiLanguage.Polish })
            {
                Localizer.Use(language);
                await DefenderDetectionViewAsync(language);
            }
        }
        finally { Localizer.Use(previous); }
    }

    private static async Task DefenderDetectionViewAsync(UiLanguage language)
    {
        using var health = new FakeCoreClient();
        using var shell = new ShellViewModel(health, "defender-test");
        using var auth = new AuthenticationViewModel(new FakeAuthenticationClient { AllowSignIn = true }, new FakeAdministratorSetup { Created = true });
        var deviceClient = new NativeDefenderDeviceClient();
        using var devices = new DevicesViewModel(deviceClient);
        var client = new NativeDefenderHistoryClient();
        using var defender = new DefenderDetectionsViewModel(client);
        var bindingSource = PresentationTraceSources.DataBindingSource;
        var previousLevel = bindingSource.Switch.Level;
        using var trace = new BindingTrace();
        bindingSource.Switch.Level = SourceLevels.Warning;
        bindingSource.Listeners.Add(trace);
        var window = new MainWindow(shell, auth, devices, null, null, null, null, null, null, null, defenderDetections: defender)
        {
            Width = 640,
            Height = 480
        };
        try
        {
            window.Show();
            await WaitForAsync(() => auth.State == AuthenticationState.SignedOut, "Defender fixture did not reach sign-in.");
            auth.Username = "native-defender-admin";
            await auth.SignInAsync("Synthetic-Defender-Admin!".AsMemory());
            await WaitForAsync(() => devices.ListState == DeviceListState.Ready, "Defender fixture did not load devices.");
            await FlushAsync();
            await devices.OpenDetailAsync(devices.VisibleDevices[0].EndpointId);
            await WaitForAsync(() => defender.State == DefenderHistoryState.Ready, "Native device detail did not read Defender history.");
            await FlushAsync();
            var view = Descendants<DevicesView>(window).Single();
            var card = DefenderControl<Border>(view, "DeviceDefenderHistory");
            var scroller = (ScrollViewer)view.FindName("PageScroller");
            Ensure(scroller.ViewportWidth > 0 && scroller.ViewportHeight > 0 && scroller.ScrollableHeight > 0 && scroller.ScrollableWidth == 0,
                $"The Defender history did not fit its native viewport at 640×480 in {language}.");
            card.BringIntoView();
            await FlushAsync();
            Ensure(ReferenceEquals(card.DataContext, defender) && card.IsVisible && Descendants<TextBlock>(card).Any(text => text.Text == NativeDefenderHistoryClient.ThreatName),
                "Defender history did not bind to its real view model or render the synthetic markup-like name literally.");
            var failed = language == UiLanguage.Polish ? "Działanie Defendera nie powiodło się" : "Defender action failed";
            var detected = language == UiLanguage.Polish ? "Wykryto zagrożenie" : "Threat detected";
            var stale = language == UiLanguage.Polish ? "bieżący stan zbierania jest nieznany" : "current collection is unknown";
            var historical = language == UiLanguage.Polish ? "obecnie aktywne, czy zostało usunięte" : "currently active or removed";
            Ensure(Descendants<TextBlock>(card).Any(text => text.Text == failed) &&
                   Descendants<TextBlock>(card).Any(text => text.Text.Contains(stale, StringComparison.Ordinal)) &&
                   Descendants<TextBlock>(card).Any(text => text.Text.Contains(historical, StringComparison.Ordinal)),
                "Defender action failures, stale collection and historical scope were not visible.");
            var refresh = DefenderControl<Button>(card, "RefreshDefenderHistory");
            refresh.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            await WaitForAsync(() => client.Reads == 2 && defender.State == DefenderHistoryState.Ready, "Native Defender refresh did not read Core.");
            var endpoint = devices.Detail!.EndpointId;
            var timeline = await OpenDefenderTimelineViewAsync(window, card, defender);
            var firstPage = defender.TimelineEvents;
            var action = language == UiLanguage.Polish ? "Defender zgłosił wykonanie działania" : "Defender reported an action";
            var events = DefenderControl<ItemsControl>(timeline, "DefenderTimelineEvents");
            Ensure(firstPage.Count == DefenderResponseContract.DefaultLimit && firstPage[0].EventText == detected &&
                   firstPage[^1].EventText == action && Descendants<TextBlock>(events).Any(text => text.Text == detected) &&
                   client.LastTimelineRead == (endpoint, NativeDefenderHistoryClient.DetectionId, 0),
                "Native Defender timeline lost its oldest-first chronology, localized events or scoped request.");
            var alerts = DefenderControl<ItemsControl>(timeline, "DefenderRelatedAlerts");
            Ensure(defender.RelatedAlerts.Single().AlertId == NativeDefenderHistoryClient.AlertId &&
                   defender.RelatedAlerts.Single().RuleId == "SA-EVT-DEF-002" &&
                   Descendants<TextBlock>(alerts).Any(text => text.Text.Contains("SA-EVT-DEF-002", StringComparison.Ordinal)),
                "The native Defender timeline did not show the specifically linked alert.");

            var next = DefenderControl<Button>(timeline, "NextDefenderTimelinePage");
            next.BringIntoView();
            await FlushAsync();
            AssertInsideWindow(window, next);
            next.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            await WaitForAsync(() => defender.TimelineEvents.Count == 1 && defender.TimelineEvents[0].EventText == failed &&
                client.LastTimelineRead == (endpoint, NativeDefenderHistoryClient.DetectionId, firstPage.Count),
                "Paging the timeline selected a different detection or skipped the final action failure.");
            await FlushAsync();
            DefenderControl<Button>(timeline, "PreviousDefenderTimelinePage").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            await WaitForAsync(() => defender.TimelineEvents.Count == firstPage.Count && client.LastTimelineRead.Offset == 0,
                "The timeline did not return to its first page.");
            await FlushAsync();

            var create = DefenderControl<Button>(timeline, "CreateDefenderCase");
            create.BringIntoView();
            await FlushAsync();
            AssertInsideWindow(window, create);
            Ensure(create.IsVisible && create.IsEnabled && HasDefenderButtonLabel(create, "Create response case"),
                "The case action was unavailable or lost its localized label.");
            create.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            await WaitForAsync(() => client.CaseWrites == 1 && HasDefenderCase(defender), "Case creation did not show its durable reference.");
            await FlushAsync();
            var caseStatus = DefenderControl<TextBlock>(timeline, "DefenderCaseStatus");
            Ensure(caseStatus.Text.Contains(NativeDefenderHistoryClient.CaseId.ToString("D"), StringComparison.OrdinalIgnoreCase) &&
                   client.LastCaseWrite == (endpoint, NativeDefenderHistoryClient.DetectionId) && (!create.IsVisible || !create.IsEnabled),
                "The native case action lost its scoped case reference or still offered a duplicate create.");

            var close = DefenderControl<Button>(timeline, "CloseDefenderTimeline");
            Ensure(HasDefenderButtonLabel(close, "Close detection timeline"), "The timeline close button lost its localized label.");
            close.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            await WaitForAsync(() => DefenderTimelineIsClear(defender), "Closing Defender timeline retained its selected data.");
            await OpenDefenderTimelineViewAsync(window, card, defender);
            Ensure(client.CaseWrites == 1 && HasDefenderCase(defender), "Reopening a detection did not read its existing case.");

            shell.CurrentPage = shell.Pages.Single(page => page.Id == PageId.Overview);
            await FlushAsync();
            Ensure(!view.IsLoaded && defender.State == DefenderHistoryState.None && DefenderTimelineIsClear(defender),
                "Leaving Devices retained the open Defender timeline or case.");
            shell.CurrentPage = shell.Pages.Single(page => page.Id == PageId.Devices);
            await WaitForAsync(() => devices.ListState == DeviceListState.Ready, "Returning to Devices did not reload its list.");
            await FlushAsync();
            view = Descendants<DevicesView>(window).Single();

            // A detail response may arrive after its page was unloaded. The old view must not start new history reads.
            devices.CloseDetail();
            await FlushAsync();
            var held = new TaskCompletionSource<DeviceReadResult<EndpointDetail>>(TaskCreationOptions.RunContinuationsAsynchronously);
            deviceClient.Pending = held.Task;
            var opening = devices.OpenDetailAsync(endpoint);
            shell.CurrentPage = shell.Pages.Single(page => page.Id == PageId.Overview);
            await FlushAsync();
            Ensure(!view.IsLoaded && defender.State == DefenderHistoryState.None, "Leaving Devices did not unload and clear Defender history.");
            held.SetResult(await deviceClient.Inner.GetDeviceDetailAsync(endpoint, default));
            await opening;
            await FlushAsync();
            Ensure(client.Reads == 2 && defender.State == DefenderHistoryState.None && defender.Detections.Count == 0,
                "An unloaded Devices view repopulated Defender history from a late endpoint-detail response.");
            deviceClient.Pending = null;
            shell.CurrentPage = shell.Pages.Single(page => page.Id == PageId.Devices);
            await WaitForAsync(() => devices.ListState == DeviceListState.Ready, "Returning to Devices did not reload the list.");
            await FlushAsync();
            await devices.OpenDetailAsync(endpoint);
            await WaitForAsync(() => defender.State == DefenderHistoryState.Ready, "Returning to native detail did not reload Defender history.");
            Ensure(client.Reads == 3, "Old Devices views started duplicate Defender reads after navigation.");
            await FlushAsync();
            view = Descendants<DevicesView>(window).Single();
            await OpenDefenderTimelineViewAsync(window, DefenderControl<Border>(view, "DeviceDefenderHistory"), defender);
            Ensure(HasDefenderCase(defender), "The Defender case was lost after a page change.");
            auth.SignOut();
            await FlushAsync();
            Ensure(defender.State == DefenderHistoryState.None && defender.Detections.Count == 0 && DefenderTimelineIsClear(defender),
                "Sign-out retained Defender detection metadata or response data.");
            Ensure(trace.Messages.Count == 0, "Native Defender bindings produced warnings/errors: " + string.Join(Environment.NewLine, trace.Messages));
        }
        finally
        {
            bindingSource.Listeners.Remove(trace);
            bindingSource.Switch.Level = previousLevel;
            if (window.IsVisible) window.Close();
        }
    }

    private static async Task<StackPanel> OpenDefenderTimelineViewAsync(Window window, Border card, DefenderDetectionsViewModel defender)
    {
        await FlushAsync();
        var open = Descendants<Button>(card).Single(button => AutomationProperties.GetAutomationId(button) == "OpenDefenderTimeline" &&
            button.IsVisible && button.IsEnabled);
        open.BringIntoView();
        await FlushAsync();
        AssertInsideWindow(window, open);
        Ensure(HasDefenderButtonLabel(open, "Open detection timeline"), "The Defender history row lost its localized action label.");
        open.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        await WaitForAsync(() => defender.HasTimelineSelection && defender.TimelineDetectionId == NativeDefenderHistoryClient.DetectionId &&
            defender.TimelineEvents.Count > 0, "The Defender history row did not open its timeline.");
        await FlushAsync();
        var timeline = DefenderControl<StackPanel>(card, "DefenderTimelinePanel");
        Ensure(timeline.IsVisible, "Selecting the detection did not expose the native timeline panel.");
        return timeline;
    }

    private static T DefenderControl<T>(DependencyObject view, string id) where T : FrameworkElement =>
        Descendants<T>(view).Single(control => AutomationProperties.GetAutomationId(control) == id);

    private static bool HasDefenderButtonLabel(Button button, string english)
    {
        var label = Localizer.T(english);
        return Equals(button.Content, label) && (Localizer.Current != UiLanguage.Polish || label != english);
    }

    private static bool HasDefenderCase(DefenderDetectionsViewModel model) =>
        model.CaseText.Contains(NativeDefenderHistoryClient.CaseId.ToString("D"), StringComparison.OrdinalIgnoreCase);

    private static bool DefenderTimelineIsClear(DefenderDetectionsViewModel model) =>
        !model.HasTimelineSelection && model.TimelineDetectionId is null && model.TimelineEvents.Count == 0 && model.RelatedAlerts.Count == 0 && !HasDefenderCase(model);

    private sealed class NativeDefenderDeviceClient : IDevicesClient
    {
        internal NativeDeviceClient Inner { get; } = new();
        internal Task<DeviceReadResult<EndpointDetail>>? Pending;
        public Task<DeviceReadResult<IReadOnlyList<DeviceSummary>>> GetDevicesAsync(CancellationToken cancellationToken) => Inner.GetDevicesAsync(cancellationToken);
        public Task<DeviceReadResult<EndpointDetail>> GetDeviceDetailAsync(Guid endpointId, CancellationToken cancellationToken) => Pending ?? Inner.GetDeviceDetailAsync(endpointId, cancellationToken);
    }
    private sealed class NativeDefenderHistoryClient : IDefenderDetectionsClient, IDefenderResponseClient
    {
        internal const string ThreatName = "Synthetic:<script>&{Binding Password}";
        internal static readonly Guid DetectionId = Guid.Parse("ea643a2f-979f-44cd-9ab3-4615ea62ac6c");
        internal static readonly Guid AlertId = Guid.Parse("419087b7-06bc-4389-b24b-bed5a80a687a");
        internal static readonly Guid CaseId = Guid.Parse("5d47551a-247b-4b01-859a-eb5598efd419");
        private const int TimelineCount = DefenderResponseContract.DefaultLimit + 1;
        private readonly DateTimeOffset _now = DateTimeOffset.UtcNow;
        private DefenderCaseReference? _case;
        internal int Reads;
        internal int CaseWrites;
        internal (Guid EndpointId, Guid DetectionId, int Offset) LastTimelineRead;
        internal (Guid EndpointId, Guid DetectionId) LastCaseWrite;

        public Task<DeviceReadResult<DefenderDetectionsView>> GetDefenderDetectionsAsync(Guid endpointId, int offset, int limit, CancellationToken cancellationToken)
        {
            Reads++;
            return Task.FromResult(new DeviceReadResult<DefenderDetectionsView>(DeviceReadOutcome.Success,
                new(endpointId, _now, "collecting", _now.AddHours(-3), _now.AddHours(-3), 30, offset, limit, 2,
                    [TimelineEvent(TimelineCount - 1), TimelineEvent(0) with { DetectionId = null, ThreatName = "Synthetic without detection identity" }])));
        }

        public Task<DeviceReadResult<DefenderDetectionTimeline>> GetDefenderTimelineAsync(Guid endpointId, Guid detectionId, int offset, int limit,
            CancellationToken cancellationToken)
        {
            LastTimelineRead = (endpointId, detectionId, offset);
            if (detectionId != DetectionId)
                return Task.FromResult(new DeviceReadResult<DefenderDetectionTimeline>(DeviceReadOutcome.NotFound));
            var events = Enumerable.Range(offset, Math.Min(limit, Math.Max(0, TimelineCount - offset))).Select(TimelineEvent).ToArray();
            return Task.FromResult(new DeviceReadResult<DefenderDetectionTimeline>(DeviceReadOutcome.Success,
                new(endpointId, detectionId, _now, 30, offset, limit, TimelineCount, events,
                    [new(AlertId, "SA-EVT-DEF-002", "open", TimelineEvent(TimelineCount - 1).TimeCreatedUtc)],
                    LastCaseWrite == (endpointId, detectionId) ? _case : null)));
        }

        public Task<DeviceReadResult<DefenderCaseReference>> CreateDefenderCaseAsync(Guid endpointId, Guid detectionId,
            CancellationToken cancellationToken)
        {
            CaseWrites++;
            LastCaseWrite = (endpointId, detectionId);
            _case ??= new DefenderCaseReference(CaseId, _now);
            return Task.FromResult(new DeviceReadResult<DefenderCaseReference>(DeviceReadOutcome.Success, _case));
        }

        private DefenderDetection TimelineEvent(int index)
        {
            var failed = index == TimelineCount - 1;
            var start = _now.AddHours(-5).AddMinutes(index);
            var (eventId, kind) = index == 0 ? (1116, SecurityEventKinds.MalwareDetected) : failed
                ? (1118, SecurityEventKinds.MalwareActionFailed) : (1117, SecurityEventKinds.MalwareActionTaken);
            return new DefenderDetection(start, start.AddMinutes(1), eventId, kind, DetectionId, 12345, ThreatName, 5, 8,
                index == 0 ? null : 2, failed ? 5 : null);
        }
    }
}
