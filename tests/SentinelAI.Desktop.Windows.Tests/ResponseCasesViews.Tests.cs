using System.Diagnostics;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Automation.Peers;
using System.Windows.Automation.Provider;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using SentinelAI.Contracts.ResponseCases;
using SentinelAI.Desktop;
using SentinelAI.Desktop.Foundation;
using SentinelAI.Desktop.Views;
using SentinelAI.Localization;

internal static partial class Program
{
    private static async Task ResponseCasesViewsAsync()
    {
        var previous = Localizer.Current;
        try
        {
            foreach (var language in new[] { UiLanguage.English, UiLanguage.Polish })
            {
                Localizer.Use(language);
                await ResponseCasesViewAsync(language);
            }
        }
        finally { Localizer.Use(previous); }
    }

    private static async Task ResponseCasesViewAsync(UiLanguage language)
    {
        using var shell = new ShellViewModel(new FakeCoreClient(), "response-cases-test");
        using var auth = new AuthenticationViewModel(new FakeAuthenticationClient { AllowSignIn = true },
            new FakeAdministratorSetup { Created = true });
        var deviceClient = new NativeDefenderDeviceClient();
        using var devices = new DevicesViewModel(deviceClient);
        var defenderClient = new NativeDefenderHistoryClient();
        using var defender = new DefenderDetectionsViewModel(defenderClient);
        var client = new NativeResponseCasesClient(deviceClient.Inner.Items[0].EndpointId);
        using var cases = new ResponseCasesViewModel(client);
        var bindingSource = PresentationTraceSources.DataBindingSource;
        var previousLevel = bindingSource.Switch.Level;
        using var trace = new BindingTrace();
        bindingSource.Switch.Level = SourceLevels.Warning;
        bindingSource.Listeners.Add(trace);
        var window = new MainWindow(shell, auth, devices, null, null, null, null, null, null,
            defenderDetections: defender, responseCases: cases) { Width = 640, Height = 480 };
        try
        {
            window.Show();
            await WaitForAsync(() => auth.State == AuthenticationState.SignedOut, "The response cases fixture did not reach sign-in.");
            var page = shell.Pages.Single(item => item.Id == PageId.ResponseCases);
            shell.CurrentPage = page;
            await FlushAsync();
            Ensure(client.ListReads == 0 && !RequireControl<ContentControl>(window, "PageContent").IsVisible,
                "Cases were read or shown before sign-in.");

            auth.Username = "native-cases-admin";
            await auth.SignInAsync("Synthetic-Cases-Admin!".AsMemory());
            await WaitForAsync(() => client.ListReads > 0, "Opening Cases and tasks did not read Core.");
            await FlushAsync();
            var view = Descendants<ResponseCasesView>(window).Single();
            var heading = CaseControl<TextBlock>(view, "PageHeading");
            var title = language == UiLanguage.Polish ? "Sprawy i zadania" : "Cases and tasks";
            Ensure(heading.IsVisible && heading.Text == title && page.Title == title &&
                   UIElementAutomationPeer.CreatePeerForElement(heading)?.GetName() == title,
                "Cases and tasks did not expose a localized navigation item and accessible heading.");
            var scroll = CaseControl<ScrollViewer>(view, "ResponseCasesScroll");
            Ensure(scroll.ViewportWidth > 0 && scroll.ViewportHeight > 0 && scroll.ScrollableWidth == 0,
                $"Cases and tasks did not fit its 640×480 viewport in {language}.");
            SetCaseChoice(view, "TicketQueue", "atRisk");
            Ensure(cases.Queue == "atRisk" && CaseControl<TextBlock>(view, "TicketNotices").Text == cases.Notices &&
                cases.Notices.Length > 0, "The SLA queue or assignment banner was unavailable.");
            SetCaseChoice(view, "TicketQueue", "all");
            var automation = CaseControl<Expander>(view, "TicketAutomation");
            automation.IsExpanded = true;
            await FlushAsync();
            await InvokeCaseControlAsync(window, CaseControl<Button>(view, "LoadAutomation"));
            SetCaseText(view, "ResponseMinutes", "15");
            await InvokeCaseControlAsync(window, CaseControl<Button>(view, "SaveAutomation"));
            Ensure(client.Policy is { Version: 2, ResponseMinutes: 15, Enabled: false },
                "The administrator could not update a target while leaving automation disabled.");
            automation.IsExpanded = false;
            await FlushAsync();
            var rows = CaseControl<ItemsControl>(view, "CaseRows");
            Ensure(rows.Items.Count == 2 && Descendants<TextBlock>(rows).Any(text => text.Text == NativeResponseCasesClient.ManualTitle),
                "Cases and tasks did not show the two Core records.");
            var open = Descendants<Button>(rows).First(button => AutomationProperties.GetAutomationId(button) == "CaseOpen");
            await InvokeCaseControlAsync(window, open);
            await WaitForAsync(() => client.LastCaseRead == NativeResponseCasesClient.ManualCaseId, "A case row did not read its detail.");
            await FlushAsync();
            Ensure(CaseControl<TextBlock>(view, "CaseDetailTitle").Text == NativeResponseCasesClient.ManualTitle,
                "The case detail lost the title selected in the list.");
            var verificationHeading = CaseControl<TextBlock>(view, "CaseVerificationHeading");
            var verificationTitle = language == UiLanguage.Polish ? "Weryfikacja napraw" : "Remediation verification";
            Ensure(verificationHeading.Text == verificationTitle &&
                   UIElementAutomationPeer.CreatePeerForElement(verificationHeading)?.GetName() == verificationTitle &&
                   CaseControl<TextBlock>(view, "CaseVerificationMessage").Text == Localizer.T("Link an alert to verify the remediation on its computer."),
                "A case without linked alerts did not expose a localized and accessible verification section.");
            await InvokeCaseControlAsync(window, CaseControl<Button>(view, "CaseBack"));

            await InvokeCaseControlAsync(window, CaseControl<Button>(view, "CaseNew"));
            var titleInput = CaseControl<TextBox>(view, "CaseTitle");
            titleInput.BringIntoView();
            await FlushAsync();
            AssertInsideWindow(window, titleInput);
            Ensure(titleInput.MaxLength == ResponseCaseContract.MaximumTitleLength &&
                   UIElementAutomationPeer.CreatePeerForElement(titleInput)?.GetName() == Localizer.T("Ticket title"),
                "The case title input did not expose its label or length limit.");
            const string caseTitle = "Synthetic <supplier> response";
            var caseDue = NativeResponseCasesClient.Today.AddDays(4);
            SetCaseText(view, "CaseTitle", caseTitle);
            SetCaseText(view, "CaseOwner", "Response team");
            var ticket = new TicketFields("P2", "Test description", "test, review", "13:45");
            SetCaseText(view, "TicketDescription", ticket.Description);
            SetCaseText(view, "TicketTags", ticket.Tags);
            SetCaseText(view, "TicketDueTime", ticket.DueTimeUtc!);
            SetCaseChoice(view, "TicketPriority", ticket.Priority);
            SetCaseDate(view, "CaseDueDate", caseDue);
            SetCaseChoice(view, "CaseStatus", "inProgress");
            await InvokeCaseControlAsync(window, CaseControl<Button>(view, "CaseSave"));
            await WaitForAsync(() => client.CreatedCase is not null, "The native case form did not write to Core.");
            await FlushAsync();
            var created = client.CreatedCase!;
            Ensure(created.CaseId != Guid.Empty && created.Case == new ResponseCaseInput(caseTitle, "Response team", caseDue, "inProgress", ticket) &&
                   CaseControl<TextBlock>(view, "CaseDetailTitle").Text == caseTitle,
                "Saving the case lost its fields, generated ID, or rendered title.");
            await InvokeCaseControlAsync(window, CaseControl<Button>(view, "TicketHistory"));
            await FlushAsync();
            Ensure(CaseControl<ItemsControl>(view, "TicketRevisions").Items.Count == 1 &&
                cases.History.Single().Contains(ticket.Description, StringComparison.Ordinal), "Ticket history did not display the initial fields.");

            await InvokeCaseControlAsync(window, CaseControl<Button>(view, "CaseEdit"));
            SetCaseText(view, "CaseOwner", "Incident coordinator");
            await InvokeCaseControlAsync(window, CaseControl<Button>(view, "CaseSave"));
            await WaitForAsync(() => client.UpdatedCase is not null, "The native case edit did not write to Core.");
            await FlushAsync();
            Ensure(client.UpdatedCase is { ExpectedVersion: 1 } updated &&
                   updated.Case == new ResponseCaseInput(caseTitle, "Incident coordinator", caseDue, "inProgress", ticket),
                "Updating the case lost its revision or existing fields.");

            await InvokeCaseControlAsync(window, CaseControl<Button>(view, "TaskNew"));
            const string taskTitle = "Confirm <supplier> follow-up";
            var taskDue = NativeResponseCasesClient.Today.AddDays(2);
            SetCaseText(view, "TaskTitle", taskTitle);
            SetCaseText(view, "TaskOwner", "Service desk");
            SetCaseDate(view, "TaskDueDate", taskDue);
            await InvokeCaseControlAsync(window, CaseControl<Button>(view, "TaskSave"));
            await WaitForAsync(() => client.CreatedTask is not null, "The native task form did not write to Core.");
            await FlushAsync();
            var taskRows = CaseControl<ItemsControl>(view, "TaskRows");
            Ensure(client.CreatedTask is { ExpectedVersion: 2 } taskWrite &&
                   taskWrite.Task == new ResponseTaskInput(taskTitle, "Service desk", taskDue, "todo") &&
                   taskRows.Items.Count == 1 && Descendants<TextBlock>(taskRows).Any(text => text.Text == taskTitle),
                "Adding a task lost its revision, fields, or rendered title.");

            await InvokeCaseControlAsync(window, CaseControl<Button>(taskRows, "TaskOpen"));
            SetCaseChoice(view, "TaskStatus", "done");
            await InvokeCaseControlAsync(window, CaseControl<Button>(view, "TaskSave"));
            await WaitForAsync(() => client.UpdatedTask is not null, "The native task edit did not write to Core.");
            await FlushAsync();
            Ensure(client.UpdatedTask is { ExpectedVersion: 3 } finishedTask &&
                   finishedTask.Task == new ResponseTaskInput(taskTitle, "Service desk", taskDue, "done"),
                "Completing the task lost its revision or existing fields.");

            const string commentText = "Synthetic note with <markup>";
            SetCaseText(view, "CaseComment", commentText);
            await InvokeCaseControlAsync(window, CaseControl<Button>(view, "CaseCommentAdd"));
            await WaitForAsync(() => client.AddedComment is not null, "The native comment form did not write to Core.");
            await FlushAsync();
            var comments = CaseControl<ItemsControl>(view, "CaseComments");
            Ensure(client.AddedComment == new ResponseCommentWrite(4, commentText) && comments.Items.Count == 1 &&
                   Descendants<TextBlock>(comments).Any(text => text.Text == commentText),
                "Adding a comment lost its revision or literal text.");

            SetCaseChoice(view, "CaseLinkKind", "alert");
            var verifiableAlertId = NativeResponseCasesClient.VerifiableAlertId;
            SetCaseText(view, "CaseLinkTarget", verifiableAlertId.ToString("D"));
            await InvokeCaseControlAsync(window, CaseControl<Button>(view, "CaseLinkAdd"));
            await WaitForAsync(() => client.LinkedRecord is not null, "The native related-record form did not write to Core.");
            await FlushAsync();
            var links = CaseControl<ItemsControl>(view, "CaseLinks");
            Ensure(client.LinkedRecord == new ResponseLinkWrite(5, "alert", verifiableAlertId, true) &&
                   links.Items.Count == 1 && Descendants<TextBox>(links).Any(text => text.IsReadOnly &&
                       text.Text.Equals(verifiableAlertId.ToString("D"), StringComparison.OrdinalIgnoreCase)),
                "Linking an alert lost its revision or target.");
            var verificationRows = CaseControl<ItemsControl>(view, "CaseVerificationRows");
            Ensure(verificationRows.Items.Count == 1 &&
                   CaseControl<TextBlock>(verificationRows, "CaseVerificationTarget").Text == Localizer.F("Rule {0} · computer {1} · alert {2}",
                       "SA-FW-002", deviceClient.Inner.Items[0].EndpointId.ToString("D"), verifiableAlertId.ToString("D")) &&
                   CaseControl<TextBlock>(verificationRows, "CaseVerificationStatus").Text == Localizer.T("Verification not requested"),
                "The verification section lost its exact linked alert and computer or implied completion before a request.");
            var verifyButton = CaseControl<Button>(verificationRows, "CaseVerificationStart");
            Ensure(UIElementAutomationPeer.CreatePeerForElement(verifyButton)?.GetName() == Localizer.T("Request verification"),
                "The verification action lost its localized accessible name.");
            await InvokeCaseControlAsync(window, verifyButton);
            Ensure(client.VerificationWrite == new ResponseCaseVerificationRequest(6, verifiableAlertId) &&
                   cases.Detail is { Case.Status: "inProgress", Tasks: var currentTasks } && currentTasks.Single().Status == "done" &&
                   CaseControl<TextBlock>(verificationRows, "CaseVerificationStatus").Text == Localizer.T("Waiting for a new observation") &&
                   CaseControl<TextBlock>(verificationRows, "CaseVerificationRequest").Text.Contains(NativeResponseCasesClient.Author, StringComparison.Ordinal) &&
                   CaseControl<TextBlock>(verificationRows, "CaseVerificationEvidence").Text.Length == 0,
                "Requesting verification lost its version, changed administrative work, or showed evidence before collection.");

            client.HasVerificationObservation = true;
            await InvokeCaseControlAsync(window, CaseControl<Button>(view, "CaseReload"));
            Ensure(CaseControl<TextBlock>(verificationRows, "CaseVerificationStatus").Text == Localizer.T("The repair was verified") &&
                   CaseControl<TextBlock>(verificationRows, "CaseVerificationEvidence").Text.Contains("09:01:01", StringComparison.Ordinal) &&
                   CaseControl<TextBlock>(verificationRows, "CaseVerificationEvidence").Text.Contains("09:01:02", StringComparison.Ordinal),
                "Reloading the case did not display fresh telemetry or both evidence times.");
            verifyButton = CaseControl<Button>(verificationRows, "CaseVerificationStart");
            Ensure(UIElementAutomationPeer.CreatePeerForElement(verifyButton)?.GetName() == Localizer.T("Request verification again"),
                "A completed check did not expose the localized re-request action.");
            await InvokeCaseControlAsync(window, verifyButton);
            Ensure(client.VerificationWrite == new ResponseCaseVerificationRequest(7, verifiableAlertId) &&
                   CaseControl<TextBlock>(verificationRows, "CaseVerificationStatus").Text == Localizer.T("Waiting for a new observation"),
                "A new request reused old evidence or failed to advance the owning version.");
            await InvokeCaseControlAsync(window, CaseControl<Button>(links, "CaseLinkRemove"));
            await WaitForAsync(() => client.LinkedRecord is { Linked: false }, "The native remove link action did not write to Core.");
            await FlushAsync();
            Ensure(client.LinkedRecord == new ResponseLinkWrite(8, "alert", verifiableAlertId, false) &&
                   links.Items.Count == 0 && verificationRows.Items.Count == 0,
                "Removing an alert link lost its revision or retained a verification outside its scope.");

            shell.CurrentPage = shell.Pages.Single(item => item.Id == PageId.Devices);
            await WaitForAsync(() => devices.ListState == DeviceListState.Ready, "The device list did not load from Cases and tasks.");
            await FlushAsync();
            Ensure(!view.IsLoaded && cases.Detail is null && cases.Cases.Count == 0,
                "Leaving Cases and tasks retained a case or its native view.");
            await devices.OpenDetailAsync(devices.VisibleDevices[0].EndpointId);
            await WaitForAsync(() => defender.State == DefenderHistoryState.Ready, "The device detail did not read Defender history.");
            await FlushAsync();
            var deviceView = Descendants<DevicesView>(window).Single();
            var endpointId = deviceClient.Inner.Items[0].EndpointId.ToString("D");
            var endpointLabel = Localizer.T("Endpoint ID");
            var copyableEndpoint = Descendants<TextBox>(deviceView).Single(box => box.IsVisible &&
                AutomationProperties.GetAutomationId(box) == "DeviceFact_" + endpointLabel);
            var endpointPeer = UIElementAutomationPeer.CreatePeerForElement(copyableEndpoint);
            Ensure(endpointPeer?.GetName() == endpointId && endpointPeer.GetHelpText() == endpointLabel &&
                   endpointPeer.GetPattern(PatternInterface.Value) is IValueProvider { IsReadOnly: true, Value: var copyableValue } &&
                   copyableValue == endpointId, "The copyable endpoint ID lost its existing accessible value or localized label.");
            var timeline = await OpenDefenderTimelineViewAsync(window, DefenderControl<Border>(deviceView, "DeviceDefenderHistory"), defender);
            await InvokeCaseControlAsync(window, DefenderControl<Button>(timeline, "CreateDefenderCase"));
            await WaitForAsync(() => HasDefenderCase(defender), "The Defender card did not show its case reference.");
            await FlushAsync();
            await InvokeCaseControlAsync(window, DefenderControl<Button>(timeline, "OpenDefenderResponseCase"));
            await WaitForAsync(() => shell.CurrentPage.Id == PageId.ResponseCases && client.LastCaseRead == NativeDefenderHistoryClient.CaseId &&
                cases.Detail?.Case.CaseId == NativeDefenderHistoryClient.CaseId,
                "The Defender card did not open its specific case.");
            await FlushAsync();
            var reopened = Descendants<ResponseCasesView>(window).Single();
            var origin = CaseControl<StackPanel>(reopened, "DefenderCaseOrigin");
            Ensure(CaseControl<TextBlock>(reopened, "CaseDetailTitle").Text == NativeResponseCasesClient.DefenderTitle,
                "The case heading did not show the existing Defender case.");
            var detectionId = NativeDefenderHistoryClient.DetectionId.ToString("D");
            Ensure(origin.IsVisible && CaseControl<TextBlock>(origin, "DefenderCaseEndpoint").Text == Localizer.F("Endpoint ID · {0}", endpointId),
                "The existing Defender case did not display its exact endpoint ID.");
            Ensure(CaseControl<TextBlock>(origin, "DefenderCaseDetection").Text == Localizer.F("Detection ID · {0}", detectionId),
                "The existing Defender case did not display its exact detection ID.");
            Ensure(defenderClient.CaseWrites == 1, "Opening an existing Defender case issued another create request.");
            var defenderVerification = CaseControl<ItemsControl>(reopened, "CaseVerificationRows");
            Ensure(defenderVerification.Items.Count == 1 &&
                   CaseControl<TextBlock>(defenderVerification, "CaseVerificationStatus").Text == Localizer.T("Verification unavailable for this alert type") &&
                   !Descendants<Button>(defenderVerification).Any(button => button.IsVisible),
                "A linked Defender event implied a confirmed remediation or offered an unsupported verification request.");

            client.SupportsVerification = false;
            await InvokeCaseControlAsync(window, CaseControl<Button>(reopened, "CaseReload"));
            Ensure(CaseControl<TextBlock>(reopened, "CaseDetailTitle").Text == NativeResponseCasesClient.DefenderTitle &&
                   CaseControl<TextBlock>(reopened, "CaseVerificationMessage").Text == Localizer.T("Verification is unavailable. Reload the case to check again.") &&
                   defenderVerification.Items.Count == 0,
                "An older Core did not preserve the case detail or clear the unavailable verification result.");

            client.SupportsVerification = true;
            await InvokeCaseControlAsync(window, CaseControl<Button>(reopened, "CaseReload"));
            Ensure(defenderVerification.Items.Count == 1, "Verification checks did not return after Core became available.");
            auth.SignOut();
            await FlushAsync();
            Ensure(!RequireControl<ContentControl>(window, "PageContent").IsVisible && !reopened.IsVisible &&
                   cases.Detail is null && cases.Cases.Count == 0 && cases.VerificationChecks.Count == 0,
                "Signing out retained the open case or its native view.");
            Ensure(trace.Messages.Count == 0, "Native response cases bindings produced warnings/errors: " + string.Join(Environment.NewLine, trace.Messages));
        }
        finally
        {
            bindingSource.Listeners.Remove(trace);
            bindingSource.Switch.Level = previousLevel;
            if (window.IsVisible) window.Close();
        }
    }

    private static T CaseControl<T>(DependencyObject view, string id) where T : FrameworkElement =>
        Descendants<T>(view).Single(control => AutomationProperties.GetAutomationId(control) == id);

    private static async Task InvokeCaseControlAsync(Window window, Button button)
    {
        // Commit pending date/text layout and move focus off the editor before scrolling.
        // Its deferred caret scroll can otherwise undo the request to reveal the action.
        await FlushAsync();
        window.UpdateLayout();
        button.Focus();
        await FlushAsync();
        button.BringIntoView();
        await FlushAsync();
        window.UpdateLayout();
        AssertInsideWindow(window, button);
        Ensure(button.IsVisible && button.IsEnabled, "A case action was unavailable: " + AutomationProperties.GetAutomationId(button));
        var peer = UIElementAutomationPeer.CreatePeerForElement(button);
        Ensure(peer is not null && !string.IsNullOrWhiteSpace(peer.GetName()) && peer.GetPattern(PatternInterface.Invoke) is IInvokeProvider,
            "A case action had no accessible label or invoke pattern.");
        ((IInvokeProvider)peer!.GetPattern(PatternInterface.Invoke)).Invoke();
        await FlushAsync();
    }

    private static void SetCaseText(DependencyObject view, string id, string value)
    {
        var text = CaseControl<TextBox>(view, id);
        text.SetCurrentValue(TextBox.TextProperty, value);
        text.GetBindingExpression(TextBox.TextProperty)?.UpdateSource();
    }

    private static void SetCaseDate(DependencyObject view, string id, DateOnly date)
    {
        var picker = CaseControl<DatePicker>(view, id);
        picker.SetCurrentValue(DatePicker.SelectedDateProperty, date.ToDateTime(TimeOnly.MinValue));
        picker.GetBindingExpression(DatePicker.SelectedDateProperty)?.UpdateSource();
    }

    private static void SetCaseChoice(DependencyObject view, string id, string value)
    {
        var combo = CaseControl<ComboBox>(view, id);
        combo.SetCurrentValue(Selector.SelectedValueProperty, value);
        combo.GetBindingExpression(Selector.SelectedValueProperty)?.UpdateSource();
    }

    private sealed class NativeResponseCasesClient : IResponseCasesClient, ITicketAutomationClient
    {
        internal const string ManualTitle = "Synthetic existing case";
        internal const string DefenderTitle = "Synthetic Defender response";
        internal const string Author = "native-cases-admin";
        internal static readonly Guid ManualCaseId = Guid.Parse("032be94a-3862-418f-abab-a2f48bde1f55");
        internal static readonly Guid VerifiableAlertId = Guid.Parse("da0e40b0-77ea-4655-a084-d43db3f3c7b6");
        internal static readonly DateOnly Today = new(2099, 1, 5);
        private static readonly DateTimeOffset Now = new(2099, 1, 5, 9, 0, 0, TimeSpan.Zero);
        private static readonly Guid TaskId = Guid.Parse("61752de5-fc56-486a-9414-6718f642622a");
        private readonly Guid _endpointId;
        private readonly Dictionary<Guid, ResponseCaseDetail> _cases;
        private readonly Dictionary<(Guid CaseId, Guid AlertId), DateTimeOffset> _verificationRequests = [];
        private DateTimeOffset _verificationClock = Now;

        internal NativeResponseCasesClient(Guid defenderEndpointId)
        {
            _endpointId = defenderEndpointId;
            var defenderCaseId = NativeDefenderHistoryClient.CaseId;
            _cases = new()
            {
                [ManualCaseId] = Record(ManualCaseId, new(ManualTitle, "Service desk", Today.AddDays(-1), "open")),
                [defenderCaseId] = Record(defenderCaseId, new(DefenderTitle, null, null, "open")) with
                {
                    Defender = new DefenderCaseOrigin(defenderEndpointId, NativeDefenderHistoryClient.DetectionId),
                    Links = [new ResponseCaseLink("alert", NativeDefenderHistoryClient.AlertId, Now)]
                }
            };
        }

        internal int ListReads { get; private set; }
        internal Guid? LastCaseRead { get; private set; }
        internal ResponseCaseCreate? CreatedCase { get; private set; }
        internal ResponseCaseUpdate? UpdatedCase { get; private set; }
        internal ResponseTaskWrite? CreatedTask { get; private set; }
        internal ResponseTaskWrite? UpdatedTask { get; private set; }
        internal ResponseCommentWrite? AddedComment { get; private set; }
        internal ResponseLinkWrite? LinkedRecord { get; private set; }
        internal ResponseCaseVerificationRequest? VerificationWrite { get; private set; }
        internal bool HasVerificationObservation { get; set; }
        internal bool SupportsVerification { get; set; } = true;

        public Task<ResponseCasesResult<TicketHistory>> GetTicketHistoryAsync(Guid caseId, long? before, CancellationToken token)
        {
            var item = _cases[caseId].Case;
            var input = new ResponseCaseInput(item.Title, item.Owner, item.DueDate, item.Status, item.Ticket);
            return Task.FromResult(new ResponseCasesResult<TicketHistory>(ResponseCasesOutcome.Success,
                new(caseId, item.Version, [new(item.Version, Now, Author, new("created", input))], false)));
        }

        public bool CanManageTicketAutomation => true;
        public TicketAutomationPolicy Policy { get; private set; } = TicketAutomationPolicy.Default;

        public Task<ResponseCasesResult<TicketAutomationPolicy>> GetTicketPolicyAsync(CancellationToken token) =>
            Task.FromResult(new ResponseCasesResult<TicketAutomationPolicy>(ResponseCasesOutcome.Success, Policy));

        public Task<ResponseCasesResult<TicketAutomationPolicy>> SaveTicketPolicyAsync(TicketAutomationPolicy policy, CancellationToken token)
        {
            Policy = policy with { Version = policy.Version + 1 };
            return GetTicketPolicyAsync(token);
        }

        public Task<ResponseCasesResult<ResponseCasePage>> GetResponseCasesAsync(ResponseCasesQuery query, CancellationToken token)
        {
            ListReads++;
            var items = _cases.Values.Select(detail => detail.Case)
                .OrderBy(item => item.CaseId).ToArray();
            return Task.FromResult(new ResponseCasesResult<ResponseCasePage>(ResponseCasesOutcome.Success,
                new ResponseCasePage(Today, query.Offset, query.Limit, items.Length, items.Skip(query.Offset).Take(query.Limit).ToArray(), new(1, 2))));
        }

        public Task<ResponseCasesResult<ResponseCaseDetail>> GetResponseCaseAsync(Guid caseId, CancellationToken token)
        {
            LastCaseRead = caseId;
            return _cases.TryGetValue(caseId, out var record) ? Result(record) :
                Task.FromResult(new ResponseCasesResult<ResponseCaseDetail>(ResponseCasesOutcome.NotFound));
        }

        public Task<ResponseCasesResult<ResponseCaseVerificationWorkspace>> GetResponseCaseVerificationAsync(Guid caseId, CancellationToken token)
        {
            LastCaseRead = caseId;
            return SupportsVerification && _cases.TryGetValue(caseId, out var record)
                ? Verification(record) : Task.FromResult(new ResponseCasesResult<ResponseCaseVerificationWorkspace>(ResponseCasesOutcome.NotFound));
        }

        public Task<ResponseCasesResult<ResponseCaseVerificationWorkspace>> RequestResponseCaseVerificationAsync(Guid caseId,
            ResponseCaseVerificationRequest write, CancellationToken token)
        {
            VerificationWrite = write;
            var record = _cases[caseId];
            Ensure(record.Case.Version == write.ExpectedVersion && write.AlertId == VerifiableAlertId &&
                   record.Links.Any(link => link.Kind == "alert" && link.TargetId == write.AlertId),
                "A verification request did not target the exact current linked alert.");
            _verificationClock = _verificationClock.AddMinutes(1);
            _verificationRequests[(caseId, write.AlertId)] = _verificationClock;
            HasVerificationObservation = false;
            record = record with { Case = record.Case with { Version = record.Case.Version + 1, UpdatedUtc = _verificationClock } };
            _cases[caseId] = record;
            return Verification(record);
        }

        private Task<ResponseCasesResult<ResponseCaseVerificationWorkspace>> Verification(ResponseCaseDetail record)
        {
            var checks = record.Links.Where(link => link.Kind == "alert").Select(link => VerificationCheck(record.Case.CaseId, link.TargetId)).ToArray();
            return Task.FromResult(new ResponseCasesResult<ResponseCaseVerificationWorkspace>(ResponseCasesOutcome.Success,
                new ResponseCaseVerificationWorkspace(record, _verificationClock.AddSeconds(3), checks)));
        }

        private ResponseCaseRemediationCheck VerificationCheck(Guid caseId, Guid alertId)
        {
            if (alertId != VerifiableAlertId)
                return new(alertId, _endpointId, "SA-EVT-DEF-002", "Synthetic Defender action", "unsupported", null, null, null, null);

            const string title = "Private firewall profile configured disabled";
            if (!_verificationRequests.TryGetValue((caseId, alertId), out var requestedUtc))
                return new(alertId, _endpointId, "SA-FW-002", title, "notRequested", null, null, null, null);

            return new(alertId, _endpointId, "SA-FW-002", title, HasVerificationObservation ? "verified" : "waiting", requestedUtc, Author,
                HasVerificationObservation ? requestedUtc.AddSeconds(1) : null, HasVerificationObservation ? requestedUtc.AddSeconds(2) : null);
        }

        public Task<ResponseCasesResult<ResponseCaseDetail>> CreateResponseCaseAsync(ResponseCaseCreate write, CancellationToken token)
        {
            CreatedCase = write;
            return Save(Record(write.CaseId, write.Case!));
        }

        public Task<ResponseCasesResult<ResponseCaseDetail>> UpdateResponseCaseAsync(Guid caseId, ResponseCaseUpdate write, CancellationToken token)
        {
            UpdatedCase = write;
            var record = _cases[caseId];
            var input = write.Case!;
            return Save(record with { Case = Summary(caseId, record.Case.Version + 1, input) });
        }

        public Task<ResponseCasesResult<ResponseCaseDetail>> CreateResponseTaskAsync(Guid caseId, ResponseTaskWrite write, CancellationToken token)
        {
            CreatedTask = write;
            return WriteTask(caseId, write);
        }

        public Task<ResponseCasesResult<ResponseCaseDetail>> UpdateResponseTaskAsync(Guid caseId, Guid taskId, ResponseTaskWrite write, CancellationToken token)
        {
            Ensure(taskId == TaskId, "The task editor targeted a different task.");
            UpdatedTask = write;
            return WriteTask(caseId, write);
        }

        public Task<ResponseCasesResult<ResponseCaseDetail>> AddResponseCommentAsync(Guid caseId, ResponseCommentWrite write, CancellationToken token)
        {
            AddedComment = write;
            var record = _cases[caseId];
            var comment = new ResponseCaseComment(Guid.NewGuid(), write.Text!, Author, Now);
            return Save(record with { Case = record.Case with { Version = record.Case.Version + 1 }, Comments = [comment] });
        }

        public Task<ResponseCasesResult<ResponseCaseDetail>> SetResponseLinkAsync(Guid caseId, ResponseLinkWrite write, CancellationToken token)
        {
            LinkedRecord = write;
            var record = _cases[caseId];
            var link = new ResponseCaseLink(write.Kind!, write.TargetId, Now);
            if (write is { Kind: "alert", Linked: false }) _verificationRequests.Remove((caseId, write.TargetId));
            return Save(record with { Case = record.Case with { Version = record.Case.Version + 1 }, Links = write.Linked == true ? [link] : [] });
        }

        private Task<ResponseCasesResult<ResponseCaseDetail>> WriteTask(Guid caseId, ResponseTaskWrite write)
        {
            var record = _cases[caseId];
            var input = write.Task!;
            var task = new ResponseTask(TaskId, input.Title!, input.Owner, input.DueDate, input.Status!, Now, Now, false);
            var summary = record.Case with { Version = record.Case.Version + 1, TaskCount = 1, OpenTaskCount = task.Status == "done" ? 0 : 1 };
            return Save(record with { Case = summary, Tasks = [task] });
        }

        private Task<ResponseCasesResult<ResponseCaseDetail>> Save(ResponseCaseDetail record)
        {
            _cases[record.Case.CaseId] = record;
            return Result(record);
        }

        private static ResponseCaseSummary Summary(Guid caseId, long version, ResponseCaseInput input) =>
            new(caseId, version, input.Title!, input.Owner, input.DueDate, input.Status!, Now, Now, input.DueDate < Today, 0, 0, input.Ticket);

        private static ResponseCaseDetail Record(Guid caseId, ResponseCaseInput input) =>
            new(Summary(caseId, 1, input), Author, Today, null, [], [], []);

        private static Task<ResponseCasesResult<ResponseCaseDetail>> Result(ResponseCaseDetail record) =>
            Task.FromResult(new ResponseCasesResult<ResponseCaseDetail>(ResponseCasesOutcome.Success, record));
    }
}
