using System.Diagnostics;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Automation.Peers;
using System.Windows.Automation.Provider;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Interop;
using SentinelAI.Contracts.Fleet;
using SentinelAI.Desktop;
using SentinelAI.Desktop.Foundation;
using SentinelAI.Desktop.Views;
using SentinelAI.Localization;

internal static partial class Program
{
    private static async Task FleetViewsAsync()
    {
        var previous = Localizer.Current;
        try
        {
            Localizer.Use(UiLanguage.English);
            await FleetViewAsync(UiLanguage.English, OperatorRole.Technician);
            Localizer.Use(UiLanguage.Polish);
            await FleetViewAsync(UiLanguage.Polish, OperatorRole.Reader);
        }
        finally { Localizer.Use(previous); }
    }

    private static async Task FleetViewAsync(UiLanguage language, OperatorRole readOnlyRole)
    {
        using var shell = new ShellViewModel(new FakeCoreClient(), "fleet-test");
        var authentication = new FakeAuthenticationClient { AllowSignIn = true };
        using var auth = new AuthenticationViewModel(authentication, new FakeAdministratorSetup { Created = true });
        var client = new NativeFleetClient();
        var enrollment = new NativeEnrollmentClient();
        using var model = new FleetViewModel(client, enrollment);
        var bindingSource = PresentationTraceSources.DataBindingSource;
        var previousLevel = bindingSource.Switch.Level;
        using var bindings = new BindingTrace();
        bindingSource.Switch.Level = SourceLevels.Warning;
        bindingSource.Listeners.Add(bindings);
        var window = new MainWindow(shell, auth, null, null, null, null, null, null, null, null, fleet: model)
        {
            Width = 640, Height = 480
        };
        try
        {
            window.Show();
            var handle = new WindowInteropHelper(window).Handle;
            Ensure(handle != IntPtr.Zero && NativeMethods.IsWindow(handle), "The fleet fixture did not open a native window.");
            await WaitForAsync(() => auth.State == AuthenticationState.SignedOut, "The fleet fixture did not reach sign-in.");
            var page = shell.Pages.Single(item => item.Id == PageId.Fleet);
            shell.CurrentPage = page;
            var content = RequireControl<ContentControl>(window, "PageContent");
            await FlushAsync();
            Ensure(client.Reads == 0 && !content.IsVisible, "Fleet data was requested or displayed before sign-in.");

            auth.Username = "synthetic-fleet-administrator";
            await auth.SignInAsync("Synthetic-Fleet-Native!".AsMemory());
            await WaitForAsync(() => model.Rows.Count == FleetContract.DefaultPageSize, "The fleet workspace did not load at sign-in.");
            await FlushAsync();
            var view = Descendants<FleetView>(window).Single();
            var heading = FleetControl<TextBlock>(view, "PageHeading");
            var title = language == UiLanguage.Polish ? "Flota" : "Fleet";
            Ensure(heading.IsVisible && heading.Text == title && page.Title == title &&
                UIElementAutomationPeer.CreatePeerForElement(heading)?.GetName() == title,
                "The fleet view did not expose a localized and accessible heading.");
            var scroll = FleetControl<ScrollViewer>(view, "FleetScroll");
            Ensure(scroll.ViewportWidth > 0 && scroll.ViewportHeight > 0 && scroll.ScrollableHeight > 0 && scroll.ScrollableWidth == 0,
                $"The fleet view did not fit or scroll at 640×480 in {language}.");
            Ensure(FleetControl<TextBlock>(view, "FleetAgentOffer").Text.Contains(NativeFleetClient.OfferedVersion, StringComparison.Ordinal) &&
                FleetControl<TextBlock>(view, "FleetRolloutSummary").Text.Contains("26", StringComparison.Ordinal),
                "The fleet view omitted the offered Agent version or rollout counts.");
            var rows = FleetControl<ItemsControl>(view, "FleetDeviceRows");
            Ensure(FleetTextContains(rows, NativeFleetClient.ComputerName) && FleetTextContains(rows, "3.1.0") &&
                FleetTextContains(rows, NativeFleetClient.InitialOwner) && FleetTextContains(rows, "2026-12-06"),
                "The fleet row omitted its computer, Agent version, owner or evidence.");

            await InvokeFleetButtonAsync(window, view, "FleetNext");
            await WaitForAsync(() => client.LastRequest?.Offset == FleetContract.DefaultPageSize && model.Rows.Count == 1,
                "The fleet did not request the next bounded page.");
            var search = FleetControl<TextBox>(view, "FleetSearch");
            Ensure(search.MaxLength == FleetContract.MaximumQueryLength &&
                !string.IsNullOrWhiteSpace(UIElementAutomationPeer.CreatePeerForElement(search)?.GetName()),
                "The fleet search was unbounded or lacked an accessible name.");
            SetFleetText(search, NativeFleetClient.ComputerName);
            SelectFleetOption(FleetControl<ComboBox>(view, "FleetFilterGroup"),
                model.GroupFilterChoices.Single(item => item.Id == NativeFleetClient.OperationsId));
            await InvokeFleetButtonAsync(window, view, "FleetApplyFilters");
            await WaitForAsync(() => client.LastRequest is { Offset: 0, Search: NativeFleetClient.ComputerName } query &&
                query.GroupId == NativeFleetClient.OperationsId && model.Rows.Count == 1, "The fleet search and group filter did not scope the page.");

            await InvokeFleetButtonAsync(window, view, "FleetEditDevice");
            var owner = FleetControl<TextBox>(view, "FleetDeviceOwner");
            Ensure(owner.MaxLength == FleetContract.MaximumOwnerLength, "The placement owner was unbounded.");
            SetFleetText(owner, "synthetic-updated-owner");
            SelectFleetOption(FleetControl<ComboBox>(view, "FleetDeviceCriticality"),
                model.CriticalityChoices.Single(item => item.Code == "critical"));
            await InvokeFleetButtonAsync(window, view, "FleetSaveDevice");
            await WaitForAsync(() => client.LastPlacement?.Placement is { Owner: "synthetic-updated-owner", Criticality: "critical" } &&
                model.Rows.Count == 1 && model.Rows[0].Device.Placement.Owner == "synthetic-updated-owner",
                "The placement editor lost the owner or criticality.");
            await FlushAsync();
            Ensure(model.GroupFilter.Id == NativeFleetClient.OperationsId &&
                Equals(FleetControl<ComboBox>(view, "FleetFilterGroup").SelectedItem, model.GroupFilter),
                "Refreshing the fleet after saving placement cleared the selected group filter.");

            await InvokeFleetButtonAsync(window, view, "FleetNewGroup");
            var groupName = FleetControl<TextBox>(view, "FleetGroupName");
            Ensure(groupName.MaxLength == FleetContract.MaximumGroupNameLength, "Fleet group names were unbounded.");
            SetFleetText(groupName, "Synthetic empty group");
            await InvokeFleetButtonAsync(window, view, "FleetSaveGroup");
            await WaitForAsync(() => model.Groups.Any(row => row.Group.GroupId == NativeFleetClient.NewGroupId), "Creating a group did not refresh the Fleet.");
            FleetControl<Expander>(view, "FleetGroups").IsExpanded = true;
            await FlushAsync();
            await InvokeFleetButtonAsync(window, view, "FleetRenameGroup", NativeFleetClient.NewGroupId);
            SetFleetText(groupName, "Synthetic group renamed");
            await InvokeFleetButtonAsync(window, view, "FleetSaveGroup");
            await WaitForAsync(() => model.Groups.Any(row => row.Name == "Synthetic group renamed"), "Renaming a group did not update its label.");
            await InvokeFleetButtonAsync(window, view, "FleetDeleteGroup", NativeFleetClient.NewGroupId);
            Ensure(client.GroupDeletions == 0, "A fleet group was deleted before confirmation.");
            await InvokeFleetButtonAsync(window, view, "FleetConfirmGroupDelete");
            await WaitForAsync(() => client.GroupDeletions == 1 && model.Groups.All(row => row.Group.GroupId != NativeFleetClient.NewGroupId),
                "The confirmed deletion did not refresh the group list.");

            Ensure(enrollment.OptionsCalls == 0 && !FleetControl<TextBlock>(view, "FleetIssuedCodes").IsVisible,
                "Planned enrollment started or displayed secrets without an explicit request.");
            await InvokeFleetButtonAsync(window, view, "FleetPlanDeployment");
            await WaitForAsync(() => model.Enrollment.IsAvailable, "Planned deployment did not load the existing enrollment options.");
            SelectFleetOption(FleetControl<ComboBox>(view, "FleetDeploymentGroup"),
                model.GroupChoices.Single(item => item.Id == NativeFleetClient.OperationsId));
            SetFleetText(FleetControl<TextBox>(view, "FleetDeploymentOwner"), "synthetic-rollout-owner");
            SelectFleetOption(FleetControl<ComboBox>(view, "FleetDeploymentCriticality"),
                model.CriticalityChoices.Single(item => item.Code == "high"));
            client.PlanOutcome = ComputerEnrollmentOutcome.Rejected;
            await InvokeFleetButtonAsync(window, view, "FleetIssueCodes");
            await WaitForAsync(() => model.Enrollment.ErrorText.Length > 0 && !model.Enrollment.IsBusy,
                "The rejected planned enrollment did not return feedback.");
            await FlushAsync();
            var deploymentError = FleetControl<TextBlock>(view, "FleetDeploymentError");
            Ensure(deploymentError.IsVisible && deploymentError.Text == Localizer.T("The codes could not be created. Try again.") &&
                AutomationProperties.GetLiveSetting(deploymentError) == AutomationLiveSetting.Assertive &&
                model.Enrollment.IssuedCodes.Count == 0, "The planned enrollment rejection was not visible and accessible.");

            client.PlanOutcome = ComputerEnrollmentOutcome.Success;
            await InvokeFleetButtonAsync(window, view, "FleetIssueCodes");
            await WaitForAsync(() => model.Enrollment.IssuedCodes.Count == 1, "The planned enrollment code was not issued.");
            await FlushAsync();
            Ensure(!deploymentError.IsVisible && deploymentError.Text.Length == 0,
                "The planned enrollment rejection remained after successful retry.");
            var shownCode = FleetControl<TextBlock>(view, "FleetIssuedCodes");
            Ensure(client.LastPlan is { Address: "central-pc", Count: 1, ValidityHours: 24,
                       Placement: { Owner: "synthetic-rollout-owner", Criticality: "high" } } plan &&
                plan.Placement.GroupId == NativeFleetClient.OperationsId && enrollment.Issued is null &&
                shownCode.IsVisible && shownCode.Text == NativeFleetClient.Code &&
                FleetControl<Button>(view, "FleetCopyCodes").IsVisible && FleetControl<Button>(view, "FleetSaveCodes").IsVisible,
                "The planned code did not use the requested placement and the existing explicit copy and save flow.");

            shell.CurrentPage = shell.Pages.Single(item => item.Id == PageId.Devices);
            await FlushAsync();
            Ensure(!model.IsDeploymentOpen && model.Enrollment.IssuedCodes.Count == 0 && shownCode.Text.Length == 0,
                "Navigating away retained a planned enrollment secret.");
            auth.SignOut();
            await FlushAsync();
            authentication.Role = readOnlyRole;
            shell.CurrentPage = page;
            auth.Username = "synthetic-fleet-reader";
            await auth.SignInAsync("Synthetic-Fleet-Reader!".AsMemory());
            await WaitForAsync(() => model.Rows.Count > 0, "A read-only operator could not see the fleet.");
            await FlushAsync();
            view = Descendants<FleetView>(window).Single();
            Ensure(!model.CanAdminister && shell.NavigateCommand.CanExecute(PageId.Fleet) &&
                !FleetControl<Button>(view, "FleetNewGroup").IsVisible &&
                !FleetControl<Button>(view, "FleetPlanDeployment").IsVisible &&
                Descendants<Button>(view).Where(button => AutomationProperties.GetAutomationId(button) == "FleetEditDevice")
                    .All(button => !button.IsVisible), "A read-only operator could edit the fleet or plan enrollment.");
            Ensure(bindings.Messages.Count == 0, "Native fleet bindings produced warnings/errors: " + string.Join(Environment.NewLine, bindings.Messages));
        }
        finally
        {
            bindingSource.Listeners.Remove(bindings);
            bindingSource.Switch.Level = previousLevel;
            if (window.IsVisible) window.Close();
        }
    }

    private static T FleetControl<T>(DependencyObject view, string id) where T : FrameworkElement =>
        Descendants<T>(view).Single(control => AutomationProperties.GetAutomationId(control) == id);

    private static bool FleetTextContains(DependencyObject view, string value) =>
        Descendants<TextBlock>(view).Any(text => text.Text.Contains(value, StringComparison.Ordinal));

    private static void SetFleetText(TextBox input, string text)
    {
        input.SetCurrentValue(TextBox.TextProperty, text);
        input.GetBindingExpression(TextBox.TextProperty)?.UpdateSource();
    }

    private static void SelectFleetOption(ComboBox input, object value)
    {
        input.SetCurrentValue(Selector.SelectedItemProperty, value);
        input.GetBindingExpression(Selector.SelectedItemProperty)?.UpdateSource();
    }

    private static async Task InvokeFleetButtonAsync(Window window, FrameworkElement view, string id, Guid? groupId = null)
    {
        var button = Descendants<Button>(view).Single(control => AutomationProperties.GetAutomationId(control) == id &&
            (groupId is null || control.Tag is FleetGroupRow row && row.Group.GroupId == groupId));
        button.BringIntoView();
        await FlushAsync();
        AssertInsideWindow(window, button);
        var peer = UIElementAutomationPeer.CreatePeerForElement(button);
        Ensure(button.IsVisible && button.IsEnabled && peer is not null && !string.IsNullOrWhiteSpace(peer.GetName()) &&
            peer.GetPattern(PatternInterface.Invoke) is IInvokeProvider, "A fleet action was unavailable or lacked an accessible name: " + id);
        ((IInvokeProvider)peer!.GetPattern(PatternInterface.Invoke)).Invoke();
        await FlushAsync();
    }

    private sealed class NativeFleetClient : IFleetClient
    {
        public const string ComputerName = "synthetic-fleet-01";
        public const string InitialOwner = "synthetic-original-owner";
        public const string OfferedVersion = "3.2.0";
        public const string Code = "SAI1-SYNTHETIC-NATIVE-FLEET-CODE";
        public static readonly Guid OperationsId = Guid.Parse("47f34cb5-ea24-400f-81cf-1048fce39378");
        public static readonly Guid NewGroupId = Guid.Parse("34c046a6-fcd3-45a3-b201-863a6f1ad6ed");
        private static readonly DateTimeOffset Anchor = new(2026, 12, 6, 12, 0, 0, TimeSpan.Zero);
        private readonly List<FleetGroup> _groups = [new(OperationsId, "Synthetic operations", 1, ActiveDevices: 1)];
        private readonly List<FleetDeviceRow> _computers = Enumerable.Range(1, FleetContract.DefaultPageSize + 1)
            .Select(index => new FleetDeviceRow(Guid.NewGuid(), index == 1 ? ComputerName : $"synthetic-other-{index:D2}",
                index == 1 ? new FleetPlacement(OperationsId, InitialOwner, "high") : new FleetPlacement(),
                index == 1 ? "Synthetic operations" : null, index == 1 ? 1 : 0,
                "reporting", "behind", Anchor.AddMinutes(-2), Anchor.AddHours(-2), "3.1.0", true)).ToList();
        public int Reads { get; private set; }
        public int GroupDeletions { get; private set; }
        public FleetReadQuery? LastRequest { get; private set; }
        public FleetPlacementUpdate? LastPlacement { get; private set; }
        public FleetEnrollmentRequest? LastPlan { get; private set; }
        public ComputerEnrollmentOutcome PlanOutcome { get; set; } = ComputerEnrollmentOutcome.Success;

        public Task<DeviceReadResult<FleetPage>> GetFleetAsync(FleetReadQuery query, CancellationToken cancellationToken)
        {
            Reads++;
            LastRequest = query;
            var matches = _computers.Where(row => (query.GroupId is null || query.GroupId == row.Placement.GroupId) &&
                row.Name.Contains(query.Search, StringComparison.OrdinalIgnoreCase)).ToArray();
            return Task.FromResult(new DeviceReadResult<FleetPage>(DeviceReadOutcome.Success,
                new FleetPage(new("offered", OfferedVersion), new(_computers.Count, 0, 0, _computers.Count, 0, 0),
                    _groups.ToArray(), matches.Skip(query.Offset).Take(query.Limit).ToArray(), matches.Length,
                    query.Offset, query.Limit, Anchor)));
        }

        public Task<ComputerEnrollmentResult<FleetGroup>> CreateGroupAsync(FleetGroupCreate request, CancellationToken cancellationToken)
        {
            var group = new FleetGroup(NewGroupId, request.Name!, 1);
            _groups.Add(group);
            return Success(group);
        }

        public Task<ComputerEnrollmentResult<FleetGroup>> UpdateGroupAsync(Guid groupId, FleetGroupUpdate request, CancellationToken cancellationToken)
        {
            var index = _groups.FindIndex(group => group.GroupId == groupId && group.Version == request.ExpectedVersion);
            var updated = _groups[index] with { Name = request.Name!, Version = request.ExpectedVersion + 1 };
            _groups[index] = updated;
            return Success(updated);
        }

        public Task<ComputerEnrollmentOutcome> DeleteGroupAsync(Guid groupId, long expectedVersion, CancellationToken cancellationToken)
        {
            GroupDeletions += _groups.RemoveAll(group => group.GroupId == groupId && group.Version == expectedVersion);
            return Task.FromResult(ComputerEnrollmentOutcome.Success);
        }

        public Task<ComputerEnrollmentResult<FleetDeviceMetadata>> UpdateDeviceAsync(Guid endpointId, FleetPlacementUpdate request,
            CancellationToken cancellationToken)
        {
            LastPlacement = request;
            var index = _computers.FindIndex(row => row.EndpointId == endpointId && row.Version == request.ExpectedVersion);
            var row = _computers[index] with { Placement = request.Placement!, Version = request.ExpectedVersion + 1 };
            _computers[index] = row;
            return Success(new FleetDeviceMetadata(row.EndpointId, row.Version, row.Placement));
        }

        public Task<ComputerEnrollmentResult<IReadOnlyList<IssuedComputerCode>>> IssueFleetCodesAsync(FleetEnrollmentRequest request,
            CancellationToken cancellationToken)
        {
            LastPlan = request;
            if (PlanOutcome != ComputerEnrollmentOutcome.Success)
                return Task.FromResult(new ComputerEnrollmentResult<IReadOnlyList<IssuedComputerCode>>(PlanOutcome));
            return Success<IReadOnlyList<IssuedComputerCode>>([new(Guid.NewGuid(), Code, Anchor.AddHours(request.ValidityHours))]);
        }

        private static Task<ComputerEnrollmentResult<T>> Success<T>(T value) where T : class =>
            Task.FromResult(new ComputerEnrollmentResult<T>(ComputerEnrollmentOutcome.Success, value));
    }
}
