using System.Diagnostics;
using System.Globalization;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Automation.Peers;
using System.Windows.Automation.Provider;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using SentinelAI.Contracts.SecurityProfiles;
using SentinelAI.Desktop;
using SentinelAI.Desktop.Foundation;
using SentinelAI.Desktop.Views;
using SentinelAI.Localization;

internal static partial class Program
{
    private static async Task SecurityProfilesViewsAsync()
    {
        var previous = Localizer.Current;
        try
        {
            foreach (var language in new[] { UiLanguage.English, UiLanguage.Polish })
            {
                Localizer.Use(language);
                await SecurityProfilesViewAsync(language);
            }
        }
        finally { Localizer.Use(previous); }
    }

    private static async Task SecurityProfilesViewAsync(UiLanguage language)
    {
        using var shell = new ShellViewModel(new FakeCoreClient(), "security-profiles-test");
        using var auth = new AuthenticationViewModel(new FakeAuthenticationClient { AllowSignIn = true },
            new FakeAdministratorSetup { Created = true });
        var client = new NativeSecurityProfilesClient();
        using var model = new SecurityProfilesViewModel(client);
        var bindingSource = PresentationTraceSources.DataBindingSource;
        var previousLevel = bindingSource.Switch.Level;
        using var trace = new BindingTrace();
        bindingSource.Switch.Level = SourceLevels.Warning;
        bindingSource.Listeners.Add(trace);
        var window = new MainWindow(shell, auth, null, null, null, null, null, null, null, securityProfiles: model)
        {
            Width = 640,
            Height = 480
        };
        try
        {
            window.Show();
            await WaitForAsync(() => auth.State == AuthenticationState.SignedOut, "The security profiles fixture did not reach sign-in.");
            var page = shell.Pages.Single(item => item.Id == PageId.SecurityProfiles);
            var devicesIndex = shell.Pages.ToList().FindIndex(item => item.Id == PageId.Devices);
            Ensure(shell.Pages[devicesIndex + 1] == page, "Security profiles did not follow Devices in the main navigation.");
            shell.CurrentPage = page;
            await FlushAsync();
            Ensure(client.ListReads == 0 && !RequireControl<ContentControl>(window, "PageContent").IsVisible,
                "The security profiles page read or exposed data before sign-in.");

            auth.Username = "native-profile-admin";
            await auth.SignInAsync("Synthetic-Profiles-Admin!".AsMemory());
            await WaitForAsync(() => client.ListReads > 0 && model.CanCreate, "Opening Security profiles did not load the index.");
            await FlushAsync();
            var view = Descendants<SecurityProfilesView>(window).Single();
            var heading = ProfileControl<TextBlock>(view, "PageHeading");
            var title = language == UiLanguage.Polish ? "Profile bezpieczeństwa" : "Security profiles";
            Ensure(heading.IsVisible && heading.Text == title && page.Title == title &&
                   UIElementAutomationPeer.CreatePeerForElement(heading)?.GetName() == title,
                "Security profiles did not expose a localized and accessible heading.");
            var scroll = ProfileControl<ScrollViewer>(view, "SecurityProfilesScroll");
            Ensure(scroll.ViewportWidth > 0 && scroll.ViewportHeight > 0 && scroll.ScrollableWidth == 0,
                $"Security profiles did not fit its 640×480 viewport in {language}.");

            var policyPanel = ProfileControl<Expander>(view, "RiskPolicyEditor");
            policyPanel.IsExpanded = true;
            await FlushAsync();
            await InvokeProfileButtonAsync(window, view, "RiskPolicyLoad");
            Ensure(model.CanEditPolicy && ProfileControl<ComboBox>(view, "RiskPolicyField").SelectedItem is RiskPolicyField,
                "The organization policy did not load into the WPF editor.");
            SetCaseText(view, "RiskPolicyWeight", "30");
            SetCaseText(view, "RiskPolicyReason", "Synthetic approved change");
            await InvokeProfileButtonAsync(window, view, "RiskPolicySave");
            Ensure(model.CanResetPolicy && model.PolicyHistory.Count == 1, "The WPF policy edit did not display its receipt.");
            policyPanel.IsExpanded = false;
            await FlushAsync();

            const string profileName = "Synthetic branch-office baseline";
            const string description = "Workstation configuration";
            await InvokeProfileButtonAsync(window, view, "SecurityProfileNew");
            SetCaseText(view, "SecurityProfileName", profileName);
            SetCaseText(view, "SecurityProfileDescription", description);
            var ruleBox = ProfileControl<CheckBox>(view, "SecurityProfileRuleOption");
            ruleBox.BringIntoView();
            await FlushAsync();
            AssertInsideWindow(window, ruleBox);
            Ensure(ruleBox.IsVisible && ruleBox.IsEnabled && UIElementAutomationPeer.CreatePeerForElement(ruleBox) is { } rulePeer &&
                   rulePeer.GetName() == Localizer.T(NativeSecurityProfilesClient.RuleTitle),
                "The requirement choice was unavailable or lacked its localized label.");
            ruleBox.SetCurrentValue(ToggleButton.IsCheckedProperty, true);
            ruleBox.GetBindingExpression(ToggleButton.IsCheckedProperty)?.UpdateSource();
            await InvokeProfileButtonAsync(window, view, "SecurityProfileSave");
            Ensure(client.Created is { ProfileId: var profileId, Profile: { } input } && profileId != Guid.Empty &&
                   input.Name == profileName && input.Description == description && !input.Archived &&
                   input.RuleIds?.SequenceEqual([NativeSecurityProfilesClient.RuleId]) == true && model.HasDetail,
                "The profile editor did not write the selected requirement and profile fields.");

            await InvokeProfileButtonAsync(window, view, "SecurityProfileBack");
            await InvokeProfileButtonAsync(window, view, "SecurityProfileOpen");
            Ensure(ProfileControl<TextBlock>(view, "SecurityProfileTitle").Text == profileName,
                "Opening the saved profile did not load its details.");
            SetCaseText(view, "SecurityProfileCandidateQuery", NativeSecurityProfilesClient.DeviceName);
            await InvokeProfileButtonAsync(window, view, "SecurityProfileSearchCandidates");
            Ensure(client.LastSearch == NativeSecurityProfilesClient.DeviceName &&
                   ProfileControl<ItemsControl>(view, "SecurityProfileCandidateRows").Items.Count == 1,
                "Searching did not display the matching unassigned computer.");
            await InvokeProfileButtonAsync(window, view, "SecurityProfileAssign");
            Ensure(client.Assignment is { ExpectedVersion: 1, Assigned: true } assignment &&
                   assignment.EndpointId == NativeSecurityProfilesClient.EndpointId,
                "Assigning a matching computer lost its identity or expected profile version.");
            await InvokeProfileButtonAsync(window, view, "SecurityProfileEdit");
            Ensure(!ProfileControl<CheckBox>(view, "SecurityProfileArchive").IsEnabled,
                "The editor allowed archiving a profile that still had an assigned device.");
            await InvokeProfileButtonAsync(window, view, "SecurityProfileCancel");

            await ExpandProfileDeviceAsync(window, view);
            Ensure(ProfileControl<TextBlock>(view, "SecurityProfileAssessment").Text == Localizer.T("Requirement unmet") &&
                   ProfileControl<TextBlock>(view, "SecurityProfileEvidence").Text.Contains("UTC", StringComparison.Ordinal),
                "The assigned computer did not show an explicit assessment and its observation timestamps.");
            await InvokeProfileButtonAsync(window, view, "SecurityProfileGrantException");
            var expiry = NativeSecurityProfilesClient.Today.AddDays(5);
            const string reason = "Documented temporary access";
            SetCaseText(view, "SecurityProfileExceptionReason", reason);
            SetCaseDate(view, "SecurityProfileExceptionExpiry", expiry);
            await InvokeProfileButtonAsync(window, view, "SecurityProfileSaveException");
            Ensure(client.ExceptionWrite is { ExpectedVersion: 2, RuleId: NativeSecurityProfilesClient.RuleId, Exception: { } exception } write &&
                   write.EndpointId == NativeSecurityProfilesClient.EndpointId && exception.Reason == reason && exception.ExpiresOn == expiry,
                "The exception editor did not write the exact computer, requirement, date and reason.");
            await ExpandProfileDeviceAsync(window, view);
            var exceptionText = ProfileControl<TextBlock>(view, "SecurityProfileException").Text;
            Ensure(exceptionText.Contains(reason, StringComparison.Ordinal) &&
                   exceptionText.Contains(NativeSecurityProfilesClient.Actor, StringComparison.Ordinal) &&
                   exceptionText.Contains(expiry.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture), StringComparison.Ordinal) &&
                   ProfileControl<TextBlock>(view, "SecurityProfileAssessment").Text == Localizer.T("Requirement unmet"),
                "The exception obscured the measured result or omitted its justification, author, or expiry.");
            await InvokeProfileButtonAsync(window, view, "SecurityProfileRevokeException");
            Ensure(client.ExceptionWrite is { ExpectedVersion: 3, Exception: null, RuleId: NativeSecurityProfilesClient.RuleId } revoked &&
                   revoked.EndpointId == NativeSecurityProfilesClient.EndpointId, "Revocation did not target the recorded exception.");

            await ExpandProfileDeviceAsync(window, view);
            Ensure(ProfileControl<TextBlock>(view, "SecurityProfileException").Text.Contains(Localizer.T("Revoked"), StringComparison.Ordinal),
                "Revocation did not appear in the visible exception state.");
            await InvokeProfileButtonAsync(window, view, "SecurityProfileUnassign");
            Ensure(client.Assignment is { ExpectedVersion: 4, Assigned: false } removed &&
                   removed.EndpointId == NativeSecurityProfilesClient.EndpointId && model.Detail?.Profile.DeviceCount == 0,
                "Unassigning the device lost its identity or left it in the profile.");
            await InvokeProfileButtonAsync(window, view, "SecurityProfileEdit");
            var archive = ProfileControl<CheckBox>(view, "SecurityProfileArchive");
            Ensure(archive.IsEnabled, "An empty profile could not be archived.");
            archive.SetCurrentValue(ToggleButton.IsCheckedProperty, true);
            archive.GetBindingExpression(ToggleButton.IsCheckedProperty)?.UpdateSource();
            await InvokeProfileButtonAsync(window, view, "SecurityProfileSave");
            Ensure(client.Updated is { ExpectedVersion: 5, Profile.Archived: true } &&
                   model.Detail?.Profile.Archived == true, "Archiving did not persist the versioned profile state.");

            auth.SignOut();
            await FlushAsync();
            Ensure(!view.IsVisible && model.Profiles.Count == 0 && model.Detail is null && model.Candidates.Count == 0,
                "Signing out retained security profile data.");
            Ensure(trace.Messages.Count == 0, "Native security profile bindings produced warnings/errors: " + string.Join(Environment.NewLine, trace.Messages));
        }
        finally
        {
            bindingSource.Listeners.Remove(trace);
            bindingSource.Switch.Level = previousLevel;
            if (window.IsVisible) window.Close();
        }
    }

    private static T ProfileControl<T>(DependencyObject view, string id) where T : FrameworkElement =>
        Descendants<T>(view).Single(control => AutomationProperties.GetAutomationId(control) == id);

    private static async Task InvokeProfileButtonAsync(Window window, FrameworkElement view, string id)
    {
        var button = ProfileControl<Button>(view, id);
        button.BringIntoView();
        await FlushAsync();
        AssertInsideWindow(window, button);
        Ensure(button.IsVisible && button.IsEnabled, "A security profiles action was unavailable: " + id);
        var peer = UIElementAutomationPeer.CreatePeerForElement(button);
        Ensure(peer is not null && !string.IsNullOrWhiteSpace(peer.GetName()) && peer.GetPattern(PatternInterface.Invoke) is IInvokeProvider,
            "A security profiles action had no accessible label or invoke pattern: " + id);
        ((IInvokeProvider)peer!.GetPattern(PatternInterface.Invoke)).Invoke();
        await FlushAsync();
    }

    private static async Task ExpandProfileDeviceAsync(Window window, FrameworkElement view)
    {
        var expander = ProfileControl<Expander>(view, "SecurityProfileDevice");
        if (!expander.IsExpanded)
        {
            expander.BringIntoView();
            await FlushAsync();
            AssertInsideWindow(window, expander);
        }
        var peer = UIElementAutomationPeer.CreatePeerForElement(expander);
        Ensure(peer?.GetName() == NativeSecurityProfilesClient.DeviceName &&
               peer.GetPattern(PatternInterface.ExpandCollapse) is IExpandCollapseProvider,
            "The assigned computer did not expose an accessible expansion action.");
        var action = (IExpandCollapseProvider)peer!.GetPattern(PatternInterface.ExpandCollapse);
        if (action.ExpandCollapseState == ExpandCollapseState.Collapsed) action.Expand();
        await FlushAsync();
    }

    private sealed class NativeSecurityProfilesClient : ISecurityProfilesClient, IRiskPolicyClient
    {
        public Task<SecurityProfilesResult<RiskPolicyView>> ReadRiskPolicyAsync(CancellationToken token) =>
            Task.FromResult(new SecurityProfilesResult<RiskPolicyView>(SecurityProfilesOutcome.Success,
                new(0, new string('a', 64), [new("severity.high", 25, 25, false)], [])));

        public Task<SecurityProfilesResult<RiskPolicyView>> EditRiskPolicyAsync(RiskPolicyEdit edit, CancellationToken token)
        {
            Ensure(edit.Key == "severity.high" && edit.Value == 30 && edit.Rationale == "Synthetic approved change",
                "Policy controls sent the wrong edit.");
            return Task.FromResult(new SecurityProfilesResult<RiskPolicyView>(SecurityProfilesOutcome.Success,
                new(1, new string('b', 64), [new(edit.Key, 30, 25, true)],
                    [new(1, DateTimeOffset.UtcNow, "admin", edit.Key, 25, 30, false, edit.Rationale)])));
        }

        internal const string RuleId = "SA-FW-001";
        internal const string RuleTitle = "Domain firewall profile enabled";
        internal const string DeviceName = "synthetic-branch-01";
        internal const string Actor = "native-profile-admin";
        internal static readonly Guid EndpointId = Guid.Parse("a0d706cd-adc7-46e7-9e13-4054f12043cc");
        internal static readonly DateOnly Today = new(2099, 1, 5);
        private static readonly DateTimeOffset Now = new(2099, 1, 5, 9, 0, 0, TimeSpan.Zero);
        private SecurityProfileSummary? _profile;
        private SecurityProfileException? _exception;
        internal int ListReads { get; private set; }
        internal string? LastSearch { get; private set; }
        internal SecurityProfileCreate? Created { get; private set; }
        internal SecurityProfileUpdate? Updated { get; private set; }
        internal SecurityProfileAssignmentWrite? Assignment { get; private set; }
        internal SecurityProfileExceptionWrite? ExceptionWrite { get; private set; }

        public Task<SecurityProfilesResult<SecurityProfilesIndex>> GetSecurityProfilesAsync(CancellationToken cancellationToken)
        {
            ListReads++;
            return Reply(new SecurityProfilesIndex([new(RuleId, RuleTitle, "inventory")],
                _profile is { } profile ? [profile] : []));
        }

        public Task<SecurityProfilesResult<SecurityProfileDetail>> GetSecurityProfileAsync(Guid profileId, int offset,
            int limit, CancellationToken cancellationToken)
        {
            var profile = _profile!;
            var device = new SecurityProfileDevice(EndpointId, DeviceName, true,
                [new SecurityProfileRequirementResult(RuleId, "unmet", Now.AddMinutes(-3), Now.AddMinutes(-2), _exception)]);
            return Reply(new SecurityProfileDetail(profile, Now, [RuleId], offset, limit, profile.DeviceCount,
                profile.DeviceCount > 0 && offset == 0 ? [device] : []));
        }

        public Task<SecurityProfilesResult<SecurityProfileCandidates>> GetSecurityProfileCandidatesAsync(string search,
            CancellationToken cancellationToken)
        {
            LastSearch = search;
            return Reply(new SecurityProfileCandidates(_profile!.DeviceCount == 0 ? [new(EndpointId, DeviceName)] : [], false));
        }

        public Task<SecurityProfilesResult<SecurityProfileSummary>> CreateSecurityProfileAsync(SecurityProfileCreate request,
            CancellationToken cancellationToken)
        {
            Created = request;
            _profile = new SecurityProfileSummary(request.ProfileId, 1, request.Profile!.Name!, request.Profile.Description, false, 0, Now, Now);
            return Reply(_profile);
        }

        public Task<SecurityProfilesResult<SecurityProfileSummary>> UpdateSecurityProfileAsync(Guid profileId, SecurityProfileUpdate request,
            CancellationToken cancellationToken)
        {
            Updated = request;
            var input = request.Profile!;
            _profile = _profile! with { Version = _profile!.Version + 1, Name = input.Name!, Description = input.Description, Archived = input.Archived };
            return Reply(_profile);
        }

        public Task<SecurityProfilesResult<SecurityProfileSummary>> SetSecurityProfileAssignmentAsync(Guid profileId,
            SecurityProfileAssignmentWrite request, CancellationToken cancellationToken)
        {
            Assignment = request;
            if (!request.Assigned) _exception = null;
            _profile = _profile! with { Version = _profile!.Version + 1, DeviceCount = request.Assigned ? 1 : 0 };
            return Reply(_profile);
        }

        public Task<SecurityProfilesResult<SecurityProfileSummary>> SetSecurityProfileExceptionAsync(Guid profileId,
            SecurityProfileExceptionWrite request, CancellationToken cancellationToken)
        {
            ExceptionWrite = request;
            _exception = request.Exception is { } input ? new(input.Reason!, input.ExpiresOn, Now, Actor, null, null, "active")
                : _exception! with { State = "revoked", RevokedBy = Actor, RevokedUtc = Now };
            _profile = _profile! with { Version = _profile!.Version + 1 };
            return Reply(_profile);
        }

        private static Task<SecurityProfilesResult<T>> Reply<T>(T value) where T : class =>
            Task.FromResult(new SecurityProfilesResult<T>(SecurityProfilesOutcome.Success, value));
    }
}
