using System.Windows;
using System.Windows.Automation;
using System.Windows.Automation.Peers;
using System.Windows.Automation.Provider;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using SentinelAI.Contracts.OperatorAccess;
using SentinelAI.Desktop;
using SentinelAI.Desktop.Foundation;
using SentinelAI.Desktop.Views;
using SentinelAI.Localization;

internal static partial class Program
{
    private static async Task OperatorAuthenticationViewsAsync()
    {
        var previous = Localizer.Current;
        try
        {
            await OperatorAuthenticationViewAsync(UiLanguage.English, OperatorRole.Reader, MfaChallengeMode.Enroll);
            await OperatorAuthenticationViewAsync(UiLanguage.Polish, OperatorRole.Reader, MfaChallengeMode.Enroll);
            await OperatorAuthenticationViewAsync(UiLanguage.Polish, OperatorRole.Technician, MfaChallengeMode.Verify);
        }
        finally { Localizer.Use(previous); }
    }

    private static async Task OperatorAuthenticationViewAsync(UiLanguage language, OperatorRole role, MfaChallengeMode mode)
    {
        Localizer.Use(language);
        using var shell = new ShellViewModel(new FakeCoreClient(), "operator-authentication-test");
        var client = new NativeOperatorAuthenticationClient(role, mode);
        using var auth = new AuthenticationViewModel(client, new FakeAdministratorSetup { Created = true });
        using var devices = new DevicesViewModel(new NativeDeviceClient());
        var enrollmentClient = new NativeEnrollmentClient();
        using var enrollment = new ComputerEnrollmentViewModel(enrollmentClient);
        var window = new MainWindow(shell, auth, devices, null, null, null, null, null, null, computerEnrollment: enrollment)
        {
            Width = 640, Height = 480
        };
        try
        {
            window.Show();
            await WaitForAsync(() => auth.State == AuthenticationState.SignedOut, "The MFA fixture did not reach sign-in.");
            var view = RequireControl<AuthenticationView>(window, "AuthenticationPanel");
            var workspace = RequireControl<ContentControl>(window, "PageContent");
            var nav = RequireControl<ListBox>(window, "NavigationList");
            var status = OperatorAuthControl<TextBlock>(view, "AuthenticationStatusText");
            var checkAgain = OperatorAuthControl<Button>(view, "RefreshAuthenticationButton");
            shell.CurrentPage = shell.Pages.Single(page => page.Id == PageId.Settings);
            auth.Username = NativeOperatorAuthenticationClient.Username;
            var password = OperatorAuthControl<PasswordBox>(view, "AuthenticationPassword");
            password.Password = "Synthetic-Operator-Password!";
            var signIn = OperatorAuthControl<Button>(view, "SignInButton");
            var enrollMfa = OperatorAuthControl<CheckBox>(view, "AuthenticationEnrollMfa");
            window.Activate();
            await FlushAsync();
            Ensure(Keyboard.Focus(password) == password && password.MoveFocus(new TraversalRequest(FocusNavigationDirection.Next)) && signIn.IsKeyboardFocused,
                "A single Tab from the password did not focus sign-in.");
            Ensure(signIn.MoveFocus(new TraversalRequest(FocusNavigationDirection.Next)) && enrollMfa.IsKeyboardFocused,
                "The optional MFA enrollment was not reachable after sign-in by keyboard.");
            var panel = OperatorAuthControl<Expander>(view, "AuthenticationChangePassword");
            panel.IsExpanded = true;
            await FlushAsync();
            var newPassword = OperatorAuthControl<PasswordBox>(view, "AuthenticationNewPassword");
            var confirmation = OperatorAuthControl<PasswordBox>(view, "AuthenticationConfirmPassword");
            newPassword.Password = confirmation.Password = "Synthetic-replacement!";
            panel.IsExpanded = false;
            Ensure(newPassword.Password.Length == 0 && confirmation.Password.Length == 0,
                "Collapsing the change form kept replacement credentials.");
            await InvokeOperatorAuthAsync(window, view, "SignInButton");
            Ensure(auth.HasMfaChallenge && !workspace.IsVisible && !nav.IsEnabled && password.Password.Length == 0,
                "Password acceptance exposed a workspace or retained the password before MFA.");

            var code = OperatorAuthControl<PasswordBox>(view, "AuthenticationMfaCode");
            var verify = OperatorAuthControl<Button>(view, "AuthenticationVerifyMfa");
            var expectedLabel = mode == MfaChallengeMode.Enroll ? Localizer.T("Authenticator code") : Localizer.T("Authenticator or recovery code");
            Ensure(code.IsVisible && code.MaxLength >= 35 && UIElementAutomationPeer.CreatePeerForElement(code)?.GetName() == expectedLabel,
                "The MFA field was inaccessible or could not accept recovery codes.");
            var secret = OperatorAuthControl<TextBlock>(view, "AuthenticationMfaSecret");
            var recovery = OperatorAuthControl<TextBlock>(view, "AuthenticationRecoveryCodes");
            var setupInstructions = OperatorAuthControl<TextBlock>(view, "AuthenticationMfaSetupInstructions");
            if (mode == MfaChallengeMode.Enroll)
            {
                var instructions = language == UiLanguage.Polish
                    ? "Użyj aplikacji uwierzytelniającej z możliwością wyboru ustawień. Wybierz kody czasowe (TOTP), SHA-256, 8 cyfr i okres 30 sekund. Wpisz ten klucz konfiguracji."
                    : "Use a configurable authenticator app. Choose time-based codes (TOTP), SHA-256, 8 digits and a 30-second period. Enter this setup key.";
                Ensure(setupInstructions.IsVisible && setupInstructions.Text == instructions,
                    "Enrollment did not display the full localized eight-digit TOTP profile.");
                Ensure(secret.IsVisible && secret.Text == NativeOperatorAuthenticationClient.Secret &&
                    recovery.IsVisible && recovery.Text.Contains(NativeOperatorAuthenticationClient.RecoveryCode, StringComparison.Ordinal) &&
                    !verify.IsEnabled, "Enrollment did not display temporary setup material or require saving the recovery codes.");
                var acknowledged = OperatorAuthControl<CheckBox>(view, "AuthenticationRecoveryCodesSaved");
                acknowledged.BringIntoView();
                await FlushAsync();
                AssertInsideWindow(window, acknowledged);
                acknowledged.SetCurrentValue(ToggleButton.IsCheckedProperty, true);
                acknowledged.GetBindingExpression(ToggleButton.IsCheckedProperty)?.UpdateSource();
            }
            else
            {
                Ensure(!setupInstructions.IsVisible && !secret.IsVisible && secret.Text.Length == 0 && !recovery.IsVisible && recovery.Text.Length == 0,
                    "An ordinary MFA prompt rendered enrollment secrets.");
            }

            code.Password = "12345678";
            await InvokeOperatorAuthAsync(window, view, "AuthenticationVerifyMfa");
            await WaitForAsync(() => auth.IsSignedIn, "The WPF verification did not complete.");
            await FlushAsync();
            Ensure(client.LastChallengeId == client.ChallengeId && client.SawExpectedCode && code.Password.Length == 0 &&
                secret.Text.Length == 0 && recovery.Text.Length == 0,
                "The proof lost its challenge identity or retained MFA secrets after sign-in.");
            Ensure(workspace.IsVisible && nav.IsEnabled && shell.CurrentPage.Id == PageId.Devices &&
                nav.Items.Cast<NavigationPage>().All(page => page.Id is not (PageId.Settings or PageId.AccountsSessions)) &&
                nav.Items.Cast<NavigationPage>().Any(page => page.Id == PageId.ResponseCases) == (role == OperatorRole.Technician),
                "The restricted sign-in did not replace the retained administrator selection and navigation.");
            var roleLabel = role == OperatorRole.Technician ? Localizer.T("Technician") : Localizer.T("Reader");
            var identity = OperatorAuthControl<TextBlock>(view, "AdministratorNameText");
            Ensure(identity.IsVisible && identity.TextTrimming == TextTrimming.CharacterEllipsis &&
                UIElementAutomationPeer.CreatePeerForElement(identity)?.GetName() == NativeOperatorAuthenticationClient.Username &&
                OperatorAuthControl<TextBlock>(view, "OperatorRoleText").Text == roleLabel,
                "The session header lost the operator's complete accessible name or localized role.");
            AssertInsideWindow(window, identity);
            Ensure(workspace.ActualHeight > view.ActualHeight && !status.IsVisible && !checkAgain.IsVisible,
                "The completed sign-in form took up space in the signed-in workspace at 640×480.");
            var deviceView = Descendants<DevicesView>(workspace).Single();
            Ensure(!OperatorAuthControl<Expander>(deviceView, "AddComputersExpander").IsVisible && enrollmentClient.OptionsCalls == 0,
                "Desktop exposed or queried administrator computer enrollment in a restricted session.");

            Ensure(OperatorAuthControl<Button>(view, "MySessions").IsVisible, "The session menu was hidden.");
            var security = new SessionSecurityWindow(auth, client) { Owner = window };
            security.Show();
            await FlushAsync();
            Ensure(OperatorAuthControl<ItemsControl>(security, "SessionList").Items.Count == 1 &&
                !OperatorAuthControl<Button>(security, "RotateRecoveryCodes").IsEnabled,
                "The security window lost its session or allowed stale recovery-code replacement.");
            security.Close();
            await FlushAsync();
            await InvokeOperatorAuthAsync(window, view, "SignOutButton");
            Ensure(!workspace.IsVisible && !nav.IsEnabled && client.RevocationCalls == 1 && auth.Role is null,
                "Native sign-out retained operator authorization or skipped Core revocation.");
        }
        finally
        {
            if (window.IsVisible) window.Close();
        }
    }

    private static T OperatorAuthControl<T>(DependencyObject view, string id) where T : FrameworkElement =>
        Descendants<T>(view).Single(control => AutomationProperties.GetAutomationId(control) == id);

    private static async Task InvokeOperatorAuthAsync(Window window, FrameworkElement view, string id)
    {
        var button = OperatorAuthControl<Button>(view, id);
        button.BringIntoView();
        await FlushAsync();
        AssertInsideWindow(window, button);
        var pattern = UIElementAutomationPeer.CreatePeerForElement(button)?.GetPattern(PatternInterface.Invoke);
        Ensure(button.IsVisible && button.IsEnabled && pattern is IInvokeProvider, "Operator authentication action is not accessible: " + id);
        ((IInvokeProvider)pattern!).Invoke();
        await FlushAsync();
    }

    private sealed class NativeOperatorAuthenticationClient(OperatorRole role, MfaChallengeMode mode) : IAuthenticationClient, ISessionSecurityClient
    {
        public const string Username = "synthetic-operator-with-a-long-local-username-for-testing-the-session-header";
        public const string Secret = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567ABCDEFGHIJKLMNOPQRSA";
        public const string RecoveryCode = "01234567-89ABCDEF-01234567-89ABCDEF";
        public Guid ChallengeId { get; } = Guid.NewGuid();
        public Guid LastChallengeId { get; private set; }
        public bool SawExpectedCode { get; private set; }
        public int RevocationCalls { get; private set; }

        public Task<AuthenticationResult> SignInAsync(string username, ReadOnlyMemory<char> password, CancellationToken token) =>
            Task.FromResult(new AuthenticationResult(AuthenticationOutcome.MfaRequired, Challenge: new MfaChallenge(ChallengeId, mode,
                DateTimeOffset.UtcNow.AddMinutes(2), mode == MfaChallengeMode.Enroll ? Secret : null,
                mode == MfaChallengeMode.Enroll ? [RecoveryCode] : null)));

        public Task<AuthenticationResult> CompleteMfaAsync(Guid challengeId, ReadOnlyMemory<char> code, CancellationToken token)
        {
            LastChallengeId = challengeId;
            SawExpectedCode = code.Span.SequenceEqual("12345678");
            return Task.FromResult(new AuthenticationResult(AuthenticationOutcome.Authenticated, Username, role));
        }

        public Task<ComputerEnrollmentResult<OperatorSessionList>> ReadSessionsAsync(CancellationToken token)
        {
            var now = DateTimeOffset.UtcNow;
            return Task.FromResult(new ComputerEnrollmentResult<OperatorSessionList>(ComputerEnrollmentOutcome.Success,
                new(1, true, false, [new(Guid.NewGuid(), now.AddMinutes(-6), now.AddMinutes(9), true)])));
        }

        public Task<ComputerEnrollmentOutcome> RevokeSessionAsync(Guid reference, CancellationToken token) =>
            throw new InvalidOperationException();
        public Task<ComputerEnrollmentOutcome> RevokeAllAsync(long version, CancellationToken token) =>
            throw new InvalidOperationException();
        public Task<ComputerEnrollmentResult<OperatorRecoverySet>> ReplaceCodesAsync(long version, CancellationToken token) =>
            throw new InvalidOperationException();

        public Task<SessionResult> ValidateSessionAsync(CancellationToken token) =>
            Task.FromResult(new SessionResult(SessionStatus.Authenticated, Username, role));

        public Task SignOutAsync(CancellationToken token)
        {
            RevocationCalls++;
            return Task.CompletedTask;
        }

        public void SignOut() { }
        public void Dispose() { }
    }
}
