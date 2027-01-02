using System.Diagnostics;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Automation.Peers;
using System.Windows.Automation.Provider;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using SentinelAI.Contracts.OperatorAccess;
using SentinelAI.Desktop;
using SentinelAI.Desktop.Foundation;
using SentinelAI.Desktop.Views;
using SentinelAI.Localization;

internal static partial class Program
{
    private static async Task AccountsSessionsViewsAsync()
    {
        var previous = Localizer.Current;
        try
        {
            foreach (var language in new[] { UiLanguage.English, UiLanguage.Polish })
            {
                Localizer.Use(language);
                await AccountsSessionsViewAsync(language);
            }
        }
        finally { Localizer.Use(previous); }
    }

    private static async Task AccountsSessionsViewAsync(UiLanguage language)
    {
        using var shell = new ShellViewModel(new FakeCoreClient(), "operator-accounts-test");
        using var auth = new AuthenticationViewModel(new FakeAuthenticationClient { AllowSignIn = true },
            new FakeAdministratorSetup { Created = true });
        var client = new NativeOperatorAccountsClient();
        using var model = new AccountsSessionsViewModel(client);
        var bindingSource = PresentationTraceSources.DataBindingSource;
        var previousLevel = bindingSource.Switch.Level;
        using var bindings = new BindingTrace();
        bindingSource.Switch.Level = SourceLevels.Warning;
        bindingSource.Listeners.Add(bindings);
        var window = new MainWindow(shell, auth, null, null, null, null, null, null, null, accountsSessions: model)
        {
            Width = 640,
            Height = 480
        };
        try
        {
            window.Show();
            await WaitForAsync(() => auth.State == AuthenticationState.SignedOut, "The accounts fixture did not reach sign-in.");
            auth.Username = NativeOperatorAccountsClient.Owner.Username;
            await auth.SignInAsync(NativeOperatorAccountsClient.SyntheticPassword.AsMemory());
            await WaitForAsync(() => auth.IsSignedIn, "The accounts fixture did not reach the administrator workspace.");

            var page = shell.Pages.Single(item => item.Id == PageId.AccountsSessions);
            shell.CurrentPage = page;
            await WaitForAsync(() => model.Accounts.Count == 1, "The accounts workspace did not load at navigation.");
            await FlushAsync();
            var view = Descendants<AccountsSessionsView>(window).Single();
            var title = language == UiLanguage.Polish ? "Konta i sesje" : "Accounts and sessions";
            var heading = AccountControl<TextBlock>(view, "PageHeading");
            Ensure(heading.IsVisible && heading.Text == title && page.Title == title &&
                UIElementAutomationPeer.CreatePeerForElement(heading)?.GetName() == title,
                "The account view did not expose a localized and accessible heading.");
            var scroll = AccountControl<ScrollViewer>(view, "AccountsSessionsScroll");
            Ensure(scroll.ViewportWidth > 0 && scroll.ViewportHeight > 0 && scroll.ScrollableWidth == 0,
                $"The accounts view overflowed its 640×480 viewport in {language}.");
            var rows = AccountControl<ItemsControl>(view, "AccountsRows");
            Ensure(Descendants<TextBlock>(rows).Any(text => text.Text.Contains("2026-12-04 12:35:40 UTC", StringComparison.Ordinal)),
                "The list did not show the latest successful sign-in.");

            await InvokeAccountButtonAsync(window, view, "AccountsOpen");
            Ensure(AccountControl<TextBlock>(view, "AccountsOwnerNotice").IsVisible &&
                !AccountControl<ComboBox>(view, "AccountsEditRole").IsEnabled &&
                !AccountControl<CheckBox>(view, "AccountsEnabled").IsEnabled &&
                AccountControl<Button>(view, "AccountsRevoke").IsEnabled,
                "The original administrator could change immutable access or could not revoke their own sessions.");
            await InvokeAccountButtonAsync(window, view, "AccountsDetailBack");
            await InvokeAccountButtonAsync(window, view, "AccountsNew");

            var username = AccountControl<TextBox>(view, "AccountsUsername");
            username.SetCurrentValue(TextBox.TextProperty, "native-tech");
            username.GetBindingExpression(TextBox.TextProperty)?.UpdateSource();
            var role = AccountControl<ComboBox>(view, "AccountsCreateRole");
            role.SetCurrentValue(Selector.SelectedValueProperty, OperatorAccessContract.Technician);
            role.GetBindingExpression(Selector.SelectedValueProperty)?.UpdateSource();
            var password = AccountControl<PasswordBox>(view, "AccountsCreatePassword");
            using (var accessibleInput = password.SecurePassword)
            {
                Ensure(accessibleInput.Length == 0 && password.MaxLength == OperatorAccessContract.MaximumPasswordLength &&
                    !string.IsNullOrWhiteSpace(UIElementAutomationPeer.CreatePeerForElement(password)?.GetName()),
                    "The initial password box was prefilled, unbounded or lacked an accessible name.");
            }
            password.Password = NativeOperatorAccountsClient.SyntheticPassword;
            await InvokeAccountButtonAsync(window, view, "AccountsCreate");
            await WaitForAsync(() => model.SelectedAccount?.Username == "native-tech", "Creating a technician did not open its account.");
            using (var cleared = password.SecurePassword)
                Ensure(cleared.Length == 0 && client.PasswordMatched && model.SelectedAccount?.Account.Role == OperatorAccessContract.Technician,
                    "The initial password was retained or the account request lost its role or password.");
            Ensure(scroll.ScrollableWidth == 0, "The detail view overflowed horizontally.");

            var display = AccountControl<TextBox>(view, "AccountsDisplayName");
            display.SetCurrentValue(TextBox.TextProperty, "Alex");
            display.GetBindingExpression(TextBox.TextProperty)?.UpdateSource();
            Ensure(model.DraftDisplayName == "Alex" && model.CanSaveAccess, "Display name editing was unavailable.");
            var enabled = AccountControl<CheckBox>(view, "AccountsEnabled");
            enabled.SetCurrentValue(ToggleButton.IsCheckedProperty, false);
            enabled.GetBindingExpression(ToggleButton.IsCheckedProperty)?.UpdateSource();
            await InvokeAccountButtonAsync(window, view, "AccountsSaveAccess");
            await WaitForAsync(() => model.SelectedAccount?.Account is { Enabled: false, DisplayName: "Alex" }, "The account state was not saved.");

            await InvokeAccountButtonAsync(window, view, "AccountsResetMfa");
            Ensure(AccountControl<TextBlock>(view, "AccountsConfirmationText").IsVisible && client.MfaResets == 0,
                "The MFA action ran without confirmation or did not show its impact.");
            await InvokeAccountButtonAsync(window, view, "AccountsCancel");
            Ensure(!model.ShowsConfirmation && client.MfaResets == 0, "Canceling confirmation reset MFA.");
            await InvokeAccountButtonAsync(window, view, "AccountsResetMfa");
            await InvokeAccountButtonAsync(window, view, "AccountsConfirm");
            await WaitForAsync(() => client.MfaResets == 1 && model.SelectedAccount?.Account.Version == 3,
                "Confirming the reset did not publish the updated account.");

            auth.SignOut();
            await FlushAsync();
            Ensure(!view.IsVisible && model.Accounts.Count == 0 && model.SelectedAccount is null,
                "Signing out retained account data in the workspace.");
            Ensure(bindings.Messages.Count == 0, "Native account bindings produced warnings/errors: " + string.Join(Environment.NewLine, bindings.Messages));
        }
        finally
        {
            bindingSource.Listeners.Remove(bindings);
            bindingSource.Switch.Level = previousLevel;
            if (window.IsVisible) window.Close();
        }
    }

    private static T AccountControl<T>(DependencyObject view, string id) where T : FrameworkElement =>
        Descendants<T>(view).Single(control => AutomationProperties.GetAutomationId(control) == id);

    private static async Task InvokeAccountButtonAsync(Window window, FrameworkElement view, string id)
    {
        var button = AccountControl<Button>(view, id);
        button.BringIntoView();
        await FlushAsync();
        AssertInsideWindow(window, button);
        var peer = UIElementAutomationPeer.CreatePeerForElement(button);
        Ensure(button.IsVisible && button.IsEnabled && peer is not null && !string.IsNullOrWhiteSpace(peer.GetName()) &&
            peer.GetPattern(PatternInterface.Invoke) is IInvokeProvider,
            "An account action was unavailable or lacked an accessible name: " + id);
        ((IInvokeProvider)peer!.GetPattern(PatternInterface.Invoke)).Invoke();
        await FlushAsync();
    }

    private sealed class NativeOperatorAccountsClient : IAccountsSessionsClient
    {
        public const string SyntheticPassword = "synthetic-operator-password";
        public static readonly OperatorAccountSummary Owner =
            new(Guid.Parse("76e1df5d-f722-47ef-98ae-f5049225f1b3"), "local-owner", OperatorAccessContract.Administrator, true, true,
                "optional", 1, 1, new DateTimeOffset(2026, 12, 4, 12, 35, 40, TimeSpan.Zero));
        private OperatorAccountSummary? _technician;
        public int MfaResets { get; private set; }
        public bool PasswordMatched { get; private set; }

        public Task<ComputerEnrollmentResult<OperatorAccountList>> ListAccountsAsync(CancellationToken cancellationToken) =>
            Saved(new OperatorAccountList(_technician is { } account ? [Owner, account] : [Owner]));

        public Task<ComputerEnrollmentResult<OperatorAccountSummary>> CreateAccountAsync(string username, string role,
            ReadOnlyMemory<char> password, CancellationToken cancellationToken)
        {
            PasswordMatched = password.Span.SequenceEqual(SyntheticPassword);
            var account = new OperatorAccountSummary(Guid.NewGuid(), username, role, false, true, "enrollmentRequired", 1, 0);
            _technician = account;
            return Saved(account);
        }

        public Task<ComputerEnrollmentResult<OperatorAccountSummary>> UpdateAccountAsync(Guid accountId, OperatorAccountUpdate update,
            CancellationToken cancellationToken) =>
            Mutate(accountId, update.ExpectedVersion, account => account with { Role = update.Role!, Enabled = update.Enabled!.Value, DisplayName = update.DisplayName });

        public Task<ComputerEnrollmentResult<OperatorAccountSummary>> ResetAccountPasswordAsync(Guid accountId, long version,
            ReadOnlyMemory<char> password, CancellationToken cancellationToken) =>
            throw new InvalidOperationException("The view unexpectedly reset the password.");

        public Task<ComputerEnrollmentResult<OperatorAccountSummary>> ResetAccountMfaAsync(Guid accountId, long version,
            CancellationToken cancellationToken)
        {
            MfaResets++;
            return Mutate(accountId, version, account => account with { MfaState = "enrollmentRequired" });
        }

        public Task<ComputerEnrollmentResult<OperatorAccountSummary>> RevokeAccountSessionsAsync(Guid accountId, long version,
            CancellationToken cancellationToken) =>
            throw new InvalidOperationException("The view unexpectedly revoked sessions.");

        private Task<ComputerEnrollmentResult<OperatorAccountSummary>> Mutate(Guid id, long version,
            Func<OperatorAccountSummary, OperatorAccountSummary> change)
        {
            if (_technician is not { } account || id != account.AccountId || version != account.Version)
                return Task.FromResult(new ComputerEnrollmentResult<OperatorAccountSummary>(ComputerEnrollmentOutcome.Conflict));
            var updated = change(account) with { Version = version + 1 };
            _technician = updated;
            return Saved(updated);
        }

        private static Task<ComputerEnrollmentResult<T>> Saved<T>(T value) where T : class =>
            Task.FromResult(new ComputerEnrollmentResult<T>(ComputerEnrollmentOutcome.Success, value));
    }
}
