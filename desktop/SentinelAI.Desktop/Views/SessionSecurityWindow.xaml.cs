using System.ComponentModel;
using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using SentinelAI.Desktop.Foundation;
using static SentinelAI.Localization.Localizer;

namespace SentinelAI.Desktop.Views;

public partial class SessionSecurityWindow : Window
{
    private readonly AuthenticationViewModel _auth;
    private readonly ISessionSecurityClient _client;
    private readonly CancellationTokenSource _lifetime = new();
    private long _version;

    public SessionSecurityWindow(AuthenticationViewModel auth, ISessionSecurityClient client)
    {
        InitializeComponent();
        _auth = auth;
        _client = client;
        _auth.PropertyChanged += OnAuthenticationChanged;
        Loaded += OnRefresh;
        Closed += (_, _) =>
        {
            _auth.PropertyChanged -= OnAuthenticationChanged;
            _lifetime.Cancel();
            Codes.Text = "";
            Sessions.ItemsSource = null;
            _lifetime.Dispose();
        };
    }

    private void OnAuthenticationChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (!_auth.IsSignedIn) Dispatcher.InvokeAsync(() => { if (IsLoaded) Close(); });
    }

    private async void OnRefresh(object sender, RoutedEventArgs e) => await RunAsync(ReadAsync);

    private async Task ReadAsync(CancellationToken token)
    {
        Sessions.ItemsSource = null;
        Rotate.IsEnabled = RevokeAll.IsEnabled = false;
        var result = await _client.ReadSessionsAsync(token);
        if (token.IsCancellationRequested || !Accept(result.Outcome) || result.Value is not { } page) return;
        _version = page.Version;
        Sessions.ItemsSource = page.Items.Select(item => new
        {
            item.Reference,
            Description = (item.Current ? T("This session") : T("Other session")) + " · " +
                F("Signed in {0} · Expires {1}", Format(item.IssuedUtc), Format(item.ExpiresUtc)),
            ShowRevoke = item.Current ? Visibility.Collapsed : Visibility.Visible
        }).ToArray();
        RevokeAll.IsEnabled = true;
        Rotate.IsEnabled = page.MfaConfigured && page.Recent;
        Hint.Text = !page.MfaConfigured ? T("Set up MFA at sign-in to use recovery codes.") :
            !page.Recent ? T("Sign out and sign in again before making this security change.") :
            T("Replacing recovery codes invalidates all previous codes immediately.");
    }

    private static string Format(DateTimeOffset utc) =>
        utc.ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture);

    private async void OnRevoke(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: Guid reference }) return;
        await RunAsync(async token =>
        {
            var result = await _client.RevokeSessionAsync(reference, token);
            if (!token.IsCancellationRequested && Accept(result)) await ReadAsync(token);
        });
    }

    private async void OnRevokeAll(object sender, RoutedEventArgs e)
    {
        if (!Confirm(T("End every session, including this one?"))) return;
        await RunAsync(async token =>
        {
            var result = await _client.RevokeAllAsync(_version, token);
            if (token.IsCancellationRequested || !Accept(result)) return;
            _auth.SignOut();
            Close();
        });
    }

    private async void OnRotate(object sender, RoutedEventArgs e)
    {
        if (!Confirm(T("Replace all recovery codes now? Save the new codes before closing this window."))) return;
        await RunAsync(async token =>
        {
            var result = await _client.ReplaceCodesAsync(_version, token);
            if (token.IsCancellationRequested || !Accept(result.Outcome) || result.Value is not { } set) return;
            Sessions.ItemsSource = null;
            Rotate.IsEnabled = RevokeAll.IsEnabled = false;
            Hint.Text = T("Save these one-time codes securely now. Closing or refreshing clears the list.");
            Codes.Text = string.Join(Environment.NewLine, set.RecoveryCodes);
            Codes.BringIntoView();
        });
    }

    private bool Confirm(string message) => MessageBox.Show(this, message, Title, MessageBoxButton.YesNo,
        MessageBoxImage.Warning, MessageBoxResult.No) == MessageBoxResult.Yes && IsLoaded && _auth.IsSignedIn;

    private bool Accept(ComputerEnrollmentOutcome outcome)
    {
        if (!_auth.IsSignedIn || outcome is ComputerEnrollmentOutcome.Unauthenticated or ComputerEnrollmentOutcome.UntrustedConnection)
        {
            _auth.SignOut();
            Close();
            return false;
        }
        Status.Text = outcome switch
        {
            ComputerEnrollmentOutcome.Success => "",
            ComputerEnrollmentOutcome.RecentSignInRequired => T("Sign out and sign in again before making this security change."),
            _ => T("Session information changed or is unavailable. Refresh to try again.")
        };
        return outcome == ComputerEnrollmentOutcome.Success;
    }

    private async Task RunAsync(Func<CancellationToken, Task> work)
    {
        if (!IsLoaded || !Actions.IsEnabled || !_auth.IsSignedIn) return;
        var token = _lifetime.Token;
        Actions.IsEnabled = false;
        Codes.Text = Status.Text = "";
        try { await work(token); }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        finally { if (!token.IsCancellationRequested) Actions.IsEnabled = true; }
    }
}
