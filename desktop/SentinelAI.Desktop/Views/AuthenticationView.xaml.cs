using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using SentinelAI.Desktop.Foundation;
using SentinelAI.Desktop.Services;
using static SentinelAI.Localization.Localizer;

namespace SentinelAI.Desktop.Views;

public partial class AuthenticationView : UserControl
{
    public static readonly DependencyProperty SetupOnlyProperty = DependencyProperty.Register(nameof(SetupOnly), typeof(bool), typeof(AuthenticationView), new PropertyMetadata(false));
    public bool SetupOnly { get => (bool)GetValue(SetupOnlyProperty); set => SetValue(SetupOnlyProperty, value); }
    private AuthenticationViewModel? _model;

    public AuthenticationView()
    {
        InitializeComponent();
        ChangePasswordPanel.Collapsed += (_, _) =>
        {
            NewPasswordInput.Clear();
            ConfirmPasswordInput.Clear();
        };
        DataContextChanged += OnContextChanged;
        Unloaded += (_, _) => ClearInputs();
    }

    private void OnContextChanged(object sender, DependencyPropertyChangedEventArgs e)
    {
        if (_model is not null) _model.PropertyChanged -= OnModelChanged;
        _model = e.NewValue as AuthenticationViewModel;
        if (_model is not null) _model.PropertyChanged += OnModelChanged;
        ClearInputs();
    }

    private void OnModelChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(AuthenticationViewModel.State))
        {
            // Clear once per state notification, before the next input opportunity.
            // The same update also notifies IsSignedIn, after fresh input may arrive.
            if (Dispatcher.CheckAccess()) ClearInputs();
            else Dispatcher.InvokeAsync(ClearInputs);
        }
    }

    private async void OnSignIn(object sender, RoutedEventArgs e)
    {
        if (ChangePasswordPanel.IsExpanded)
            await SubmitAsync(PasswordInput, (_, current) =>
                SubmitAsync(NewPasswordInput, (_, next) =>
                    SubmitAsync(ConfirmPasswordInput, (model, confirmation) => model.SignInAsync(current, next, confirmation))));
        else
            await SubmitAsync(PasswordInput, static (model, value) => model.SignInAsync(value));
    }
    private async void OnCreateAdministrator(object sender, RoutedEventArgs e) =>
        await SubmitAsync(PasswordInput, static (model, value) => model.CreateAdministratorAsync(value));
    private async void OnVerifyMfa(object sender, RoutedEventArgs e) =>
        await SubmitAsync(MfaCodeInput, static (model, value) => model.CompleteMfaAsync(value));
    private async void OnMfaCodeKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key != Key.Enter || _model?.CanSubmitMfa != true) return;
        e.Handled = true;
        await SubmitAsync(MfaCodeInput, static (model, value) => model.CompleteMfaAsync(value));
    }
    private void OnCancelMfa(object sender, RoutedEventArgs e)
    {
        ClearInputs();
        _model?.CancelMfa();
    }

    private async Task SubmitAsync(PasswordBox input, Func<AuthenticationViewModel, ReadOnlyMemory<char>, Task> submit)
    {
        if (_model is not { } model) return;
        using var secret = input.SecurePassword;
        input.Clear();
        var characters = new char[secret.Length];
        var pointer = Marshal.SecureStringToGlobalAllocUnicode(secret);
        try
        {
            for (var index = 0; index < characters.Length; index++) characters[index] = (char)Marshal.ReadInt16(pointer, index * 2);
        }
        finally { Marshal.ZeroFreeGlobalAllocUnicode(pointer); }
        try { await submit(model, characters); }
        finally { Array.Clear(characters); }
    }

    private void ClearInputs()
    {
        PasswordInput.Clear();
        NewPasswordInput.Clear();
        ConfirmPasswordInput.Clear();
        ChangePasswordPanel.IsExpanded = false;
        MfaCodeInput.Clear();
    }

    private void OnSessions(object sender, RoutedEventArgs e)
    {
        if (_model is { SessionSecurity: { } client } model)
            new SessionSecurityWindow(model, client) { Owner = Window.GetWindow(this) }.ShowDialog();
    }

    private async void OnSignOut(object sender, RoutedEventArgs e)
    {
        ClearInputs();
        if (_model is { } model) await model.SignOutAsync();
    }
    private async void OnRefresh(object sender, RoutedEventArgs e)
    {
        ClearInputs();
        if (_model is not null) await _model.InitializeAsync();
    }
    private void OnRecovery(object sender, RoutedEventArgs e)
    {
        ClearInputs();
        if (!new WindowsBackupRecoveryLauncher().Open()) MessageBox.Show(T("Recovery could not be opened. Run the installed SentinelAI as a Windows administrator and try again."), "SentinelAI", MessageBoxButton.OK, MessageBoxImage.Information);
    }
    private void OnElevatedSetup(object sender, RoutedEventArgs e)
    {
        ClearInputs();
        if (!WindowsCoreServices.OpenElevatedSetup())
            MessageBox.Show(T("Initial setup needs administrator permission. You can try again when ready."), "SentinelAI", MessageBoxButton.OK, MessageBoxImage.Information);
    }
}
