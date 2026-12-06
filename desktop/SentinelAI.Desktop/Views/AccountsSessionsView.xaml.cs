using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using SentinelAI.Contracts.OperatorAccess;
using SentinelAI.Desktop.Foundation;

namespace SentinelAI.Desktop.Views;

public partial class AccountsSessionsView : UserControl
{
    public AccountsSessionsView()
    {
        InitializeComponent();
        NewUsername.MaxLength = 64;
        CreatePassword.MaxLength = ResetPassword.MaxLength = OperatorAccessContract.MaximumPasswordLength;
        DataContextChanged += (_, _) => ClearPasswords();
        IsVisibleChanged += (_, _) => { if (!IsVisible) ClearPasswords(); };
        Unloaded += (_, _) => ClearPasswords();
    }

    private AccountsSessionsViewModel? Model => DataContext as AccountsSessionsViewModel;

    private void OnBeginCreate(object sender, RoutedEventArgs e)
    {
        ClearPasswords();
        Model?.BeginCreate();
        PageScroller.ScrollToTop();
        NewUsername.Focus();
    }

    private void OnOpenAccount(object sender, RoutedEventArgs e)
    {
        ClearPasswords();
        if (sender is Button { Tag: OperatorAccountRow row })
        {
            Model?.OpenAccount(row);
            PageScroller.ScrollToTop();
        }
    }

    private void OnBack(object sender, RoutedEventArgs e)
    {
        ClearPasswords();
        Model?.Back();
        PageScroller.ScrollToTop();
    }

    private async void OnRefresh(object sender, RoutedEventArgs e)
    {
        ClearPasswords();
        if (Model is { } model) await model.RefreshAsync();
    }

    private async void OnCreate(object sender, RoutedEventArgs e)
    {
        if (Model is not { } model) return;
        await SubmitPasswordAsync(CreatePassword, model.CreateAsync);
        if (model.ShowsDetail) PageScroller.ScrollToTop();
    }

    private async void OnSaveAccess(object sender, RoutedEventArgs e)
    {
        ClearPasswords();
        if (Model is { } model) await model.SaveAccessAsync();
    }

    private async void OnResetPassword(object sender, RoutedEventArgs e)
    {
        if (Model is { } model) await SubmitPasswordAsync(ResetPassword, model.ResetPasswordAsync);
    }

    private void OnPromptMfaReset(object sender, RoutedEventArgs e)
    {
        ClearPasswords();
        Model?.PromptMfaReset();
        ConfirmationPanel.BringIntoView();
    }

    private void OnPromptRevocation(object sender, RoutedEventArgs e)
    {
        ClearPasswords();
        Model?.PromptRevocation();
        ConfirmationPanel.BringIntoView();
    }

    private async void OnConfirm(object sender, RoutedEventArgs e)
    {
        if (Model is { } model) await model.ConfirmAsync();
    }

    private void OnCancel(object sender, RoutedEventArgs e) => Model?.CancelConfirmation();

    private void ClearPasswords()
    {
        CreatePassword.Clear();
        ResetPassword.Clear();
    }

    private static async Task SubmitPasswordAsync(PasswordBox input, Func<ReadOnlyMemory<char>, Task> submit)
    {
        using var secret = input.SecurePassword;
        input.Clear();
        var characters = new char[secret.Length];
        var pointer = Marshal.SecureStringToGlobalAllocUnicode(secret);
        try
        {
            for (var index = 0; index < characters.Length; index++)
                characters[index] = (char)Marshal.ReadInt16(pointer, index * 2);
        }
        finally { Marshal.ZeroFreeGlobalAllocUnicode(pointer); }
        try { await submit(characters); }
        finally { Array.Clear(characters); }
    }
}
