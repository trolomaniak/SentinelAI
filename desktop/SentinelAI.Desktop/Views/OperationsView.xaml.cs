using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using SentinelAI.Desktop.Foundation;
using static SentinelAI.Localization.Localizer;

namespace SentinelAI.Desktop.Views;

public partial class OperationsView : UserControl
{
    private (OperationsTargetChoice Device, OperationsKindChoice Kind)? _checkedAction;
    private (OperationsTargetChoice Case, long PolicyVersion, string Preview)? _reviewedTicket;

    public OperationsView()
    {
        InitializeComponent();
        DataContextChanged += (_, _) => DiscardInputs();
        IsVisibleChanged += (_, _) => { if (!IsVisible) DiscardInputs(); };
        Unloaded += (_, _) => DiscardInputs();
    }

    private OperationsViewModel? Model => DataContext as OperationsViewModel;

    private async void OnRefresh(object sender, RoutedEventArgs e)
    {
        DiscardInputs();
        if (Model is { CanRefresh: true } model) await model.RefreshAsync();
    }

    private async void OnSearchDevices(object sender, RoutedEventArgs e)
    {
        DisarmConfirmations();
        if (Model is { CanRefresh: true } model) await model.SearchDevicesAsync();
    }

    private async void OnSearchCases(object sender, RoutedEventArgs e)
    {
        DisarmConfirmations();
        if (Model is { CanRefresh: true } model) await model.SearchCasesAsync();
    }

    private async void OnPreviousDevices(object sender, RoutedEventArgs e)
    {
        DisarmConfirmations();
        if (Model is { CanPreviousDevices: true } model) await model.PreviousDevicesAsync();
    }

    private async void OnNextDevices(object sender, RoutedEventArgs e)
    {
        DisarmConfirmations();
        if (Model is { CanNextDevices: true } model) await model.NextDevicesAsync();
    }

    private async void OnPreviousCases(object sender, RoutedEventArgs e)
    {
        DisarmConfirmations();
        if (Model is { CanPreviousCases: true } model) await model.PreviousCasesAsync();
    }

    private async void OnNextCases(object sender, RoutedEventArgs e)
    {
        DisarmConfirmations();
        if (Model is { CanNextCases: true } model) await model.NextCasesAsync();
    }

    private async void OnPreviousActions(object sender, RoutedEventArgs e)
    {
        if (Model is { CanPreviousActions: true } model) await model.PreviousActionsAsync();
    }

    private async void OnNextActions(object sender, RoutedEventArgs e)
    {
        if (Model is { CanNextActions: true } model) await model.NextActionsAsync();
    }

    private async void OnPreviousDeliveries(object sender, RoutedEventArgs e)
    {
        if (Model is { CanPreviousDeliveries: true } model) await model.PreviousDeliveriesAsync();
    }

    private async void OnNextDeliveries(object sender, RoutedEventArgs e)
    {
        if (Model is { CanNextDeliveries: true } model) await model.NextDeliveriesAsync();
    }

    private void OnTabChanged(object sender, SelectionChangedEventArgs e)
    {
        if (IsLoaded && ReferenceEquals(sender, e.Source)) DiscardInputs();
    }

    private void OnTargetChanged(object sender, SelectionChangedEventArgs e)
    {
        if (IsLoaded) DisarmConfirmations();
    }

    private void OnSettingsEdit(object sender, RoutedEventArgs e)
    {
        if (IsLoaded) DisarmConfirmations();
    }

    private void OnSettingsCollapsed(object sender, RoutedEventArgs e) => ClearProtectedInputs();

    private void OnReviewAction(object sender, RoutedEventArgs e)
    {
        DisarmConfirmations();
        if (Model is not { CanRunAction: true, SelectedDevice: { } device, SelectedAction: { } kind }) return;
        _checkedAction = (device, kind);
        ActionPrompt.Text = F("Run {0} for {1}?", kind.Label, device.Label);
        ActionConfirmation.Visibility = Visibility.Visible;
        Reveal(ConfirmAction);
    }

    private async void OnConfirmAction(object sender, RoutedEventArgs e)
    {
        var request = _checkedAction;
        DisarmConfirmations();
        if (request is { } reviewed && Model is { CanRunAction: true } model &&
            Equals(reviewed.Device, model.SelectedDevice) && Equals(reviewed.Kind, model.SelectedAction))
            await model.RunActionAsync();
    }

    private void OnReviewTicket(object sender, RoutedEventArgs e)
    {
        DisarmConfirmations();
        if (Model is not
            {
                CanSendTicket: true, SelectedCase: { } responseCase, TicketPolicyVersion: { } policyVersion,
                TicketPreview: { Length: > 0 } preview
            }) return;
        _reviewedTicket = (responseCase, policyVersion, preview);
        TicketPrompt.Text = preview;
        TicketConfirmation.Visibility = Visibility.Visible;
        Reveal(ConfirmTicket);
    }

    private async void OnConfirmTicket(object sender, RoutedEventArgs e)
    {
        var request = _reviewedTicket;
        DisarmConfirmations();
        if (request is { } reviewed && Model is { CanSendTicket: true } model &&
            Equals(reviewed.Case, model.SelectedCase) && reviewed.PolicyVersion == model.TicketPolicyVersion &&
            reviewed.Preview == model.TicketPreview)
            await model.SendTicketAsync();
    }

    private void OnCancelReview(object sender, RoutedEventArgs e) => DisarmConfirmations();

    private async void OnSaveSettings(object sender, RoutedEventArgs e)
    {
        DisarmConfirmations();
        char[] destination = [], secret = [];
        Task? save = null;
        try
        {
            if (Model is { CanSaveTicketSettings: true } model)
            {
                destination = Consume(TicketDestinationInput);
                secret = Consume(TicketSecretInput);
                // The transport serializes these write-only values before returning the pending operation.
                save = model.SaveTicketSettingsAsync(destination, secret);
            }
        }
        finally
        {
            Array.Clear(destination);
            Array.Clear(secret);
            ClearProtectedInputs();
        }
        if (save is not null) await save;
    }

    private static char[] Consume(PasswordBox box)
    {
        using var value = box.SecurePassword;
        if (value.Length == 0) return [];
        var pointer = Marshal.SecureStringToGlobalAllocUnicode(value);
        try
        {
            var characters = new char[value.Length];
            Marshal.Copy(pointer, characters, 0, characters.Length);
            return characters;
        }
        finally { Marshal.ZeroFreeGlobalAllocUnicode(pointer); }
    }

    private void DiscardInputs()
    {
        DisarmConfirmations();
        ClearProtectedInputs();
    }

    private void ClearProtectedInputs()
    {
        TicketDestinationInput.Clear();
        TicketSecretInput.Clear();
    }

    private void DisarmConfirmations()
    {
        _checkedAction = null;
        _reviewedTicket = null;
        ActionPrompt.Text = TicketPrompt.Text = string.Empty;
        ActionConfirmation.Visibility = TicketConfirmation.Visibility = Visibility.Collapsed;
    }

    private void Reveal(Button button) => Dispatcher.BeginInvoke(DispatcherPriority.Loaded, () =>
    {
        if (button.IsVisible) button.BringIntoView();
    });
}
