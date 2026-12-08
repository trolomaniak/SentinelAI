using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Threading;
using SentinelAI.Desktop.Foundation;
using SentinelAI.Desktop.Services;
using static SentinelAI.Localization.Localizer;

namespace SentinelAI.Desktop.Views;

public partial class FleetView : UserControl
{
    private FleetGroupRow? _groupToDelete;

    public FleetView()
    {
        InitializeComponent();
        DataContextChanged += (_, _) => DisarmGroupDelete();
        Unloaded += (_, _) => DisarmGroupDelete();
    }

    private FleetViewModel? Model => DataContext as FleetViewModel;

    private async void OnApplySearch(object sender, RoutedEventArgs e)
    {
        if (Model is { CanRefresh: true } model) await model.ApplySearchAsync();
    }

    private async void OnRefresh(object sender, RoutedEventArgs e)
    {
        if (Model is { CanRefresh: true } model) await model.RefreshAsync();
    }

    private async void OnSearchKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key != Key.Enter || Model is not { CanRefresh: true } model) return;
        e.Handled = true;
        await model.ApplySearchAsync();
    }

    private async void OnPrevious(object sender, RoutedEventArgs e)
    {
        if (Model is { CanPrevious: true } model) await model.PreviousAsync();
    }

    private async void OnNext(object sender, RoutedEventArgs e)
    {
        if (Model is { CanNext: true } model) await model.NextAsync();
    }

    private void OnBeginGroup(object sender, RoutedEventArgs e)
    {
        if (Model is not { CanAdminister: true } model) return;
        DisarmGroupDelete();
        model.BeginNewGroup();
        Reveal(GroupEditor);
    }

    private void OnEditGroup(object sender, RoutedEventArgs e)
    {
        if (Model is not { CanAdminister: true } model || sender is not Button { Tag: FleetGroupRow row }) return;
        DisarmGroupDelete();
        model.EditGroup(row);
        Reveal(GroupEditor);
    }

    private void OnEditDevice(object sender, RoutedEventArgs e)
    {
        if (Model is not { CanAdminister: true } model || sender is not Button { Tag: FleetDeviceItem row }) return;
        DisarmGroupDelete();
        model.EditDevice(row);
        Reveal(DeviceEditor);
    }

    private async void OnSaveGroup(object sender, RoutedEventArgs e)
    {
        if (Model is { CanSaveGroup: true } model) await model.SaveGroupAsync();
    }

    private async void OnSaveDevice(object sender, RoutedEventArgs e)
    {
        if (Model is { CanSaveDevice: true } model) await model.SaveDeviceAsync();
    }

    private void OnCancelEdit(object sender, RoutedEventArgs e) => Model?.CancelEdit();

    private void OnArmGroupDelete(object sender, RoutedEventArgs e)
    {
        if (Model is not { CanAdminister: true } || sender is not Button { Tag: FleetGroupRow { CanDelete: true } row }) return;
        _groupToDelete = row;
        GroupDeletePrompt.Text = F("Delete the group {0}?", row.Name);
        GroupDeleteConfirmation.Visibility = Visibility.Visible;
        Reveal(GroupDeleteConfirmation);
    }

    private void OnCancelGroupDelete(object sender, RoutedEventArgs e) => DisarmGroupDelete();

    private async void OnConfirmGroupDelete(object sender, RoutedEventArgs e)
    {
        var target = _groupToDelete;
        DisarmGroupDelete();
        if (target is not null && Model is { CanAdminister: true } model) await model.DeleteGroupAsync(target);
    }

    private void DisarmGroupDelete()
    {
        _groupToDelete = null;
        GroupDeletePrompt.Text = string.Empty;
        GroupDeleteConfirmation.Visibility = Visibility.Collapsed;
    }

    private async void OnOpenDeployment(object sender, RoutedEventArgs e)
    {
        if (Model is not { CanAdminister: true } model) return;
        DisarmGroupDelete();
        var opening = model.OpenDeploymentAsync();
        Reveal(DeploymentPanel);
        await opening;
    }

    private void OnCloseDeployment(object sender, RoutedEventArgs e) => Model?.CloseDeployment();

    private async void OnIssueCodes(object sender, RoutedEventArgs e)
    {
        if (Model is not { CanIssueDeploymentCodes: true } model) return;
        await model.IssueDeploymentCodesAsync();
        if (model.Enrollment.IssuedCodes.Count > 0) Reveal(DeploymentCodesPanel);
    }

    private void OnCopyCodes(object sender, RoutedEventArgs e)
    {
        if (Model is { CanAdminister: true, IsDeploymentOpen: true } model)
            WindowsEnrollmentCodeActions.Copy(model.Enrollment);
    }

    private void OnSaveCodes(object sender, RoutedEventArgs e)
    {
        if (Model is { CanAdminister: true, IsDeploymentOpen: true } model)
            WindowsEnrollmentCodeActions.Save(Window.GetWindow(this), model.Enrollment);
    }

    private void Reveal(FrameworkElement section) => Dispatcher.BeginInvoke(DispatcherPriority.Loaded, () =>
    {
        if (section.IsVisible) section.BringIntoView();
    });
}
