using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using Microsoft.Win32;
using SentinelAI.Desktop.Foundation;
using static SentinelAI.Localization.Localizer;

namespace SentinelAI.Desktop.Views;

public partial class DevicesView : UserControl
{
    // The endpoint whose removal the open confirmation is for: it never carries over to another device.
    private Guid? _removalArmedFor;
    private Guid? _shownDetail;

    public DevicesView()
    {
        InitializeComponent();
        DataContextChanged += (_, e) =>
        {
            if (e.OldValue is DevicesViewModel previous) previous.PropertyChanged -= OnModelChanged;
            if (IsLoaded && e.NewValue is DevicesViewModel next) next.PropertyChanged += OnModelChanged;
            _shownDetail = null;
            DisarmRemoval();
            if (IsLoaded) OnModelChanged(this, new System.ComponentModel.PropertyChangedEventArgs(null));
        };
        Loaded += (_, _) =>
        {
            if (Model is { } model)
            {
                model.PropertyChanged -= OnModelChanged;
                model.PropertyChanged += OnModelChanged;
            }
            OnModelChanged(this, new System.ComponentModel.PropertyChangedEventArgs(null));
        };
        Unloaded += (_, _) =>
        {
            if (Model is { } model) model.PropertyChanged -= OnModelChanged;
            _shownDetail = null;
        };
    }

    // The view model notifies from its own continuations; the view changes only on its dispatcher.
    private void OnModelChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (!Dispatcher.CheckAccess()) { Dispatcher.BeginInvoke(new Action(() => OnModelChanged(sender, e))); return; }
        if (!IsLoaded) return;
        var shown = Model?.Detail?.EndpointId;
        if (_removalArmedFor is { } armed && shown != armed) DisarmRemoval();
        if (shown != _shownDetail)
        {
            _shownDetail = shown;
            Enrollment?.DismissError();
            // TASK-030: the vulnerabilities of exactly the computer shown.
            if (Vulnerabilities is { } vulnerabilities)
            {
                if (shown is { } endpointId) _ = vulnerabilities.LoadAsync(endpointId);
                else vulnerabilities.Clear();
            }
            if (DefenderDetections is { } defender)
            {
                if (shown is { } endpointId) _ = defender.LoadAsync(endpointId);
                else defender.Clear();
            }
        }
    }

    private void DisarmRemoval()
    {
        _removalArmedFor = null;
        RemoveComputerConfirmation.Visibility = Visibility.Collapsed;
    }

    private DevicesViewModel? Model => DataContext as DevicesViewModel;
    private ComputerEnrollmentViewModel? Enrollment => Window.GetWindow(this) is MainWindow
        { DataContext: ShellViewModel { CanAdminister: true } } window ? window.ComputerEnrollment : null;
    private DefenderDetectionsViewModel? DefenderDetections => (Window.GetWindow(this) as MainWindow)?.DefenderDetections;
    private DeviceVulnerabilitiesViewModel? Vulnerabilities => (Window.GetWindow(this) as MainWindow)?.DeviceVulnerabilities;

    private async void OnAddComputersExpanded(object sender, RoutedEventArgs e)
    {
        if (Enrollment is { } enrollment) await enrollment.LoadAsync();
    }

    private async void OnCreateCodes(object sender, RoutedEventArgs e)
    {
        if (Enrollment is { } enrollment) await enrollment.IssueAsync();
    }

    private void OnCopyCodes(object sender, RoutedEventArgs e)
    {
        if (Enrollment is not { IssuedCodesText.Length: > 0 } enrollment) return;
        // The codes are secrets: keep them out of Windows clipboard history and cloud clipboard sync.
        var data = new DataObject(DataFormats.UnicodeText, enrollment.IssuedCodesText);
        foreach (var format in new[] { "CanIncludeInClipboardHistory", "CanUploadToCloudClipboard" })
            data.SetData(format, new MemoryStream(BitConverter.GetBytes(0)));
        data.SetData("ExcludeClipboardContentFromMonitorProcessing", new MemoryStream(BitConverter.GetBytes(0)));
        Clipboard.SetDataObject(data, copy: true);
    }

    // One small ".sentinelai-enroll" file per code in a folder the administrator chooses.
    private void OnSaveCodes(object sender, RoutedEventArgs e)
    {
        if (Enrollment is not { IssuedCodes.Count: > 0 } enrollment) return;
        var dialog = new OpenFolderDialog { Title = T("Choose a folder for the enrollment code files") };
        if (dialog.ShowDialog(Window.GetWindow(this)) != true) return;
        try
        {
            EnrollmentCodeFiles.Write(dialog.FolderName, enrollment.IssuedCodes);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            MessageBox.Show(Window.GetWindow(this), T("The code files could not be saved there. Choose another folder."), "SentinelAI",
                MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private async void OnRevokeCode(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: Guid id } && Enrollment is { } enrollment) await enrollment.RevokeAsync(id);
    }

    private void OnRemoveComputer(object sender, RoutedEventArgs e)
    {
        if (Enrollment is null || Model?.Detail is not { } detail) return;
        _removalArmedFor = detail.EndpointId;
        RemoveComputerConfirmation.Visibility = Visibility.Visible;
    }

    private void OnCancelRemoveComputer(object sender, RoutedEventArgs e) => DisarmRemoval();

    private async void OnConfirmRemoveComputer(object sender, RoutedEventArgs e)
    {
        var armed = _removalArmedFor;
        DisarmRemoval();
        if (Model is not { Detail: { } detail } model || detail.EndpointId != armed || Enrollment is not { } enrollment) return;
        if (!await enrollment.RemoveComputerAsync(detail.EndpointId)) return;
        model.CloseDetail();
        PageScroller.ScrollToTop();
        await model.RefreshAsync();
    }

    private async void OnRefreshDefender(object sender, RoutedEventArgs e)
    {
        if (DefenderDetections is { } defender) await defender.RefreshAsync();
    }

    private async void OnPreviousDefenderPage(object sender, RoutedEventArgs e)
    {
        if (DefenderDetections is { } defender) await defender.PreviousPageAsync();
    }

    private async void OnNextDefenderPage(object sender, RoutedEventArgs e)
    {
        if (DefenderDetections is { } defender) await defender.NextPageAsync();
    }

    private async void OnOpenDefenderTimeline(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded || DefenderDetections is not { } defender ||
            sender is not Button { DataContext: DefenderDetectionRow { CanOpenTimeline: true, DetectionId: { } detectionId } }) return;
        await defender.OpenTimelineAsync(detectionId);
        if (IsLoaded && defender.TimelineDetectionId == detectionId) DefenderTimelineHeading.BringIntoView();
    }

    private void OnCloseDefenderTimeline(object sender, RoutedEventArgs e) => DefenderDetections?.CloseTimeline();

    private async void OnCreateDefenderCase(object sender, RoutedEventArgs e)
    {
        if (IsLoaded && Window.GetWindow(this)?.DataContext is ShellViewModel { CanEditTriage: true } &&
            DefenderDetections is { } defender) await defender.CreateResponseCaseAsync();
    }

    private void OnOpenDefenderResponseCase(object sender, RoutedEventArgs e)
    {
        if (IsLoaded && Window.GetWindow(this) is MainWindow window && DefenderDetections?.ResponseCaseId is { } caseId)
            window.OpenDefenderResponseCase(caseId);
    }

    private async void OnPreviousDefenderTimelinePage(object sender, RoutedEventArgs e)
    {
        if (IsLoaded && DefenderDetections is { } defender) await defender.PreviousTimelinePageAsync();
    }

    private async void OnNextDefenderTimelinePage(object sender, RoutedEventArgs e)
    {
        if (IsLoaded && DefenderDetections is { } defender) await defender.NextTimelinePageAsync();
    }

    private async void OnRefresh(object sender, RoutedEventArgs e)
    {
        if (Model is { } model) await model.RefreshAsync();
    }

    private void OnClearFilters(object sender, RoutedEventArgs e)
    {
        if (Model is not { } model) return;
        model.SearchText = string.Empty;
        model.HealthFilter = DeviceHealthFilter.All;
    }

    private async void OnOpenDetail(object sender, RoutedEventArgs e) => await OpenSelectedDeviceAsync();

    private async void OnRowDoubleClick(object sender, MouseButtonEventArgs e)
    {
        // Double-clicking a header or empty space must not open a stale selection.
        if (e.ChangedButton == MouseButton.Left && e.OriginalSource is DependencyObject source &&
            ItemsControl.ContainerFromElement(DevicesGrid, source) is DataGridRow { Item: DeviceRow device } && Model is { } model)
            await OpenDeviceAsync(model, device);
    }

    private Task OpenSelectedDeviceAsync() => Model is { SelectedDevice: { } selected } model
        ? OpenDeviceAsync(model, selected)
        : Task.CompletedTask;

    private Task OpenDeviceAsync(DevicesViewModel model, DeviceRow device)
    {
        var operation = model.OpenDetailAsync(device.EndpointId);
        PageScroller.ScrollToTop();
        return operation;
    }

    private void OnBack(object sender, RoutedEventArgs e)
    {
        DisarmRemoval();
        Model?.CloseDetail();
        PageScroller.ScrollToTop();
    }

    private void OnPreviousPage(object sender, RoutedEventArgs e)
    {
        if (Model is { CanPreviousPage: true } model) model.PageIndex--;
    }

    private void OnNextPage(object sender, RoutedEventArgs e)
    {
        if (Model is { CanNextPage: true } model) model.PageIndex++;
    }

    private void OnViewSizeChanged(object sender, SizeChangedEventArgs e)
    {
        // An outer page scroll remains usable in short windows while the finite
        // DataGrid viewport preserves native recycling row virtualization.
        DevicesGrid.Height = Math.Max(160, e.NewSize.Height - PageHeader.ActualHeight - ListToolbar.ActualHeight - ListPaging.ActualHeight - 24);
    }
}
