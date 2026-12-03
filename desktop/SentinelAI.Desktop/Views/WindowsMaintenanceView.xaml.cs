using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using SentinelAI.Desktop.Foundation;

namespace SentinelAI.Desktop.Views;

public partial class WindowsMaintenanceView : UserControl
{
    public WindowsMaintenanceView() => InitializeComponent();

    private WindowsMaintenanceViewModel? Model => DataContext as WindowsMaintenanceViewModel;

    private async void OnRefresh(object sender, RoutedEventArgs e) { if (Model is { } model) await model.RefreshAsync(); }
    private async void OnSearch(object sender, RoutedEventArgs e) { if (Model is { } model) await model.ApplySearchAsync(); }
    private async void OnPrevious(object sender, RoutedEventArgs e) { if (Model is { } model) await model.PreviousAsync(); }
    private async void OnNext(object sender, RoutedEventArgs e) { if (Model is { } model) await model.NextAsync(); }

    private async void OnSearchKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key != Key.Enter || Model is not { } model) return;
        e.Handled = true;
        await model.ApplySearchAsync();
    }

    private async void OnOpen(object sender, RoutedEventArgs e)
    {
        if (Model is not { } model || sender is not Button { Tag: WindowsMaintenanceDeviceRow row }) return;
        var read = model.OpenAsync(row);
        PageScroll.ScrollToTop();
        BackButton.Focus();
        await read;
    }

    private void OnBack(object sender, RoutedEventArgs e)
    {
        Model?.Back();
        PageScroll.ScrollToTop();
        SearchBox.Focus();
    }

    private void OnOpenCase(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: Guid caseId } && Window.GetWindow(this) is MainWindow shell)
            shell.OpenWindowsMaintenanceCase(caseId);
    }
}
