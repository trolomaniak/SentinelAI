using System.Windows;
using System.Windows.Controls;
using SentinelAI.Desktop.Foundation;

namespace SentinelAI.Desktop.Views;

public partial class AuditDiagnosticsView : UserControl
{
    public AuditDiagnosticsView() => InitializeComponent();

    private async void OnRefresh(object sender, RoutedEventArgs e)
    {
        if (IsVisible && DataContext is AuditViewModel { CanRefresh: true } model)
            await model.RefreshAsync();
    }

    private async void OnLoadMore(object sender, RoutedEventArgs e)
    {
        if (IsVisible && DataContext is AuditViewModel { CanLoadMore: true } model)
            await model.LoadMoreAsync();
    }

    private async void OnSaveDiagnostics(object sender, RoutedEventArgs e)
    {
        if (IsVisible && DataContext is AuditViewModel { CanSaveDiagnostics: true } model)
            await model.SaveDiagnosticsAsync();
    }
}
