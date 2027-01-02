using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Markup;
using SentinelAI.Contracts.ResponseCases;
using SentinelAI.Desktop.Foundation;
using SentinelAI.Localization;

namespace SentinelAI.Desktop.Views;

public partial class ResponseCasesView : UserControl
{
    public ResponseCasesView()
    {
        InitializeComponent();
        var dateLanguage = XmlLanguage.GetLanguage(Localizer.Current == UiLanguage.Polish ? "pl-PL" : "en-US");
        CaseDueDatePicker.Language = dateLanguage;
        TaskDueDatePicker.Language = dateLanguage;
    }

    private ResponseCasesViewModel? Model => IsLoaded && IsVisible ? DataContext as ResponseCasesViewModel : null;

    private async void OnLoadAutomation(object sender, RoutedEventArgs e)
    {
        if (Model is { } model) await model.LoadAutomationAsync();
    }

    private async void OnSaveAutomation(object sender, RoutedEventArgs e)
    {
        if (Model is { } model) await model.SaveAutomationAsync();
    }

    private async void OnHistory(object sender, RoutedEventArgs e)
    {
        if (Model is { } model) await model.LoadHistoryAsync();
    }

    private async void OnOlderHistory(object sender, RoutedEventArgs e)
    {
        if (Model is { } model) await model.LoadHistoryAsync(older: true);
    }

    private async void OnRefresh(object sender, RoutedEventArgs e)
    {
        if (Model is { } model) await model.RefreshAsync();
    }

    private async void OnApplyFilters(object sender, RoutedEventArgs e)
    {
        if (Model is { } model) await model.ApplyFiltersAsync();
    }

    private async void OnQueryKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key != Key.Enter || Model is not { IsBusy: false } model) return;
        e.Handled = true;
        await model.ApplyFiltersAsync();
    }

    private async void OnPrevious(object sender, RoutedEventArgs e)
    {
        if (Model is { } model) await model.PreviousAsync();
    }

    private async void OnNext(object sender, RoutedEventArgs e)
    {
        if (Model is { } model) await model.NextAsync();
    }

    private async void OnOpenCase(object sender, RoutedEventArgs e)
    {
        if (Model is not { } model || sender is not Button { Tag: Guid caseId }) return;
        var open = model.OpenCaseAsync(caseId);
        if (model.IsDetailOpen) PageScroller.ScrollToTop();
        await open;
        if (ReferenceEquals(Model, model) && model.Detail?.Case.CaseId == caseId) BackButton.Focus();
    }

    private async void OnBack(object sender, RoutedEventArgs e)
    {
        if (Model is not { IsBusy: false } model) return;
        model.CloseDetail();
        PageScroller.ScrollToTop();
        await model.RefreshAsync();
        if (ReferenceEquals(Model, model) && model.ShowsList) NewCaseButton.Focus();
    }

    private async void OnReloadCase(object sender, RoutedEventArgs e)
    {
        if (Model is { } model) await model.ReloadCaseAsync();
    }

    private async void OnRequestVerification(object sender, RoutedEventArgs e)
    {
        if (Model is { } model && sender is Button { Tag: Guid alertId }) await model.RequestVerificationAsync(alertId);
    }

    private void OnBeginCreate(object sender, RoutedEventArgs e)
    {
        if (Model is not { } model) return;
        model.BeginCreate();
        if (model.IsCreating) CaseTitleBox.Focus();
    }

    private void OnBeginEditCase(object sender, RoutedEventArgs e)
    {
        if (Model is not { } model) return;
        model.BeginEditCase();
        if (model.IsEditingCase) CaseTitleBox.Focus();
    }

    private void OnCancelCaseEdit(object sender, RoutedEventArgs e)
    {
        if (Model is not { } model) return;
        model.CancelCaseEdit();
        if (model.ShowsList) NewCaseButton.Focus();
        else EditCaseButton.Focus();
    }

    private async void OnSaveCase(object sender, RoutedEventArgs e)
    {
        if (Model is not { } model) return;
        await model.SaveCaseAsync();
        if (ReferenceEquals(Model, model) && !model.IsEditingCase && model.HasDetail) EditCaseButton.Focus();
    }

    private void OnBeginTask(object sender, RoutedEventArgs e)
    {
        if (Model is not { } model) return;
        model.BeginTask();
        if (model.IsEditingTask) TaskTitleBox.Focus();
    }

    private void OnOpenTask(object sender, RoutedEventArgs e)
    {
        if (Model is not { } model || sender is not Button { Tag: Guid taskId }) return;
        model.OpenTask(taskId);
        if (model.IsEditingTask) TaskTitleBox.Focus();
    }

    private void OnCancelTaskEdit(object sender, RoutedEventArgs e)
    {
        if (Model is not { } model) return;
        model.CancelTaskEdit();
        NewTaskButton.Focus();
    }

    private async void OnSaveTask(object sender, RoutedEventArgs e)
    {
        if (Model is not { } model) return;
        await model.SaveTaskAsync();
        if (ReferenceEquals(Model, model) && !model.IsEditingTask && model.HasDetail) NewTaskButton.Focus();
    }

    private async void OnAddComment(object sender, RoutedEventArgs e)
    {
        if (Model is { } model) await model.AddCommentAsync();
    }

    private async void OnAddLink(object sender, RoutedEventArgs e)
    {
        if (Model is { } model) await model.SetLinkAsync();
    }

    private async void OnRemoveLink(object sender, RoutedEventArgs e)
    {
        if (Model is { } model && sender is Button { Tag: ResponseCaseLink link }) await model.RemoveLinkAsync(link);
    }
}
