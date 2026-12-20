using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Markup;
using SentinelAI.Desktop.Foundation;
using SentinelAI.Localization;

namespace SentinelAI.Desktop.Views;

public partial class SecurityProfilesView : UserControl
{
    public SecurityProfilesView()
    {
        InitializeComponent();
        ExceptionExpiryPicker.Language = XmlLanguage.GetLanguage(Localizer.Current == UiLanguage.Polish ? "pl-PL" : "en-US");
    }

    private SecurityProfilesViewModel? Model => IsLoaded && IsVisible ? DataContext as SecurityProfilesViewModel : null;

    private async void OnLoadPolicy(object sender, RoutedEventArgs e)
    {
        if (Model is { } model) await model.LoadPolicyAsync();
    }

    private async void OnSavePolicy(object sender, RoutedEventArgs e)
    {
        if (Model is { } model) await model.SavePolicyAsync(reset: false);
    }

    private async void OnResetPolicy(object sender, RoutedEventArgs e)
    {
        if (Model is { } model) await model.SavePolicyAsync(reset: true);
    }

    private async void OnRefresh(object sender, RoutedEventArgs e)
    {
        if (Model is { } model) await model.RefreshAsync();
    }

    private async void OnOpenProfile(object sender, RoutedEventArgs e)
    {
        if (Model is not { } model || sender is not Button { Tag: Guid profileId }) return;
        var opening = model.OpenProfileAsync(profileId);
        PageScroller.ScrollToTop();
        await opening;
        if (ReferenceEquals(Model, model) && model.HasDetail) BackButton.Focus();
    }

    private async void OnBack(object sender, RoutedEventArgs e)
    {
        if (Model is not { } model) return;
        PageScroller.ScrollToTop();
        await model.BackAsync();
        if (ReferenceEquals(Model, model) && model.ShowsList) NewProfileButton.Focus();
    }

    private void OnBeginCreate(object sender, RoutedEventArgs e)
    {
        if (Model is not { } model) return;
        model.BeginCreate();
        FocusProfileEditor(model);
    }

    private void OnBeginEdit(object sender, RoutedEventArgs e)
    {
        if (Model is not { } model) return;
        model.BeginEdit();
        FocusProfileEditor(model);
    }

    private void FocusProfileEditor(SecurityProfilesViewModel model)
    {
        if (!model.IsEditingProfile) return;
        PageScroller.ScrollToTop();
        ProfileNameBox.Focus();
    }

    private void OnCancelProfileEdit(object sender, RoutedEventArgs e)
    {
        if (Model is not { } model) return;
        model.CancelProfileEdit();
        if (model.ShowsList) NewProfileButton.Focus();
        else EditProfileButton.Focus();
    }

    private async void OnSaveProfile(object sender, RoutedEventArgs e)
    {
        if (Model is not { } model) return;
        await model.SaveProfileAsync();
        if (ReferenceEquals(Model, model) && model.HasDetail && !model.IsEditingProfile) EditProfileButton.Focus();
    }

    private async void OnPrevious(object sender, RoutedEventArgs e)
    {
        if (Model is { } model) await model.PreviousAsync();
    }

    private async void OnNext(object sender, RoutedEventArgs e)
    {
        if (Model is { } model) await model.NextAsync();
    }

    private async void OnSearchCandidates(object sender, RoutedEventArgs e)
    {
        if (Model is { } model) await model.SearchCandidatesAsync();
    }

    private async void OnCandidateQueryKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key != Key.Enter || Model is not { CanSearchCandidates: true } model) return;
        e.Handled = true;
        await model.SearchCandidatesAsync();
    }

    private async void OnAssign(object sender, RoutedEventArgs e)
    {
        if (Model is { } model && sender is Button { Tag: Guid endpointId }) await model.AssignAsync(endpointId);
    }

    private async void OnUnassign(object sender, RoutedEventArgs e)
    {
        if (Model is { } model && sender is Button { Tag: Guid endpointId }) await model.UnassignAsync(endpointId);
    }

    private void OnBeginException(object sender, RoutedEventArgs e)
    {
        if (Model is not { } model || sender is not Button { Tag: SecurityProfileRequirementRow row }) return;
        model.BeginException(row.EndpointId, row.RuleId);
        if (!model.IsEditingException) return;
        PageScroller.ScrollToTop();
        ExceptionReasonBox.Focus();
    }

    private void OnCancelException(object sender, RoutedEventArgs e)
    {
        if (Model is not { } model) return;
        model.CancelException();
        if (model.HasDetail && !model.IsEditingException) BackButton.Focus();
    }

    private async void OnSaveException(object sender, RoutedEventArgs e)
    {
        if (Model is not { } model) return;
        await model.SaveExceptionAsync();
        if (ReferenceEquals(Model, model) && model.HasDetail && !model.IsEditingException) BackButton.Focus();
    }

    private async void OnRevokeException(object sender, RoutedEventArgs e)
    {
        if (Model is { } model && sender is Button { Tag: SecurityProfileRequirementRow row })
            await model.RevokeExceptionAsync(row.EndpointId, row.RuleId);
    }
}
