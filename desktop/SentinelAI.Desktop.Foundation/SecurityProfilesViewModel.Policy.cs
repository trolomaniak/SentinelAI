using System.Globalization;
using SentinelAI.Contracts.SecurityEvents;
using SentinelAI.Contracts.SecurityProfiles;
using static SentinelAI.Localization.Localizer;

namespace SentinelAI.Desktop.Foundation;

public sealed partial class SecurityProfilesViewModel
{
    private RiskPolicyView? _policy;
    private RiskPolicyField? _selectedField;
    public bool CanLoadPolicy => Ready && ShowsList && client is IRiskPolicyClient;
    public bool CanEditPolicy => CanLoadPolicy && _selectedField is not null;
    public bool CanResetPolicy => CanEditPolicy && _selectedField!.Overridden;
    public IReadOnlyList<RiskPolicyField> PolicyFields => _policy?.Fields ?? [];
    public string PolicyValue { get; set; } = string.Empty;
    public string PolicyReason { get; set; } = string.Empty;
    public string PolicySummary => _selectedField is { } selection
        ? F("Current {0} · baseline {1} · revision {2}", selection.Value, selection.Baseline, _policy!.Revision) : string.Empty;
    public IReadOnlyList<string> PolicyHistory => _policy?.RecentChanges.Select(change =>
        $"{FormatUtc(change.ChangedUtc)} · {change.Actor} · {change.Key} · {change.Previous} → {change.Current} · {change.Rationale}").ToArray() ?? [];

    public RiskPolicyField? SelectedPolicyField
    {
        get => _selectedField;
        set
        {
            if (!CanLoadPolicy || value is null || value == _selectedField || !PolicyFields.Contains(value)) return;
            SelectPolicyField(value);
            Notify();
        }
    }

    private void SelectPolicyField(RiskPolicyField? field)
    {
        _selectedField = field;
        PolicyValue = field?.Value.ToString(CultureInfo.InvariantCulture) ?? string.Empty;
        PolicyReason = string.Empty;
    }

    private void ClearPolicy()
    {
        _policy = null;
        SelectPolicyField(null);
    }

    public Task LoadPolicyAsync()
    {
        lock (_gate)
        {
            if (!CanLoadPolicy || client is not IRiskPolicyClient policies) return Task.CompletedTask;
            return RunAsync(T("Loading risk policy…"), false, policies.ReadRiskPolicyAsync, PublishPolicy);
        }
    }

    public Task SavePolicyAsync(bool reset)
    {
        lock (_gate)
        {
            if (!CanEditPolicy || _selectedField is null || _policy is null || reset && !CanResetPolicy ||
                client is not IRiskPolicyClient policies) return Task.CompletedTask;
            var reason = PolicyReason.Trim();
            decimal value = 0;
            if (!SecurityEventContract.IsBoundedText(reason, SecurityProfileContract.MaximumReasonLength) ||
                !reset && (!decimal.TryParse(PolicyValue.Trim().Replace(',', '.'), NumberStyles.AllowDecimalPoint,
                    CultureInfo.InvariantCulture, out value) || value > 100m))
            {
                Feedback(T("Enter a reason and a valid nonnegative weight."));
                return Task.CompletedTask;
            }
            var edit = new RiskPolicyEdit(_policy.Revision, _policy.Fingerprint, _selectedField.Key, reset ? null : value, reason);
            return RunAsync(T("Saving risk policy…"), true, token => policies.EditRiskPolicyAsync(edit, token), result =>
            {
                PublishPolicy(result);
                if (result.Outcome == SecurityProfilesOutcome.Success) StatusText = T("Risk policy saved.");
            });
        }
    }

    private void PublishPolicy(SecurityProfilesResult<RiskPolicyView> result)
    {
        if (result is { Outcome: SecurityProfilesOutcome.Success, Value: { } view })
        {
            _policy = view;
            SelectPolicyField(view.Fields.FirstOrDefault(field => field.Key == _selectedField?.Key) ?? view.Fields[0]);
            return;
        }
        if (result.Outcome == SecurityProfilesOutcome.Rejected)
        {
            StatusText = T("Core rejected the policy. Check ranges, ordering and remaining risk signals.");
            return;
        }
        ClearPolicy();
        StatusText = result.Outcome == SecurityProfilesOutcome.Conflict
            ? T("The risk policy changed. Reload before editing.")
            : T("Risk policy unavailable. Reload to verify the current values.");
    }
}
