using System.ComponentModel;
using System.Globalization;
using SentinelAI.Contracts.SecurityProfiles;
using static SentinelAI.Localization.Localizer;

namespace SentinelAI.Desktop.Foundation;

public sealed record SecurityProfileRow(SecurityProfileSummary Profile, string StateText, string DeviceCountText);

public sealed record SecurityProfileDeviceRow(SecurityProfileDevice Device, string StateText, IReadOnlyList<SecurityProfileRequirementRow> Requirements);

public sealed record SecurityProfileRequirementRow(Guid EndpointId, string RuleId, string Title, string AssessmentText,
    string EvidenceText, string ExceptionText, bool CanEditException, bool CanRevokeException);

public sealed class SecurityProfileRuleOption(string ruleId, string title, bool selected) : INotifyPropertyChanged
{
    private bool _selected = selected;

    public string RuleId { get; } = ruleId;
    public string Title { get; } = title;

    public bool IsSelected
    {
        get => _selected;
        set
        {
            if (_selected == value) return;
            _selected = value;
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(IsSelected)));
        }
    }

    public event PropertyChangedEventHandler? PropertyChanged;
}

public sealed partial class SecurityProfilesViewModel
{
    private string ControlTitle(string ruleId) => _controls.FirstOrDefault(control => control.RuleId == ruleId) is { } control
        ? T(control.Title) : ruleId;

    private static SecurityProfileRow ProfileRow(SecurityProfileSummary profile) => new(profile,
        profile.Archived ? T("Profile archived") : T("Profile active"), F("Assigned computers {0}", profile.DeviceCount));

    private SecurityProfileDeviceRow DeviceRow(SecurityProfileDevice device, bool archived) => new(device,
        device.Active ? T("Active enrollment") : T("Device retired"),
        Array.AsReadOnly(device.Requirements.Select(requirement => RequirementRow(device, requirement, archived)).ToArray()));

    private SecurityProfileRequirementRow RequirementRow(SecurityProfileDevice device, SecurityProfileRequirementResult requirement, bool archived)
    {
        var evidence = requirement.CollectedUtc is { } collected && requirement.ReceivedUtc is { } received
            ? F("Collected {0} · received {1}", FormatUtc(collected), FormatUtc(received)) : string.Empty;
        var assessment = requirement.Status switch
        {
            "met" => T("Requirement met"),
            "unmet" => T("Requirement unmet"),
            "stale" => T("Measurement stale"),
            _ => T("No current measurement")
        };
        var canEdit = device.Active && !archived;
        return new(device.EndpointId, requirement.RuleId, ControlTitle(requirement.RuleId), assessment, evidence,
            FormatException(requirement.Exception), canEdit, canEdit && requirement.Exception is { State: not "revoked" });
    }

    private static string FormatException(SecurityProfileException? exception)
    {
        if (exception is null) return string.Empty;
        var state = exception.State switch
        {
            "active" => T("Active"),
            "expired" => T("Expired"),
            "revoked" => T("Revoked"),
            _ => T("Inactive")
        };
        var summary = F("Exception {0} · expires {1} UTC · granted by {2} at {3}", state,
            exception.ExpiresOn.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture), exception.GrantedBy, FormatUtc(exception.GrantedUtc));
        var reason = F("Reason {0}", exception.Reason);
        return exception.RevokedUtc is { } revoked
            ? string.Join('\n', summary, reason, F("Revoked by {0} at {1}", exception.RevokedBy, FormatUtc(revoked)))
            : string.Join('\n', summary, reason);
    }

    private static string FormatUtc(DateTimeOffset value) => value.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture);
}
