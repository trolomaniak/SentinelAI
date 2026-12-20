using System.ComponentModel;
using SentinelAI.Contracts.SecurityEvents;
using SentinelAI.Contracts.SecurityProfiles;
using static SentinelAI.Localization.Localizer;

namespace SentinelAI.Desktop.Foundation;

public sealed partial class SecurityProfilesViewModel(ISecurityProfilesClient client) : INotifyPropertyChanged, IDisposable
{
    private const int PageSize = SecurityProfileContract.DefaultLimit;
    private readonly object _gate = new();
    private CancellationTokenSource? _operation;
    private bool _active;
    private bool _disposed;
    private bool _writing;
    private bool _needsReload;
    private Guid? _profileId;
    private Guid? _createId;
    private SecurityProfileCreate? _pendingCreate;
    private (Guid EndpointId, string RuleId)? _exceptionTarget;
    private IReadOnlyList<SecurityProfileControl> _controls = [];

    public event PropertyChangedEventHandler? PropertyChanged;
    public event EventHandler? SessionExpired;

    public IReadOnlyList<SecurityProfileRow> Profiles { get; private set; } = [];
    public IReadOnlyList<string> RequirementTitles { get; private set; } = [];
    public IReadOnlyList<SecurityProfileDeviceRow> Devices { get; private set; } = [];
    public IReadOnlyList<SecurityProfileCandidate> Candidates { get; private set; } = [];
    public IReadOnlyList<SecurityProfileRuleOption> RuleOptions { get; private set; } = [];
    public SecurityProfileDetail? Detail { get; private set; }
    public bool CandidatesHaveMore { get; private set; }
    public string CandidateQuery { get; set; } = string.Empty;
    public bool IsBusy => _operation is not null;
    public bool ShowsList => _profileId is null && !IsEditingProfile;
    public bool HasDetail => Detail is not null;
    public bool IsEditingProfile { get; private set; }
    public bool IsCreating => _createId is not null;
    public bool IsEditingException => _exceptionTarget is not null;
    public bool CanCreate => Ready && ShowsList && _controls.Count > 0;
    public bool CanEditProfile => CanWrite && !IsEditingProfile && !IsEditingException;
    public bool CanSaveProfile => Ready && IsEditingProfile && (IsCreating || CanWrite);
    public bool CanEditProfileFields => Ready && IsEditingProfile && _pendingCreate is null;
    public bool CanSetArchived => CanEditProfileFields && Detail?.Profile.DeviceCount == 0;
    public bool CanPagePrevious => Ready && Detail is { Offset: > 0 } && !IsEditingProfile && !IsEditingException;
    public bool CanPageNext => Ready && Detail is { } detail && detail.Offset + detail.Limit < detail.Total && !IsEditingProfile && !IsEditingException;
    public bool CanManageAssignments => CanWrite && Detail?.Profile.Archived == false && !IsEditingProfile && !IsEditingException;
    public bool CanSearchCandidates => CanManageAssignments;
    public bool CanSaveException => CanWrite && Detail?.Profile.Archived == false && IsEditingException;
    public string ProfileName { get; set; } = string.Empty;
    public string ProfileDescription { get; set; } = string.Empty;
    public bool ProfileArchived { get; set; }
    public string ExceptionScopeText { get; private set; } = string.Empty;
    public string ExceptionReason { get; set; } = string.Empty;
    public DateTime? ExceptionExpiresOn { get; set; }
    public string StatusText { get; private set; } = string.Empty;
    public string AssignmentPageText => Detail is { Devices.Count: > 0 } detail
        ? F("Computers {0}–{1} of {2}", detail.Offset + 1, detail.Offset + detail.Devices.Count, detail.Total) : string.Empty;
    public string EvaluatedText => Detail is { } detail ? F("Assessed at {0}", FormatUtc(detail.EvaluatedUtc)) : string.Empty;

    private bool Ready => _active && !_disposed && !IsBusy;
    private bool CanWrite => Ready && !_needsReload && Detail is not null;

    public Task RefreshAsync()
    {
        lock (_gate)
        {
            if (_disposed || IsBusy || IsCreating) return Task.CompletedTask;
            _active = true;
            return _profileId is { } id ? LoadProfileAsync(id, Detail?.Offset ?? 0) : LoadIndexAsync();
        }
    }

    public Task OpenProfileAsync(Guid profileId)
    {
        lock (_gate)
        {
            if (!_active || _disposed || _writing || !Profiles.Any(row => row.Profile.ProfileId == profileId)) return Task.CompletedTask;
            AbortOperation();
            return LoadProfileAsync(profileId, 0);
        }
    }

    public Task BackAsync()
    {
        lock (_gate)
        {
            if (!_active || _disposed || _writing) return Task.CompletedTask;
            AbortOperation();
            ResetSelection();
            return LoadIndexAsync();
        }
    }

    public void BeginCreate()
    {
        lock (_gate)
        {
            if (!CanCreate) return;
            _createId = Guid.NewGuid();
            BeginProfileDraft(null);
        }
    }

    public void BeginEdit()
    {
        lock (_gate)
        {
            if (CanEditProfile) BeginProfileDraft(Detail);
        }
    }

    public void CancelProfileEdit()
    {
        lock (_gate)
        {
            if (!Ready || !IsEditingProfile) return;
            ResetProfileDraft();
            Feedback(string.Empty);
        }
    }

    public Task SaveProfileAsync()
    {
        lock (_gate)
        {
            if (!CanSaveProfile) return Task.CompletedTask;
            if (_pendingCreate is { } pending) return CreateAsync(pending);

            var name = ProfileName.Trim();
            var description = ProfileDescription.Trim();
            var rules = RuleOptions.Where(option => option.IsSelected).Select(option => option.RuleId).ToArray();
            if (!SecurityEventContract.IsBoundedText(name, SecurityProfileContract.MaximumNameLength) ||
                description.Length > 0 && !SecurityEventContract.IsBoundedText(description, SecurityProfileContract.MaximumDescriptionLength) ||
                rules.Length == 0)
            {
                Feedback(T("Enter a profile name and select at least one requirement."));
                return Task.CompletedTask;
            }
            if (ProfileArchived && Detail?.Profile.DeviceCount > 0)
            {
                Feedback(T("Unassign all computers before archiving."));
                return Task.CompletedTask;
            }
            var input = new SecurityProfileInput(name, description.Length == 0 ? null : description, rules, !IsCreating && ProfileArchived);
            if (_createId is { } id) return CreateAsync(new(id, input));

            var detail = Detail!;
            return SaveAsync(detail.Profile.ProfileId, detail.Profile.Version, detail.Offset, token => client.UpdateSecurityProfileAsync(
                detail.Profile.ProfileId, new(detail.Profile.Version, input), token));
        }
    }

    public Task PreviousAsync()
    {
        lock (_gate) return CanPagePrevious ? LoadProfileAsync(_profileId!.Value, Math.Max(0, Detail!.Offset - PageSize)) : Task.CompletedTask;
    }

    public Task NextAsync()
    {
        lock (_gate) return CanPageNext ? LoadProfileAsync(_profileId!.Value, Detail!.Offset + PageSize) : Task.CompletedTask;
    }

    public Task SearchCandidatesAsync()
    {
        lock (_gate)
        {
            if (!CanSearchCandidates) return Task.CompletedTask;
            var query = CandidateQuery.Trim();
            if (query.Length > 0 && !SecurityEventContract.IsBoundedText(query, SecurityProfileContract.MaximumSearchLength))
            {
                Feedback(T("Enter a valid computer name or ID."));
                return Task.CompletedTask;
            }
            ClearCandidates(resetQuery: false);
            return RunAsync(T("Searching unassigned computers…"), false, token => client.GetSecurityProfileCandidatesAsync(query, token), result =>
            {
                if (CandidateQuery.Trim() != query) return;
                if (result is { Outcome: SecurityProfilesOutcome.Success, Value: { } candidates })
                {
                    Candidates = candidates.Items;
                    CandidatesHaveMore = candidates.HasMore;
                    if (Candidates.Count == 0) StatusText = T("No unassigned computers matched.");
                }
                else StatusText = ReadProblem(result.Outcome);
            });
        }
    }

    public Task AssignAsync(Guid endpointId)
    {
        lock (_gate) return CanManageAssignments && Candidates.Any(candidate => candidate.EndpointId == endpointId)
            ? SetAssignmentAsync(endpointId, assigned: true) : Task.CompletedTask;
    }

    public Task UnassignAsync(Guid endpointId)
    {
        lock (_gate) return CanManageAssignments && Devices.Any(row => row.Device.EndpointId == endpointId)
            ? SetAssignmentAsync(endpointId, assigned: false) : Task.CompletedTask;
    }

    public void BeginException(Guid endpointId, string ruleId)
    {
        lock (_gate)
        {
            if (!CanManageAssignments || FindDevice(endpointId, ruleId) is not { Active: true } device) return;
            var exception = device.Requirements.Single(requirement => requirement.RuleId == ruleId).Exception;
            _exceptionTarget = (endpointId, ruleId);
            ExceptionScopeText = F("Exception scope {0} · {1}", device.Name, ControlTitle(ruleId));
            ExceptionReason = exception?.Reason ?? string.Empty;
            ExceptionExpiresOn = exception?.ExpiresOn.ToDateTime(TimeOnly.MinValue);
            Feedback(string.Empty);
        }
    }

    public void CancelException()
    {
        lock (_gate)
        {
            if (!Ready || !IsEditingException) return;
            ResetExceptionDraft();
            Feedback(string.Empty);
        }
    }

    public Task SaveExceptionAsync()
    {
        lock (_gate)
        {
            if (!CanSaveException || _exceptionTarget is not { } target) return Task.CompletedTask;
            var reason = ExceptionReason.Trim();
            var today = DateOnly.FromDateTime(Detail!.EvaluatedUtc.UtcDateTime);
            if (!SecurityEventContract.IsBoundedText(reason, SecurityProfileContract.MaximumReasonLength) ||
                ExceptionExpiresOn is not { } selected ||
                DateOnly.FromDateTime(selected).DayNumber - today.DayNumber is <= 0 or > SecurityProfileContract.MaximumExceptionDays)
            {
                Feedback(T("Enter a reason and a UTC expiry within the next 365 days."));
                return Task.CompletedTask;
            }
            return SetExceptionAsync(target.EndpointId, target.RuleId, new(reason, DateOnly.FromDateTime(selected)));
        }
    }

    public Task RevokeExceptionAsync(Guid endpointId, string ruleId)
    {
        lock (_gate)
        {
            if (!CanManageAssignments || FindDevice(endpointId, ruleId) is not { Active: true } device ||
                device.Requirements.Single(requirement => requirement.RuleId == ruleId).Exception is not { State: not "revoked" })
                return Task.CompletedTask;
            return SetExceptionAsync(endpointId, ruleId, null);
        }
    }

    private SecurityProfileDevice? FindDevice(Guid endpointId, string ruleId) => Devices.Select(row => row.Device)
        .FirstOrDefault(device => device.EndpointId == endpointId && device.Requirements.Any(requirement => requirement.RuleId == ruleId));

    private Task SetAssignmentAsync(Guid endpointId, bool assigned)
    {
        var detail = Detail!;
        return SaveAsync(detail.Profile.ProfileId, detail.Profile.Version, assigned ? 0 : detail.Offset,
            token => client.SetSecurityProfileAssignmentAsync(detail.Profile.ProfileId, new(detail.Profile.Version, endpointId, assigned), token));
    }

    private Task SetExceptionAsync(Guid endpointId, string ruleId, SecurityProfileExceptionInput? exception)
    {
        var detail = Detail!;
        return SaveAsync(detail.Profile.ProfileId, detail.Profile.Version, detail.Offset,
            token => client.SetSecurityProfileExceptionAsync(detail.Profile.ProfileId, new(detail.Profile.Version, endpointId, ruleId, exception), token));
    }

    private Task CreateAsync(SecurityProfileCreate request) => SaveAsync(request.ProfileId, null, 0,
        token => client.CreateSecurityProfileAsync(request, token), request);

    private Task LoadIndexAsync()
    {
        Profiles = [];
        _controls = [];
        return RunAsync(T("Loading security profiles…"), false, client.GetSecurityProfilesAsync, result =>
        {
            if (result is { Outcome: SecurityProfilesOutcome.Success, Value: { } index })
            {
                _controls = index.Controls;
                Profiles = Array.AsReadOnly(index.Profiles.Select(ProfileRow).ToArray());
                if (Profiles.Count == 0) StatusText = T("No security profiles yet.");
            }
            else StatusText = ReadProblem(result.Outcome);
        });
    }

    private Task LoadProfileAsync(Guid id, int offset)
    {
        ResetSelection();
        _profileId = id;
        return RunAsync(T("Loading the security profile…"), false, token => ReadPageAsync(id, offset, token), result =>
        {
            if (result is { Outcome: SecurityProfilesOutcome.Success, Value: { } profile }) ApplyDetail(profile);
            else StatusText = ReadProblem(result.Outcome);
        });
    }

    private async Task<SecurityProfilesResult<SecurityProfileDetail>> ReadPageAsync(Guid id, int offset, CancellationToken token)
    {
        var result = await client.GetSecurityProfileAsync(id, offset, PageSize, token);
        if (result.Outcome != SecurityProfilesOutcome.Success) return result;
        if (!MatchesPage(result.Value, id, offset)) return new(SecurityProfilesOutcome.InvalidResponse);
        var detail = result.Value!;
        if (offset > 0 && offset >= detail.Total)
        {
            token.ThrowIfCancellationRequested();
            var lastPage = Math.Max(0, detail.Total - 1) / PageSize * PageSize;
            result = await client.GetSecurityProfileAsync(id, lastPage, PageSize, token);
            if (result.Outcome == SecurityProfilesOutcome.Success && !MatchesPage(result.Value, id, lastPage))
                return new(SecurityProfilesOutcome.InvalidResponse);
        }
        return result;
    }

    private static bool MatchesPage(SecurityProfileDetail? detail, Guid id, int offset) =>
        detail is { } page && page.Profile.ProfileId == id && page.Offset == offset && page.Limit == PageSize;

    private Task SaveAsync(Guid id, long? expectedVersion, int offset,
        Func<CancellationToken, Task<SecurityProfilesResult<SecurityProfileSummary>>> write, SecurityProfileCreate? create = null) =>
        RunAsync(T("Saving the security profile…"), true, async token =>
        {
            var result = await write(token);
            if (result.Outcome != SecurityProfilesOutcome.Success) return new SecurityProfilesResult<SavedProfile>(result.Outcome);
            if (result.Value is not { } receipt || receipt.ProfileId != id || expectedVersion is { } version &&
                (receipt.Version < version || receipt.Version - version > 1)) return new(SecurityProfilesOutcome.InvalidResponse);

            token.ThrowIfCancellationRequested();
            var refreshed = await ReadPageAsync(id, offset, token);
            if (refreshed.Outcome is SecurityProfilesOutcome.Unauthenticated or SecurityProfilesOutcome.UntrustedConnection)
                return new(refreshed.Outcome);
            var detail = refreshed.Value is { } page && page.Profile.Version >= receipt.Version ? page : null;
            return new(SecurityProfilesOutcome.Success, new(receipt, detail));
        }, result =>
        {
            if (result is { Outcome: SecurityProfilesOutcome.Success, Value: { } saved })
            {
                ResetSelection();
                _profileId = id;
                if (saved.Detail is { } detail) ApplyDetail(detail);
                else UpdateProfileRow(saved.Receipt);
                _needsReload = saved.Detail is null;
                StatusText = _needsReload ? T("Profile saved. Reload to see the current profile.") : T("Security profile saved.");
                return;
            }

            StatusText = result.Outcome switch
            {
                SecurityProfilesOutcome.Conflict => T("The profile changed or the computer was assigned elsewhere. Reload before saving again."),
                SecurityProfilesOutcome.Rejected => T("Core rejected the change. Check eligibility, dates and profile limits."),
                _ when create is not null => T("Core did not confirm creation. Retry with the same profile ID."),
                _ => T("Core did not confirm the change. Reload before saving again.")
            };
            if (create is not null && result.Outcome is not (SecurityProfilesOutcome.Conflict or SecurityProfilesOutcome.Rejected))
                _pendingCreate = create;
            else if (create is null && result.Outcome != SecurityProfilesOutcome.Rejected)
            {
                _needsReload = true;
                ClearCandidates(resetQuery: false);
            }
        });

    private void ApplyDetail(SecurityProfileDetail detail)
    {
        Detail = detail;
        RequirementTitles = Array.AsReadOnly(detail.RuleIds.Select(ControlTitle).ToArray());
        Devices = Array.AsReadOnly(detail.Devices.Select(device => DeviceRow(device, detail.Profile.Archived)).ToArray());
        UpdateProfileRow(detail.Profile);
    }

    private void UpdateProfileRow(SecurityProfileSummary profile) => Profiles = Array.AsReadOnly(Profiles
        .Where(row => row.Profile.ProfileId != profile.ProfileId).Append(ProfileRow(profile))
        .OrderBy(row => row.Profile.Archived).ThenBy(row => row.Profile.Name, StringComparer.CurrentCultureIgnoreCase)
        .ThenBy(row => row.Profile.ProfileId).ToArray());

    private void BeginProfileDraft(SecurityProfileDetail? detail)
    {
        ProfileName = detail?.Profile.Name ?? string.Empty;
        ProfileDescription = detail?.Profile.Description ?? string.Empty;
        ProfileArchived = detail?.Profile.Archived ?? false;
        RuleOptions = Array.AsReadOnly(_controls.Select(control => new SecurityProfileRuleOption(control.RuleId, T(control.Title),
            detail?.RuleIds.Contains(control.RuleId, StringComparer.Ordinal) ?? false)).ToArray());
        IsEditingProfile = true;
        Feedback(string.Empty);
    }

    private async Task RunAsync<TValue>(string activity, bool writing,
        Func<CancellationToken, Task<SecurityProfilesResult<TValue>>> execute, Action<SecurityProfilesResult<TValue>> publish) where TValue : class
    {
        using var operation = new CancellationTokenSource();
        _operation = operation;
        _writing = writing;
        Feedback(activity);
        if (_operation != operation) return;

        SecurityProfilesResult<TValue> result;
        try { result = await execute(operation.Token); }
        catch (Exception exception) when (exception is HttpRequestException or OperationCanceledException or InvalidOperationException)
        {
            result = new(SecurityProfilesOutcome.Unavailable);
        }

        lock (_gate)
        {
            // A navigation or session transition invalidates completions even from a client that did not stop on cancellation.
            if (!ReferenceEquals(_operation, operation)) return;
            _operation = null;
            _writing = false;
            StatusText = string.Empty;
            if (result.Outcome is SecurityProfilesOutcome.Unauthenticated or SecurityProfilesOutcome.UntrustedConnection)
            {
                Reset();
                if (result.Outcome == SecurityProfilesOutcome.Unauthenticated)
                {
                    _active = false;
                    SessionExpired?.Invoke(this, EventArgs.Empty);
                }
                else StatusText = T("The local Core connection could not be trusted.");
            }
            else publish(result);
            Notify();
        }
    }

    public void Clear()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _active = false;
            Reset();
            Notify();
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            _active = false;
            Reset();
        }
    }

    private void AbortOperation()
    {
        var operation = _operation;
        _operation = null;
        _writing = false;
        operation?.Cancel();
    }

    private void Reset()
    {
        ClearPolicy();
        AbortOperation();
        ResetSelection();
        Profiles = [];
        _controls = [];
        StatusText = string.Empty;
    }

    private void ResetSelection()
    {
        _profileId = null;
        _needsReload = false;
        Detail = null;
        Devices = [];
        RequirementTitles = [];
        ClearCandidates(resetQuery: true);
        ResetProfileDraft();
        ResetExceptionDraft();
    }

    private void ClearCandidates(bool resetQuery)
    {
        Candidates = [];
        CandidatesHaveMore = false;
        if (resetQuery) CandidateQuery = string.Empty;
    }

    private void ResetProfileDraft()
    {
        _createId = null;
        _pendingCreate = null;
        IsEditingProfile = false;
        ProfileName = string.Empty;
        ProfileDescription = string.Empty;
        ProfileArchived = false;
        RuleOptions = [];
    }

    private void ResetExceptionDraft()
    {
        _exceptionTarget = null;
        ExceptionScopeText = string.Empty;
        ExceptionReason = string.Empty;
        ExceptionExpiresOn = null;
    }

    private void Feedback(string text)
    {
        StatusText = text;
        Notify();
    }

    private void Notify() => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(string.Empty));

    private static string ReadProblem(SecurityProfilesOutcome outcome) => outcome == SecurityProfilesOutcome.NotFound
        ? T("This security profile is unavailable.") : T("Security profiles are unavailable. Refresh to try again.");

    private sealed record SavedProfile(SecurityProfileSummary Receipt, SecurityProfileDetail? Detail);
}
