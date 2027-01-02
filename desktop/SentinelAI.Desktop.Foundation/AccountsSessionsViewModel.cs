using System.ComponentModel;
using System.Globalization;
using SentinelAI.Contracts.OperatorAccess;
using static SentinelAI.Localization.Localizer;

namespace SentinelAI.Desktop.Foundation;

public sealed record AccountRoleOption(string Value, string Label);

public sealed record OperatorAccountRow(OperatorAccountSummary Account)
{
    public string Username => Account.Username;
    public string DisplayUsername => (Account.DisplayName is { } label ? label + " · " : "") + Username.ReplaceLineEndings(" ");
    public string AccessText => string.Join(" · ", Account.IsOwner ? T("Original administrator") : AccountsSessionsViewModel.RoleLabel(Account.Role),
        T(Account.Enabled ? "Enabled" : "Disabled"), Account.MfaState switch
        {
            "configured" => T("MFA configured"),
            "enrollmentRequired" => T("MFA setup required"),
            _ => T("MFA optional")
        }) + (Account.MustChangePassword ? " · " + T("Password change required") : "");
    public string SessionText => F("Active sessions · {0}", Account.ActiveSessions);
    public string ManageAutomationName => F("Manage account {0}", DisplayUsername);
    public string LastSignInText => Account.LastSignInUtc is { } time
        ? F("Last successful sign-in · {0}", time.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture))
        : T("No successful sign-in recorded.");
}

public sealed class AccountsSessionsViewModel(IAccountsSessionsClient client) : INotifyPropertyChanged, IDisposable
{
    private readonly object _gate = new();
    private CancellationTokenSource? _operation;
    private bool _active;
    private bool _disposed;
    private bool _requiresRefresh;
    private string? _currentUsername;
    private string _draftRole = OperatorAccessContract.Reader;
    private bool _draftEnabled;
    private string _draftDisplayName = "";
    private Confirmation? _confirmation;

    public event PropertyChangedEventHandler? PropertyChanged;
    public event EventHandler? SessionExpired;

    public IReadOnlyList<OperatorAccountRow> Accounts { get; private set; } = [];
    public IReadOnlyList<AccountRoleOption> Roles { get; } = Array.AsReadOnly(new[]
    {
        new AccountRoleOption(OperatorAccessContract.Reader, RoleLabel(OperatorAccessContract.Reader)),
        new AccountRoleOption(OperatorAccessContract.Technician, RoleLabel(OperatorAccessContract.Technician)),
        new AccountRoleOption(OperatorAccessContract.Administrator, RoleLabel(OperatorAccessContract.Administrator))
    });
    public OperatorAccountRow? SelectedAccount { get; private set; }
    public string StatusText { get; private set; } = string.Empty;
    public string NewUsername { get; set; } = string.Empty;
    public string NewRole { get; set; } = OperatorAccessContract.Reader;
    public string DraftRole
    {
        get => _draftRole;
        set
        {
            if (!OperatorAccessContract.IsRole(value) || _draftRole == value) return;
            _draftRole = value;
            Notify(nameof(DraftRole));
            Notify(nameof(CanSaveAccess));
        }
    }

    public bool DraftEnabled
    {
        get => _draftEnabled;
        set
        {
            if (_draftEnabled == value) return;
            _draftEnabled = value;
            Notify(nameof(DraftEnabled));
            Notify(nameof(CanSaveAccess));
        }
    }

    public bool IsBusy => _operation is not null;
    public bool CanEdit => _active && !_disposed && !IsBusy;
    public bool CanCreate => CanEdit && !_requiresRefresh && Accounts.Count < OperatorAccessContract.MaximumAccounts;
    public bool ShowsCreate { get; private set; }
    public bool ShowsDetail => SelectedAccount is not null;
    public bool ShowsList => !ShowsCreate && !ShowsDetail;
    public bool IsOwnerSelected => SelectedAccount?.Account.IsOwner == true;
    public bool CanEditAccess => CanEdit && !_requiresRefresh && SelectedAccount is { Account.IsOwner: false };
    public string DraftDisplayName
    {
        get => _draftDisplayName;
        set
        {
            if (!CanManageSelected || value == _draftDisplayName) return;
            _draftDisplayName = value ?? "";
            Notify(nameof(DraftDisplayName));
            Notify(nameof(CanSaveAccess));
        }
    }
    public bool CanSaveAccess => CanManageSelected && SelectedAccount is { Account: var account } &&
        OperatorAccessContract.IsDisplayName(DraftDisplayName.Trim()) &&
        (CanEditAccess && (account.Role != DraftRole || account.Enabled != DraftEnabled) ||
            (account.DisplayName ?? "") != DraftDisplayName.Trim());
    public bool CanResetCredentials => CanManageSelected;
    public bool CanRevokeSessions => CanManageSelected;
    public bool ShowsConfirmation => _confirmation is not null;
    public bool IsCurrentAccount => SelectedAccount is { } row && IsCurrent(row.Account);
    public string PasswordHint => F("Use {0}–{1} characters, including at least one non-space character.",
        OperatorAccessContract.MinimumNewPasswordLength, OperatorAccessContract.MaximumPasswordLength);
    public string ConfirmationText => _confirmation switch
    {
        Confirmation.ResetMfa => T("Reset this account's MFA and recovery codes? Active sessions will end."),
        Confirmation.RevokeSessions => T("End every active session for this account?"),
        _ => string.Empty
    };

    private bool CanManageSelected => CanEdit && !_requiresRefresh &&
        SelectedAccount is { Account: var account } && (!account.IsOwner || IsCurrent(account));

    public Task RefreshAsync(string? currentUsername)
    {
        lock (_gate)
        {
            if (_disposed) return Task.CompletedTask;
            if (_active && !string.Equals(_currentUsername, currentUsername, StringComparison.Ordinal))
                ClearState();
            _currentUsername = currentUsername;
            return RefreshAsync();
        }
    }

    public Task RefreshAsync()
    {
        lock (_gate)
        {
            if (_disposed || IsBusy) return Task.CompletedTask;
            _active = true;
            _confirmation = null;
            return RunAsync(client.ListAccountsAsync, list =>
            {
                var selection = SelectedAccount?.Account.AccountId;
                SetAccounts(list.Items);
                SetSelected(Accounts.FirstOrDefault(row => row.Account.AccountId == selection));
                return string.Empty;
            }, reading: true);
        }
    }

    public void BeginCreate()
    {
        lock (_gate)
        {
            if (!CanCreate || !ShowsList) return;
            ShowsCreate = true;
            NewUsername = string.Empty;
            NewRole = OperatorAccessContract.Reader;
            StatusText = string.Empty;
            Notify();
        }
    }

    public void OpenAccount(OperatorAccountRow row)
    {
        lock (_gate)
        {
            if (!CanEdit || !ShowsList || !Accounts.Any(item => ReferenceEquals(item, row))) return;
            SetSelected(row);
            StatusText = string.Empty;
            Notify();
        }
    }

    public void Back()
    {
        lock (_gate)
        {
            if (!CanEdit) return;
            ShowsCreate = false;
            NewUsername = string.Empty;
            NewRole = OperatorAccessContract.Reader;
            SetSelected(null);
            StatusText = string.Empty;
            Notify();
        }
    }

    public Task CreateAsync(ReadOnlyMemory<char> password)
    {
        lock (_gate)
        {
            if (!CanCreate || !ShowsCreate) return Task.CompletedTask;
            var username = NewUsername.Trim();
            if (!OperatorAccessContract.IsNewUsername(username) || !OperatorAccessContract.IsRole(NewRole))
                return Invalid(T("Use 3–64 characters. Use A–Z, 0–9, dots, underscores or hyphens, and start with a letter or digit."));
            if (!OperatorAccessContract.IsNewPassword(password.Span)) return Invalid(PasswordHint);
            var role = NewRole;
            return RunAsync(token => client.CreateAccountAsync(username, role, password, token), account =>
            {
                ShowsCreate = false;
                NewUsername = string.Empty;
                NewRole = OperatorAccessContract.Reader;
                return SaveAccount(account, T("Operator account created."));
            });
        }
    }

    public Task SaveAccessAsync()
    {
        lock (_gate)
        {
            if (!CanSaveAccess || SelectedAccount is not { Account: var account }) return Task.CompletedTask;
            var display = DraftDisplayName.Trim();
            var update = new OperatorAccountUpdate(account.Version, DraftRole, DraftEnabled,
                display == (account.DisplayName ?? "") ? null : display);
            return RunAsync(token => client.UpdateAccountAsync(account.AccountId, update, token),
                updated => SaveAccount(updated, T("Account access saved.")), endCurrentSession: IsCurrent(account));
        }
    }

    public Task ResetPasswordAsync(ReadOnlyMemory<char> password)
    {
        lock (_gate)
        {
            if (!CanResetCredentials || SelectedAccount is not { Account: var account }) return Task.CompletedTask;
            if (!OperatorAccessContract.IsNewPassword(password.Span)) return Invalid(PasswordHint);
            return RunAsync(token => client.ResetAccountPasswordAsync(account.AccountId, account.Version, password, token),
                updated => SaveAccount(updated, T("Account password reset.")), endCurrentSession: IsCurrent(account));
        }
    }

    public void PromptMfaReset() => Prompt(Confirmation.ResetMfa);
    public void PromptRevocation() => Prompt(Confirmation.RevokeSessions);

    public void CancelConfirmation()
    {
        lock (_gate)
        {
            _confirmation = null;
            Notify();
        }
    }

    public Task ConfirmAsync()
    {
        lock (_gate)
        {
            if (!CanManageSelected || SelectedAccount is not { Account: var account } || _confirmation is not { } action)
                return Task.CompletedTask;
            _confirmation = null;
            return action == Confirmation.ResetMfa
                ? RunAsync(token => client.ResetAccountMfaAsync(account.AccountId, account.Version, token),
                    updated => SaveAccount(updated, T("Account MFA reset.")), endCurrentSession: IsCurrent(account))
                : RunAsync(token => client.RevokeAccountSessionsAsync(account.AccountId, account.Version, token),
                    updated => SaveAccount(updated, T("Account sessions revoked.")), endCurrentSession: IsCurrent(account));
        }
    }

    public void CloseWorkspace()
    {
        lock (_gate)
        {
            ClearState();
            Notify();
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            ClearState();
            Notify();
        }
    }

    internal static string RoleLabel(string role) => role switch
    {
        OperatorAccessContract.Administrator => T("Administrator"),
        OperatorAccessContract.Technician => T("Technician"),
        _ => T("Reader")
    };

    private bool IsCurrent(OperatorAccountSummary account) => _currentUsername is { } current &&
        (string.Equals(account.Username, current, StringComparison.Ordinal) ||
         account.Username.All(char.IsAscii) && current.All(char.IsAscii) &&
         string.Equals(account.Username, current, StringComparison.OrdinalIgnoreCase));

    private void Prompt(Confirmation action)
    {
        lock (_gate)
        {
            if (!CanManageSelected) return;
            _confirmation = action;
            Notify();
        }
    }

    private Task Invalid(string message)
    {
        _confirmation = null;
        StatusText = message;
        Notify();
        return Task.CompletedTask;
    }

    private string SaveAccount(OperatorAccountSummary account, string message)
    {
        SetAccounts(Accounts.Select(row => row.Account).Where(item => item.AccountId != account.AccountId).Append(account));
        SetSelected(Accounts.Single(row => row.Account.AccountId == account.AccountId));
        return message;
    }

    private void SetAccounts(IEnumerable<OperatorAccountSummary> accounts) =>
        Accounts = Array.AsReadOnly(accounts.OrderByDescending(account => account.IsOwner)
            .ThenBy(account => account.Username, StringComparer.OrdinalIgnoreCase)
            .Select(account => new OperatorAccountRow(account)).ToArray());

    private void SetSelected(OperatorAccountRow? row)
    {
        SelectedAccount = row;
        _draftRole = row?.Account.Role ?? OperatorAccessContract.Reader;
        _draftEnabled = row?.Account.Enabled == true;
        _draftDisplayName = row?.Account.DisplayName ?? "";
        _confirmation = null;
    }

    private async Task RunAsync<TResult>(Func<CancellationToken, Task<ComputerEnrollmentResult<TResult>>> work,
        Func<TResult, string> apply, bool reading = false, bool endCurrentSession = false) where TResult : class
    {
        using var operation = new CancellationTokenSource();
        _operation = operation;
        StatusText = T(reading ? "Reading operator accounts…" : "Saving account changes…");
        Notify();
        ComputerEnrollmentResult<TResult> result;
        try { result = await work(operation.Token); }
        catch (OperationCanceledException) when (operation.IsCancellationRequested) { return; }
        catch (Exception) { result = new(ComputerEnrollmentOutcome.Unavailable); }

        var endSession = false;
        lock (_gate)
        {
            if (!_active || !ReferenceEquals(_operation, operation) || operation.IsCancellationRequested) return;
            _operation = null;
            if (result.Outcome is ComputerEnrollmentOutcome.Unauthenticated or ComputerEnrollmentOutcome.UntrustedConnection)
            {
                ClearState();
                endSession = true;
            }
            else if (result is { Outcome: ComputerEnrollmentOutcome.Success, Value: { } response })
            {
                _requiresRefresh = false;
                StatusText = apply(response);
                endSession = endCurrentSession;
                if (endSession) ClearState();
            }
            else
            {
                if (reading && result.Outcome == ComputerEnrollmentOutcome.Forbidden)
                {
                    SetAccounts([]);
                    SetSelected(null);
                    ShowsCreate = false;
                    NewUsername = string.Empty;
                }
                _requiresRefresh = reading || result.Outcome is ComputerEnrollmentOutcome.Conflict or ComputerEnrollmentOutcome.NotFound;
                StatusText = result.Outcome switch
                {
                    ComputerEnrollmentOutcome.RecentSignInRequired => T("Sign out and sign in again before making this security change."),
                    ComputerEnrollmentOutcome.Forbidden => T("Your account is not permitted to make this request."),
                    ComputerEnrollmentOutcome.Rejected => T("Core rejected the account change. Check the values and try again."),
                    ComputerEnrollmentOutcome.Conflict => T("The account changed or the username is already in use. Refresh the list."),
                    ComputerEnrollmentOutcome.NotFound when !reading => T("This account is no longer available. Refresh the list."),
                    _ => T("Account data is unavailable. Refresh to try again.")
                };
            }
            Notify();
        }
        if (endSession) SessionExpired?.Invoke(this, EventArgs.Empty);
    }

    private void ClearState()
    {
        _active = false;
        var operation = _operation;
        _operation = null;
        operation?.Cancel();
        _currentUsername = null;
        _requiresRefresh = false;
        Accounts = [];
        ShowsCreate = false;
        NewUsername = string.Empty;
        NewRole = OperatorAccessContract.Reader;
        SetSelected(null);
        StatusText = string.Empty;
    }

    private void Notify(string? name = null) => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));

    private enum Confirmation { ResetMfa, RevokeSessions }
}
