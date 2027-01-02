using System.ComponentModel;
using SentinelAI.Contracts.OperatorAccess;
using static SentinelAI.Localization.Localizer;

namespace SentinelAI.Desktop.Foundation;

public enum AuthenticationState
{
    Initializing,
    SetupRequired,
    SignedOut,
    SignedIn,
    Unavailable,
    PermissionRequired,
    UntrustedInstallation,
    MfaChallenge
}

/// <summary>
/// Native authentication flow. Passwords and confirmation codes are borrowed for one operation.
/// Enrollment material is retained only while the challenge is visible.
/// </summary>
public sealed class AuthenticationViewModel : INotifyPropertyChanged, IDisposable
{
    private readonly object _gate = new();
    private readonly IAuthenticationClient _authentication;
    private readonly IAdministratorSetupClient _setup;
    private readonly TimeProvider _time;
    private CancellationTokenSource? _operationCancellation;
    private CancellationTokenSource? _challengeCancellation;
    private Task? _activeOperation;
    private long _generation;
    private bool _disposed;
    private bool _isBusy;
    private AuthenticationState _state = AuthenticationState.Initializing;
    private string _username = string.Empty;
    private string _displayName = string.Empty;
    private OperatorRole? _role;
    private bool _enrollMfa;
    private MfaChallenge? _challenge;
    private bool _recoveryCodesSaved;
    private string _statusText = T("Checking local administrator setup…");
    private string _errorText = string.Empty;

    public AuthenticationViewModel(IAuthenticationClient authentication, IAdministratorSetupClient setup, TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(authentication);
        ArgumentNullException.ThrowIfNull(setup);
        _authentication = authentication;
        _setup = setup;
        _time = timeProvider ?? TimeProvider.System;
    }

    public event PropertyChangedEventHandler? PropertyChanged;
    public AuthenticationState State { get { lock (_gate) return _state; } }
    public string DisplayName { get { lock (_gate) return _displayName; } }
    public OperatorRole? Role { get { lock (_gate) return _role; } }
    public string RoleName => Role switch
    {
        OperatorRole.Administrator => T("Administrator"),
        OperatorRole.Technician => T("Technician"),
        OperatorRole.Reader => T("Reader"),
        _ => string.Empty
    };
    public string StatusText { get { lock (_gate) return _statusText; } }
    public string ErrorText { get { lock (_gate) return _errorText; } }
    public bool IsBusy { get { lock (_gate) return _isBusy; } }
    public bool HasSessionSecurity => _authentication is ISessionSecurityClient;
    public ISessionSecurityClient? SessionSecurity => IsSignedIn ? _authentication as ISessionSecurityClient : null;
    public bool IsSignedIn { get { lock (_gate) return _state == AuthenticationState.SignedIn; } }
    public bool RequiresElevation { get { lock (_gate) return !_disposed && _state == AuthenticationState.PermissionRequired; } }
    public bool CanSignIn
    {
        get
        {
            lock (_gate) return CanOperate && ValidUsername(_username) &&
                _state is AuthenticationState.SignedOut or AuthenticationState.Unavailable or AuthenticationState.PermissionRequired;
        }
    }
    public bool CanCreateAdministrator
    {
        get { lock (_gate) return CanOperate && ValidUsername(_username) && _state == AuthenticationState.SetupRequired; }
    }

    public bool CanChooseMfaEnrollment => State is AuthenticationState.SignedOut or AuthenticationState.Unavailable or AuthenticationState.PermissionRequired;
    public bool HasMfaChallenge => State == AuthenticationState.MfaChallenge;
    public bool IsEnrollingMfa { get { lock (_gate) return _challenge?.Mode == MfaChallengeMode.Enroll; } }
    public string MfaSecret { get { lock (_gate) return _challenge?.Secret ?? string.Empty; } }
    public string RecoveryCodesText { get { lock (_gate) return string.Join(Environment.NewLine, _challenge?.RecoveryCodes ?? []); } }
    public string MfaCodeLabel => IsEnrollingMfa ? T("Authenticator code") : T("Authenticator or recovery code");
    public bool CanSubmitMfa
    {
        get { lock (_gate) return CanOperate && _challenge is { } challenge &&
            (challenge.Mode == MfaChallengeMode.Verify || _recoveryCodesSaved); }
    }

    public bool EnrollMfa
    {
        get { lock (_gate) return _enrollMfa; }
        set
        {
            lock (_gate)
            {
                if (!CanOperate || !CanChooseMfaEnrollment || _enrollMfa == value) return;
                _enrollMfa = value;
                Notify(nameof(EnrollMfa));
            }
        }
    }

    public bool RecoveryCodesSaved
    {
        get { lock (_gate) return _recoveryCodesSaved; }
        set
        {
            lock (_gate)
            {
                if (!CanOperate || !IsEnrollingMfa || _recoveryCodesSaved == value) return;
                _recoveryCodesSaved = value;
                Notify(nameof(RecoveryCodesSaved), nameof(CanSubmitMfa));
            }
        }
    }

    public string Username
    {
        get { lock (_gate) return _username; }
        set
        {
            lock (_gate)
            {
                if (_disposed) return;
                value ??= string.Empty;
                if (_username == value) return;
                _username = value;
                _errorText = string.Empty;
                Notify(nameof(Username), nameof(ErrorText), nameof(CanSignIn), nameof(CanCreateAdministrator));
            }
        }
    }

    public Task InitializeAsync() => RunOperationAsync(async (generation, cancellationToken) =>
    {
        var state = await _setup.GetStateAsync(cancellationToken);
        Apply(generation, () =>
        {
            _displayName = string.Empty;
            switch (state)
            {
                case AdministratorSetupState.Required:
                    SetState(AuthenticationState.SetupRequired, T("Create your local administrator account."));
                    break;
                case AdministratorSetupState.Initialized:
                    SetState(AuthenticationState.SignedOut, T("Sign in to local Core."));
                    break;
                case AdministratorSetupState.PermissionRequired:
                    SetState(AuthenticationState.PermissionRequired, T("Sign in to local Core, or use administrator permission for initial setup."));
                    break;
                case AdministratorSetupState.UntrustedInstallation:
                    SetState(AuthenticationState.UntrustedInstallation, T("Local Core installation unavailable."), T("The local Core installation could not be trusted."));
                    break;
                default:
                    SetState(AuthenticationState.Unavailable, T("Local Core unavailable."), T("Local administrator setup could not be checked. Restore Core, then try again."));
                    break;
            }
        });
    }, () => _state is not (AuthenticationState.SignedIn or AuthenticationState.MfaChallenge));

    public Task SignInAsync(ReadOnlyMemory<char> password) => SignInAsync(password, null, default);

    public Task SignInAsync(ReadOnlyMemory<char> password, ReadOnlyMemory<char>? replacement, ReadOnlyMemory<char> confirmation)
    {
        string username;
        bool enroll;
        lock (_gate)
        {
            if (!CanSignIn) return Task.CompletedTask;
            username = _username.Trim();
            enroll = _enrollMfa;
        }
        return RunOperationAsync(async (generation, cancellationToken) =>
        {
            if (password.Length is < 1 or > 1024)
            {
                Apply(generation, () => SetState(AuthenticationState.SignedOut, T("Sign in to local Core."), T("The username or password is incorrect.")));
                return;
            }
            if (replacement is { } next && (!OperatorAccessContract.IsNewPassword(next.Span) ||
                password.Span.SequenceEqual(next.Span) || !next.Span.SequenceEqual(confirmation.Span)))
            {
                Apply(generation, () => SetState(AuthenticationState.SignedOut, T("Sign in to local Core."),
                    T("Choose a different password with 15–1024 characters and enter it twice.")));
                return;
            }
            var result = replacement is { } fresh
                ? await _authentication.SignInAndChangePasswordAsync(username, password, fresh, enroll, cancellationToken)
                : enroll ? await _authentication.SignInForMfaEnrollmentAsync(username, password, cancellationToken) :
                await _authentication.SignInAsync(username, password, cancellationToken);
            Apply(generation, () =>
            {
                _displayName = string.Empty;
                _enrollMfa = false;
                if (!enroll && TrySignIn(result)) return;
                if (result is { Outcome: AuthenticationOutcome.MfaRequired, Challenge: { } challenge })
                {
                    PresentChallenge(challenge);
                    return;
                }
                _authentication.SignOut();
                switch (result.Outcome)
                {
                    case AuthenticationOutcome.PasswordChangeRequired:
                        SetState(AuthenticationState.SignedOut, T("Sign in to local Core."),
                            T("Your password is temporary. Open Change password, enter your current and new passwords, then sign in."));
                        break;
                    case AuthenticationOutcome.InvalidCredentials:
                        SetState(AuthenticationState.SignedOut, T("Sign in to local Core."), T("The username or password is incorrect."));
                        break;
                    case AuthenticationOutcome.Throttled:
                        SetState(AuthenticationState.SignedOut, T("Sign in to local Core."), T("Too many sign-in attempts. Try again later."));
                        break;
                    case AuthenticationOutcome.UntrustedConnection:
                        SetState(AuthenticationState.UntrustedInstallation, T("Local Core connection unavailable."), T("The local Core connection could not be trusted."));
                        break;
                    default:
                        SetState(AuthenticationState.Unavailable, T("Local Core unavailable."), T("Local Core is unavailable. Start or restore Core, then try again."));
                        break;
                }
            });
        }, () => _state is AuthenticationState.SignedOut or AuthenticationState.Unavailable or AuthenticationState.PermissionRequired);
    }

    public Task CompleteMfaAsync(ReadOnlyMemory<char> code)
    {
        MfaChallenge challenge;
        lock (_gate)
        {
            if (!CanSubmitMfa || _challenge is null) return Task.CompletedTask;
            challenge = _challenge;
        }
        return RunOperationAsync(async (generation, cancellationToken) =>
        {
            if (_time.GetUtcNow() >= challenge.ExpiresUtc)
            {
                Apply(generation, EndExpiredChallenge);
                return;
            }
            if (code.Length is < 1 or > 64)
            {
                Apply(generation, InvalidMfaCode);
                return;
            }
            var result = await _authentication.CompleteMfaAsync(challenge.Id, code, cancellationToken);
            Apply(generation, () =>
            {
                if (TrySignIn(result)) return;
                switch (result.Outcome)
                {
                    case AuthenticationOutcome.InvalidMfaCode:
                        InvalidMfaCode();
                        break;
                    case AuthenticationOutcome.MfaExpired:
                        EndExpiredChallenge();
                        break;
                    case AuthenticationOutcome.Throttled:
                        _authentication.SignOut();
                        SetState(AuthenticationState.SignedOut, T("Sign in to local Core."), T("Too many sign-in attempts. Try again later."));
                        break;
                    case AuthenticationOutcome.UntrustedConnection:
                        _authentication.SignOut();
                        SetState(AuthenticationState.UntrustedInstallation, T("Local Core connection unavailable."), T("The local Core connection could not be trusted."));
                        break;
                    default:
                        _authentication.SignOut();
                        SetState(AuthenticationState.Unavailable, T("Local Core unavailable."), T("Local Core is unavailable. Start or restore Core, then try again."));
                        break;
                }
            });
        }, () => ReferenceEquals(_challenge, challenge));
    }

    private bool TrySignIn(AuthenticationResult result)
    {
        if (result.Outcome != AuthenticationOutcome.Authenticated || !ValidUsername(result.Username) || !Enum.IsDefined(result.Role)) return false;
        _displayName = result.Username!;
        _role = result.Role;
        SetState(AuthenticationState.SignedIn, F("Signed in as {0}.", _displayName));
        return true;
    }

    private void PresentChallenge(MfaChallenge challenge)
    {
        var remaining = challenge.ExpiresUtc - _time.GetUtcNow();
        if (challenge.Id == Guid.Empty || !Enum.IsDefined(challenge.Mode) || remaining <= TimeSpan.Zero || remaining > TimeSpan.FromMinutes(10))
        {
            EndExpiredChallenge();
            return;
        }
        _challenge = challenge;
        _challengeCancellation = new CancellationTokenSource();
        SetState(AuthenticationState.MfaChallenge, challenge.Mode == MfaChallengeMode.Enroll
            ? T("Set up multi-factor authentication.") : T("Verify your sign-in with a code."));
        _ = ExpireChallengeAsync(challenge, remaining, _challengeCancellation.Token);
    }

    private async Task ExpireChallengeAsync(MfaChallenge challenge, TimeSpan remaining, CancellationToken cancellationToken)
    {
        try { await Task.Delay(remaining, _time, cancellationToken); }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { return; }
        lock (_gate)
        {
            if (_disposed || !ReferenceEquals(_challenge, challenge)) return;
            _generation++;
            _operationCancellation?.Cancel();
            EndExpiredChallenge();
            NotifyState();
        }
    }

    private void EndExpiredChallenge()
    {
        _authentication.SignOut();
        SetState(AuthenticationState.SignedOut, T("Sign in to local Core."), T("The verification step expired. Sign in again."));
    }

    private void InvalidMfaCode() => _errorText = T("The verification code is incorrect. Try again.");

    public Task CreateAdministratorAsync(ReadOnlyMemory<char> password)
    {
        string username;
        lock (_gate)
        {
            if (!CanCreateAdministrator) return Task.CompletedTask;
            username = _username.Trim();
        }
        return RunOperationAsync(async (generation, cancellationToken) =>
        {
            if (!OperatorAccessContract.IsNewPassword(password.Span))
            {
                Apply(generation, () => SetState(AuthenticationState.SetupRequired, T("Create your local administrator account."), T("Use a password between 15 and 1024 characters.")));
                return;
            }
            var result = await _setup.InitializeAsync(username, password, cancellationToken);
            Apply(generation, () =>
            {
                _displayName = string.Empty;
                switch (result)
                {
                    case AdministratorSetupResult.Created:
                        _authentication.SignOut();
                        SetState(AuthenticationState.SignedOut, T("Administrator created. Start local Core, then sign in."));
                        break;
                    case AdministratorSetupResult.AlreadyInitialized:
                        _authentication.SignOut();
                        SetState(AuthenticationState.SignedOut, T("Administrator already exists. Sign in to local Core."));
                        break;
                    case AdministratorSetupResult.InvalidInput:
                        SetState(AuthenticationState.SetupRequired, T("Create your local administrator account."), T("Enter a valid username and a password of 15 to 1024 characters."));
                        break;
                    case AdministratorSetupResult.PermissionRequired:
                        SetState(AuthenticationState.PermissionRequired, T("Administrator permission is required for initial setup."));
                        break;
                    case AdministratorSetupResult.UntrustedInstallation:
                        SetState(AuthenticationState.UntrustedInstallation, T("Local Core installation unavailable."), T("The local Core installation could not be trusted."));
                        break;
                    default:
                        SetState(AuthenticationState.Unavailable, T("Local Core unavailable."), T("Initial administrator setup could not complete. Restore Core, then try again."));
                        break;
                }
            });
        }, () => _state == AuthenticationState.SetupRequired);
    }

    public Task CheckSessionAsync() => RunOperationAsync(async (generation, cancellationToken) =>
    {
        var result = await _authentication.ValidateSessionAsync(cancellationToken);
        Apply(generation, () =>
        {
            if (result.Status == SessionStatus.Authenticated && result.Username == _displayName && result.Role == _role)
            {
                _displayName = result.Username!;
                SetState(AuthenticationState.SignedIn, F("Signed in as {0}.", _displayName));
                return;
            }
            _authentication.SignOut();
            _displayName = string.Empty;
            switch (result.Status)
            {
                case SessionStatus.Expired:
                    SetState(AuthenticationState.SignedOut, T("Your session ended. Sign in again."), T("Your session has expired. Sign in again."));
                    break;
                case SessionStatus.SignedOut:
                    SetState(AuthenticationState.SignedOut, T("Sign in to local Core."));
                    break;
                case SessionStatus.UntrustedConnection:
                    SetState(AuthenticationState.UntrustedInstallation, T("Local Core connection unavailable."), T("The local Core connection could not be trusted."));
                    break;
                default:
                    SetState(AuthenticationState.Unavailable, T("Local Core unavailable."), T("Local Core is unavailable. Restore Core, then sign in again."));
                    break;
            }
        });
    }, () => _state == AuthenticationState.SignedIn);

    private bool CanOperate => !_disposed && !_isBusy && _activeOperation is null;

    private Task RunOperationAsync(Func<long, CancellationToken, Task> action, Func<bool> allowed)
    {
        lock (_gate)
        {
            if (!CanOperate || !allowed()) return Task.CompletedTask;
            var completion = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            _activeOperation = completion.Task;
            _operationCancellation = new CancellationTokenSource();
            var generation = ++_generation;
            _isBusy = true;
            _errorText = string.Empty;
            Notify(nameof(IsBusy), nameof(ErrorText), nameof(CanSignIn), nameof(CanCreateAdministrator), nameof(CanSubmitMfa));
            _ = CompleteOperationAsync(completion, generation, _operationCancellation, action);
            return completion.Task;
        }
    }

    private async Task CompleteOperationAsync(TaskCompletionSource completion, long generation,
        CancellationTokenSource cancellation, Func<long, CancellationToken, Task> action)
    {
        try { await action(generation, cancellation.Token); }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { }
        catch (Exception)
        {
            Apply(generation, () =>
            {
                _authentication.SignOut();
                _displayName = string.Empty;
                SetState(AuthenticationState.Unavailable, T("Local Core unavailable."), T("The operation could not complete. Restore Core, then try again."));
            });
        }
        finally
        {
            lock (_gate)
            {
                _activeOperation = null;
                _operationCancellation = null;
                _isBusy = false;
                cancellation.Dispose();
                if (!_disposed) Notify(nameof(IsBusy), nameof(CanSignIn), nameof(CanCreateAdministrator), nameof(CanSubmitMfa));
                completion.TrySetResult();
            }
        }
    }

    private void Apply(long generation, Action update)
    {
        lock (_gate)
        {
            if (_disposed || generation != _generation) return;
            update();
            NotifyState();
        }
    }

    private void SetState(AuthenticationState state, string status, string error = "")
    {
        if (state != AuthenticationState.MfaChallenge)
        {
            _challenge = null;
            _recoveryCodesSaved = false;
            _challengeCancellation?.Cancel();
            _challengeCancellation?.Dispose();
            _challengeCancellation = null;
        }
        if (state != AuthenticationState.SignedIn)
        {
            _displayName = string.Empty;
            _role = null;
        }
        _state = state;
        _statusText = status;
        _errorText = error;
    }

    public void CancelMfa()
    {
        lock (_gate)
        {
            if (_disposed || _challenge is null) return;
            _generation++;
            _operationCancellation?.Cancel();
            _authentication.SignOut();
            SetState(AuthenticationState.SignedOut, T("Sign in to local Core."));
            NotifyState();
        }
    }

    public void SignOut() => _ = ClearSession(revoke: false);

    public Task SignOutAsync() => ClearSession(revoke: true);

    private Task ClearSession(bool revoke)
    {
        lock (_gate)
        {
            if (_disposed) return Task.CompletedTask;
            _generation++;
            _operationCancellation?.Cancel();
            var revocation = Task.CompletedTask;
            if (revoke) revocation = RevokeSessionAsync();
            else _authentication.SignOut();
            _username = string.Empty;
            _enrollMfa = false;
            _isBusy = false;
            SetState(AuthenticationState.SignedOut, T("Sign in to local Core."));
            Notify(nameof(Username), nameof(IsBusy));
            NotifyState();
            return revocation;
        }
    }

    private async Task RevokeSessionAsync()
    {
        try { await _authentication.SignOutAsync(CancellationToken.None); }
        catch (Exception) { }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            SignOut();
            _disposed = true;
        }
        try { _authentication.Dispose(); }
        finally { _setup.Dispose(); }
    }

    private void Notify(params string[] properties)
    {
        foreach (var property in properties)
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(property));
    }

    private void NotifyState() => Notify(nameof(State), nameof(DisplayName), nameof(Role), nameof(RoleName), nameof(StatusText),
        nameof(ErrorText), nameof(IsSignedIn), nameof(CanSignIn), nameof(CanCreateAdministrator), nameof(RequiresElevation),
        nameof(CanChooseMfaEnrollment), nameof(EnrollMfa), nameof(HasMfaChallenge), nameof(IsEnrollingMfa), nameof(MfaSecret),
        nameof(RecoveryCodesText), nameof(RecoveryCodesSaved), nameof(MfaCodeLabel), nameof(CanSubmitMfa));

    private static bool ValidUsername(string? username) =>
        !string.IsNullOrWhiteSpace(username) && username.Trim().Length <= 256 && !username.Any(char.IsControl);
}
