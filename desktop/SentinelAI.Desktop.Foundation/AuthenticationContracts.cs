namespace SentinelAI.Desktop.Foundation;

public enum AuthenticationOutcome
{
    Authenticated,
    InvalidCredentials,
    Throttled,
    Unavailable,
    UntrustedConnection,
    InvalidResponse,
    MfaRequired,
    InvalidMfaCode,
    MfaExpired,
    PasswordChangeRequired
}

public enum SessionStatus
{
    SignedOut,
    Authenticated,
    Expired,
    Unavailable,
    UntrustedConnection
}

public enum OperatorRole
{
    Administrator,
    Technician,
    Reader
}

public enum MfaChallengeMode
{
    Verify,
    Enroll
}

public sealed record MfaChallenge(Guid Id, MfaChallengeMode Mode, DateTimeOffset ExpiresUtc,
    string? Secret = null, IReadOnlyList<string>? RecoveryCodes = null)
{
    public override string ToString() => nameof(MfaChallenge);
}

public sealed record AuthenticationResult(AuthenticationOutcome Outcome, string? Username = null,
    OperatorRole Role = OperatorRole.Administrator, MfaChallenge? Challenge = null)
{
    public override string ToString() => Outcome.ToString();
}

public sealed record SessionResult(SessionStatus Status, string? Username = null, OperatorRole Role = OperatorRole.Administrator);

/// <summary>Core verifies credentials; implementations retain no passwords and expose no bearer tokens.</summary>
public interface IAuthenticationClient : IDisposable
{
    Task<AuthenticationResult> SignInAsync(string username, ReadOnlyMemory<char> password, CancellationToken cancellationToken);
    Task<AuthenticationResult> SignInAndChangePasswordAsync(string username, ReadOnlyMemory<char> password,
        ReadOnlyMemory<char> replacement, bool enrollMfa, CancellationToken cancellationToken) =>
        Task.FromResult(new AuthenticationResult(AuthenticationOutcome.InvalidResponse));
    Task<AuthenticationResult> SignInForMfaEnrollmentAsync(string username, ReadOnlyMemory<char> password,
        CancellationToken cancellationToken) => Task.FromResult(new AuthenticationResult(AuthenticationOutcome.InvalidResponse));
    Task<AuthenticationResult> CompleteMfaAsync(Guid challengeId, ReadOnlyMemory<char> code, CancellationToken cancellationToken) =>
        Task.FromResult(new AuthenticationResult(AuthenticationOutcome.InvalidResponse));
    Task<SessionResult> ValidateSessionAsync(CancellationToken cancellationToken);
    void SignOut();
    Task SignOutAsync(CancellationToken cancellationToken)
    {
        SignOut();
        return Task.CompletedTask;
    }
}

public enum AdministratorSetupState
{
    Required,
    Initialized,
    Unavailable,
    PermissionRequired,
    UntrustedInstallation
}

public enum AdministratorSetupResult
{
    Created,
    AlreadyInitialized,
    InvalidInput,
    Unavailable,
    PermissionRequired,
    UntrustedInstallation
}

/// <summary>Only a trusted local Core process may inspect or initialize the protected administrator store.</summary>
public interface IAdministratorSetupClient : IDisposable
{
    Task<AdministratorSetupState> GetStateAsync(CancellationToken cancellationToken);
    Task<AdministratorSetupResult> InitializeAsync(string username, ReadOnlyMemory<char> password, CancellationToken cancellationToken);
}

/// <summary>A trusted composition root verifies Core before sending credentials or session material.</summary>
public interface ICoreEndpointTrust
{
    Task<bool> IsTrustedAsync(Uri origin, CancellationToken cancellationToken);
}
