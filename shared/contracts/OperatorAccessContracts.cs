namespace SentinelAI.Contracts.OperatorAccess;

public static class OperatorAccessContract
{
    public const string Administrator = "administrator";
    public const string Technician = "technician";
    public const string Reader = "reader";
    public const int MaximumAccounts = 100;
    // SQLite length(Username) counts Unicode code points in a legacy account.
    public const int MaximumLegacyUsernameLength = 16 * 1024;
    public const int MaximumUsernameLength = 256;
    public const int MaximumPasswordLength = 1024;
    public const int MinimumNewPasswordLength = 12;

    public static bool IsRole(string? role) => role is Administrator or Technician or Reader;

    public static bool IsNewUsername(string? name) =>
        name is { Length: >= 3 and <= 64 } &&
        char.IsAsciiLetterOrDigit(name[0]) &&
        name.All(character => char.IsAsciiLetterOrDigit(character) || character is '.' or '_' or '-');

    public static bool IsNewPassword(string? password) =>
        password is { Length: >= MinimumNewPasswordLength and <= MaximumPasswordLength } &&
        password.Any(character => !char.IsWhiteSpace(character));
}

public sealed record OperatorAccountSummary(Guid AccountId, string Username, string Role, bool IsOwner, bool Enabled,
    string MfaState, long Version, int ActiveSessions, DateTimeOffset? LastSignInUtc = null);
public sealed record OperatorAccountList(IReadOnlyList<OperatorAccountSummary> Items);

public sealed record OperatorAccountCreate(string? Username, string? Password, string? Role)
{
    public override string ToString() => nameof(OperatorAccountCreate);
}
public sealed record OperatorAccountUpdate(long ExpectedVersion, string? Role, bool? Enabled);
public sealed record OperatorPasswordReset(long ExpectedVersion, string? Password)
{
    public override string ToString() => nameof(OperatorPasswordReset);
}
public sealed record OperatorAccountAction(long ExpectedVersion);

public sealed record OperatorChallengeResponse(Guid ChallengeId, string Mode, DateTimeOffset ExpiresUtc,
    string? Secret = null, IReadOnlyList<string>? RecoveryCodes = null)
{
    public override string ToString() => nameof(OperatorChallengeResponse);
}
public sealed record OperatorMfaSubmission(Guid ChallengeId, string? Code)
{
    public override string ToString() => nameof(OperatorMfaSubmission);
}
