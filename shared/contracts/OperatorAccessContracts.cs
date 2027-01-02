using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Text;
using System.Text.Json.Serialization;
using SentinelAI.Contracts.SecurityEvents;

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
    public const int MinimumNewPasswordLength = 15;

    public const int MaximumDisplayNameLength = 100;
    public static bool IsDisplayName(string? value) => value is null or "" ||
        value == value.Trim() && SecurityEventContract.IsBoundedText(value, MaximumDisplayNameLength);

    public static bool IsRole(string? role) => role is Administrator or Technician or Reader;

    public static bool IsNewUsername(string? name) =>
        name is { Length: >= 3 and <= 64 } &&
        char.IsAsciiLetterOrDigit(name[0]) &&
        name.All(character => char.IsAsciiLetterOrDigit(character) || character is '.' or '_' or '-');

    public static bool IsNewPassword([NotNullWhen(true)] string? password) =>
        password is not null && IsNewPassword(password.AsSpan());

    public static bool IsNewPassword(ReadOnlySpan<char> password)
    {
        if (password.Length is < MinimumNewPasswordLength or > MaximumPasswordLength || password.IsWhiteSpace())
            return false;
        // Different ill-formed UTF-16 inputs must never derive the same replacement characters.
        var characters = 0;
        while (!password.IsEmpty)
        {
            if (Rune.DecodeFromUtf16(password, out _, out var consumed) != OperationStatus.Done)
                return false;
            characters++;
            password = password[consumed..];
        }
        return characters >= MinimumNewPasswordLength;
    }
}

public sealed record OperatorAccountSummary(Guid AccountId, string Username, string Role, bool IsOwner, bool Enabled,
    string MfaState, long Version, int ActiveSessions, DateTimeOffset? LastSignInUtc = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? DisplayName = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool MustChangePassword = false);
public sealed record OperatorAccountList(IReadOnlyList<OperatorAccountSummary> Items);

public sealed record OperatorAccountCreate(string? Username, string? Password, string? Role)
{
    public override string ToString() => nameof(OperatorAccountCreate);
}
public sealed record OperatorAccountUpdate(long ExpectedVersion, string? Role, bool? Enabled,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? DisplayName = null);
public sealed record OperatorPasswordReset(long ExpectedVersion, string? Password)
{
    public override string ToString() => nameof(OperatorPasswordReset);
}
public sealed record OperatorAccountAction(long ExpectedVersion);

public static class OperatorTotpContract
{
    public const string EnrollmentProfile = "sha256-8";
    public const int Digits = 8;
    public const int LegacyDigits = 6;
    public const int PeriodSeconds = 30;
    public const int EncodedSecretLength = 52;
}

public sealed record OperatorChallengeResponse(Guid ChallengeId, string Mode, DateTimeOffset ExpiresUtc,
    string? Secret = null, IReadOnlyList<string>? RecoveryCodes = null, string? TotpProfile = null)
{
    public override string ToString() => nameof(OperatorChallengeResponse);
}
public sealed record OperatorMfaSubmission(Guid ChallengeId, string? Code)
{
    public override string ToString() => nameof(OperatorMfaSubmission);
}

public sealed record OperatorSessionInfo(Guid Reference, DateTimeOffset IssuedUtc, DateTimeOffset ExpiresUtc, bool Current);
public sealed record OperatorSessionList(long Version, bool MfaConfigured, bool Recent, IReadOnlyList<OperatorSessionInfo> Items);
public sealed record OperatorRecoverySet(IReadOnlyList<string> RecoveryCodes)
{
    public override string ToString() => nameof(OperatorRecoverySet);
}
