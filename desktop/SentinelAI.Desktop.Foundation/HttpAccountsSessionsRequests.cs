using System.Security.Cryptography;
using System.Text.Json;
using SentinelAI.Contracts.OperatorAccess;

namespace SentinelAI.Desktop.Foundation;

public interface IAccountsSessionsClient
{
    Task<ComputerEnrollmentResult<OperatorAccountList>> ListAccountsAsync(CancellationToken cancellationToken);
    Task<ComputerEnrollmentResult<OperatorAccountSummary>> CreateAccountAsync(string username, string role,
        ReadOnlyMemory<char> password, CancellationToken cancellationToken);
    Task<ComputerEnrollmentResult<OperatorAccountSummary>> UpdateAccountAsync(Guid accountId, OperatorAccountUpdate update,
        CancellationToken cancellationToken);
    Task<ComputerEnrollmentResult<OperatorAccountSummary>> ResetAccountPasswordAsync(Guid accountId, long version,
        ReadOnlyMemory<char> password, CancellationToken cancellationToken);
    Task<ComputerEnrollmentResult<OperatorAccountSummary>> ResetAccountMfaAsync(Guid accountId, long version,
        CancellationToken cancellationToken);
    Task<ComputerEnrollmentResult<OperatorAccountSummary>> RevokeAccountSessionsAsync(Guid accountId, long version,
        CancellationToken cancellationToken);
}

public sealed partial class HttpAuthenticationClient : IAccountsSessionsClient
{
    private const string OperatorAccountsPath = "api/admin/operators";
    // JSON can encode a supplementary code point as two six-byte UTF-16 escapes.
    private const int AccountSummaryBytes = OperatorAccessContract.MaximumLegacyUsernameLength * 12 + 1024;
    private const int AccountListBytes = OperatorAccessContract.MaximumAccounts * AccountSummaryBytes + 1024;

    public Task<ComputerEnrollmentResult<OperatorAccountList>> ListAccountsAsync(CancellationToken cancellationToken) =>
        SendEnrollmentAsync(HttpMethod.Get, OperatorAccountsPath, null, AccountListBytes, ParseAccounts, cancellationToken);

    public Task<ComputerEnrollmentResult<OperatorAccountSummary>> CreateAccountAsync(string username, string role,
        ReadOnlyMemory<char> password, CancellationToken cancellationToken)
    {
        if (!OperatorAccessContract.IsNewUsername(username) || !OperatorAccessContract.IsRole(role) ||
            !OperatorAccessContract.IsNewPassword(password.Span)) return RejectedAccountMutation();

        return SendAccountMutationAsync(HttpMethod.Post, OperatorAccountsPath, writer =>
        {
            writer.WriteString("username", username);
            writer.WriteString("role", role);
            writer.WriteString("password", password.Span);
        }, account => account.Username == username && !account.IsOwner &&
            account.Role == role && account.Enabled && account.MfaState == "enrollmentRequired", cancellationToken);
    }

    public Task<ComputerEnrollmentResult<OperatorAccountSummary>> UpdateAccountAsync(Guid accountId, OperatorAccountUpdate update,
        CancellationToken cancellationToken)
    {
        if (accountId == Guid.Empty || update.ExpectedVersion < 1 || update.Enabled is not { } enabled ||
            !OperatorAccessContract.IsRole(update.Role) || !OperatorAccessContract.IsDisplayName(update.DisplayName)) return RejectedAccountMutation();

        return SendAccountMutationAsync(HttpMethod.Put, AccountPath(accountId), writer =>
        {
            writer.WriteNumber("expectedVersion", update.ExpectedVersion);
            writer.WriteString("role", update.Role);
            writer.WriteBoolean("enabled", enabled);
            if (update.DisplayName is not null) writer.WriteString("displayName", update.DisplayName);
        }, account => account.AccountId == accountId && account.Version > update.ExpectedVersion &&
            account.Role == update.Role && account.Enabled == enabled &&
            (update.DisplayName is null || update.DisplayName == (account.DisplayName ?? "")),
            cancellationToken);
    }

    public Task<ComputerEnrollmentResult<OperatorAccountSummary>> ResetAccountPasswordAsync(Guid accountId, long version,
        ReadOnlyMemory<char> password, CancellationToken cancellationToken)
    {
        if (accountId == Guid.Empty || version < 1 || !OperatorAccessContract.IsNewPassword(password.Span)) return RejectedAccountMutation();

        return SendAccountMutationAsync(HttpMethod.Post, AccountPath(accountId) + "/password", writer =>
        {
            writer.WriteNumber("expectedVersion", version);
            writer.WriteString("password", password.Span);
        }, account => account.AccountId == accountId && account.Version > version, cancellationToken);
    }

    public Task<ComputerEnrollmentResult<OperatorAccountSummary>> ResetAccountMfaAsync(Guid accountId, long version,
        CancellationToken cancellationToken) => SendAccountActionAsync(accountId, version, "/mfa/reset", cancellationToken);

    public Task<ComputerEnrollmentResult<OperatorAccountSummary>> RevokeAccountSessionsAsync(Guid accountId, long version,
        CancellationToken cancellationToken) => SendAccountActionAsync(accountId, version, "/sessions/revoke", cancellationToken);

    private Task<ComputerEnrollmentResult<OperatorAccountSummary>> SendAccountActionAsync(Guid accountId, long version, string action,
        CancellationToken cancellationToken) => accountId == Guid.Empty || version < 1
        ? RejectedAccountMutation()
        : SendAccountMutationAsync(HttpMethod.Post, AccountPath(accountId) + action,
            writer => writer.WriteNumber("expectedVersion", version),
            account => account.AccountId == accountId && account.Version > version, cancellationToken);

    private async Task<ComputerEnrollmentResult<OperatorAccountSummary>> SendAccountMutationAsync(HttpMethod method, string path,
        Action<Utf8JsonWriter> write, Func<OperatorAccountSummary, bool> matches, CancellationToken cancellationToken)
    {
        byte[] body;
        using (var buffer = new RequestBuffer())
        {
            using (var writer = new Utf8JsonWriter(buffer))
            {
                writer.WriteStartObject();
                write(writer);
                writer.WriteEndObject();
            }
            body = buffer.Buffer.AsSpan(0, buffer.Length).ToArray();
        }

        try
        {
            return await SendEnrollmentAsync(method, path, body, AccountSummaryBytes, root =>
            {
                var account = ParseAccount(root);
                return matches(account) ? account : throw new InvalidResponseException();
            }, cancellationToken).ConfigureAwait(false);
        }
        finally { CryptographicOperations.ZeroMemory(body); }
    }

    private static string AccountPath(Guid accountId) => $"{OperatorAccountsPath}/{accountId:D}";
    private static Task<ComputerEnrollmentResult<OperatorAccountSummary>> RejectedAccountMutation() =>
        Task.FromResult(new ComputerEnrollmentResult<OperatorAccountSummary>(ComputerEnrollmentOutcome.Rejected));

    private static OperatorAccountList ParseAccounts(JsonElement root)
    {
        var fields = CoverageFields(root, "items");
        var items = fields["items"];
        if (items.ValueKind != JsonValueKind.Array || items.GetArrayLength() > OperatorAccessContract.MaximumAccounts)
            throw new InvalidResponseException();
        var accounts = items.EnumerateArray().Select(ParseAccount).ToArray();
        if (accounts.Select(account => account.AccountId).Distinct().Count() != accounts.Length ||
            accounts.Select(account => account.Username).Distinct(StringComparer.Ordinal).Count() != accounts.Length ||
            accounts.Count(account => account.IsOwner) != 1)
            throw new InvalidResponseException();
        return new(Array.AsReadOnly(accounts));
    }

    private static OperatorAccountSummary ParseAccount(JsonElement root)
    {
        string[] required = ["accountId", "username", "role", "isOwner", "enabled", "mfaState", "version",
            "activeSessions", "lastSignInUtc"];
        if (root.ValueKind != JsonValueKind.Object) throw new InvalidResponseException();
        if (root.TryGetProperty("displayName", out _)) required = [.. required, "displayName"];
        if (root.TryGetProperty("mustChangePassword", out _)) required = [.. required, "mustChangePassword"];
        var fields = CoverageFields(root, required);
        string? display = null;
        if (fields.TryGetValue("displayName", out var label))
        {
            if (label.ValueKind != JsonValueKind.String || label.GetString() is not { Length: > 0 } value ||
                !OperatorAccessContract.IsDisplayName(value)) throw new InvalidResponseException();
            display = value;
        }
        var mustChange = fields.ContainsKey("mustChangePassword") && CoverageBoolean(fields, "mustChangePassword");
        var accountId = fields["accountId"].ValueKind == JsonValueKind.String && fields["accountId"].TryGetGuid(out var id) && id != Guid.Empty
            ? id : throw new InvalidResponseException();
        var username = fields["username"].ValueKind == JsonValueKind.String && fields["username"].GetString() is { } name &&
            name.Length <= 2 * OperatorAccessContract.MaximumLegacyUsernameLength && !string.IsNullOrWhiteSpace(name) &&
            name.EnumerateRunes().Count() <= OperatorAccessContract.MaximumLegacyUsernameLength
            ? name : throw new InvalidResponseException();
        var role = CoverageChoice(fields, "role", OperatorAccessContract.Administrator, OperatorAccessContract.Technician, OperatorAccessContract.Reader);
        var owner = CoverageBoolean(fields, "isOwner");
        var enabled = CoverageBoolean(fields, "enabled");
        var mfa = CoverageChoice(fields, "mfaState", "optional", "enrollmentRequired", "configured");
        var version = fields["version"].ValueKind == JsonValueKind.Number && fields["version"].TryGetInt64(out var number) && number > 0
            ? number : throw new InvalidResponseException();
        var activeSessions = CoverageNumber(fields, "activeSessions", 0, int.MaxValue);
        if (owner && (role != OperatorAccessContract.Administrator || !enabled))
            throw new InvalidResponseException();
        return new(accountId, username, role, owner, enabled, mfa, version, activeSessions, OptionalDeviceDate(fields, "lastSignInUtc"), display, mustChange);
    }
}
