using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SentinelAI.Contracts.OperatorAccess;

namespace SentinelAI.Desktop.Foundation;

public sealed partial class HttpAuthenticationClient
{
    private const int RecoveryCodeCount = 10;
    private const string UppercaseHex = "0123456789ABCDEF";
    private const string CaseInsensitiveHex = UppercaseHex + "abcdef";
    private static readonly TimeSpan MfaChallengeLifetime = TimeSpan.FromMinutes(5);

    public async Task<AuthenticationResult> CompleteMfaAsync(Guid challengeId, ReadOnlyMemory<char> code,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Operation operation;
        lock (_gate)
        {
            if (_disposed || _pendingMfa is not { } challenge || challenge.Id != challengeId)
                return new(AuthenticationOutcome.MfaExpired);
            if (_time.GetUtcNow() >= challenge.ExpiresUtc)
            {
                _pendingMfa = null;
                return new(AuthenticationOutcome.MfaExpired);
            }
            if (_completingMfa)
                return new(AuthenticationOutcome.Unavailable);
            if (!ValidMfaCode(code.Span.Trim(), challenge.Mode))
                return new(AuthenticationOutcome.InvalidMfaCode);
            _completingMfa = true;
            operation = CreateOperationLocked(cancellationToken);
        }

        using (operation)
        {
            var retainChallenge = false;
            try
            {
                var result = await SendAuthenticationAsync("api/auth/mfa", operation, writer =>
                {
                    writer.WriteString("challengeId", challengeId);
                    writer.WriteString("code", code.Span.Trim());
                }, AuthenticationStep.MfaProof, cancellationToken).ConfigureAwait(false);
                retainChallenge = result.Outcome is AuthenticationOutcome.InvalidMfaCode or AuthenticationOutcome.Throttled;
                return result;
            }
            finally
            {
                lock (_gate)
                {
                    if (operation.Generation == _generation)
                    {
                        _completingMfa = false;
                        if (!retainChallenge) _pendingMfa = null;
                    }
                }
            }
        }
    }

    private async Task<AuthenticationResult> ReadMfaChallengeAsync(HttpResponseMessage response, Operation operation, DateTimeOffset startedAt)
    {
        using var json = await ReadJsonAsync(response, operation.Token).ConfigureAwait(false);
        var properties = ReadProperties(json.Document.RootElement, ["challengeId", "mode", "expiresUtc", "secret", "recoveryCodes", "totpProfile"]);
        if (!properties.TryGetValue("challengeId", out var id) || id.ValueKind != JsonValueKind.String ||
            !Guid.TryParseExact(id.GetString(), "D", out var challengeId) || challengeId == Guid.Empty ||
            !properties.TryGetValue("mode", out var mode) || mode.ValueKind != JsonValueKind.String ||
            !properties.TryGetValue("expiresUtc", out var expiry) || expiry.ValueKind != JsonValueKind.String ||
            expiry.GetString() is not { } timestamp || !timestamp.EndsWith('Z') && !timestamp.EndsWith("+00:00", StringComparison.Ordinal) ||
            !expiry.TryGetDateTimeOffset(out var expiresUtc) || expiresUtc.Offset != TimeSpan.Zero)
            throw new InvalidResponseException();

        var challengeMode = mode.GetString() switch
        {
            "verify" => MfaChallengeMode.Verify,
            "enroll" => MfaChallengeMode.Enroll,
            _ => throw new InvalidResponseException()
        };
        var secret = ReadEnrollmentSecret(properties, challengeMode);
        var recoveryCodes = ReadEnrollmentCodes(properties, challengeMode);
        var localDeadline = startedAt.Add(MfaChallengeLifetime);
        if (expiresUtc > localDeadline) expiresUtc = localDeadline;
        lock (_gate)
        {
            if (_disposed || operation.Generation != _generation || operation.Token.IsCancellationRequested)
                return new(AuthenticationOutcome.Unavailable);
            if (_time.GetUtcNow() >= expiresUtc)
                return new(AuthenticationOutcome.MfaExpired);
            _pendingMfa = new(challengeId, challengeMode, expiresUtc);
            return new(AuthenticationOutcome.MfaRequired,
                Challenge: new MfaChallenge(challengeId, challengeMode, expiresUtc, secret, recoveryCodes));
        }
    }

    private static string? ReadEnrollmentSecret(Dictionary<string, JsonElement> properties, MfaChallengeMode challengeMode)
    {
        var present = properties.TryGetValue("secret", out var value) && value.ValueKind != JsonValueKind.Null;
        var hasProfile = properties.TryGetValue("totpProfile", out var profile) && profile.ValueKind != JsonValueKind.Null;
        if (challengeMode == MfaChallengeMode.Verify && !present && !hasProfile)
            return null;
        // A 32-byte seed leaves only one data bit in the last unpadded Base32 character.
        if (challengeMode != MfaChallengeMode.Enroll || !present || value.ValueKind != JsonValueKind.String ||
            !hasProfile || profile.ValueKind != JsonValueKind.String || profile.GetString() != OperatorTotpContract.EnrollmentProfile ||
            value.GetString() is not { Length: OperatorTotpContract.EncodedSecretLength } secret || secret[^1] is not ('A' or 'Q') ||
            secret.Any(character => !char.IsAsciiLetterUpper(character) && character is not (>= '2' and <= '7')))
            throw new InvalidResponseException();
        return secret;
    }

    private static IReadOnlyList<string>? ReadEnrollmentCodes(Dictionary<string, JsonElement> properties, MfaChallengeMode challengeMode)
    {
        var present = properties.TryGetValue("recoveryCodes", out var value) && value.ValueKind != JsonValueKind.Null;
        if (challengeMode == MfaChallengeMode.Verify && !present)
            return null;
        if (challengeMode != MfaChallengeMode.Enroll || !present || value.ValueKind != JsonValueKind.Array ||
            value.GetArrayLength() != RecoveryCodeCount)
            throw new InvalidResponseException();
        var codes = new List<string>(value.GetArrayLength());
        foreach (var item in value.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String || item.GetString() is not { } code || !ValidGroupedRecoveryCode(code, UppercaseHex) ||
                codes.Contains(code, StringComparer.Ordinal))
                throw new InvalidResponseException();
            codes.Add(code);
        }

        return codes.AsReadOnly();
    }

    private static bool ValidMfaCode(ReadOnlySpan<char> code, MfaChallengeMode mode) =>
        (code.Length == OperatorTotpContract.Digits || mode == MfaChallengeMode.Verify && code.Length == OperatorTotpContract.LegacyDigits) &&
        code.IndexOfAnyExceptInRange('0', '9') < 0 ||
        mode == MfaChallengeMode.Verify && (code.Length == 32 && code.IndexOfAnyExcept(CaseInsensitiveHex) < 0 ||
            ValidGroupedRecoveryCode(code, CaseInsensitiveHex));

    private static bool ValidGroupedRecoveryCode(ReadOnlySpan<char> code, ReadOnlySpan<char> alphabet) =>
        code.Length == 35 && code[8] == '-' && code[17] == '-' && code[26] == '-' &&
        code[..8].IndexOfAnyExcept(alphabet) < 0 && code.Slice(9, 8).IndexOfAnyExcept(alphabet) < 0 &&
        code.Slice(18, 8).IndexOfAnyExcept(alphabet) < 0 && code[27..].IndexOfAnyExcept(alphabet) < 0;

    public async Task SignOutAsync(CancellationToken cancellationToken)
    {
        byte[]? token;
        lock (_gate)
        {
            if (_disposed) return;
            token = _token;
            _token = null;
            ResetGenerationLocked();
        }
        if (token is null) return;

        try
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            deadline.CancelAfter(TimeSpan.FromSeconds(3));
            if (!await _trust.IsTrustedAsync(_origin, deadline.Token).ConfigureAwait(false))
                return;
            deadline.Token.ThrowIfCancellationRequested();
            using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(_origin, "api/auth/logout"));
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Encoding.ASCII.GetString(token));
            using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token)
                .ConfigureAwait(false);
        }
        catch (Exception)
        {
            // Core can be unavailable or an older Core can lack the revocation endpoint.
            // Local credentials have already been cleared even when remote revocation fails.
        }
        finally
        {
            CryptographicOperations.ZeroMemory(token);
        }
    }

    private enum AuthenticationStep { Credentials, EnrollmentRequest, MfaProof }
    private sealed record PendingMfaChallenge(Guid Id, MfaChallengeMode Mode, DateTimeOffset ExpiresUtc);
}
