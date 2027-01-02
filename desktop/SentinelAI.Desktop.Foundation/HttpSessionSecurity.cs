using System.Text.Json;
using SentinelAI.Contracts.OperatorAccess;

namespace SentinelAI.Desktop.Foundation;

public interface ISessionSecurityClient
{
    Task<ComputerEnrollmentResult<OperatorSessionList>> ReadSessionsAsync(CancellationToken token);
    Task<ComputerEnrollmentOutcome> RevokeSessionAsync(Guid reference, CancellationToken token);
    Task<ComputerEnrollmentOutcome> RevokeAllAsync(long version, CancellationToken token);
    Task<ComputerEnrollmentResult<OperatorRecoverySet>> ReplaceCodesAsync(long version, CancellationToken token);
}

public sealed partial class HttpAuthenticationClient : ISessionSecurityClient
{
    private const string SessionsPath = "api/auth/sessions";

    public Task<ComputerEnrollmentResult<OperatorSessionList>> ReadSessionsAsync(CancellationToken token) =>
        SendEnrollmentAsync(HttpMethod.Get, SessionsPath, null, 8192, root =>
        {
            var fields = CoverageFields(root, "items", "version", "mfaConfigured", "recent");
            var list = new List<OperatorSessionInfo>();
            var items = fields["items"];
            if (items.ValueKind != JsonValueKind.Array || items.GetArrayLength() is < 1 or > 8)
                throw new InvalidResponseException();
            foreach (var item in items.EnumerateArray())
            {
                var row = CoverageFields(item, "reference", "issuedUtc", "expiresUtc", "current");
                var reference = RiskId(row["reference"]);
                var issued = ResponseUtcDate(row["issuedUtc"]);
                var expires = ResponseUtcDate(row["expiresUtc"]);
                if (expires - issued != TimeSpan.FromMinutes(15) || list.Any(x => x.Reference == reference))
                    throw new InvalidResponseException();
                list.Add(new(reference, issued, expires, CoverageBoolean(row, "current")));
            }
            if (list.Count(x => x.Current) != 1) throw new InvalidResponseException();
            return new OperatorSessionList(OptionalDeviceInteger(fields, "version", 1, long.MaxValue) ??
                throw new InvalidResponseException(), CoverageBoolean(fields, "mfaConfigured"),
                CoverageBoolean(fields, "recent"), list.AsReadOnly());
        }, token);

    public async Task<ComputerEnrollmentOutcome> RevokeSessionAsync(Guid reference, CancellationToken token) =>
        reference == Guid.Empty ? ComputerEnrollmentOutcome.Rejected :
            (await SendEnrollmentAsync<object>(HttpMethod.Post, $"{SessionsPath}/{reference:D}/revoke",
                null, 0, null, token).ConfigureAwait(false)).Outcome;

    public async Task<ComputerEnrollmentOutcome> RevokeAllAsync(long version, CancellationToken token) =>
        version < 1 ? ComputerEnrollmentOutcome.Rejected :
            (await SendEnrollmentAsync<object>(HttpMethod.Post, SessionsPath + "/revoke-all",
                VersionBody(version), 0, null, token).ConfigureAwait(false)).Outcome;

    public Task<ComputerEnrollmentResult<OperatorRecoverySet>> ReplaceCodesAsync(long version, CancellationToken token) =>
        version < 1 ? Task.FromResult(new ComputerEnrollmentResult<OperatorRecoverySet>(ComputerEnrollmentOutcome.Rejected)) :
            SendEnrollmentAsync(HttpMethod.Post, SessionsPath + "/recovery-codes", VersionBody(version), 2048,
                root => new OperatorRecoverySet(ReadEnrollmentCodes(ReadProperties(root, ["recoveryCodes"]),
                    MfaChallengeMode.Enroll) ?? throw new InvalidResponseException()), token);

    private static byte[] VersionBody(long version) =>
        JsonSerializer.SerializeToUtf8Bytes(new OperatorAccountAction(version), JsonSerializerOptions.Web);
}
