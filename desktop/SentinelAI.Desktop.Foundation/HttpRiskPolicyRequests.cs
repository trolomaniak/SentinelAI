using System.Text.Json;
using System.Text.Json.Serialization;
using SentinelAI.Contracts.SecurityEvents;
using SentinelAI.Contracts.SecurityProfiles;

namespace SentinelAI.Desktop.Foundation;

public interface IRiskPolicyClient
{
    Task<SecurityProfilesResult<RiskPolicyView>> ReadRiskPolicyAsync(CancellationToken token);
    Task<SecurityProfilesResult<RiskPolicyView>> EditRiskPolicyAsync(RiskPolicyEdit edit, CancellationToken token);
}

public sealed partial class HttpAuthenticationClient : IRiskPolicyClient
{
    private static readonly JsonSerializerOptions PolicyJson = new(JsonSerializerDefaults.Web)
    {
        AllowDuplicateProperties = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true,
        RespectNullableAnnotations = true,
        PropertyNameCaseInsensitive = false,
        NumberHandling = JsonNumberHandling.Strict
    };

    public Task<SecurityProfilesResult<RiskPolicyView>> ReadRiskPolicyAsync(CancellationToken token) =>
        SendSecurityProfileAsync(HttpMethod.Get, SecurityProfilesPath + "/policy", null, ParsePolicyView, token);

    public Task<SecurityProfilesResult<RiskPolicyView>> EditRiskPolicyAsync(RiskPolicyEdit edit, CancellationToken token) =>
        SendSecurityProfileAsync(HttpMethod.Put, SecurityProfilesPath + "/policy", JsonSerializer.SerializeToUtf8Bytes(edit, PolicyJson),
            root =>
            {
                var response = ParsePolicyView(root);
                var field = response.Fields.SingleOrDefault(f => f.Key == edit.Key);
                if (field is null || field.Value != (edit.Value ?? field.Baseline) || field.Overridden != edit.Value.HasValue ||
                    response.Revision < edit.ExpectedRevision || response.Revision - edit.ExpectedRevision > 1)
                    throw new InvalidResponseException();
                return response;
            }, token);

    private static RiskPolicyView ParsePolicyView(JsonElement root)
    {
        var view = root.Deserialize<RiskPolicyView>(PolicyJson);
        if (view is null || view.Revision < 0 || view.Fingerprint.Length != 64 || !view.Fingerprint.All(char.IsAsciiHexDigit) ||
            view.Fields.Count is < 1 or > 256 || view.Fields.Any(f => f is null ||
                !SecurityEventContract.IsBoundedText(f.Key, 100) || f.Value is < 0 or > 100 || f.Baseline is < 0 or > 100) ||
            view.Fields.Select(f => f.Key).Distinct(StringComparer.Ordinal).Count() != view.Fields.Count ||
            view.RecentChanges.Count != Math.Min(10, view.Revision)) throw new InvalidResponseException();
        for (var index = 0; index < view.RecentChanges.Count; index++)
        {
            var change = view.RecentChanges[index];
            if (change is null || change.Revision != view.Revision - index || change.ChangedUtc.Offset != TimeSpan.Zero ||
                !SecurityEventContract.IsBoundedText(change.Key, 100) || !SecurityEventContract.IsBoundedText(change.Actor, 256) ||
                !SecurityEventContract.IsBoundedText(change.Rationale, SecurityProfileContract.MaximumReasonLength))
                throw new InvalidResponseException();
        }
        return view;
    }
}
