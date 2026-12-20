using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using SentinelAI.Contracts.SecurityEvents;
using SentinelAI.Contracts.SecurityProfiles;

namespace SentinelAI.Desktop.Foundation;

public enum SecurityProfilesOutcome { Success, Unauthenticated, Unavailable, UntrustedConnection, InvalidResponse, NotFound, Conflict, Rejected }

public sealed record SecurityProfilesResult<T>(SecurityProfilesOutcome Outcome, T? Value = null) where T : class;

public interface ISecurityProfilesClient
{
    Task<SecurityProfilesResult<SecurityProfilesIndex>> GetSecurityProfilesAsync(CancellationToken cancellationToken);
    Task<SecurityProfilesResult<SecurityProfileDetail>> GetSecurityProfileAsync(Guid profileId, int offset, int limit, CancellationToken cancellationToken);
    Task<SecurityProfilesResult<SecurityProfileCandidates>> GetSecurityProfileCandidatesAsync(string search, CancellationToken cancellationToken);
    Task<SecurityProfilesResult<SecurityProfileSummary>> CreateSecurityProfileAsync(SecurityProfileCreate request, CancellationToken cancellationToken);
    Task<SecurityProfilesResult<SecurityProfileSummary>> UpdateSecurityProfileAsync(Guid profileId, SecurityProfileUpdate request, CancellationToken cancellationToken);
    Task<SecurityProfilesResult<SecurityProfileSummary>> SetSecurityProfileAssignmentAsync(Guid profileId, SecurityProfileAssignmentWrite request, CancellationToken cancellationToken);
    Task<SecurityProfilesResult<SecurityProfileSummary>> SetSecurityProfileExceptionAsync(Guid profileId, SecurityProfileExceptionWrite request, CancellationToken cancellationToken);
}

public sealed partial class HttpAuthenticationClient : ISecurityProfilesClient
{
    private const string SecurityProfilesPath = "api/admin/security-profiles";
    private static readonly JsonSerializerOptions SecurityProfileJson = new(JsonSerializerDefaults.Web);

    public Task<SecurityProfilesResult<SecurityProfilesIndex>> GetSecurityProfilesAsync(CancellationToken cancellationToken) =>
        SendSecurityProfileAsync(HttpMethod.Get, SecurityProfilesPath, null, ParseSecurityProfilesIndex, cancellationToken);

    public Task<SecurityProfilesResult<SecurityProfileDetail>> GetSecurityProfileAsync(Guid profileId, int offset, int limit,
        CancellationToken cancellationToken)
    {
        if (profileId == Guid.Empty || offset is < 0 or > SecurityProfileContract.MaximumAssignments ||
            limit is < 1 or > SecurityProfileContract.MaximumLimit) return RejectedProfile<SecurityProfileDetail>();
        var path = SecurityProfilePath(profileId) + FormattableString.Invariant($"?offset={offset}&limit={limit}");
        return SendSecurityProfileAsync(HttpMethod.Get, path, null, root => ParseSecurityProfileDetail(root, profileId, offset, limit), cancellationToken);
    }

    public Task<SecurityProfilesResult<SecurityProfileCandidates>> GetSecurityProfileCandidatesAsync(string search,
        CancellationToken cancellationToken)
    {
        search = search.Trim();
        if (search.Length > 0 && !SecurityEventContract.IsBoundedText(search, SecurityProfileContract.MaximumSearchLength))
            return RejectedProfile<SecurityProfileCandidates>();
        var path = SecurityProfilesPath + "/candidates";
        if (search.Length > 0) path += "?q=" + Uri.EscapeDataString(search);
        return SendSecurityProfileAsync(HttpMethod.Get, path, null, ParseSecurityProfileCandidates, cancellationToken);
    }

    public Task<SecurityProfilesResult<SecurityProfileSummary>> CreateSecurityProfileAsync(SecurityProfileCreate request,
        CancellationToken cancellationToken) => ValidProfileInput(request.Profile) && request.ProfileId != Guid.Empty
        ? WriteSecurityProfileAsync(HttpMethod.Post, SecurityProfilesPath, request.ProfileId, null, request, cancellationToken)
        : RejectedProfile<SecurityProfileSummary>();

    public Task<SecurityProfilesResult<SecurityProfileSummary>> UpdateSecurityProfileAsync(Guid profileId,
        SecurityProfileUpdate request, CancellationToken cancellationToken) => ValidProfileInput(request.Profile)
        ? WriteSecurityProfileAsync(HttpMethod.Put, SecurityProfilePath(profileId), profileId, request.ExpectedVersion, request, cancellationToken)
        : RejectedProfile<SecurityProfileSummary>();

    public Task<SecurityProfilesResult<SecurityProfileSummary>> SetSecurityProfileAssignmentAsync(Guid profileId,
        SecurityProfileAssignmentWrite request, CancellationToken cancellationToken) => request.EndpointId != Guid.Empty
        ? WriteSecurityProfileAsync(HttpMethod.Put, SecurityProfilePath(profileId) + "/assignment", profileId, request.ExpectedVersion, request, cancellationToken)
        : RejectedProfile<SecurityProfileSummary>();

    public Task<SecurityProfilesResult<SecurityProfileSummary>> SetSecurityProfileExceptionAsync(Guid profileId,
        SecurityProfileExceptionWrite request, CancellationToken cancellationToken) => request.EndpointId != Guid.Empty &&
        ValidProfileRule(request.RuleId) && (request.Exception is null ||
        SecurityEventContract.IsBoundedText(request.Exception.Reason, SecurityProfileContract.MaximumReasonLength) && request.Exception.ExpiresOn != default)
        ? WriteSecurityProfileAsync(HttpMethod.Put, SecurityProfilePath(profileId) + "/exception", profileId, request.ExpectedVersion, request, cancellationToken)
        : RejectedProfile<SecurityProfileSummary>();

    private static string SecurityProfilePath(Guid id) => $"{SecurityProfilesPath}/{id:D}";

    private static bool ValidProfileInput(SecurityProfileInput? input) => input is not null &&
        SecurityEventContract.IsBoundedText(input.Name, SecurityProfileContract.MaximumNameLength) &&
        (input.Description is null || SecurityEventContract.IsBoundedText(input.Description, SecurityProfileContract.MaximumDescriptionLength)) &&
        input.RuleIds is { Count: > 0 } ids && ids.Count <= SecurityProfileContract.RuleIds.Count && ids.All(ValidProfileRule) &&
        ids.Distinct(StringComparer.Ordinal).Count() == ids.Count;

    private static bool ValidProfileRule(string? id) => id is not null && SecurityProfileContract.RuleIds.Contains(id, StringComparer.Ordinal);

    private static Task<SecurityProfilesResult<T>> RejectedProfile<T>() where T : class =>
        Task.FromResult(new SecurityProfilesResult<T>(SecurityProfilesOutcome.Rejected));

    private Task<SecurityProfilesResult<SecurityProfileSummary>> WriteSecurityProfileAsync<T>(HttpMethod method, string path,
        Guid profileId, long? expectedVersion, T request, CancellationToken cancellationToken)
    {
        if (profileId == Guid.Empty || expectedVersion is <= 0 or long.MaxValue) return RejectedProfile<SecurityProfileSummary>();
        return SendSecurityProfileAsync(method, path, JsonSerializer.SerializeToUtf8Bytes(request, SecurityProfileJson), root =>
        {
            var profile = ParseSecurityProfileSummary(root);
            if (profile.ProfileId != profileId || expectedVersion is { } previous &&
                (profile.Version < previous || profile.Version - previous > 1)) throw new InvalidResponseException();
            return profile;
        }, cancellationToken);
    }

    private async Task<SecurityProfilesResult<T>> SendSecurityProfileAsync<T>(HttpMethod method, string path, byte[]? body,
        Func<JsonElement, T> parse, CancellationToken cancellationToken) where T : class
    {
        try
        {
            if (body?.Length > SecurityProfileContract.MaximumRequestBytes) return new(SecurityProfilesOutcome.Rejected);
            var result = await SendEnrollmentAsync(method, path, body, SecurityProfileContract.MaximumResponseBytes, parse,
                cancellationToken, maximumDepth: 6)
                .ConfigureAwait(false);
            return new(result.Outcome switch
            {
                ComputerEnrollmentOutcome.Success => SecurityProfilesOutcome.Success,
                ComputerEnrollmentOutcome.Unauthenticated => SecurityProfilesOutcome.Unauthenticated,
                ComputerEnrollmentOutcome.UntrustedConnection => SecurityProfilesOutcome.UntrustedConnection,
                ComputerEnrollmentOutcome.InvalidResponse or ComputerEnrollmentOutcome.TooLarge => SecurityProfilesOutcome.InvalidResponse,
                ComputerEnrollmentOutcome.NotFound => SecurityProfilesOutcome.NotFound,
                ComputerEnrollmentOutcome.Conflict => SecurityProfilesOutcome.Conflict,
                ComputerEnrollmentOutcome.Rejected => SecurityProfilesOutcome.Rejected,
                _ => SecurityProfilesOutcome.Unavailable
            }, result.Value);
        }
        finally
        {
            if (body is not null) CryptographicOperations.ZeroMemory(body);
        }
    }

    private static SecurityProfilesIndex ParseSecurityProfilesIndex(JsonElement root)
    {
        var fields = CoverageFields(root, "controls", "profiles");
        var controls = CoverageArray(fields["controls"], SecurityProfileContract.RuleIds.Count).Select(ParseProfileControl).ToArray();
        var profiles = ProfileItems(fields["profiles"], SecurityProfileContract.MaximumProfiles).Select(ParseSecurityProfileSummary).ToArray();
        if (controls.Select(control => control.RuleId).Distinct(StringComparer.Ordinal).Count() != controls.Length ||
            profiles.Select(profile => profile.ProfileId).Distinct().Count() != profiles.Length) throw new InvalidResponseException();
        return new(Array.AsReadOnly(controls), Array.AsReadOnly(profiles));
    }

    private static SecurityProfileControl ParseProfileControl(JsonElement element)
    {
        var fields = CoverageFields(element, "ruleId", "title", "source");
        var ruleId = ProfileRule(fields["ruleId"]);
        var source = ruleId is "SA-AV-001" or "SA-DISK-001" or "SA-SVC-001" or "SA-SVC-002" ? "telemetry" : "inventory";
        return new(ruleId, RiskText(fields["title"], 256, false), CoverageChoice(fields, "source", source));
    }

    private static SecurityProfileSummary ParseSecurityProfileSummary(JsonElement root)
    {
        var fields = CoverageFields(root, "profileId", "version", "name", "description", "archived", "deviceCount", "createdUtc", "updatedUtc");
        var archived = CoverageBoolean(fields, "archived");
        var count = CoverageNumber(fields, "deviceCount", 0, SecurityProfileContract.MaximumAssignments);
        if (archived && count != 0) throw new InvalidResponseException();
        return new(RiskId(fields["profileId"]), OptionalDeviceInteger(fields, "version", 1, long.MaxValue) ?? throw new InvalidResponseException(),
            RiskText(fields["name"], SecurityProfileContract.MaximumNameLength, false), RiskOptionalText(fields["description"], SecurityProfileContract.MaximumDescriptionLength, false),
            archived, count, ResponseUtcDate(fields["createdUtc"]), ResponseUtcDate(fields["updatedUtc"]));
    }

    private static SecurityProfileDetail ParseSecurityProfileDetail(JsonElement root, Guid id, int offset, int limit)
    {
        var fields = CoverageFields(root, "profile", "evaluatedUtc", "ruleIds", "offset", "limit", "total", "devices");
        var profile = ParseSecurityProfileSummary(fields["profile"]);
        var evaluated = ResponseUtcDate(fields["evaluatedUtc"]);
        var total = CoverageNumber(fields, "total", 0, SecurityProfileContract.MaximumAssignments);
        var rules = ProfileItems(fields["ruleIds"], SecurityProfileContract.RuleIds.Count).Select(ProfileRule).ToArray();
        if (profile.ProfileId != id || total != profile.DeviceCount || rules.Length == 0 || rules.Distinct(StringComparer.Ordinal).Count() != rules.Length ||
            CoverageNumber(fields, "offset", 0, SecurityProfileContract.MaximumAssignments) != offset ||
            CoverageNumber(fields, "limit", 1, SecurityProfileContract.MaximumLimit) != limit) throw new InvalidResponseException();
        var devices = CoverageArray(fields["devices"], Math.Min(limit, Math.Max(0, total - offset)))
            .Select(device => ParseProfileDevice(device, rules, evaluated)).ToArray();
        if (devices.Select(device => device.EndpointId).Distinct().Count() != devices.Length) throw new InvalidResponseException();
        return new(profile, evaluated, Array.AsReadOnly(rules), offset, limit, total, Array.AsReadOnly(devices));
    }

    private static SecurityProfileDevice ParseProfileDevice(JsonElement element, string[] ruleIds, DateTimeOffset evaluated)
    {
        var fields = CoverageFields(element, "endpointId", "name", "active", "requirements");
        var active = CoverageBoolean(fields, "active");
        var requirements = CoverageArray(fields["requirements"], ruleIds.Length)
            .Select(requirement => ParseProfileRequirement(requirement, evaluated, active)).ToArray();
        if (!requirements.Select(requirement => requirement.RuleId).ToHashSet(StringComparer.Ordinal).SetEquals(ruleIds))
            throw new InvalidResponseException();
        return new(RiskId(fields["endpointId"]), RiskText(fields["name"], 255, false), active, Array.AsReadOnly(requirements));
    }

    private static SecurityProfileRequirementResult ParseProfileRequirement(JsonElement element, DateTimeOffset evaluated, bool active)
    {
        var fields = CoverageFields(element, "ruleId", "status", "collectedUtc", "receivedUtc", "exception");
        var status = CoverageChoice(fields, "status", "met", "unmet", "unknown", "stale");
        var collected = OptionalResponseUtcDate(fields["collectedUtc"]);
        var received = OptionalResponseUtcDate(fields["receivedUtc"]);
        if ((collected is null) != (received is null) || collected > received || received > evaluated ||
            (status != "unknown" && collected is null) || !active && (status != "unknown" || collected is not null))
            throw new InvalidResponseException();
        var exception = fields["exception"].ValueKind == JsonValueKind.Null ? null : ParseProfileException(fields["exception"], evaluated, active);
        return new(ProfileRule(fields["ruleId"]), status, collected, received, exception);
    }

    private static SecurityProfileException ParseProfileException(JsonElement element, DateTimeOffset evaluated, bool active)
    {
        var fields = CoverageFields(element, "reason", "expiresOn", "grantedUtc", "grantedBy", "revokedUtc", "revokedBy", "state");
        var expires = DateOnly.ParseExact(RiskDay(fields["expiresOn"]) ?? throw new InvalidResponseException(), "yyyy-MM-dd", CultureInfo.InvariantCulture);
        var granted = ResponseUtcDate(fields["grantedUtc"]);
        var revoked = OptionalResponseUtcDate(fields["revokedUtc"]);
        var revokedBy = RiskOptionalText(fields["revokedBy"], MaximumUsernameCharacters, false);
        var state = CoverageChoice(fields, "state", "active", "expired", "revoked", "inactive");
        var expectedState = revoked.HasValue ? "revoked" : DateOnly.FromDateTime(evaluated.UtcDateTime) >= expires ? "expired" :
            !active || evaluated < granted ? "inactive" : "active";
        if (revoked.HasValue != (revokedBy is not null) || state != expectedState) throw new InvalidResponseException();
        return new(RiskText(fields["reason"], SecurityProfileContract.MaximumReasonLength, false), expires, granted,
            RiskText(fields["grantedBy"], MaximumUsernameCharacters, false), revoked, revokedBy, state);
    }

    private static SecurityProfileCandidates ParseSecurityProfileCandidates(JsonElement root)
    {
        var fields = CoverageFields(root, "items", "hasMore");
        var more = CoverageBoolean(fields, "hasMore");
        var items = ProfileItems(fields["items"], SecurityProfileContract.MaximumCandidates).Select(element =>
        {
            var candidate = CoverageFields(element, "endpointId", "name");
            return new SecurityProfileCandidate(RiskId(candidate["endpointId"]), RiskText(candidate["name"], 255, false));
        }).ToArray();
        if (items.Select(item => item.EndpointId).Distinct().Count() != items.Length ||
            more && items.Length != SecurityProfileContract.MaximumCandidates) throw new InvalidResponseException();
        return new(Array.AsReadOnly(items), more);
    }

    private static string ProfileRule(JsonElement element) => element.ValueKind == JsonValueKind.String && element.GetString() is { } rule &&
        ValidProfileRule(rule) ? rule : throw new InvalidResponseException();

    private static JsonElement.ArrayEnumerator ProfileItems(JsonElement element, int maximum) =>
        element.ValueKind == JsonValueKind.Array && element.GetArrayLength() <= maximum ? element.EnumerateArray() : throw new InvalidResponseException();
}
