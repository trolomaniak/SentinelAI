namespace SentinelAI.Contracts.SecurityProfiles;

public static class SecurityProfileContract
{
    public const int MaximumProfiles = 50;
    public const int MaximumAssignments = 10_000;
    public const int MaximumExceptions = 50_000;
    public const int DefaultLimit = 10;
    public const int MaximumLimit = 20;
    public const int MaximumCandidates = 25;
    public const int MaximumNameLength = 100;
    public const int MaximumDescriptionLength = 400;
    public const int MaximumReasonLength = 300;
    public const int MaximumSearchLength = 128;
    public const int MaximumExceptionDays = 365;
    public const int MaximumResponseBytes = 2 * 1024 * 1024;
    public const int MaximumRequestBytes = 8192;

    public static IReadOnlyList<string> RuleIds { get; } = Array.AsReadOnly(new[]
    {
        "SA-FW-001", "SA-FW-002", "SA-FW-003", "SA-UAC-001", "SA-UAC-002",
        "SA-RDP-001", "SA-RDP-002", "SA-RDP-003", "SA-SMB-001", "SA-SMB-002",
        "SA-LOGON-001", "SA-LSA-001", "SA-UPDATE-001", "SA-AV-001", "SA-DISK-001",
        "SA-SVC-001", "SA-SVC-002"
    });
}

public sealed record SecurityProfileControl(string RuleId, string Title, string Source);

public sealed record SecurityProfilesIndex(IReadOnlyList<SecurityProfileControl> Controls, IReadOnlyList<SecurityProfileSummary> Profiles);

public sealed record SecurityProfileSummary(Guid ProfileId, long Version, string Name, string? Description, bool Archived,
    int DeviceCount, DateTimeOffset CreatedUtc, DateTimeOffset UpdatedUtc);

public sealed record SecurityProfileDetail(SecurityProfileSummary Profile, DateTimeOffset EvaluatedUtc, IReadOnlyList<string> RuleIds,
    int Offset, int Limit, int Total, IReadOnlyList<SecurityProfileDevice> Devices);

public sealed record SecurityProfileDevice(Guid EndpointId, string Name, bool Active,
    IReadOnlyList<SecurityProfileRequirementResult> Requirements);

public sealed record SecurityProfileRequirementResult(string RuleId, string Status, DateTimeOffset? CollectedUtc,
    DateTimeOffset? ReceivedUtc, SecurityProfileException? Exception);

public sealed record SecurityProfileException(string Reason, DateOnly ExpiresOn, DateTimeOffset GrantedUtc, string GrantedBy,
    DateTimeOffset? RevokedUtc, string? RevokedBy, string State);

public sealed record SecurityProfileCandidate(Guid EndpointId, string Name);

public sealed record SecurityProfileCandidates(IReadOnlyList<SecurityProfileCandidate> Items, bool HasMore);

public sealed record SecurityProfileInput(string? Name, string? Description, IReadOnlyList<string>? RuleIds, bool Archived);

public sealed record SecurityProfileCreate(Guid ProfileId, SecurityProfileInput? Profile);

public sealed record SecurityProfileUpdate(long ExpectedVersion, SecurityProfileInput? Profile);

public sealed record SecurityProfileAssignmentWrite(long ExpectedVersion, Guid EndpointId, bool Assigned);

public sealed record SecurityProfileExceptionInput(string? Reason, DateOnly ExpiresOn);

// A null exception revokes the grant for this exact device and requirement.
public sealed record SecurityProfileExceptionWrite(long ExpectedVersion, Guid EndpointId, string? RuleId,
    SecurityProfileExceptionInput? Exception);
