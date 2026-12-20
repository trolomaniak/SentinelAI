namespace SentinelAI.Contracts.SecurityProfiles;

public sealed record RiskPolicyField(string Key, decimal Value, decimal Baseline, bool Overridden);
public sealed record RiskPolicyChange(long Revision, DateTimeOffset ChangedUtc, string Actor, string Key,
    decimal Previous, decimal Current, bool Reset, string Rationale);
public sealed record RiskPolicyView(long Revision, string Fingerprint, IReadOnlyList<RiskPolicyField> Fields,
    IReadOnlyList<RiskPolicyChange> RecentChanges);
public sealed record RiskPolicyEdit(long ExpectedRevision, string ExpectedFingerprint, string Key,
    decimal? Value, string Rationale);
