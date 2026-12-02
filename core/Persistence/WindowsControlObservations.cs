using System.Text.Json;
using SentinelAI.Contracts.EndpointTelemetry;
using SentinelAI.Contracts.Inventory;
using SentinelAI.Contracts.SecurityEvents;
using SentinelAI.Rules;

namespace SentinelAI.Core.Persistence;

internal enum WindowsControlObservation { Unknown, Met, Unmet }

internal static class WindowsControlObservations
{
    // A rule detects its reported adverse condition. A separate predicate requires explicit evidence for a positive result.
    private static readonly IReadOnlyDictionary<string, InventoryCheck> InventoryChecks = new InventoryCheck[]
    {
        new(new DomainFirewallDisabledRule(), "Domain firewall profile enabled", posture => posture.DomainFirewallEnabled == true),
        new(new PrivateFirewallDisabledRule(), "Private firewall profile enabled", posture => posture.PrivateFirewallEnabled == true),
        new(new PublicFirewallDisabledRule(), "Public firewall profile enabled", posture => posture.PublicFirewallEnabled == true),
        new(new UacDisabledRule(), "User Account Control enabled", posture => posture.Configuration?.UacEnabled == true),
        new(new UacAdministratorPromptDisabledRule(), "User Account Control enabled with administrator elevation prompts",
            posture => posture.Configuration is { UacEnabled: true, AdminConsentPromptBehavior: >= 1 and <= 5 }),
        new(new RdpNlaDisabledRule(), "Remote Desktop off or Network Level Authentication enabled", posture => posture.Configuration is
            { RdpEnabled: false } or { RdpEnabled: true, RdpNetworkLevelAuthenticationRequired: true }),
        new(new RdpNativeSecurityRule(), "Remote Desktop off or TLS required", posture => posture.Configuration is
            { RdpEnabled: false } or { RdpEnabled: true, RdpSecurityLayer: 2 }),
        new(new RdpLowEncryptionRule(), "Remote Desktop off, TLS required, or High/FIPS encryption configured",
            posture => posture.Configuration is { RdpEnabled: false } or { RdpEnabled: true, RdpSecurityLayer: 2 } or
            { RdpEnabled: true, RdpSecurityLayer: 0 or 1, RdpMinimumEncryptionLevel: 3 or 4 }),
        new(new Smb1ServerEnabledRule(), "SMB1 server disabled", posture => posture.Configuration?.Smb1ServerEnabled == false),
        new(new SmbInsecureGuestLogonsRule(), "Insecure SMB guest logons disabled",
            posture => posture.Configuration?.SmbInsecureGuestLogonsAllowed == false),
        new(new AutomaticWindowsLogonRule(), "Automatic Windows logon disabled",
            posture => posture.Configuration?.AutomaticAdminLogonEnabled == false),
        new(new LsaProtectionDisabledRule(), "LSA protection configured to be enabled", posture => posture.Configuration?.LsaProtectionEnabled == true),
        new(new AutomaticUpdatesDisabledRule(), "Automatic Windows updates allowed by policy",
            posture => posture.Configuration?.AutomaticUpdatesDisabled == false)
    }.ToDictionary(check => check.Rule.Id, StringComparer.Ordinal);

    private static readonly IReadOnlyDictionary<string, TelemetryCheck> TelemetryChecks = new TelemetryCheck[]
    {
        new(new AntivirusAtRiskRule(), "Antivirus health reported as good",
            report => report.Antivirus.SecurityCenterHealth == SecurityCenterHealthStates.Good),
        new(new BitLockerProtectionOffRule(), "BitLocker protection on for the operating system volume",
            report => report.BitLocker.ProtectionStatus == BitLockerProtectionStates.On),
        new(new FirewallServiceNotRunningRule(), "Windows Defender Firewall service running with an enabled startup type",
            report => IsServiceRunningAndEnabled(report, "MpsSvc")),
        new(new EventLogServiceNotRunningRule(), "Windows Event Log service running with an enabled startup type",
            report => IsServiceRunningAndEnabled(report, "EventLog"))
    }.ToDictionary(check => check.Rule.Id, StringComparer.Ordinal);

    internal static bool IsInventoryRule(string ruleId) => InventoryChecks.ContainsKey(ruleId);
    internal static bool IsTelemetryRule(string ruleId) => TelemetryChecks.ContainsKey(ruleId);

    internal static string RequirementTitle(string ruleId) => InventoryChecks.TryGetValue(ruleId, out var inventory)
        ? inventory.RequirementTitle : TelemetryChecks[ruleId].RequirementTitle;

    internal static EndpointState? ParseInventory(Guid endpointId, DateTimeOffset collectedUtc, string json)
    {
        InventoryReport? report;
        try { report = JsonSerializer.Deserialize<InventoryReport>(json); }
        catch (JsonException) { return null; }
        if (report is not { OsName: { Length: > 0 }, SecurityPosture: not null } ||
            report.EndpointId != endpointId || report.CollectedUtc.Offset != TimeSpan.Zero ||
            report.CollectedUtc != collectedUtc) return null;

        return EndpointState.FromInventory(report);
    }

    internal static EndpointTelemetryReport? ParseTelemetry(Guid endpointId, DateTimeOffset collectedUtc,
        DateTimeOffset receivedUtc, string json)
    {
        var report = EndpointTelemetryStore.Parse(json, receivedUtc.UtcTicks)?.Report;
        return report is not null && report.EndpointId == endpointId && report.CollectedUtc == collectedUtc &&
            EndpointTelemetryContract.IsValidIgnoringClock(report) ? report : null;
    }

    internal static WindowsControlObservation AssessInventory(string ruleId, EndpointState? state)
    {
        if (state is not { IsWindows: true } || !InventoryChecks.TryGetValue(ruleId, out var check))
            return WindowsControlObservation.Unknown;
        if (check.Rule.Evaluate(state) is not null) return WindowsControlObservation.Unmet;
        return check.IsMet(state.SecurityPosture) ? WindowsControlObservation.Met : WindowsControlObservation.Unknown;
    }

    internal static WindowsControlObservation AssessTelemetry(string ruleId, EndpointTelemetryReport? report)
    {
        if (report is null || !TelemetryChecks.TryGetValue(ruleId, out var check) ||
            check.Rule.Sections.Any(section => TelemetrySections.AvailabilityOf(report, section) != TelemetryAvailability.Collected))
            return WindowsControlObservation.Unknown;
        if (check.Rule.Evaluate(report) is not null) return WindowsControlObservation.Unmet;
        return check.IsMet(report) ? WindowsControlObservation.Met : WindowsControlObservation.Unknown;
    }

    private static bool IsServiceRunningAndEnabled(EndpointTelemetryReport report, string name) =>
        report.Services.Items?.FirstOrDefault(service => service.Name == name) is
            { State: ServiceRunStates.Running, StartType: ServiceStartTypes.Boot or ServiceStartTypes.System or
                ServiceStartTypes.Auto or ServiceStartTypes.Demand };

    private sealed record InventoryCheck(IEndpointRule Rule, string RequirementTitle, Func<SecurityPostureInventory, bool> IsMet);
    private sealed record TelemetryCheck(ITelemetryRule Rule, string RequirementTitle, Func<EndpointTelemetryReport, bool> IsMet);
}
