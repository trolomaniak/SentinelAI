using System.Text.Json;
using Microsoft.Data.Sqlite;
using SentinelAI.Contracts.EndpointTelemetry;
using SentinelAI.Contracts.Inventory;
using SentinelAI.Contracts.Monitoring;
using SentinelAI.Contracts.SecurityEvents;
using SentinelAI.Rules;

namespace SentinelAI.Core.Persistence;

internal sealed record ResponseCaseVerificationEvidenceResult(string Status, DateTimeOffset? CollectedUtc = null,
    DateTimeOffset? ReceivedUtc = null);

internal static class ResponseCaseVerificationEvidence
{
    private const string InventoryTable = "EndpointInventories";
    private const string TelemetryTable = "EndpointSecurityTelemetry";

    // Detection uses the actual rule. Recovery requires its own explicit observation because a rule also skips unknown values.
    private static readonly IReadOnlyDictionary<string, InventoryCheck> InventoryChecks = new InventoryCheck[]
    {
        new(new DomainFirewallDisabledRule(), posture => posture.DomainFirewallEnabled == true),
        new(new PrivateFirewallDisabledRule(), posture => posture.PrivateFirewallEnabled == true),
        new(new PublicFirewallDisabledRule(), posture => posture.PublicFirewallEnabled == true),
        new(new UacDisabledRule(), posture => posture.Configuration?.UacEnabled == true),
        new(new UacAdministratorPromptDisabledRule(), posture => posture.Configuration is
            { UacEnabled: true, AdminConsentPromptBehavior: >= 1 and <= 5 }),
        new(new RdpNlaDisabledRule(), posture => posture.Configuration is
            { RdpEnabled: false } or { RdpEnabled: true, RdpNetworkLevelAuthenticationRequired: true }),
        new(new RdpNativeSecurityRule(), posture => posture.Configuration is
            { RdpEnabled: false } or { RdpEnabled: true, RdpSecurityLayer: 2 }),
        new(new RdpLowEncryptionRule(), posture => posture.Configuration is
            { RdpEnabled: false } or { RdpEnabled: true, RdpSecurityLayer: 2 } or
            { RdpEnabled: true, RdpSecurityLayer: 0 or 1, RdpMinimumEncryptionLevel: 3 or 4 }),
        new(new Smb1ServerEnabledRule(), posture => posture.Configuration?.Smb1ServerEnabled == false),
        new(new SmbInsecureGuestLogonsRule(), posture => posture.Configuration?.SmbInsecureGuestLogonsAllowed == false),
        new(new AutomaticWindowsLogonRule(), posture => posture.Configuration?.AutomaticAdminLogonEnabled == false),
        new(new LsaProtectionDisabledRule(), posture => posture.Configuration?.LsaProtectionEnabled == true),
        new(new AutomaticUpdatesDisabledRule(), posture => posture.Configuration?.AutomaticUpdatesDisabled == false)
    }.ToDictionary(check => check.Rule.Id, StringComparer.Ordinal);

    private static readonly IReadOnlyDictionary<string, TelemetryCheck> TelemetryChecks = new TelemetryCheck[]
    {
        new(new AntivirusAtRiskRule(), report => report.Antivirus.SecurityCenterHealth == SecurityCenterHealthStates.Good),
        new(new BitLockerProtectionOffRule(), report => report.BitLocker.ProtectionStatus == BitLockerProtectionStates.On),
        new(new FirewallServiceNotRunningRule(), report => IsServiceRunningAndEnabled(report, "MpsSvc")),
        new(new EventLogServiceNotRunningRule(), report => IsServiceRunningAndEnabled(report, "EventLog"))
    }.ToDictionary(check => check.Rule.Id, StringComparer.Ordinal);

    internal static bool IsSupported(string ruleId) => SourceTable(ruleId) is not null;

    internal static async Task<long?> ReadBaselineAsync(SqliteConnection connection, SqliteTransaction transaction,
        Guid endpointId, string ruleId, CancellationToken cancellationToken)
    {
        var table = SourceTable(ruleId);
        if (table is null) return null;
        await using var query = connection.CreateCommand();
        query.Transaction = transaction;
        query.CommandText = $"SELECT CollectedUtcTicks FROM {table} WHERE EndpointId = $endpoint;";
        query.Parameters.AddWithValue("$endpoint", endpointId.ToString("D"));
        return await query.ExecuteScalarAsync(cancellationToken) is long ticks ? ticks : null;
    }

    internal static async Task<ResponseCaseVerificationEvidenceResult> ReadAsync(SqliteConnection connection,
        SqliteTransaction transaction, Guid endpointId, string ruleId, DateTimeOffset requestedUtc,
        long? baselineCollectedUtcTicks, DateTimeOffset lastObservedUtc, DateTimeOffset now, int inventoryFreshHours,
        CancellationToken cancellationToken)
    {
        var table = SourceTable(ruleId);
        if (table is null) return new("unsupported");
        var fromInventory = table == InventoryTable;
        await using var query = connection.CreateCommand();
        query.Transaction = transaction;
        query.CommandText = $"""
            SELECT CollectedUtcTicks, ReceivedUtcTicks, ReportJson FROM {table}
            WHERE EndpointId = $endpoint AND CollectedUtcTicks > $evidenceAfter AND CollectedUtcTicks >= $observed
                AND ReceivedUtcTicks > $requested AND CollectedUtcTicks <= ReceivedUtcTicks AND ReceivedUtcTicks <= $now;
            """;
        query.Parameters.AddWithValue("$endpoint", endpointId.ToString("D"));
        query.Parameters.AddWithValue("$requested", requestedUtc.UtcTicks);
        // A server clock rollback must not make a pre-request report look new.
        query.Parameters.AddWithValue("$evidenceAfter", Math.Max(requestedUtc.UtcTicks, baselineCollectedUtcTicks ?? 0));
        query.Parameters.AddWithValue("$observed", lastObservedUtc.UtcTicks);
        query.Parameters.AddWithValue("$now", now.UtcTicks);
        await using var reader = await query.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken)) return new("waiting");

        var collectedUtc = new DateTimeOffset(reader.GetInt64(0), TimeSpan.Zero);
        var receivedUtc = new DateTimeOffset(reader.GetInt64(1), TimeSpan.Zero);
        var freshHours = fromInventory ? inventoryFreshHours : MonitoringCoverageContract.TelemetryFreshHours;
        if (now - collectedUtc > TimeSpan.FromHours(freshHours)) return new("stale", collectedUtc, receivedUtc);

        var json = reader.GetString(2);
        var status = fromInventory
            ? CheckInventory(InventoryChecks[ruleId], endpointId, collectedUtc, json)
            : CheckTelemetry(TelemetryChecks[ruleId], endpointId, collectedUtc, receivedUtc, json);
        return new(status, collectedUtc, receivedUtc);
    }

    // The SQL identifier is always one of these two constant source tables.
    private static string? SourceTable(string ruleId) => InventoryChecks.ContainsKey(ruleId) ? InventoryTable :
        TelemetryChecks.ContainsKey(ruleId) ? TelemetryTable : null;

    private static string CheckInventory(InventoryCheck check, Guid endpointId, DateTimeOffset collectedUtc, string json)
    {
        InventoryReport? report;
        try { report = JsonSerializer.Deserialize<InventoryReport>(json); }
        catch (JsonException) { return "unknown"; }
        if (report is not { OsName: { Length: > 0 }, SecurityPosture: { } posture } ||
            report.EndpointId != endpointId || report.CollectedUtc.Offset != TimeSpan.Zero ||
            report.CollectedUtc != collectedUtc) return "unknown";

        var state = EndpointState.FromInventory(report);
        if (!state.IsWindows) return "unknown";
        if (check.Rule.Evaluate(state) is not null) return "detected";
        return check.IsRecovered(posture) ? "verified" : "unknown";
    }

    private static string CheckTelemetry(TelemetryCheck check, Guid endpointId, DateTimeOffset collectedUtc,
        DateTimeOffset receivedUtc, string json)
    {
        var report = EndpointTelemetryStore.Parse(json, receivedUtc.UtcTicks)?.Report;
        if (report is null || report.EndpointId != endpointId || report.CollectedUtc != collectedUtc ||
            !EndpointTelemetryContract.IsValidIgnoringClock(report) ||
            check.Rule.Sections.Any(section => TelemetrySections.AvailabilityOf(report, section) != TelemetryAvailability.Collected))
            return "unknown";

        if (check.Rule.Evaluate(report) is not null) return "detected";
        return check.IsRecovered(report) ? "verified" : "unknown";
    }

    private static bool IsServiceRunningAndEnabled(EndpointTelemetryReport report, string name) =>
        report.Services.Items?.FirstOrDefault(service => service.Name == name) is
            { State: ServiceRunStates.Running, StartType: ServiceStartTypes.Boot or ServiceStartTypes.System or
                ServiceStartTypes.Auto or ServiceStartTypes.Demand };

    private sealed record InventoryCheck(IEndpointRule Rule, Func<SecurityPostureInventory, bool> IsRecovered);
    private sealed record TelemetryCheck(ITelemetryRule Rule, Func<EndpointTelemetryReport, bool> IsRecovered);
}
