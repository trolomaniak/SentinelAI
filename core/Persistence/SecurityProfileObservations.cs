using Microsoft.Data.Sqlite;
using SentinelAI.Contracts.Monitoring;
using SentinelAI.Contracts.SecurityProfiles;

namespace SentinelAI.Core.Persistence;

internal static class SecurityProfileObservations
{
    private const string InventoryTable = "EndpointInventories";
    private const string TelemetryTable = "EndpointSecurityTelemetry";

    internal static IReadOnlyList<SecurityProfileControl> Controls { get; } = Array.AsReadOnly(SecurityProfileContract.RuleIds
        .Select(id => new SecurityProfileControl(id, WindowsControlObservations.RequirementTitle(id),
            WindowsControlObservations.IsInventoryRule(id) ? "inventory" : "telemetry"))
        .ToArray());

    internal static async Task<IReadOnlyList<SecurityProfileRequirementResult>> ReadAsync(SqliteConnection connection,
        SqliteTransaction transaction, Guid endpointId, IReadOnlyList<string> ruleIds, DateTimeOffset now,
        int inventoryFreshHours, CancellationToken cancellationToken)
    {
        var inventory = ruleIds.Any(WindowsControlObservations.IsInventoryRule)
            ? await ReadSourceAsync(connection, transaction, InventoryTable, endpointId, now, inventoryFreshHours, cancellationToken)
            : null;
        var inventoryState = inventory is { Json: { } inventoryJson }
            ? WindowsControlObservations.ParseInventory(endpointId, inventory.CollectedUtc, inventoryJson) : null;
        var telemetry = ruleIds.Any(WindowsControlObservations.IsTelemetryRule)
            ? await ReadSourceAsync(connection, transaction, TelemetryTable, endpointId, now,
                MonitoringCoverageContract.TelemetryFreshHours, cancellationToken)
            : null;
        var telemetryReport = telemetry is { Json: { } telemetryJson }
            ? WindowsControlObservations.ParseTelemetry(endpointId, telemetry.CollectedUtc, telemetry.ReceivedUtc, telemetryJson) : null;

        var results = new List<SecurityProfileRequirementResult>(ruleIds.Count);
        foreach (var ruleId in ruleIds)
        {
            if (WindowsControlObservations.IsInventoryRule(ruleId))
                results.Add(Project(ruleId, inventory, WindowsControlObservations.AssessInventory(ruleId, inventoryState)));
            else if (WindowsControlObservations.IsTelemetryRule(ruleId))
                results.Add(Project(ruleId, telemetry, WindowsControlObservations.AssessTelemetry(ruleId, telemetryReport)));
            else
                results.Add(new SecurityProfileRequirementResult(ruleId, "unknown", null, null, null));
        }
        return results.AsReadOnly();
    }

    private static SecurityProfileRequirementResult Project(string ruleId, SourceReport? report, WindowsControlObservation observation)
    {
        var status = report?.Stale == true ? "stale" : observation switch
        {
            WindowsControlObservation.Met => "met",
            WindowsControlObservation.Unmet => "unmet",
            _ => "unknown"
        };
        return new SecurityProfileRequirementResult(ruleId, status, report?.CollectedUtc, report?.ReceivedUtc, null);
    }

    private static async Task<SourceReport?> ReadSourceAsync(SqliteConnection connection, SqliteTransaction transaction,
        string table, Guid endpointId, DateTimeOffset now, int freshHours, CancellationToken cancellationToken)
    {
        await using var query = connection.CreateCommand();
        query.Transaction = transaction;
        // The table is one of the two fixed source names above. Legacy inventory without receipt cannot supply proof.
        query.CommandText = $"""
            SELECT CollectedUtcTicks, ReceivedUtcTicks, ReportJson FROM {table}
            WHERE EndpointId = $endpoint AND CollectedUtcTicks > 0
                AND CollectedUtcTicks <= ReceivedUtcTicks AND ReceivedUtcTicks <= $now;
            """;
        query.Parameters.AddWithValue("$endpoint", endpointId.ToString("D"));
        query.Parameters.AddWithValue("$now", now.UtcTicks);
        await using var reader = await query.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken)) return null;

        var collectedUtc = new DateTimeOffset(reader.GetInt64(0), TimeSpan.Zero);
        var receivedUtc = new DateTimeOffset(reader.GetInt64(1), TimeSpan.Zero);
        var stale = now - collectedUtc > TimeSpan.FromHours(freshHours);
        return new SourceReport(collectedUtc, receivedUtc, stale, stale ? null : reader.GetString(2));
    }

    private sealed record SourceReport(DateTimeOffset CollectedUtc, DateTimeOffset ReceivedUtc, bool Stale, string? Json);
}
