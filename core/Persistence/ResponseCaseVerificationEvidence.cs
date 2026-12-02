using Microsoft.Data.Sqlite;
using SentinelAI.Contracts.Monitoring;

namespace SentinelAI.Core.Persistence;

internal sealed record ResponseCaseVerificationEvidenceResult(string Status, DateTimeOffset? CollectedUtc = null,
    DateTimeOffset? ReceivedUtc = null);

internal static class ResponseCaseVerificationEvidence
{
    private const string InventoryTable = "EndpointInventories";
    private const string TelemetryTable = "EndpointSecurityTelemetry";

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
        var observation = fromInventory
            ? WindowsControlObservations.AssessInventory(ruleId, WindowsControlObservations.ParseInventory(endpointId, collectedUtc, json))
            : WindowsControlObservations.AssessTelemetry(ruleId, WindowsControlObservations.ParseTelemetry(endpointId, collectedUtc, receivedUtc, json));
        var status = observation switch
        {
            WindowsControlObservation.Met => "verified",
            WindowsControlObservation.Unmet => "detected",
            _ => "unknown"
        };
        return new(status, collectedUtc, receivedUtc);
    }

    // The SQL identifier is always one of these two constant source tables.
    private static string? SourceTable(string ruleId) => WindowsControlObservations.IsInventoryRule(ruleId) ? InventoryTable :
        WindowsControlObservations.IsTelemetryRule(ruleId) ? TelemetryTable : null;
}
