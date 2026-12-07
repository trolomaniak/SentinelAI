using Microsoft.Data.Sqlite;
using SentinelAI.Contracts.Monitoring;
using SentinelAI.Contracts.SecurityEvents;
using SentinelAI.Contracts.WindowsMaintenance;
using SentinelAI.Core.Persistence;

namespace SentinelAI.Core.Auditing;

internal sealed record SupportDiagnosticCoverageSnapshot(string Availability, long? ActiveAgents, IReadOnlyList<SupportDiagnosticSource> Sources);

internal sealed record SupportDiagnosticSource(string Source, int FreshWithinSeconds, long Current, long Stale, long Missing, long Unknown);

internal static class SupportDiagnosticCoverage
{
    internal const int EndpointLimit = 10_000;

    public static async Task<SupportDiagnosticCoverageSnapshot> ReadAsync(AdminStore admins, RiskScoringOptions risk,
        DateTimeOffset now, CancellationToken cancellationToken)
    {
        Source[] sources =
        [
            new("heartbeat", "Heartbeat", MonitoringCoverageContract.HeartbeatWarningMinutes * 60),
            new("inventory", "Inventory", risk.InventoryFreshForHours * 3600),
            new("endpointTelemetry", "Telemetry", MonitoringCoverageContract.TelemetryFreshHours * 3600),
            new("securityEventStatus", "EventStatus", MonitoringCoverageContract.EventFreshHours * 3600),
            new("windowsMaintenance", "Maintenance", WindowsMaintenanceReadContract.ReportFreshHours * 3600)
        ];

        // Only these five timestamp columns are read. Shared coverage thresholds classify observations
        // independently of the payload (a recent status report can describe an unavailable source).
        var channelParameters = string.Join(", ", SecurityEventChannels.All.Select((_, index) => $"$channel{index}"));
        var columns = string.Join(", ", sources.Select((source, index) => Counts(source.Column, $"$cutoff{index}")));
        var sql = $"""
            WITH active AS (
                SELECT EndpointId, InstallationId FROM EndpointEnrollments WHERE RemovedUtcTicks IS NULL LIMIT $limit
            ), observed AS (
                SELECT d.LastSeenUtcTicks AS Heartbeat, i.CollectedUtcTicks AS Inventory, t.CollectedUtcTicks AS Telemetry,
                       (SELECT MAX(s.ReceivedUtcTicks) FROM SecurityEventSources s
                        WHERE s.EndpointId = e.EndpointId AND s.Channel IN ({channelParameters})) AS EventStatus,
                       m.CollectedUtcTicks AS Maintenance
                FROM active e
                LEFT JOIN Devices d ON d.InstallationId = e.InstallationId
                LEFT JOIN EndpointInventories i ON i.EndpointId = e.EndpointId
                LEFT JOIN EndpointSecurityTelemetry t ON t.EndpointId = e.EndpointId
                LEFT JOIN EndpointWindowsMaintenance m ON m.EndpointId = e.EndpointId
            )
            SELECT COUNT(*), {columns} FROM observed;
            """;

        try
        {
            await using var connection = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = admins.DatabasePath, Mode = SqliteOpenMode.ReadOnly, DefaultTimeout = 3
            }.ToString());
            await connection.OpenAsync(cancellationToken);
            await using var query = connection.CreateCommand();
            query.CommandText = sql;
            query.Parameters.AddWithValue("$limit", EndpointLimit + 1);
            query.Parameters.AddWithValue("$now", now.UtcTicks);
            query.Parameters.AddWithValue("$epoch", DateTimeOffset.UnixEpoch.UtcTicks);
            for (var index = 0; index < sources.Length; index++)
            {
                query.Parameters.AddWithValue($"$cutoff{index}", Math.Max(0, now.UtcTicks -
                    TimeSpan.FromSeconds(sources[index].FreshWithinSeconds).Ticks));
            }
            for (var index = 0; index < SecurityEventChannels.All.Count; index++)
            {
                query.Parameters.AddWithValue($"$channel{index}", SecurityEventChannels.All[index]);
            }

            await using var reader = await query.ExecuteReaderAsync(cancellationToken);
            if (await reader.ReadAsync(cancellationToken))
            {
                var active = reader.GetInt64(0);
                if (active > EndpointLimit)
                {
                    return new("limitExceeded", null, []);
                }

                var summaries = new SupportDiagnosticSource[sources.Length];
                for (var index = 0; index < sources.Length; index++)
                {
                    var column = 1 + index * 3;
                    var current = reader.GetInt64(column);
                    var stale = reader.GetInt64(column + 1);
                    var missing = reader.GetInt64(column + 2);
                    summaries[index] = new(sources[index].Code, sources[index].FreshWithinSeconds, current, stale,
                        missing, active - current - stale - missing);
                }

                return new("available", active, summaries);
            }
        }
        catch (SqliteException)
        {
            cancellationToken.ThrowIfCancellationRequested();
            // A missing or unreadable source has no measured counts.
        }

        return new("unavailable", null, []);
    }

    private static string Counts(string timestamp, string cutoff) => $"""
         COUNT(CASE WHEN typeof({timestamp}) = 'integer' AND {timestamp} > $epoch
                    AND {timestamp} BETWEEN {cutoff} AND $now THEN 1 END),
         COUNT(CASE WHEN typeof({timestamp}) = 'integer' AND {timestamp} > $epoch AND {timestamp} <= $now
                    AND {timestamp} < {cutoff} THEN 1 END),
         COUNT(CASE WHEN {timestamp} IS NULL THEN 1 END)
        """;

    private sealed record Source(string Code, string Column, int FreshWithinSeconds);
}
