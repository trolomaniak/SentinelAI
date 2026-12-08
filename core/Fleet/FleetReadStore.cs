using Microsoft.Data.Sqlite;
using SentinelAI.Contracts.Fleet;
using SentinelAI.Contracts.Monitoring;
using SentinelAI.Contracts.SecurityEvents;
using SentinelAI.Core.Persistence;

namespace SentinelAI.Core.Fleet;

internal sealed class FleetReadStore(AdminStore admins, TimeProvider time, RiskScoringOptions risk, FleetAgentRelease releases)
{
    private const int MaximumDeviceNameLength = 128;
    private const int MaximumAgentVersionLength = 64;

    private const string Deployment = """
        WITH facts AS (
            SELECT e.EndpointId, e.EnrolledOverLocalNetwork = 1 AS Remote,
                   a.GroupId, g.Name AS GroupName, a.Owner, a.Criticality, COALESCE(a.Version, 0) AS Version,
                   CASE WHEN d.LastSeenUtcTicks BETWEEN $first AND $last THEN d.LastSeenUtcTicks END AS LastSeen,
                   CASE WHEN i.CollectedUtcTicks BETWEEN $first AND $last THEN i.CollectedUtcTicks END AS InventoryAt,
                   i.ReportJson
            FROM EndpointEnrollments e
            LEFT JOIN Devices d ON d.InstallationId = e.InstallationId
            LEFT JOIN EndpointInventories i ON i.EndpointId = e.EndpointId
            LEFT JOIN FleetDeviceAssignments a ON a.EndpointId = e.EndpointId
            LEFT JOIN FleetGroups g ON g.GroupId = a.GroupId
            WHERE e.RemovedUtcTicks IS NULL
        ), fleet AS (
            SELECT *, CASE WHEN LastSeen IS NULL AND InventoryAt IS NULL THEN 'neverReported'
                           WHEN LastSeen IS NULL OR LastSeen < $heartbeatCutoff OR LastSeen > $now THEN 'stale'
                           WHEN InventoryAt IS NULL THEN 'waitingForInventory'
                           WHEN InventoryAt < $inventoryCutoff OR InventoryAt > $now THEN 'stale'
                           ELSE 'reporting' END AS DeploymentState
            FROM facts
        )
        """;

    private const string FindName = """
        fleet_name(EndpointId, CASE WHEN json_valid(ReportJson) THEN
            COALESCE(CASE WHEN json_type(ReportJson, '$.Hostname') = 'text' THEN substr(json_extract(ReportJson, '$.Hostname'), 1, 129) END,
                     CASE WHEN json_type(ReportJson, '$.hostname') = 'text' THEN substr(json_extract(ReportJson, '$.hostname'), 1, 129) END)
        END)
        """;

    private const string FindAgentVersion = """
        CASE WHEN json_valid(ReportJson) THEN
            COALESCE(CASE WHEN json_type(ReportJson, '$.AgentVersion') = 'text' THEN substr(json_extract(ReportJson, '$.AgentVersion'), 1, 65) END,
                     CASE WHEN json_type(ReportJson, '$.agentVersion') = 'text' THEN substr(json_extract(ReportJson, '$.agentVersion'), 1, 65) END)
        END
        """;

    private const string FleetFilter = $"""

        WHERE ($group IS NULL OR GroupId = $group) AND ($ungrouped = 0 OR GroupId IS NULL)
          AND ($criticality IS NULL OR Criticality = $criticality)
          AND ($deployment IS NULL OR DeploymentState = $deployment)
          AND ($q = '' OR fleet_matches({FindName}, $q) OR fleet_matches(GroupName, $q)
              OR fleet_matches(Owner, $q) OR instr(EndpointId, lower($q)) > 0)
        """;

    private const string UnusedToken = """
        t.TokenId IS NOT NULL AND t.ConsumedUtcTicks IS NULL AND t.RevokedUtcTicks IS NULL AND t.ExpiresUtcTicks > $now
        """;

    internal async Task<FleetPage> ListAsync(FleetReadQuery query, CancellationToken cancellationToken = default)
    {
        if (query.Search is null || query.Search.Length > FleetContract.MaximumQueryLength ||
            (query.Search.Length > 0 && !FleetContract.IsText(query.Search, FleetContract.MaximumQueryLength)) ||
            query.GroupId == Guid.Empty || query.Ungrouped && query.GroupId is not null ||
            query.Criticality is not null && !FleetContract.IsCriticality(query.Criticality) ||
            query.DeploymentState is not null && !FleetContract.IsDeploymentState(query.DeploymentState) ||
            query.Offset is < 0 or > FleetContract.MaximumOffset || query.Limit is < 1 or > FleetContract.MaximumPageSize)
        {
            throw new ArgumentException("Invalid fleet query.", nameof(query));
        }

        var offer = await releases.ReadAsync(cancellationToken);
        var now = time.GetUtcNow().ToUniversalTime();
        var inventoryCutoff = Math.Max(0, now.UtcTicks - TimeSpan.FromHours(risk.InventoryFreshForHours).Ticks);
        await using var connection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = admins.DatabasePath, Mode = SqliteOpenMode.ReadOnly, DefaultTimeout = 30
        }.ToString());
        await connection.OpenAsync(cancellationToken);
        connection.CreateFunction<string, string?, string>("fleet_name", NormalizeName, isDeterministic: true);
        connection.CreateFunction<string?, string, bool>("fleet_matches", Matches, isDeterministic: true);
        using var transaction = connection.BeginTransaction(deferred: true);
        var summary = await ReadSummaryAsync(connection, transaction, now, inventoryCutoff, cancellationToken);
        var groups = await ReadGroupsAsync(connection, transaction, now, cancellationToken);
        long total;
        await using (var count = Command(connection, transaction, Deployment + " SELECT COUNT(*) FROM fleet" + FleetFilter))
        {
            BindDeployment(count, now, inventoryCutoff);
            BindFilter(count, query);
            total = (long)(await count.ExecuteScalarAsync(cancellationToken))!;
        }

        var rows = new List<FleetDeviceRow>(query.Limit);
        if (query.Offset < total)
        {
            var sql = Deployment + $"""
                 SELECT EndpointId, {FindName}, GroupId, GroupName, Owner, Criticality, Version, DeploymentState,
                        LastSeen, InventoryAt, {FindAgentVersion}, COALESCE(Remote, 0)
                 FROM fleet
                 """ + FleetFilter + " ORDER BY LastSeen DESC, EndpointId LIMIT $limit OFFSET $offset;";
            await using var page = Command(connection, transaction, sql);
            BindDeployment(page, now, inventoryCutoff);
            BindFilter(page, query);
            page.Parameters.AddWithValue("$limit", query.Limit);
            page.Parameters.AddWithValue("$offset", query.Offset);
            await using var reader = await page.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken))
            {
                var endpoint = Guid.ParseExact(reader.GetString(0), "D");
                var group = ReadString(reader, 2) is { } id ? Guid.ParseExact(id, "D") : (Guid?)null;
                var version = ReadString(reader, 10);
                if (!SecurityEventContract.IsBoundedText(version, MaximumAgentVersionLength) ||
                    version.AsSpan().IndexOfAny('\u2028', '\u2029') >= 0)
                {
                    version = null;
                }

                var inventory = ReadUtc(reader, 9);
                var update = FleetAgentRelease.Classify(offer, version, inventory is { } at &&
                    at.UtcTicks >= inventoryCutoff && at <= now);
                rows.Add(new FleetDeviceRow(endpoint, reader.GetString(1),
                    new FleetPlacement(group, ReadString(reader, 4), ReadString(reader, 5)), ReadString(reader, 3),
                    reader.GetInt64(6), reader.GetString(7), update, ReadUtc(reader, 8), inventory, version, reader.GetBoolean(11)));
            }
        }

        transaction.Commit();
        return new FleetPage(offer, summary, groups, rows, total, query.Offset, query.Limit, now);
    }

    private static async Task<FleetDeploymentSummary> ReadSummaryAsync(SqliteConnection connection, SqliteTransaction transaction,
        DateTimeOffset now, long inventoryCutoff, CancellationToken cancellationToken)
    {
        await using var query = Command(connection, transaction, Deployment + $"""
             SELECT COUNT(*),
                    COUNT(CASE WHEN DeploymentState = 'neverReported' THEN 1 END),
                    COUNT(CASE WHEN DeploymentState = 'waitingForInventory' THEN 1 END),
                    COUNT(CASE WHEN DeploymentState = 'reporting' THEN 1 END),
                    COUNT(CASE WHEN DeploymentState = 'stale' THEN 1 END),
                    (SELECT COUNT(*) FROM EnrollmentTokens t WHERE {UnusedToken})
             FROM fleet;
             """);
        BindDeployment(query, now, inventoryCutoff);
        await using var reader = await query.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken))
            throw new InvalidDataException("Fleet counters were not returned.");
        return new(reader.GetInt64(0), reader.GetInt64(1), reader.GetInt64(2),
            reader.GetInt64(3), reader.GetInt64(4), reader.GetInt64(5));
    }

    private static async Task<IReadOnlyList<FleetGroup>> ReadGroupsAsync(SqliteConnection connection, SqliteTransaction transaction,
        DateTimeOffset now, CancellationToken cancellationToken)
    {
        await using var query = Command(connection, transaction, $"""
            WITH device_counts AS (
                SELECT a.GroupId, COUNT(*) AS Count
                FROM FleetDeviceAssignments a JOIN EndpointEnrollments e ON e.EndpointId = a.EndpointId
                WHERE a.GroupId IS NOT NULL AND e.RemovedUtcTicks IS NULL GROUP BY a.GroupId
            ), code_counts AS (
                SELECT p.GroupId, COUNT(*) AS Count
                FROM FleetEnrollmentPlacements p JOIN EnrollmentTokens t ON t.TokenId = p.TokenId
                WHERE p.GroupId IS NOT NULL AND {UnusedToken} GROUP BY p.GroupId
            )
            SELECT g.GroupId, g.Name, g.Version, COALESCE(d.Count, 0), COALESCE(c.Count, 0)
            FROM FleetGroups g
            LEFT JOIN device_counts d ON d.GroupId = g.GroupId
            LEFT JOIN code_counts c ON c.GroupId = g.GroupId
            ORDER BY g.NameKey, g.GroupId LIMIT $limit;
            """);
        query.Parameters.AddWithValue("$now", now.UtcTicks);
        query.Parameters.AddWithValue("$limit", FleetContract.MaximumGroups + 1);
        var groups = new List<FleetGroup>();
        await using var reader = await query.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            if (groups.Count >= FleetContract.MaximumGroups)
                throw new InvalidDataException("Fleet groups exceed the supported limit.");
            groups.Add(new FleetGroup(Guid.ParseExact(reader.GetString(0), "D"), reader.GetString(1),
                reader.GetInt64(2), reader.GetInt64(3), reader.GetInt64(4)));
        }
        return groups;
    }

    private static void BindDeployment(SqliteCommand query, DateTimeOffset now, long inventoryCutoff)
    {
        query.Parameters.AddWithValue("$first", DateTimeOffset.UnixEpoch.UtcTicks);
        query.Parameters.AddWithValue("$last", DateTimeOffset.MaxValue.UtcTicks);
        query.Parameters.AddWithValue("$now", now.UtcTicks);
        query.Parameters.AddWithValue("$heartbeatCutoff", Math.Max(0, now.UtcTicks -
            TimeSpan.FromMinutes(MonitoringCoverageContract.HeartbeatOfflineMinutes).Ticks));
        query.Parameters.AddWithValue("$inventoryCutoff", inventoryCutoff);
    }

    private static void BindFilter(SqliteCommand command, FleetReadQuery query)
    {
        command.Parameters.AddWithValue("$group", (object?)query.GroupId?.ToString("D") ?? DBNull.Value);
        command.Parameters.AddWithValue("$ungrouped", query.Ungrouped ? 1 : 0);
        command.Parameters.AddWithValue("$criticality", (object?)query.Criticality ?? DBNull.Value);
        command.Parameters.AddWithValue("$deployment", (object?)query.DeploymentState ?? DBNull.Value);
        command.Parameters.AddWithValue("$q", query.Search);
    }

    private static bool Matches(string? value, string search) => value?.Contains(search, StringComparison.OrdinalIgnoreCase) == true;

    private static string NormalizeName(string endpoint, string? host)
    {
        if (!string.IsNullOrWhiteSpace(host))
        {
            var name = host.Trim();
            if (SecurityEventContract.IsBoundedText(name, MaximumDeviceNameLength) &&
                name.AsSpan().IndexOfAny('\u2028', '\u2029') < 0)
            {
                return name;
            }
        }

        return SecurityEventStore.PlaceholderEndpointName(Guid.ParseExact(endpoint, "D"));
    }

    private static SqliteCommand Command(SqliteConnection connection, SqliteTransaction transaction, string sql)
    {
        var result = connection.CreateCommand();
        result.Transaction = transaction;
        result.CommandText = sql;
        return result;
    }

    private static string? ReadString(SqliteDataReader reader, int ordinal) => reader.IsDBNull(ordinal) ? null : reader.GetString(ordinal);

    private static DateTimeOffset? ReadUtc(SqliteDataReader reader, int ordinal) =>
        reader.IsDBNull(ordinal) ? null : new DateTimeOffset(reader.GetInt64(ordinal), TimeSpan.Zero);
}
