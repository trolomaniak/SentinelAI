using System.Text.Json;
using Microsoft.Data.Sqlite;
using SentinelAI.Contracts.EndpointTelemetry;
using SentinelAI.Contracts.SecurityEvents;
using SentinelAI.Contracts.WindowsMaintenance;

namespace SentinelAI.Core.Persistence;

internal sealed class WindowsMaintenanceStore(AdminStore admins, TimeProvider time)
{
    private const int MaximumNameLength = 128;
    private const string ActiveEndpoints = """
        FROM EndpointEnrollments e
        LEFT JOIN EndpointInventories i ON i.EndpointId = e.EndpointId
        WHERE e.RemovedUtcTicks IS NULL
        """;
    private const string NameProjection = """
        maintenance_name(e.EndpointId, CASE WHEN json_valid(i.ReportJson) THEN json_extract(i.ReportJson, '$.Hostname') END)
        """;
    private const string SearchCondition = $"""
         AND ($query = '' OR maintenance_matches({NameProjection}, $query) OR instr(e.EndpointId, lower($query)) > 0)
        """;
    private const string ObservationProjection = """
        SELECT e.EndpointId, e.Name, m.ReceivedUtcTicks, CASE WHEN length(m.ReportJson) <= $jsonLimit THEN m.ReportJson END
        FROM selected e LEFT JOIN EndpointWindowsMaintenance m ON m.EndpointId = e.EndpointId
        """;

    public async Task InitializeAsync(CancellationToken cancellationToken)
    {
        await using var connection = CreateConnection();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            CREATE TABLE IF NOT EXISTS EndpointWindowsMaintenance (
                EndpointId TEXT NOT NULL PRIMARY KEY REFERENCES EndpointEnrollments(EndpointId),
                CollectedUtcTicks INTEGER NOT NULL,
                ReceivedUtcTicks INTEGER NOT NULL,
                ReportJson TEXT NOT NULL
            );
            """;
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    internal async Task RecordLatestAsync(WindowsMaintenanceReport report, DateTimeOffset receivedUtc,
        CancellationToken cancellationToken)
    {
        await using var connection = CreateConnection();
        await connection.OpenAsync(cancellationToken);
        await using var write = connection.CreateCommand();
        write.CommandText = """
            INSERT INTO EndpointWindowsMaintenance (EndpointId, CollectedUtcTicks, ReceivedUtcTicks, ReportJson)
            SELECT $endpoint, $collected, $received, $json
            WHERE EXISTS (SELECT 1 FROM EndpointEnrollments WHERE EndpointId = $endpoint AND RemovedUtcTicks IS NULL)
            ON CONFLICT (EndpointId) DO UPDATE SET CollectedUtcTicks = excluded.CollectedUtcTicks,
                ReceivedUtcTicks = excluded.ReceivedUtcTicks, ReportJson = excluded.ReportJson
            WHERE excluded.CollectedUtcTicks > EndpointWindowsMaintenance.CollectedUtcTicks;
            """;
        write.Parameters.AddWithValue("$endpoint", report.EndpointId.ToString("D"));
        write.Parameters.AddWithValue("$collected", report.CollectedUtc.UtcTicks);
        write.Parameters.AddWithValue("$received", receivedUtc.UtcTicks);
        write.Parameters.AddWithValue("$json", JsonSerializer.Serialize(report, WindowsMaintenanceContract.Json));
        await write.ExecuteNonQueryAsync(cancellationToken);
    }

    public async Task<WindowsMaintenancePage> ListAsync(string search, int offset, int limit, CancellationToken cancellationToken)
    {
        var now = time.GetUtcNow().ToUniversalTime();
        await using var connection = CreateReadConnection();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction(deferred: true);
        await using var query = connection.CreateCommand();
        query.Transaction = transaction;
        query.Parameters.AddWithValue("$query", search);
        query.CommandText = "SELECT COUNT(*) " + ActiveEndpoints + SearchCondition;
        var total = checked((int)(long)(await query.ExecuteScalarAsync(cancellationToken))!);
        var items = new List<WindowsMaintenanceEndpointSummary>(limit);
        if (offset < total)
        {
            query.CommandText = $"""
                WITH selected AS (
                    SELECT e.EndpointId, {NameProjection} AS Name
                    {ActiveEndpoints}{SearchCondition}
                    ORDER BY Name COLLATE NOCASE, e.EndpointId LIMIT $limit OFFSET $offset
                )
                {ObservationProjection}
                ORDER BY e.Name COLLATE NOCASE, e.EndpointId;
                """;
            query.Parameters.AddWithValue("$limit", limit);
            query.Parameters.AddWithValue("$offset", offset);
            query.Parameters.AddWithValue("$jsonLimit", WindowsMaintenanceContract.MaximumRequestBytes);
            await using var reader = await query.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken))
                items.Add(ReadObservation(reader, now).Summary);
        }

        transaction.Commit();
        return new WindowsMaintenancePage(now, offset, limit, total, items);
    }

    public async Task<WindowsMaintenanceDetail?> FindAsync(Guid endpointId, CancellationToken cancellationToken)
    {
        var now = time.GetUtcNow().ToUniversalTime();
        await using var connection = CreateReadConnection();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction(deferred: true);
        WindowsMaintenanceEndpointSummary summary;
        WindowsMaintenanceReport? report;
        await using (var query = connection.CreateCommand())
        {
            query.Transaction = transaction;
            query.CommandText = $"""
                WITH selected AS (
                    SELECT e.EndpointId, {NameProjection} AS Name
                    {ActiveEndpoints} AND e.EndpointId = $endpoint
                )
                {ObservationProjection};
                """;
            query.Parameters.AddWithValue("$endpoint", endpointId.ToString("D"));
            query.Parameters.AddWithValue("$jsonLimit", WindowsMaintenanceContract.MaximumRequestBytes);
            await using var reader = await query.ExecuteReaderAsync(cancellationToken);
            if (!await reader.ReadAsync(cancellationToken)) return null;
            (summary, report) = ReadObservation(reader, now);
        }

        var (cases, more) = await ResponseCaseStore.ReadMaintenanceCasesAsync(connection, transaction, endpointId, now, cancellationToken);
        transaction.Commit();
        return new WindowsMaintenanceDetail(now, summary, report, Actions(summary), cases, more);
    }

    private static (WindowsMaintenanceEndpointSummary Summary, WindowsMaintenanceReport? Report) ReadObservation(SqliteDataReader reader,
        DateTimeOffset now)
    {
        var endpointId = Guid.ParseExact(reader.GetString(0), "D");
        var report = reader.IsDBNull(3) ? null : ReadReport(reader.GetString(3), endpointId);
        var receivedUtc = report is not null ? new DateTimeOffset(reader.GetInt64(2), TimeSpan.Zero) : (DateTimeOffset?)null;
        var missing = report?.MissingUpdates;
        var failures = report?.Failures;
        var restart = report?.Restart;
        var updatesCollectedUtc = report is not null ? WindowsMaintenanceContract.GetUpdatesCollectedUtc(report) : null;
        return (new WindowsMaintenanceEndpointSummary(endpointId, reader.GetString(1),
            Freshness(report?.CollectedUtc, now, WindowsMaintenanceReadContract.ReportFreshHours), report?.CollectedUtc, receivedUtc,
            missing?.Availability, Freshness(missing?.CatalogLastSearchUtc, now, WindowsMaintenanceReadContract.CatalogFreshHours),
            missing?.CatalogLastSearchUtc, missing?.TotalCount, failures?.Availability, failures?.Items?.Count, failures?.Truncated,
            restart?.Availability, RestartStatus(restart), restart?.BootAvailability, restart?.LastBootUtc, updatesCollectedUtc,
            Freshness(updatesCollectedUtc, now, WindowsMaintenanceReadContract.UpdatesFreshHours)), report);
    }

    private static WindowsMaintenanceReport? ReadReport(string json, Guid endpointId)
    {
        try
        {
            var report = JsonSerializer.Deserialize<WindowsMaintenanceReport>(json, WindowsMaintenanceContract.Json);
            return report?.EndpointId == endpointId && WindowsMaintenanceContract.IsValidIgnoringClock(report) ? report : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static string Freshness(DateTimeOffset? observation, DateTimeOffset now, int hours)
        => observation is not { } value ? "missing" : value <= now && now - value <= TimeSpan.FromHours(hours) ? "fresh" : "stale";

    private static string RestartStatus(WindowsRestartObservation? restart)
    {
        if (restart?.ComponentServicing == true || restart?.WindowsUpdate == true || restart?.PendingFileRename == true)
            return "pending";
        return restart is { ComponentServicing: false, WindowsUpdate: false, PendingFileRename: false } ? "clear" : "unknown";
    }

    private static IReadOnlyList<string> Actions(WindowsMaintenanceEndpointSummary summary)
    {
        if (summary.ReportFreshness != "fresh") return ["checkTelemetry"];

        var actions = new List<string>(5);
        var updatesFresh = summary.UpdatesFreshness == "fresh";
        if (!updatesFresh || summary.FailureAvailability != TelemetryAvailability.Collected || summary.RestartStatus == "unknown" ||
            summary.BootAvailability != TelemetryAvailability.Collected)
            actions.Add("checkTelemetry");
        if (summary.CatalogFreshness != "fresh") actions.Add("refreshCatalog");
        if (updatesFresh && summary.FailureCount > 0) actions.Add("reviewFailures");
        if (updatesFresh && summary.CatalogFreshness == "fresh" && summary.MissingTotalCount > 0) actions.Add("planUpdates");
        if (summary.RestartStatus == "pending") actions.Add("planRestart");
        return actions;
    }

    private static string EndpointName(string endpointId, string? name)
    {
        if (name is { Length: > 0 })
        {
            var length = Math.Min(name.Length, MaximumNameLength);
            if (char.IsHighSurrogate(name[length - 1])) length--;
            var bounded = name[..length].Trim();
            if (SecurityEventContract.IsBoundedText(bounded, MaximumNameLength)) return bounded;
        }
        return SecurityEventStore.PlaceholderEndpointName(Guid.ParseExact(endpointId, "D"));
    }

    private SqliteConnection CreateReadConnection()
    {
        var connection = CreateConnection();
        connection.CreateFunction<string, string?, string>("maintenance_name", EndpointName, isDeterministic: true);
        connection.CreateFunction<string, string, bool>("maintenance_matches", (name, query) =>
            name.Contains(query, StringComparison.OrdinalIgnoreCase), isDeterministic: true);
        return connection;
    }

    private SqliteConnection CreateConnection() => new(new SqliteConnectionStringBuilder
    {
        DataSource = admins.DatabasePath,
        Mode = SqliteOpenMode.ReadWrite,
        DefaultTimeout = 30,
        ForeignKeys = true
    }.ToString());
}
