using Microsoft.Data.Sqlite;
using SentinelAI.Contracts.WindowsControls;

namespace SentinelAI.Core.Persistence;

internal sealed class WindowsControlsReadStore(AdminStore admins, TimeProvider time)
{
    internal async Task<WindowsControlView?> GetAsync(Guid endpointId, int offset, int limit, CancellationToken token)
    {
        var now = time.GetUtcNow().ToUniversalTime();
        await using var connection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = admins.DatabasePath, Mode = SqliteOpenMode.ReadOnly, DefaultTimeout = 30
        }.ToString());
        await connection.OpenAsync(token);
        using var transaction = connection.BeginTransaction(deferred: true);

        StoredEndpointTelemetry? latest;
        await using (var query = connection.CreateCommand())
        {
            query.Transaction = transaction;
            query.CommandText = """
                SELECT t.ReportJson, t.ReceivedUtcTicks FROM EndpointEnrollments e
                LEFT JOIN EndpointSecurityTelemetry t ON t.EndpointId = e.EndpointId
                WHERE e.EndpointId = $endpoint AND e.RemovedUtcTicks IS NULL;
                """;
            query.Parameters.AddWithValue("$endpoint", endpointId.ToString("D"));
            await using var reader = await query.ExecuteReaderAsync(token);
            if (!await reader.ReadAsync(token)) return null;
            latest = reader.IsDBNull(0) ? null : EndpointTelemetryStore.Parse(reader.GetString(0), reader.GetInt64(1));
            if (latest?.Report.EndpointId != endpointId) latest = null;
        }

        var (changes, total) = await LocalAdministratorHistory.ReadAsync(connection, transaction, endpointId, now, offset, limit, token);
        var coverage = await LocalAdministratorHistory.CoverageAsync(connection, transaction, latest, total, now, token);
        transaction.Commit();

        if (latest is { Report.WindowsControls: { } controls } &&
            WindowsControlContract.IsValid(controls, latest.Report.CollectedUtc))
        {
            var received = latest.ReceivedUtc;
            var collected = latest.Report.CollectedUtc;
            return new WindowsControlView(endpointId, now, WindowsControlContract.ControlFreshness(collected, received, now),
                collected, received, controls, coverage, changes, total, offset, limit);
        }
        return new WindowsControlView(endpointId, now, "missing", null, null, null, coverage, changes, total, offset, limit);
    }
}
