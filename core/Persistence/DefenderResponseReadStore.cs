using System.Text.Json;
using Microsoft.Data.Sqlite;
using SentinelAI.Contracts.DefenderDetections;
using SentinelAI.Contracts.SecurityEvents;
using SentinelAI.Rules;

namespace SentinelAI.Core.Persistence;

/// <summary>Reads one Defender detection and the current tracked alerts that refer to it.</summary>
internal sealed class DefenderResponseReadStore(AdminStore admins, SecurityEventRetention retention, TimeProvider time)
{
    private const string DetectionPredicate = DefenderDetectionReadStore.RetainedEventsPredicate + """

        AND Provider = $provider AND EventId IN (1116, 1117, 1118, 1119)
        AND (CASE WHEN json_valid(ObservationJson) THEN json_extract(ObservationJson, '$.Malware.DetectionId') END) = $detection
        """;

    internal async Task<DefenderDetectionTimeline?> ReadAsync(Guid endpointId, Guid detectionId, int offset, int limit,
        CancellationToken cancellationToken)
    {
        if (endpointId == Guid.Empty || detectionId == Guid.Empty) return null;
        ArgumentOutOfRangeException.ThrowIfLessThan(offset, 0);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(offset, DefenderResponseContract.MaximumOffset);
        ArgumentOutOfRangeException.ThrowIfLessThan(limit, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(limit, DefenderResponseContract.MaximumLimit);

        var now = time.GetUtcNow().ToUniversalTime();
        var cutoff = now.Subtract(retention.MaxAge).UtcTicks;
        await using var connection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = admins.DatabasePath, Mode = SqliteOpenMode.ReadOnly, DefaultTimeout = 30
        }.ToString());
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction(deferred: true);
        if (!await IsActiveEndpointAsync(connection, transaction, endpointId, cancellationToken)) return null;

        int total;
        await using (var count = connection.CreateCommand())
        {
            count.Transaction = transaction;
            count.CommandText = "SELECT COUNT(*) FROM SecurityEventObservations " + DetectionPredicate;
            BindDetection(count, endpointId, detectionId, cutoff);
            total = checked(Convert.ToInt32(await count.ExecuteScalarAsync(cancellationToken)));
        }

        var investigation = await DefenderCaseStore.FindAsync(connection, transaction, endpointId, detectionId, cancellationToken);
        if (total == 0 && investigation is null) return null;

        var events = new List<DefenderDetection>();
        if (total > offset)
        {
            await using var page = connection.CreateCommand();
            page.Transaction = transaction;
            page.CommandText = "SELECT ObservationJson, ReceivedUtcTicks FROM SecurityEventObservations " + DetectionPredicate +
                " ORDER BY TimeCreatedUtcTicks, Id LIMIT $limit OFFSET $offset;";
            BindDetection(page, endpointId, detectionId, cutoff);
            page.Parameters.AddWithValue("$limit", limit);
            page.Parameters.AddWithValue("$offset", offset);
            await using var reader = await page.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken)) events.Add(DefenderDetectionReadStore.ProjectEvent(reader));
        }

        var alerts = await ReadAlertReferencesAsync(connection, transaction, endpointId, detectionId, cancellationToken);
        transaction.Commit();
        return new DefenderDetectionTimeline(endpointId, detectionId, now, checked((int)Math.Ceiling(retention.MaxAge.TotalDays)),
            offset, limit, total, events.AsReadOnly(), alerts, investigation);
    }

    // The caller's active-endpoint and case checks share the same snapshot or write transaction.
    internal static async Task<bool> IsActiveEndpointAsync(SqliteConnection connection, SqliteTransaction transaction,
        Guid endpointId, CancellationToken cancellationToken)
    {
        if (endpointId == Guid.Empty) return false;
        await using var query = connection.CreateCommand();
        query.Transaction = transaction;
        query.CommandText = "SELECT 1 FROM EndpointEnrollments WHERE EndpointId = $endpoint AND RemovedUtcTicks IS NULL;";
        query.Parameters.AddWithValue("$endpoint", endpointId.ToString("D"));
        return await query.ExecuteScalarAsync(cancellationToken) is 1L;
    }

    internal static async Task<bool> HasRetainedEventsAsync(SqliteConnection connection, SqliteTransaction transaction,
        Guid endpointId, Guid detectionId, long cutoff, CancellationToken cancellationToken)
    {
        if (endpointId == Guid.Empty || detectionId == Guid.Empty) return false;
        await using var query = connection.CreateCommand();
        query.Transaction = transaction;
        query.CommandText = "SELECT 1 FROM SecurityEventObservations " + DetectionPredicate + " LIMIT 1;";
        BindDetection(query, endpointId, detectionId, cutoff);
        return await query.ExecuteScalarAsync(cancellationToken) is 1L;
    }

    private static void BindDetection(SqliteCommand command, Guid endpointId, Guid detectionId, long cutoff)
    {
        DefenderDetectionReadStore.BindRetainedEvents(command, endpointId, cutoff);
        command.Parameters.AddWithValue("$provider", SecurityEventProviders.Defender);
        command.Parameters.AddWithValue("$detection", detectionId.ToString("D"));
    }

    private static async Task<IReadOnlyList<DefenderAlertReference>> ReadAlertReferencesAsync(SqliteConnection connection,
        SqliteTransaction transaction, Guid endpointId, Guid detectionId, CancellationToken cancellationToken)
    {
        await using var query = connection.CreateCommand();
        query.Transaction = transaction;
        query.CommandText = """
            SELECT AlertId, RuleId, Status, LastObservedUtcTicks, EvidenceJson
            FROM TrackedAlerts
            WHERE EndpointId = $endpoint AND RuleId IN ('SA-EVT-DEF-001', 'SA-EVT-DEF-002')
                AND length(EvidenceJson) <= 8192
            ORDER BY RuleId LIMIT $limit;
            """;
        query.Parameters.AddWithValue("$endpoint", endpointId.ToString("D"));
        query.Parameters.AddWithValue("$limit", DefenderResponseContract.MaximumAlerts);
        var alerts = new List<DefenderAlertReference>();
        await using var reader = await query.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            var ruleId = reader.GetString(1);
            if (!HasDetectionEvidence(reader.GetString(4), ruleId, detectionId)) continue;
            alerts.Add(new DefenderAlertReference(Guid.Parse(reader.GetString(0)), ruleId, reader.GetString(2),
                new DateTimeOffset(reader.GetInt64(3), TimeSpan.Zero)));
        }
        return alerts.AsReadOnly();
    }

    private static bool HasDetectionEvidence(string evidenceJson, string ruleId, Guid detectionId)
    {
        RuleEvidence[]? evidence;
        try { evidence = JsonSerializer.Deserialize<RuleEvidence[]>(evidenceJson); }
        catch (JsonException) { return false; }
        if (evidence is null) return false;

        var detection = Field(evidence, "malware.detectionId");
        if (detection.ValueKind != JsonValueKind.String || !detection.TryGetGuid(out var id) || id != detectionId) return false;

        var channel = Field(evidence, "event.channel");
        if (channel.ValueKind != JsonValueKind.String || channel.GetString() != SecurityEventChannels.Defender) return false;

        var code = Field(evidence, "event.eventId");
        if (code.ValueKind != JsonValueKind.Number || !code.TryGetInt32(out var eventId)) return false;
        return ruleId switch
        {
            "SA-EVT-DEF-001" => eventId == 1116,
            "SA-EVT-DEF-002" => eventId is 1118 or 1119,
            _ => false
        };
    }

    private static JsonElement Field(RuleEvidence[] evidence, string name) =>
        evidence.Where(item => item is not null && item.Field == name).Take(2).ToArray() is [var field] ? field.Value : default;
}
