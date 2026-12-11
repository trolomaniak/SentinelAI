using Microsoft.Data.Sqlite;
using SentinelAI.Contracts.EndpointTelemetry;
using SentinelAI.Contracts.Operations;
using SentinelAI.Core.Persistence;

namespace SentinelAI.Core.Operations;

internal enum ControlledActionOutcome { Created, Existing, NotFound, Conflict, Capacity }

internal readonly record struct ControlledActionResult(ControlledActionOutcome Outcome, ControlledActionEntry? Entry = null);

internal sealed partial class ControlledActionStore(AdminStore admins, MonitoringCoverageReadStore monitoring,
    WindowsControlsReadStore windowsControls, TimeProvider time, ILogger<ControlledActionStore> logger)
{
    private const int MaximumRunning = 16;
    private static readonly TimeSpan RunningLifetime = TimeSpan.FromMinutes(2);
    private const string Columns = """
        ActionId, EndpointId, ActorId, Kind, Status, RequestedUtcTicks, CompletedUtcTicks, EvaluatedUtcTicks,
        EvidenceState, HeartbeatUtcTicks, InventoryUtcTicks, ControlsCollectedUtcTicks, AvailableControls
        """;
    private const string Schema = """
        CREATE TABLE IF NOT EXISTS ControlledActions (
            ActionId TEXT NOT NULL PRIMARY KEY CHECK (length(ActionId) = 36),
            EndpointId TEXT NOT NULL REFERENCES EndpointEnrollments(EndpointId) CHECK (length(EndpointId) = 36),
            ActorId TEXT NOT NULL CHECK (length(ActorId) = 36),
            Kind TEXT NOT NULL CHECK (Kind IN ('check-reporting','check-windows-controls')),
            Status TEXT NOT NULL CHECK (Status IN ('started','completed','failed','interrupted')),
            RequestedUtcTicks INTEGER NOT NULL,
            CompletedUtcTicks INTEGER,
            EvaluatedUtcTicks INTEGER,
            EvidenceState TEXT CHECK (EvidenceState IN ('current','partial','stale','future','missing')),
            HeartbeatUtcTicks INTEGER,
            InventoryUtcTicks INTEGER,
            ControlsCollectedUtcTicks INTEGER,
            AvailableControls INTEGER CHECK (AvailableControls BETWEEN 0 AND 5),
            CHECK ((Status = 'started' AND CompletedUtcTicks IS NULL) OR
                   (Status <> 'started' AND CompletedUtcTicks IS NOT NULL AND CompletedUtcTicks >= RequestedUtcTicks)),
            CHECK ((Status = 'completed' AND EvaluatedUtcTicks IS NOT NULL AND EvidenceState IS NOT NULL
                    AND EvaluatedUtcTicks BETWEEN RequestedUtcTicks AND CompletedUtcTicks) OR
                   (Status <> 'completed' AND EvaluatedUtcTicks IS NULL AND EvidenceState IS NULL
                    AND HeartbeatUtcTicks IS NULL AND InventoryUtcTicks IS NULL AND ControlsCollectedUtcTicks IS NULL
                    AND AvailableControls IS NULL))
        ) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS IX_ControlledActions_Requested
            ON ControlledActions(RequestedUtcTicks DESC, ActionId DESC);
        """;

    internal async Task InitializeAsync(CancellationToken token)
    {
        await using var connection = await OpenAsync(token);
        using var transaction = connection.BeginTransaction(deferred: false);
        await using (var schema = Command(connection, transaction, Schema))
            await schema.ExecuteNonQueryAsync(token);
        await PrepareForRecoveryAsync(connection, transaction, time.GetUtcNow(), token);
        transaction.Commit();
    }

    internal async Task<ControlledActionResult> RunAsync(Guid actionId, Guid actorId, ControlledActionRequest request,
        CancellationToken token)
    {
        var admission = await BeginAsync(actionId, actorId, request, token);
        if (admission is not { Outcome: ControlledActionOutcome.Created, Entry: { } entry }) return admission;

        ControlledActionEvidence? evidence = null;
        var status = "failed";
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromSeconds(15));
            evidence = await EvaluateAsync(entry.EndpointId, entry.Kind, timeout.Token);
            status = evidence is not null && evidence.EvaluatedUtc >= entry.RequestedUtc ? "completed" : "failed";
        }
        catch (OperationCanceledException)
        {
            status = token.IsCancellationRequested ? "interrupted" : "failed";
        }
        catch (Exception exception) when (exception is SqliteException or IOException or InvalidDataException or
            InvalidOperationException or UnauthorizedAccessException or InvalidCastException or ArgumentOutOfRangeException)
        {
            logger.LogWarning("Unable to read stored evidence for controlled action {Kind}.", entry.Kind);
        }

        // Finalize the admitted action even if the request no longer has a receiving client.
        if (token.IsCancellationRequested) status = "interrupted";
        if (status != "completed") evidence = null;
        var completed = time.GetUtcNow().ToUniversalTime();
        if (completed < entry.RequestedUtc) completed = entry.RequestedUtc;
        if (evidence is not null && completed < evidence.EvaluatedUtc) completed = evidence.EvaluatedUtc;
        var finished = entry with { Status = status, CompletedUtc = completed, Evidence = evidence };
        using var completion = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        return new(ControlledActionOutcome.Created, await FinishAsync(finished, completion.Token));
    }

    internal async Task<ControlledActionPage> ListAsync(int offset, int limit, CancellationToken token)
    {
        if (!OperationsContract.IsPage(offset, limit)) throw new ArgumentOutOfRangeException(nameof(limit));
        var now = time.GetUtcNow();
        var cutoff = Cutoff(now);
        await using var connection = await OpenAsync(token);
        // Most lists require no write. Reconcile only an abandoned live request before showing its durable state.
        await using (var pending = Command(connection, null, """
            SELECT 1 FROM ControlledActions WHERE Status = 'started' AND RequestedUtcTicks <= $cutoff LIMIT 1;
            """, ("$cutoff", RunningCutoff(now))))
        {
            if (await pending.ExecuteScalarAsync(token) is long)
                await InterruptOverdueAsync(connection, null, now, token);
        }
        using var transaction = connection.BeginTransaction(deferred: true);
        const string retained = " FROM ControlledActions WHERE RequestedUtcTicks >= $cutoff";
        long total;
        await using (var count = Command(connection, transaction, "SELECT COUNT(*)" + retained, ("$cutoff", cutoff)))
            total = (long)(await count.ExecuteScalarAsync(token))!;
        var entries = new List<ControlledActionEntry>(limit);
        await using (var query = Command(connection, transaction, "SELECT " + Columns + retained +
            " ORDER BY RequestedUtcTicks DESC, ActionId DESC LIMIT $limit OFFSET $offset;",
            ("$cutoff", cutoff), ("$limit", limit), ("$offset", offset)))
        await using (var reader = await query.ExecuteReaderAsync(token))
        {
            while (await reader.ReadAsync(token))
                entries.Add(ReadEntry(reader).Entry);
        }
        transaction.Commit();
        return new(entries.AsReadOnly(), total, offset, limit);
    }

    private async Task<ControlledActionResult> BeginAsync(Guid actionId, Guid actorId, ControlledActionRequest request, CancellationToken token)
    {
        if (actionId == Guid.Empty || actorId == Guid.Empty || request.EndpointId == Guid.Empty || !OperationsContract.IsKind(request.Kind))
            throw new ArgumentException("The controlled action request is invalid.");
        await using var connection = await OpenAsync(token);
        using var transaction = connection.BeginTransaction(deferred: false);
        var now = time.GetUtcNow().ToUniversalTime();
        await InterruptOverdueAsync(connection, transaction, now, token);
        await PruneAsync(connection, transaction, now, token);
        var id = actionId.ToString("D");
        ControlledActionResult? replay = null;
        await using (var search = Command(connection, transaction, "SELECT " + Columns + " FROM ControlledActions WHERE ActionId = $id;", ("$id", id)))
        await using (var reader = await search.ExecuteReaderAsync(token))
        {
            if (await reader.ReadAsync(token))
            {
                var previous = ReadEntry(reader);
                var matches = previous.ActorId == actorId && previous.Entry.EndpointId == request.EndpointId && previous.Entry.Kind == request.Kind;
                replay = matches ? new(ControlledActionOutcome.Existing, previous.Entry) : new(ControlledActionOutcome.Conflict);
            }
        }
        if (replay is { } existing)
        {
            transaction.Commit();
            return existing;
        }

        var endpoint = request.EndpointId.ToString("D");
        await using (var target = Command(connection, transaction,
            "SELECT 1 FROM EndpointEnrollments WHERE EndpointId = $endpoint AND RemovedUtcTicks IS NULL;", ("$endpoint", endpoint)))
        {
            if (await target.ExecuteScalarAsync(token) is not long)
                return new(ControlledActionOutcome.NotFound);
        }
        await using (var capacity = Command(connection, transaction,
            "SELECT COUNT(*) >= $maximum OR COUNT(CASE WHEN Status = 'started' THEN 1 END) >= $running FROM ControlledActions;",
            ("$maximum", OperationsContract.MaximumHistoryEntries), ("$running", MaximumRunning)))
        {
            if (await capacity.ExecuteScalarAsync(token) is 1L)
                return new(ControlledActionOutcome.Capacity);
        }

        await using (var insert = Command(connection, transaction, """
            INSERT INTO ControlledActions(ActionId, EndpointId, ActorId, Kind, Status, RequestedUtcTicks)
            VALUES ($id, $endpoint, $actor, $kind, 'started', $now);
            """, ("$id", id), ("$endpoint", endpoint), ("$actor", actorId.ToString("D")), ("$kind", request.Kind),
            ("$now", now.UtcTicks)))
            await insert.ExecuteNonQueryAsync(token);
        transaction.Commit();
        return new(ControlledActionOutcome.Created, new(actionId, request.EndpointId, request.Kind, "started", now, null, null));
    }

    private async Task<ControlledActionEntry> FinishAsync(ControlledActionEntry entry, CancellationToken token)
    {
        await using var connection = await OpenAsync(token);
        using var transaction = connection.BeginTransaction(deferred: false);
        await InterruptOverdueAsync(connection, transaction, time.GetUtcNow(), token);
        var evidence = entry.Evidence;
        await using var complete = Command(connection, transaction, """
            UPDATE ControlledActions SET Status = $status, CompletedUtcTicks = $completed, EvaluatedUtcTicks = $evaluated,
                EvidenceState = $state, HeartbeatUtcTicks = $heartbeat, InventoryUtcTicks = $inventory,
                ControlsCollectedUtcTicks = $controls, AvailableControls = $available
            WHERE ActionId = $id AND RequestedUtcTicks = $requested AND Status = 'started';
            """, ("$status", entry.Status), ("$completed", entry.CompletedUtc?.UtcTicks), ("$evaluated", evidence?.EvaluatedUtc.UtcTicks),
            ("$state", evidence?.State), ("$heartbeat", evidence?.HeartbeatUtc?.UtcTicks), ("$inventory", evidence?.InventoryUtc?.UtcTicks),
            ("$controls", evidence?.ControlsCollectedUtc?.UtcTicks), ("$available", evidence?.AvailableControls),
            ("$id", entry.ActionId.ToString("D")), ("$requested", entry.RequestedUtc.UtcTicks));
        if (await complete.ExecuteNonQueryAsync(token) != 1)
        {
            await using var query = Command(connection, transaction, "SELECT " + Columns + """
                 FROM ControlledActions WHERE ActionId = $id AND RequestedUtcTicks = $requested;
                """, ("$id", entry.ActionId.ToString("D")), ("$requested", entry.RequestedUtc.UtcTicks));
            await using var reader = await query.ExecuteReaderAsync(token);
            if (!await reader.ReadAsync(token)) throw new InvalidOperationException("The controlled action is no longer retained.");
            entry = ReadEntry(reader).Entry;
        }
        transaction.Commit();
        return entry;
    }

    private async Task<ControlledActionEvidence?> EvaluateAsync(Guid endpointId, string kind, CancellationToken token)
    {
        if (kind == OperationsContract.CheckReporting)
        {
            var detail = await monitoring.FindAsync(endpointId, token);
            if (detail is null) return null;
            var summary = detail.Endpoint;
            var state = ReportingState(summary.HeartbeatState, summary.InventoryFreshness);
            return new(detail.GeneratedUtc.ToUniversalTime(), state, summary.LastHeartbeatUtc, summary.InventoryCollectedUtc, null, null);
        }

        if (kind != OperationsContract.CheckWindowsControls) throw new InvalidOperationException("Unknown controlled action.");
        var view = await windowsControls.GetAsync(endpointId, 0, 1, token);
        if (view is null) return null;
        int? available = null;
        if (view.Controls is { } controls)
            available = new[] { controls.Asr.Availability, controls.SecureBoot.Availability, controls.Tpm.Availability,
                controls.CredentialGuard.Availability, controls.DefenderDefinitions.Availability }
                .Count(source => source == TelemetryAvailability.Collected);
        var freshness = view.Freshness == "current" && available != 5 ? "partial" : view.Freshness;
        return new(view.GeneratedUtc, freshness, null, null, view.CollectedUtc, available);
    }

    private static string ReportingState(string heartbeat, string inventory)
    {
        if (heartbeat == "future" || inventory == "future") return "future";
        if (heartbeat is "warning" or "offline" || inventory == "stale") return "stale";
        if (heartbeat == "unknown" && inventory == "missing") return "missing";
        return heartbeat == "healthy" && inventory == "current" ? "current" : "partial";
    }
}
