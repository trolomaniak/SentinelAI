using System.Globalization;
using System.Text.Json;
using Microsoft.AspNetCore.Identity;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using SentinelAI.Contracts.Inventory;
using SentinelAI.Contracts.RiskHistory;
using SentinelAI.Core;
using SentinelAI.Core.Auditing;
using SentinelAI.Core.History;
using SentinelAI.Core.Persistence;
using SentinelAI.Core.Reports;

internal static class PilotReportReadStoreTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 8, 12, 0, 0, TimeSpan.Zero);
    private static readonly ReportPeriod Baseline = new(new(2026, 12, 1), new(2026, 12, 2));
    private static readonly ReportPeriod Comparison = new(new(2026, 12, 7), new(2026, 12, 8));
    private static readonly DateTimeOffset Before = Baseline.EndExclusiveUtc.AddMinutes(-1);
    private static readonly DateTimeOffset After = Now.AddMinutes(-30);
    private static readonly string Policy = new('a', 64);
    private static readonly string ChangedPolicy = new('b', 64);
    private const string FirewallRule = "SA-FW-001";
    private const string PrivateMarker = "synthetic-private-report-data";

    internal static async Task RunAsync()
    {
        var directory = Path.Combine(Path.GetTempPath(), $"sentinelai-pilot-report-{Guid.NewGuid():N}");
        Directory.CreateDirectory(directory);
        try
        {
            var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["SentinelAI:DataDirectory"] = directory,
                ["SentinelAI:RiskScoring:InventoryFreshForHours"] = "2"
            }).Build();
            var admins = new AdminStore(configuration, new PasswordHasher<AdminRecord>(), NullLogger<AdminStore>.Instance);
            await admins.InitializeWithCredentialsAsync("Synthetic-pilot-reporter", "Synthetic test password only!");
            var time = new FixtureClock();
            var options = RiskScoringOptions.Load(configuration);
            var risk = new RiskReadStore(admins, options, time, new InstallationLanguageStore(admins, InstallationLanguageOptions.Load(configuration)));
            await new RiskHistoryStore(admins, risk, time).InitializeAsync(default);
            await new OperatorAuditStore(admins, time).InitializeAsync();
            await using var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = admins.DatabasePath }.ToString());
            await connection.OpenAsync();
            await CreateVerificationSchemaAsync(connection);
            var store = new PilotReportReadStore(admins, options, time);

            Check(PilotReportReadStore.IsValidPeriods(Baseline, Comparison) &&
                !PilotReportReadStore.IsValidPeriods(Baseline, Baseline) && !PilotReportReadStore.IsValidPeriods(Comparison, Baseline) &&
                PilotReportReadStore.IsValidPeriods(new(Baseline.To.AddDays(-89), Baseline.To), Comparison) &&
                !PilotReportReadStore.IsValidPeriods(new(Baseline.To.AddDays(-90), Baseline.To), Comparison),
                "Pilot period validation lost chronological, inclusive or capacity boundaries.");
            await VerifyComparisonsAsync(connection, store);
            await VerifyRepairEvidenceAsync(connection, store);
            Console.WriteLine("Pilot outcomes read tests passed (periods, comparable cohorts, policy, recovery, missing history, fresh repair evidence, privacy and capacity).");
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            Directory.Delete(directory, recursive: true);
        }
    }

    private static async Task VerifyComparisonsAsync(SqliteConnection connection, PilotReportReadStore store)
    {
        await ExecuteAsync(connection, "INSERT INTO RiskHistoryPolicies VALUES ($policy, 'synthetic-v1', '{}'), ($changed, 'synthetic-v1', '{}');",
            ("$policy", Policy), ("$changed", ChangedPolicy));
        var lower = Guid.NewGuid();
        var same = Guid.NewGuid();
        var higher = Guid.NewGuid();
        await CaptureAsync(connection, Before.AddDays(-1), (lower, 4m));
        await CaptureAsync(connection, Before, (lower, 101.5m), (same, 5m), (higher, 2m), (Guid.NewGuid(), 140m));
        await CaptureAsync(connection, After, (lower, 100.1m), (same, 5m), (higher, 6m), (Guid.NewGuid(), 150m));
        await CaptureAsync(connection, Now.AddMinutes(1), (lower, 0m));
        var separate = new ReportPeriod(new(2026, 12, 5), new(2026, 12, 5));
        await CaptureAsync(connection, separate.StartUtc.AddMinutes(3), (Guid.NewGuid(), 0m));
        var expired = new ReportPeriod(new(2026, 9, 1), new(2026, 9, 3));
        await CaptureAsync(connection, expired.StartUtc, (lower, 80m));

        var report = await store.GenerateAsync(Baseline, Comparison);
        Check(report.GeneratedUtc == Now && report.Baseline.CaptureCount == 2 && report.Comparison.CaptureCount == 1 &&
            report.Baseline.LatestCapture is { Score: 100, RawScore: 140m, EndpointCount: 4 } before && before.CapturedUtc == Before &&
            report.Comparison.LatestCapture is { Score: 100, RawScore: 150m, EndpointCount: 4 } after && after.CapturedUtc == After,
            "Pilot comparison selected an invented, stale period boundary or future capture.");
        var risk = report.Risk;
        Check(risk is { Status: "comparable", SharedEndpointCount: 3, BaselineOnlyCount: 1, ComparisonOnlyCount: 1,
                BaselineMaximumRawScore: 101.5m, ComparisonMaximumRawScore: 100.1m, LowerCount: 1, EqualCount: 1, HigherCount: 1 } &&
            risk.Pairs.Count == 3 && risk.Pairs.Single(pair => pair.EndpointId == lower) == new PilotRiskPair(lower, 101.5m, 100.1m),
            "Pilot report treated cohort changes or capped scores as changes on the same endpoint.");

        await ExecuteAsync(connection, "UPDATE RiskHistoryCaptures SET PolicyFingerprint = $policy WHERE CapturedUtcTicks = $at;",
            ("$policy", ChangedPolicy), ("$at", After.UtcTicks));
        var changed = await store.GenerateAsync(Baseline, Comparison);
        Check(changed.Risk is { Status: "policyChanged", SharedEndpointCount: 3, BaselineMaximumRawScore: null, LowerCount: null, Pairs.Count: 0 } &&
            changed.Baseline.LatestCapture?.PolicyVersion == changed.Comparison.LatestCapture?.PolicyVersion,
            "Reusing a policy version label allowed a false comparison.");
        await ExecuteAsync(connection, "UPDATE RiskHistoryCaptures SET PolicyFingerprint = $policy WHERE CapturedUtcTicks = $at;",
            ("$policy", Policy), ("$at", After.UtcTicks));

        var recovery = DateTimeOffset.FromUnixTimeSeconds((Before.ToUnixTimeSeconds() + After.ToUnixTimeSeconds()) / 2);
        var auditId = Guid.NewGuid().ToString("D");
        await ExecuteAsync(connection, """
            INSERT INTO OperatorAudit(EventId, OccurredUtcTicks, Action, Outcome) VALUES ($event, $at, 'backup.restore', 'rejected');
            """, ("$event", auditId), ("$at", recovery.UtcTicks));
        Check((await store.GenerateAsync(Baseline, Comparison)).Risk.Status == "comparable",
            "A rejected restore was treated as a break in capture continuity.");
        await ExecuteAsync(connection, "UPDATE OperatorAudit SET Outcome = 'succeeded' WHERE EventId = $event;", ("$event", auditId));
        var restored = await store.GenerateAsync(Baseline, Comparison);
        Check(restored.Risk is { Status: "restored", SharedEndpointCount: 3, LowerCount: null, Pairs.Count: 0 } &&
            restored.Risk.RestoreUtc == recovery, "Pilot comparison continued across a recorded restore.");
        var lateCommit = After.AddMinutes(1);
        await ExecuteAsync(connection, "UPDATE OperatorAudit SET OccurredUtcTicks = $at WHERE EventId = $event;",
            ("$at", lateCommit.UtcTicks), ("$event", auditId));
        var afterEarlyCapture = await store.GenerateAsync(Baseline, Comparison);
        Check(afterEarlyCapture.Risk is { Status: "restored", SharedEndpointCount: 3, LowerCount: null, Pairs.Count: 0 } &&
            afterEarlyCapture.Risk.RestoreUtc == lateCommit,
            "A capture taken before auditing the restore commit allowed a cross-restore comparison.");
        await ExecuteAsync(connection, "UPDATE OperatorAudit SET OccurredUtcTicks = $at WHERE EventId = $event;",
            ("$at", Before.UtcTicks), ("$event", auditId));
        Check((await store.GenerateAsync(Baseline, Comparison)).Risk.Status == "restored",
            "A baseline recorded at the same instant as a restore commit was treated as safely post-restore.");
        await ExecuteAsync(connection, "UPDATE OperatorAudit SET OccurredUtcTicks = $at WHERE EventId = $event;",
            ("$at", Now.AddTicks(1).UtcTicks), ("$event", auditId));
        Check((await store.GenerateAsync(Baseline, Comparison)).Risk.Status == "comparable",
            "An audit record after report generation was used as evidence of a restore.");
        await ExecuteAsync(connection, "DELETE FROM OperatorAudit WHERE EventId = $event;", ("$event", auditId));

        var separateReport = await store.GenerateAsync(Baseline, separate);
        Check(separateReport.Comparison.LatestCapture is { Score: 0, EndpointCount: 1 } &&
            separateReport.Risk is { Status: "noSharedEndpoints", SharedEndpointCount: 0, BaselineOnlyCount: 4, ComparisonOnlyCount: 1, Pairs.Count: 0 },
            "An observed zero or a disjoint fleet was conflated with an absent capture.");
        var noHistory = await store.GenerateAsync(expired, Comparison);
        Check(noHistory.Baseline is { CaptureCount: 0, LatestCapture: null } &&
            noHistory.Risk is { Status: "missingCapture", SharedEndpointCount: null, BaselineOnlyCount: null, Pairs.Count: 0 },
            "Expired history produced a zero baseline or a one-sided comparison.");
    }

    private static async Task VerifyRepairEvidenceAsync(SqliteConnection connection, PilotReportReadStore store)
    {
        var baselineTarget = await SeedTargetAsync(connection, Baseline.StartUtc, Now.AddMinutes(-25), Now.AddMinutes(-24), true);
        await InsertRequestAsync(connection, baselineTarget.AlertId, Now.AddMinutes(-50));
        await InsertRequestAsync(connection, baselineTarget.AlertId, Now.AddMinutes(-20));
        var verified = await SeedTargetAsync(connection, Now.AddMinutes(-55), Now.AddMinutes(-18), Now.AddMinutes(-17), true);
        var adverse = await SeedTargetAsync(connection, Now.AddMinutes(-54), Now.AddMinutes(-18), Now.AddMinutes(-17), false);
        var unknown = await SeedTargetAsync(connection, Now.AddMinutes(-53), Now.AddMinutes(-17), Now.AddMinutes(-16), null);
        var stale = await SeedTargetAsync(connection, Now.AddHours(-3), Now.AddHours(-2).AddTicks(-1), Now.AddHours(-2), true);
        var future = await SeedTargetAsync(connection, Now.AddMinutes(-51), Now.AddMinutes(-3), Now.AddMinutes(1), true);
        var retired = await SeedTargetAsync(connection, Now.AddMinutes(-45), Now.AddMinutes(-3), Now.AddMinutes(-2), true, retired: true);
        var earlyReceipt = await SeedTargetAsync(connection, Now.AddMinutes(-42), Now.AddMinutes(-41), Now.AddMinutes(-43), true);
        var replay = await SeedTargetAsync(connection, Now.AddMinutes(-40), Now.AddMinutes(-30), Now.AddMinutes(-29), true,
            baseline: Now.AddMinutes(-30));
        var unsupported = await SeedTargetAsync(connection, Now.AddMinutes(-48), Now.AddMinutes(-3), Now.AddMinutes(-2), true, rule: "SA-EVT-UNSUPPORTED");
        await SeedTargetAsync(connection, Now.AddMinutes(1), Now.AddMinutes(-3), Now.AddMinutes(-2), true);
        await InsertRequestAsync(connection, Guid.NewGuid(), Now.AddMinutes(-33));

        var report = await store.GenerateAsync(Baseline, Comparison);
        Check(report.Baseline.Verification is { Verified: 1, Total: 1 } first &&
            first.Details.Single() is { Status: "verified", RuleId: FirewallRule, CollectedUtc: not null, ReceivedUtc: not null } baselineRow &&
            baselineRow.AlertId == baselineTarget.AlertId && baselineRow.RequestedUtc == Baseline.StartUtc && baselineRow.CollectedUtc >= Comparison.StartUtc,
            "A retained baseline request lost its present-day evidence timestamps or moved to the comparison period.");
        var evidence = report.Comparison.Verification;
        Check(evidence is { Verified: 1, Detected: 1, Unknown: 1, Stale: 1, Waiting: 4, Unavailable: 2, Unsupported: 1, Total: 11 } &&
            evidence.Details.Single(row => row.Status == "verified").AlertId == verified.AlertId &&
            evidence.Details.Single(row => row.Status == "detected").AlertId == adverse.AlertId &&
            evidence.Details.Single(row => row.Status == "unknown").AlertId == unknown.AlertId &&
            evidence.Details.Single(row => row.Status == "stale").AlertId == stale.AlertId &&
            evidence.Details.Single(row => row.Status == "unsupported").AlertId == unsupported.AlertId &&
            evidence.Details.Any(row => row.AlertId == retired.AlertId && row.Status == "unavailable"),
            "Only fresh, explicit, active-source evidence should support a verified repair.");
        Check(evidence.Details.Where(row => row.Status == "waiting").Select(row => row.AlertId).ToHashSet()
            .SetEquals([future.AlertId, earlyReceipt.AlertId, replay.AlertId, baselineTarget.AlertId]),
            "The report counted replays, future receipts or a stale duplicate request as a verified repair.");
        Check(!JsonSerializer.Serialize(report).Contains(PrivateMarker, StringComparison.Ordinal),
            "Verifications leaked raw inventory text or operator names.");

        var restoreUtc = Now.AddMinutes(-17);
        var restoreId = Guid.NewGuid().ToString("D");
        await ExecuteAsync(connection, """
            INSERT INTO OperatorAudit(EventId, OccurredUtcTicks, Action, Outcome) VALUES ($event, $at, 'backup.restore', 'succeeded');
            """, ("$event", restoreId), ("$at", restoreUtc.UtcTicks));
        var restored = await store.GenerateAsync(Baseline, Comparison);
        Check(restored.LatestRestoreUtc == restoreUtc && restored.Baseline.Verification is { Verified: 0, Waiting: 1 } &&
            restored.Comparison.Verification is { Verified: 0, Detected: 0, Unknown: 0, Waiting: 8, Total: 11 } &&
            restored.Comparison.Verification.Details.Single(row => row.AlertId == verified.AlertId) is
                { Status: "waiting", CollectedUtc: null, ReceivedUtc: null },
            "Archived observations at or before restore commit supplied current remediation evidence.");
        var noCapturePeriod = new ReportPeriod(new(2026, 12, 3), new(2026, 12, 4));
        var withoutBaselineCapture = await store.GenerateAsync(noCapturePeriod, Comparison);
        Check(withoutBaselineCapture.LatestRestoreUtc == restoreUtc &&
            withoutBaselineCapture.Risk is { Status: "missingCapture", RestoreUtc: null } &&
            withoutBaselineCapture.Comparison.Verification.Verified == 0,
            "The verification cutoff disappeared when a risk capture was missing.");

        var newCollection = Now.AddMinutes(-10);
        var newReceipt = newCollection.AddMinutes(1);
        await ExecuteAsync(connection, """
            UPDATE EndpointInventories SET CollectedUtcTicks = $collected, ReceivedUtcTicks = $received, ReportJson = $json
            WHERE EndpointId = $endpoint;
            """, ("$collected", newCollection.UtcTicks), ("$received", newReceipt.UtcTicks),
            ("$json", InventoryJson(verified.EndpointId, newCollection, true)), ("$endpoint", verified.EndpointId.ToString("D")));
        var freshAfterRestore = (await store.GenerateAsync(Baseline, Comparison)).Comparison.Verification;
        Check(freshAfterRestore is { Verified: 1, Waiting: 7 } && freshAfterRestore.Details[0] is { Status: "verified" } newProof &&
            newProof.AlertId == verified.AlertId && newProof.CollectedUtc == newCollection && newProof.ReceivedUtc == newReceipt,
            "A valid new observation after the restore did not confirm the retained request.");
        await ExecuteAsync(connection, "DELETE FROM OperatorAudit WHERE EventId = $event;", ("$event", restoreId));

        await InsertMissingRequestsAsync(connection, 1, 200);
        var capped = (await store.GenerateAsync(Baseline, Comparison)).Comparison.Verification;
        Check(capped.Total == 211 && capped.Verified == 1 && capped.Details.Count == 200 && capped.Details[0].AlertId == verified.AlertId,
            "The technical detail limit truncated or overstated the summary counts.");
        await InsertMissingRequestsAsync(connection, 201, PilotReportReadStore.MaximumVerificationCountPerPeriod);
        try
        {
            await store.GenerateAsync(Baseline, Comparison);
            throw new InvalidOperationException("An oversized report was generated with partial repair counts.");
        }
        catch (ReportCapacityException) { }
    }

    private static Task CreateVerificationSchemaAsync(SqliteConnection connection) => ExecuteAsync(connection, """
        CREATE TABLE EndpointEnrollments (EndpointId TEXT PRIMARY KEY, RemovedUtcTicks INTEGER);
        CREATE TABLE TrackedAlerts (AlertId TEXT PRIMARY KEY, EndpointId TEXT NOT NULL, RuleId TEXT, LastObservedUtcTicks INTEGER);
        CREATE TABLE EndpointInventories (EndpointId TEXT PRIMARY KEY, CollectedUtcTicks INTEGER NOT NULL,
            ReceivedUtcTicks INTEGER NOT NULL, ReportJson TEXT NOT NULL);
        CREATE TABLE ResponseCaseVerificationRequests (CaseId TEXT NOT NULL, AlertId TEXT NOT NULL, RequestedUtcTicks INTEGER NOT NULL,
            RequestedBy TEXT NOT NULL, BaselineCollectedUtcTicks INTEGER, PRIMARY KEY (CaseId, AlertId));
        """);

    private static async Task CaptureAsync(SqliteConnection connection, DateTimeOffset captured, params (Guid Endpoint, decimal Score)[] rows)
    {
        var bucket = captured.UtcTicks / (RiskHistoryContract.CaptureIntervalHours * TimeSpan.TicksPerHour);
        var governing = rows.MaxBy(row => row.Score);
        await ExecuteAsync(connection, """
            INSERT INTO RiskHistoryCaptures (Bucket, CapturedUtcTicks, Score, RawScore, PolicyFingerprint, CausesJson,
                PrincipalRuleIdsJson, EndpointCount, GoverningEndpointId, FleetFingerprint)
            VALUES ($bucket, $at, $score, $raw, $policy, '["firstCapture"]', '[]', $count, $governing, 'synthetic');
            """, ("$bucket", bucket), ("$at", captured.UtcTicks), ("$score", Clamp(governing.Score)), ("$raw", Format(governing.Score)),
            ("$policy", Policy), ("$count", rows.Length), ("$governing", governing.Endpoint.ToString("D")));
        foreach (var (endpoint, raw) in rows)
            await ExecuteAsync(connection, """
                INSERT INTO RiskHistoryEndpointPoints (Bucket, EndpointId, Score, RawScore, CausesJson, PrincipalRuleIdsJson)
                VALUES ($bucket, $id, $score, $raw, '["firstCapture"]', '[]');
                """, ("$bucket", bucket), ("$id", endpoint.ToString("D")), ("$score", Clamp(raw)), ("$raw", Format(raw)));
    }

    private static async Task<(Guid EndpointId, Guid AlertId)> SeedTargetAsync(SqliteConnection connection, DateTimeOffset requested,
        DateTimeOffset collected, DateTimeOffset received, bool? firewall, bool retired = false,
        string rule = FirewallRule, DateTimeOffset? baseline = null)
    {
        var endpointId = Guid.NewGuid();
        var alertId = Guid.NewGuid();
        await ExecuteAsync(connection, """
            INSERT INTO EndpointEnrollments VALUES ($endpoint, $removed);
            INSERT INTO TrackedAlerts VALUES ($alert, $endpoint, $rule, $observed);
            INSERT INTO EndpointInventories VALUES ($endpoint, $collected, $received, $json);
            """, ("$endpoint", endpointId.ToString("D")), ("$removed", retired ? (object)Now.UtcTicks : DBNull.Value),
            ("$alert", alertId.ToString("D")), ("$rule", rule), ("$observed", requested.AddMinutes(-1).UtcTicks),
            ("$collected", collected.UtcTicks), ("$received", received.UtcTicks), ("$json", InventoryJson(endpointId, collected, firewall)));
        await InsertRequestAsync(connection, alertId, requested, baseline);
        return (endpointId, alertId);
    }

    private static string InventoryJson(Guid endpointId, DateTimeOffset collected, bool? firewall) =>
        JsonSerializer.Serialize(new InventoryReport(endpointId, collected, "0.1.0-synthetic", PrivateMarker, "Windows 11 Pro", "10.0.26100",
            "X64", new CpuInventory(null, 4), null, [], new SecurityPostureInventory(firewall, true, true)));

    private static Task InsertRequestAsync(SqliteConnection connection, Guid alertId, DateTimeOffset requested,
        DateTimeOffset? baseline = null) => ExecuteAsync(connection, """
        INSERT INTO ResponseCaseVerificationRequests VALUES ($case, $alert, $requested, $actor, $baseline);
        """, ("$case", Guid.NewGuid().ToString("D")), ("$alert", alertId.ToString("D")), ("$requested", requested.UtcTicks),
        ("$actor", PrivateMarker), ("$baseline", baseline is { } time ? time.UtcTicks : DBNull.Value));

    private static Task InsertMissingRequestsAsync(SqliteConnection connection, int start, int end) => ExecuteAsync(connection, """
        WITH RECURSIVE n(i) AS (SELECT $start UNION ALL SELECT i+1 FROM n WHERE i < $end)
        INSERT INTO ResponseCaseVerificationRequests
        SELECT '11111111-2222-3333-4444-555555555555', printf('%08x-0000-0000-0000-000000000001', i), $requested, $actor, NULL
        FROM n;
        """, ("$start", start), ("$end", end), ("$requested", Now.AddHours(-1).UtcTicks), ("$actor", PrivateMarker));

    private static int Clamp(decimal value) => (int)decimal.Round(Math.Min(100m, value), MidpointRounding.AwayFromZero);
    private static string Format(decimal value) => value.ToString(CultureInfo.InvariantCulture);

    private static async Task ExecuteAsync(SqliteConnection connection, string sql, params (string Name, object Value)[] parameters)
    {
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        foreach (var (name, value) in parameters) command.Parameters.AddWithValue(name, value);
        await command.ExecuteNonQueryAsync();
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private sealed class FixtureClock : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => Now;
    }
}
