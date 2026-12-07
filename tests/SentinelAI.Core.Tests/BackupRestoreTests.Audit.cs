using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using SentinelAI.Contracts.Auditing;
using SentinelAI.Contracts.Backups;
using SentinelAI.Core;
using SentinelAI.Core.Auditing;
using SentinelAI.Core.Backups;
using SentinelAI.Core.Persistence;
using SentinelAI.Core.Recovery;

internal static partial class BackupRestoreTests
{
    private static async Task VerifyAuditRecoveryAsync(string root, string snapshot, string keyFile, byte[] key, CoreIdentity identity)
    {
        var oldDatabase = Path.Combine(root, "before-operator-audit.db");
        File.Copy(snapshot, oldDatabase);
        Private(oldDatabase);
        await SqlAsync(oldDatabase, "DROP TABLE IF EXISTS OperatorAudit;");
        var legacyArchive = await CreateArchiveAsync(root, "before-operator-audit", oldDatabase, key);

        var live = Clone(root, "operator-audit-source", snapshot, identity, key);
        var now = DateTimeOffset.UtcNow;
        var clock = new FixtureTimeProvider(now.AddDays(-120));
        var actor = new AuditActor(Guid.NewGuid(), "Synthetic recovery operator", "administrator");
        Guid expired;
        Guid completed;
        Guid evicted;
        await using (var app = BuildAuditRecoveryCore(live, clock))
        {
            var store = app.Services.GetRequiredService<OperatorAuditStore>();
            await store.InitializeAsync();
            expired = await store.BeginAsync("auth.logout", null, null, actor);
            Check(await store.CompleteAsync(expired, "succeeded", 204, null), "Could not seed an audit event outside the current retention horizon.");
            clock.Advance(TimeSpan.FromDays(40));
            completed = await store.BeginAsync("operator.access", "operator", Guid.NewGuid(), actor);
            evicted = await store.BeginAsync("auth.login", null, null, null);
        }
        SqliteConnection.ClearAllPools();
        var modernArchive = await CreateArchiveAsync(root, "with-operator-audit", live, key);

        clock.Advance(TimeSpan.FromDays(80));
        Guid latest;
        long highest;
        await using (var app = BuildAuditRecoveryCore(live, clock))
        {
            var store = app.Services.GetRequiredService<OperatorAuditStore>();
            Check(await store.CompleteAsync(completed, "succeeded", 204, null), "Could not finish an operator task after its backup.");
            latest = await store.BeginAsync("case.comment", "case", Guid.NewGuid(), actor);
            highest = (await store.ReadAsync(1, null, null)).Items.Single().Sequence;
        }
        // Simulate an entry removed by the count limit without resetting SQLite's high-water mark.
        await SqlAsync(live, $"DELETE FROM OperatorAudit WHERE EventId = '{evicted:D}';");
        SqliteConnection.ClearAllPools();

        foreach (var (name, archive) in new[] { ("audit-modern-recovery", modernArchive), ("audit-legacy-recovery", legacyArchive) })
        {
            var data = Clone(root, name, live, identity, key);
            await ApplyOperatorArchiveAsync(data, archive, keyFile);
            await using var app = BuildAuditRecoveryCore(data);
            await StartOperatorRecoveryCoreAsync(app);
            var store = app.Services.GetRequiredService<OperatorAuditStore>();
            var history = await store.ReadAsync(100, null, null);
            Check(history.Items.Any(item => item.EventId == latest && item is { Outcome: "interrupted", StatusCode: null }) &&
                  history.Items.Any(item => item.EventId == completed && item.Outcome == "succeeded" && item.Actor == actor) &&
                  history.Items.All(item => item.EventId != expired && item.EventId != evicted && item.Action != "backup.restore"),
                "Same-host recovery lost current evidence, revived an expired or evicted entry, or reported success before commit.");
            await VerifyCompletedRestoreAuditAsync(app, data, archive, highest);
            await app.StopAsync();
        }

        await VerifyNewRestoreAfterAuditFailureAsync(root, live, keyFile, key, identity, modernArchive);

        var fresh = await CreateDatabaseAsync(Path.Combine(root, "operator-audit-migration-target"), endpoints: 0);
        await using (var app = BuildAuditRecoveryCore(fresh.Database))
        {
            var audit = app.Services.GetRequiredService<OperatorAuditStore>();
            await audit.BeginAsync("auth.login", null, null, null);
        }
        var migration = Preview(modernArchive, keyFile) with { Mode = "migration" };
        var destination = new BackupRestoreEnvironment(Path.GetDirectoryName(fresh.Database)!, () => RecoveryServiceState.Stopped, new TestProtection());
        var preview = await BackupRestoreCommand.ExecuteAsync(migration, destination);
        Check(preview is { Outcome: "verified", Preview: not null }, "Migration did not verify an archive with audit data.");
        Check((await BackupRestoreCommand.ExecuteAsync(Apply(migration, preview.Preview!) with { Confirmation = "MIGRATE" }, destination))
                  .Outcome == "restored", "Migration did not restore the archived audit history.");
        await using (var app = BuildAuditRecoveryCore(fresh.Database))
        {
            var audit = app.Services.GetRequiredService<OperatorAuditStore>();
            var history = await audit.ReadAsync(100, null, null);
            Check(history.Items.Select(item => item.EventId).ToHashSet().SetEquals([completed, evicted]) &&
                  await ScalarAsync(fresh.Database, "SELECT COUNT(*) FROM OperatorAudit;") == 2,
                "Migration mixed different installations' audit rows or retained expired data from the archive.");
        }

        var malformed = Path.Combine(root, "invalid-operator-audit.db");
        File.Copy(live, malformed);
        Private(malformed);
        await SqlAsync(malformed, "UPDATE OperatorAudit SET Action = 'unlisted.audit.action';");
        var malformedArchive = await CreateArchiveAsync(root, "invalid-operator-audit", malformed, key);
        var invalidTarget = Clone(root, "audit-validation-target", live, identity, key);
        var invalidEnvironment = new BackupRestoreEnvironment(Path.GetDirectoryName(invalidTarget)!, () => RecoveryServiceState.Stopped, new TestProtection());
        await RejectAsync(() => BackupRestoreCommand.ExecuteAsync(Preview(malformedArchive, keyFile), invalidEnvironment),
            "Preview accepted an invalid operator audit projection.");
    }

    private static async Task VerifyCompletedRestoreAuditAsync(WebApplication app, string data, Archive archive, long previousHigh)
    {
        using var client = new HttpClient(new HttpClientHandler { UseProxy = false }) { BaseAddress = new Uri(app.Urls.Single()) };
        using var health = await client.GetAsync("/api/health");
        Check(health.StatusCode == HttpStatusCode.OK, "The restored Core did not start before committing recovery.");
        var directory = Path.GetDirectoryName(data)!;
        var environment = new BackupRestoreEnvironment(directory, () => RecoveryServiceState.Running, new TestProtection());
        var commit = new BackupRecoveryRequest("commit", ConfirmedArchiveId: archive.Id, Confirmation: "RESTORE");
        var interrupted = environment with { Checkpoint = phase => { if (phase == "committed") throw new IOException("Synthetic interruption."); } };
        await RejectAsync(() => BackupRestoreCommand.ExecuteAsync(commit, interrupted), "The recovery commit interruption was not injected.");
        var store = app.Services.GetRequiredService<OperatorAuditStore>();
        var journal = Path.Combine(directory, "backups", "restore-journal.json");
        var replay = await File.ReadAllBytesAsync(journal);
        Check((await store.ReadAsync(10, null, "backup.restore")).Items.Count == 0,
            "Recovery emitted a completion before the verified finalization path.");
        Check((await BackupRestoreCommand.ExecuteAsync(new("status"), environment)).Outcome == "committed" &&
              (await store.ReadAsync(10, null, "backup.restore")).Items is
              [{ TargetKind: "backup", Outcome: "succeeded", Actor: null, StatusCode: null } row] &&
              row.TargetId == archive.Id && row.Sequence > previousHigh,
            "Reopening a committed recovery did not emit exactly one truthful audit row after the previous cursor.");

        // Recreate the same terminal metadata to simulate interruption after recording, before cleanup.
        await File.WriteAllBytesAsync(journal, replay);
        Private(journal);
        Check((await BackupRestoreCommand.ExecuteAsync(new("status"), environment)).Outcome == "committed" &&
              (await store.ReadAsync(10, null, "backup.restore")).Items.Count == 1 &&
              (await BackupRestoreCommand.ExecuteAsync(new("status"), environment)).Outcome == "ready",
            "Retrying terminal cleanup duplicated the restore audit or left the journal pending.");
    }

    private static async Task VerifyNewRestoreAfterAuditFailureAsync(string root, string live, string keyFile, byte[] key,
        CoreIdentity identity, Archive archive)
    {
        var data = Clone(root, "audit-failed-finalization-target", live, identity, key);
        await ApplyOperatorArchiveAsync(data, archive, keyFile);
        var directory = Path.GetDirectoryName(data)!;
        var state = RecoveryServiceState.Running;
        var environment = new BackupRestoreEnvironment(directory, () => state, new TestProtection());
        var commit = new BackupRecoveryRequest("commit", ConfirmedArchiveId: archive.Id, Confirmation: "RESTORE");
        var interrupted = environment with { Checkpoint = phase => { if (phase == "committed") throw new IOException("Synthetic interruption."); } };
        await RejectAsync(() => BackupRestoreCommand.ExecuteAsync(commit, interrupted), "The recovery commit interruption was not injected.");
        state = RecoveryServiceState.Stopped;
        File.Delete(data);
        var journal = Path.Combine(directory, "backups", "restore-journal.json");
        Check((await BackupRestoreCommand.ExecuteAsync(new("status"), environment)).Outcome == "committed" && File.Exists(journal),
            "An unavailable audit changed a completed recovery or lost its pending retry on status.");

        var request = Preview(archive, keyFile);
        var preview = await BackupRestoreCommand.ExecuteAsync(request, environment);
        Check(preview is { Outcome: "verified", Preview: not null } && !File.Exists(journal) &&
              (await BackupRestoreCommand.ExecuteAsync(Apply(request, preview.Preview!), environment)).Outcome == "restored",
            "An impossible audit retry blocked deliberate recovery after the database was lost.");
    }

    private static WebApplication BuildAuditRecoveryCore(string database, TimeProvider? time = null) =>
        CoreHost.Build(["--SentinelAI:DataDirectory=" + Path.GetDirectoryName(database)], configureBuilder: builder =>
        {
            builder.Logging.ClearProviders();
            builder.Services.AddSingleton<IBackupKeyProtection>(new TestProtection());
            if (time is not null) builder.Services.AddSingleton(time);
        });
}
