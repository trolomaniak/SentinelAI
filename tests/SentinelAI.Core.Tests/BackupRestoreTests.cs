using System.Security.Cryptography;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using SentinelAI.Backup;
using SentinelAI.Contracts.Backups;
using SentinelAI.Contracts.Enrollment;
using SentinelAI.Contracts.Inventory;
using SentinelAI.Contracts.ResponseCases;
using SentinelAI.Contracts.SecurityProfiles;
using SentinelAI.Contracts.WindowsMaintenance;
using SentinelAI.Core;
using SentinelAI.Core.Backups;
using SentinelAI.Core.History;
using SentinelAI.Core.Operations;
using SentinelAI.Core.Persistence;
using SentinelAI.Core.Recovery;

internal static partial class BackupRestoreTests
{
    private const string Password = "Synthetic-Backup-Recovery-Only!";
    private const string Administrator = "synthetic-recovery-admin";
    private static int _checks;
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private static readonly Guid ArchivedDefenderCaseId = Guid.Parse("d39e0757-caa0-476d-afac-5a1d679590cb");
    private static readonly Guid ArchivedDefenderDetectionId = Guid.Parse("5e99ff3c-841d-4fd7-be68-f66ca2982628");
    private static readonly Guid ArchivedSecurityProfileId = Guid.Parse("254a5a31-4c1a-46c1-8e27-97f0069cfb8a");

    internal static async Task RunAsync()
    {
        _checks = 0;
        var root = Path.Combine(Path.GetTempPath(), "sentinelai-restore-tests-" + Guid.NewGuid().ToString("N"));
        BackupStorage.CreatePrivateDirectory(root);
        var originalUser = Environment.GetEnvironmentVariable("SENTINELAI_BOOTSTRAP_USERNAME");
        var originalPassword = Environment.GetEnvironmentVariable("SENTINELAI_BOOTSTRAP_PASSWORD");
        var key = RandomNumberGenerator.GetBytes(32);
        try
        {
            Environment.SetEnvironmentVariable("SENTINELAI_BOOTSTRAP_USERNAME", Administrator);
            Environment.SetEnvironmentVariable("SENTINELAI_BOOTSTRAP_PASSWORD", Password);
            var clock = new FixtureTimeProvider(DateTimeOffset.UtcNow.AddMinutes(-2));
            var source = await CreateDatabaseAsync(Path.Combine(root, "source"), endpoints: 2, captureHistory: true, clock: clock);
            clock.Advance(TimeSpan.FromSeconds(10));
            var archivedVerification = await SeedArchivedResponseCaseAsync(source, clock);
            var archivedProfile = await SeedArchivedSecurityProfileAsync(source, clock);
            var archivedMaintenance = await SeedArchivedWindowsMaintenanceAsync(source, clock);
            SqliteConnection.ClearAllPools();
            var snapshot = Path.Combine(root, "snapshot.db");
            File.Copy(source.Database, snapshot); Private(snapshot);
            var archive = await CreateArchiveAsync(root, "point", snapshot, key);
            var keyFile = Path.Combine(root, "recovery.sak");
            await File.WriteAllBytesAsync(keyFile, RecoveryKeyFile.Create(key, Password)); Private(keyFile);
            await VerifyProtocolAsync();
            await VerifyRestoreRollbackAndCommitAsync(root, snapshot, archive, keyFile, key, source, archivedVerification, archivedProfile,
                archivedMaintenance);
            await VerifyLegacyArchiveAsync(root, snapshot, keyFile, key, source);
            await VerifyOperatorAccessRecoveryAsync(root, snapshot, keyFile, key, source.Identity);
            await VerifyAuditRecoveryAsync(root, snapshot, keyFile, key, source.Identity);
            await VerifyFleetRecoveryAsync(root, snapshot, keyFile, key, source);
            foreach (var phase in new[] { "capturing", "captured", "prepared", "databaseReplaced", "applied" })
                await VerifyInterruptedAsync(root, snapshot, archive, keyFile, key, phase);
            await VerifyTerminalCleanupAsync(root, snapshot, archive, keyFile, key);
            await VerifyCorruptAndMissingAsync(root, snapshot, archive, keyFile, key);
            await VerifyPartialCorruptionAsync(root, snapshot, archive, keyFile, key, source);
            VerifyGenericAclRights();
            await VerifyMigrationAsync(root, snapshot, archive, keyFile, key, archivedVerification.Checks.Single(), archivedProfile);
            await VerifyRejectionsAsync(root, snapshot, archive, keyFile, key);
            Console.WriteLine($"Backup restore tests passed ({_checks} assertions: verified point, rollback/commit, durable crash phases, revocations/clock floor, migration, corrupt/missing DB, secret and input guards).");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            Environment.SetEnvironmentVariable("SENTINELAI_BOOTSTRAP_USERNAME", originalUser);
            Environment.SetEnvironmentVariable("SENTINELAI_BOOTSTRAP_PASSWORD", originalPassword);
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(root)) Directory.Delete(root, recursive: true);
        }
    }

    private static async Task<ResponseCaseVerificationWorkspace> SeedArchivedResponseCaseAsync(Fixture source, FixtureTimeProvider clock)
    {
        var caseId = ArchivedDefenderCaseId;
        var endpointId = source.Endpoints[0].EndpointId;
        var requestedUtc = clock.GetUtcNow();
        await SqlAsync(source.Database, $"""
            INSERT INTO ResponseCases (CaseId, CreatedUtcTicks, CreatedBy)
            VALUES ('{caseId:D}', {requestedUtc.UtcTicks}, '{Administrator}');
            INSERT INTO DefenderCaseLinks (EndpointId, DetectionId, CaseId)
            VALUES ('{endpointId:D}', '{ArchivedDefenderDetectionId:D}', '{caseId:D}');
            """);
        await using var app = CoreHost.Build(["--SentinelAI:DataDirectory=" + Path.GetDirectoryName(source.Database)],
            configureBuilder: builder => builder.Services.AddSingleton<TimeProvider>(clock));
        var cases = app.Services.GetRequiredService<ResponseCaseStore>();
        var inventories = app.Services.GetRequiredService<InventoryStore>();
        var dueDate = new DateOnly(2099, 6, 15);
        Check((await cases.UpdateAsync(caseId, 1, new("Review Defender detection", "Responder", dueDate, "inProgress"),
            Administrator)).Outcome == ResponseCaseWriteOutcome.Saved, "Could not enrich the archived Defender case.");
        Check((await cases.WriteTaskAsync(caseId, null, 2, new("Review endpoint history", "Analyst", dueDate, "todo"),
            Administrator)).Outcome == ResponseCaseWriteOutcome.Saved, "Could not add a task to the archived case.");
        Check((await cases.CommentAsync(caseId, 3, "Endpoint review started.", Administrator)).Outcome == ResponseCaseWriteOutcome.Saved,
            "Could not add a comment to the archived case.");
        var linked = await cases.SetLinkAsync(caseId, 4, "endpoint", source.Endpoints[1].EndpointId, true, Administrator);
        Check(linked is { Outcome: ResponseCaseWriteOutcome.Saved, Detail: { Tasks.Count: 1, Comments.Count: 1, Links.Count: 1 } },
            "Could not archive a case with a task, comment, and manual link.");

        var report = new InventoryReport(endpointId, requestedUtc.AddSeconds(-1), "1.0.0", "synthetic-recovery-endpoint",
            "Windows 11", "10.0.26100.0", "X64", new(null, 2), null, [], new(false, null, null));
        await inventories.RecordLatestAsync(report);
        var alerts = await app.Services.GetRequiredService<AlertStore>().ListAsync(null, null, 0, 10, endpointId: endpointId);
        var alert = alerts.Alerts.Single(item => item.RuleId == "SA-FW-001");
        var withAlert = await cases.SetLinkAsync(caseId, linked.Detail!.Case.Version, "alert", alert.AlertId, true, Administrator);
        Check(withAlert is { Outcome: ResponseCaseWriteOutcome.Saved, Detail.Links.Count: 2 }, "Could not archive a linked firewall alert.");
        var requested = await cases.RequestVerificationAsync(caseId, withAlert.Detail!.Case.Version, alert.AlertId, Administrator, default);
        Check(requested is { Outcome: ResponseCaseWriteOutcome.Saved, Workspace.Checks: [{ Status: "waiting" }] },
            "The archived verification did not begin by requiring a new observation.");

        clock.Advance(TimeSpan.FromSeconds(2));
        var collectedUtc = clock.GetUtcNow().AddSeconds(-1);
        await inventories.RecordLatestAsync(report with { CollectedUtc = collectedUtc, SecurityPosture = new(true, false, null) });
        var verified = await cases.FindVerificationAsync(caseId, default);
        Check(verified?.Checks.SingleOrDefault() is { Status: "verified" } check && check.AlertId == alert.AlertId &&
              check.EndpointId == endpointId && check.RuleId == alert.RuleId && check.RequestedBy == Administrator &&
              check.RequestedUtc == requestedUtc && check.CollectedUtc == collectedUtc && check.ReceivedUtc == clock.GetUtcNow(),
            "The archived case did not verify the linked alert from the exact post-request inventory observation.");
        return verified!;
    }

    private static async Task<SecurityProfileDetail> SeedArchivedSecurityProfileAsync(Fixture source, FixtureTimeProvider clock)
    {
        await using var app = CoreHost.Build(["--SentinelAI:DataDirectory=" + Path.GetDirectoryName(source.Database)],
            configureBuilder: builder => builder.Services.AddSingleton<TimeProvider>(clock));
        var profiles = app.Services.GetRequiredService<SecurityProfileStore>();
        var profileId = ArchivedSecurityProfileId;
        var endpointId = source.Endpoints[0].EndpointId;
        string[] rules = ["SA-FW-001", "SA-FW-002"];
        var created = await profiles.CreateAsync(profileId, new("Operator workstations", "Firewall requirements", rules, false),
            Administrator, default);
        Check(created is { Outcome: SecurityProfileWriteOutcome.Saved, Profile: { Version: 1, DeviceCount: 0 } },
            "Could not create the archived security profile.");
        var assigned = await profiles.AssignAsync(profileId, new(created.Profile!.Version, endpointId, true), Administrator, default);
        Check(assigned is { Outcome: SecurityProfileWriteOutcome.Saved, Profile: { Version: 2, DeviceCount: 1 } },
            "Could not assign a device to the archived security profile.");
        var now = clock.GetUtcNow();
        const string reason = "Synthetic firewall policy change window";
        var expiry = DateOnly.FromDateTime(now.UtcDateTime).AddDays(30);
        var grant = await profiles.SetExceptionAsync(profileId, new(assigned.Profile!.Version, endpointId, rules[1], new(reason, expiry)),
            Administrator, default);
        Check(grant is { Outcome: SecurityProfileWriteOutcome.Saved, Profile: { Version: 3 } },
            "Could not grant an exception to the archived security profile.");

        var profile = await profiles.FindAsync(profileId, 0, SecurityProfileContract.DefaultLimit, default);
        Check(profile is { Total: 1, Devices: [var device] } && profile.Profile == grant.Profile &&
              profile.RuleIds.SequenceEqual(rules) && device.EndpointId == endpointId && device.Active &&
              device.Requirements.Single(requirement => requirement.RuleId == rules[0]) is { Status: "met", Exception: null } &&
              device.Requirements.Single(requirement => requirement.RuleId == rules[1]) is { Status: "unmet" } unmet &&
              unmet.Exception == new SecurityProfileException(reason, expiry, now, Administrator, null, null, "active"),
            "The archived profile did not retain the exact requirements, assignment, or attributed exception beside the measurement.");
        return profile!;
    }

    private static async Task<WindowsMaintenanceReport> SeedArchivedWindowsMaintenanceAsync(Fixture source, FixtureTimeProvider clock)
    {
        await using var app = CoreHost.Build(["--SentinelAI:DataDirectory=" + Path.GetDirectoryName(source.Database)],
            configureBuilder: builder => builder.Services.AddSingleton<TimeProvider>(clock));
        var maintenance = app.Services.GetRequiredService<WindowsMaintenanceStore>();
        var now = clock.GetUtcNow();
        var report = WindowsMaintenanceApiTests.SampleReport(source.Endpoints[0].EndpointId, now.AddMinutes(-1), now.AddMinutes(-2)) with
        {
            UpdatesCollectedUtc = now.AddMinutes(-2)
        };
        await maintenance.RecordLatestAsync(report, now, default);
        return report;
    }

    private static async Task VerifyProtocolAsync()
    {
        Check(!new BackupRecoveryRequest("preview", Passphrase: Password).ToString().Contains(Password, StringComparison.Ordinal),
            "Recovery request text disclosed a passphrase.");
        foreach (var text in new[] { "{}", "{\"operation\":\"status\",\"operation\":\"status\"}",
                     "{\"operation\":\"status\",\"extra\":1}", "{\"operation\":\"restore\"}",
                     "{\"operation\":\"status\",\"passphrase\":\"secret\"}" })
            await RejectAsync(() => Task.FromResult(BackupRestoreCommand.ReadRequest(Encoding.UTF8.GetBytes(text))),
                "Recovery accepted an ambiguous or malformed local input.");
        await RejectAsync(async () => await BackupRestoreCommand.ReadInputAsync(
            new MemoryStream(new byte[BackupRecoveryContract.MaximumInputBytes + 1]), default), "Recovery accepted an oversized request.");
        using var output = new StringWriter();
        var exit = await BackupRestoreCommand.RunAsync([BackupRecoveryContract.Command, "--config", "not-an-installed-config"],
            new MemoryStream(Encoding.UTF8.GetBytes(Password)), output, isWindowsService: true, isInputRedirected: true);
        Check(exit != 0 && !output.ToString().Contains(Password, StringComparison.Ordinal), "Recovery service context exposed input or succeeded.");
    }

    private static async Task VerifyRestoreRollbackAndCommitAsync(string root, string snapshot, Archive archive,
        string keyFile, byte[] key, Fixture source, ResponseCaseVerificationWorkspace archivedVerification,
        SecurityProfileDetail archivedProfile, WindowsMaintenanceReport archivedMaintenance)
    {
        var data = Clone(root, "same", snapshot, source.Identity, key);
        await SqlAsync(data, $"""
            INSERT INTO Administrators VALUES('after-snapshot','synthetic-test-hash');
            DELETE FROM ResponseCaseVerificationRequests WHERE CaseId = '{ArchivedDefenderCaseId:D}';
            DELETE FROM ResponseCaseLinks WHERE CaseId = '{ArchivedDefenderCaseId:D}';
            DELETE FROM ResponseCaseComments WHERE CaseId = '{ArchivedDefenderCaseId:D}';
            DELETE FROM ResponseCaseTasks WHERE CaseId = '{ArchivedDefenderCaseId:D}';
            DELETE FROM ResponseCaseDetails WHERE CaseId = '{ArchivedDefenderCaseId:D}';
            DELETE FROM DefenderCaseLinks WHERE CaseId = '{ArchivedDefenderCaseId:D}';
            DELETE FROM ResponseCases WHERE CaseId = '{ArchivedDefenderCaseId:D}';
            DELETE FROM SecurityProfileExceptions WHERE ProfileId = '{ArchivedSecurityProfileId:D}';
            DELETE FROM SecurityProfileAssignments WHERE ProfileId = '{ArchivedSecurityProfileId:D}';
            DELETE FROM SecurityProfileRequirements WHERE ProfileId = '{ArchivedSecurityProfileId:D}';
            DELETE FROM SecurityProfiles WHERE ProfileId = '{ArchivedSecurityProfileId:D}';
            DELETE FROM EndpointWindowsMaintenance WHERE EndpointId = '{archivedMaintenance.EndpointId:D}';
            """);
        var future = DateTimeOffset.UtcNow.AddDays(3).UtcTicks;
        await SqlAsync(data, "INSERT OR IGNORE INTO LicenseState(Singleton,HighWaterUtcTicks,LastAttemptSucceeded,ClockRollbackDetected) VALUES(1,1,0,0);" +
            $"UPDATE LicenseState SET HighWaterUtcTicks={future},ClockRollbackDetected=1;" +
            $"UPDATE EndpointEnrollments SET RemovedUtcTicks={DateTimeOffset.UtcNow.UtcTicks} WHERE InstallationId='{source.Endpoints[1].InstallationId:D}';");
        var newer = await CreateArchiveAsync(root, "newer-retained", data, key);
        await AddRetainedArchiveAsync(data, archive, key);
        await AddRetainedArchiveAsync(data, newer, key);
        var state = RecoveryServiceState.Running;
        var environment = new BackupRestoreEnvironment(Path.GetDirectoryName(data)!, () => state, new TestProtection());
        var request = Preview(archive, keyFile);
        var result = await BackupRestoreCommand.ExecuteAsync(request, environment);
        Check(result.Outcome == "verified" && result.Preview?.AdministratorCount == 1, "Preview did not validate isolated archive data while Core was running.");
        Check(await CountAsync(data, "Administrators") == 2, "Preview changed the live administrator database.");
        var apply = Apply(request, result.Preview!);
        Check((await BackupRestoreCommand.ExecuteAsync(apply, environment)).Outcome == "serviceRunning", "Restore replaced data while Core was running.");
        state = RecoveryServiceState.Stopped;
        Check((await BackupRestoreCommand.ExecuteAsync(apply with { Confirmation = "wrong" }, environment)).Outcome == "rejected",
            "Restore skipped explicit confirmation.");
        var restored = await BackupRestoreCommand.ExecuteAsync(apply, environment);
        Check(restored.Outcome == "restored" && restored.PendingArchiveId == archive.Id, "Confirmed restore did not leave a recoverable pending transaction.");
        Check(await CountAsync(data, "Administrators") == 1 && await ScalarAsync(data, "SELECT Enabled FROM BackupSettings WHERE Singleton=1;") == 0,
            "Restore did not restore business data and disable its schedule.");
        Check(await CountAsync(data, "RiskHistoryCaptures") == 1 && await CountAsync(data, "RiskHistoryEndpointPoints") == 2 &&
              await ScalarAsync(data, "SELECT CapturedUtcTicks FROM RiskHistoryCaptures;") ==
              await ScalarAsync(snapshot, "SELECT CapturedUtcTicks FROM RiskHistoryCaptures;"),
            "Restore did not preserve the actual capture in the archive.");
        Check(await ScalarAsync(data, $"""
            SELECT COUNT(*) FROM DefenderCaseLinks AS l
            JOIN ResponseCases AS c ON c.CaseId = l.CaseId
            WHERE c.CaseId = '{ArchivedDefenderCaseId:D}' AND l.EndpointId = '{source.Endpoints[0].EndpointId:D}'
                AND l.DetectionId = '{ArchivedDefenderDetectionId:D}';
            """) == 1, "Restore did not preserve the archived Defender case and its original detection link.");
        Check(await ScalarAsync(data, "SELECT HighWaterUtcTicks FROM LicenseState WHERE Singleton=1;") >= future &&
              await ScalarAsync(data, "SELECT ClockRollbackDetected FROM LicenseState WHERE Singleton=1;") == 1,
            "Restore erased the license clock floor or an already detected rollback.");
        Check(await ScalarAsync(data, $"SELECT RemovedUtcTicks IS NOT NULL FROM EndpointEnrollments WHERE InstallationId='{source.Endpoints[1].InstallationId:D}';") == 1,
            "Restore re-enabled an Agent credential revoked after the snapshot.");
        Check(await ScalarAsync(data, "SELECT COUNT(*) FROM EnrollmentTokens WHERE ConsumedUtcTicks IS NULL AND RevokedUtcTicks IS NULL;") == 0,
            "Restore revived unused enrollment codes.");
        Check(await CountAsync(data, "BackupArchives") == 2,
            "Restoring old business data rolled back the current machine's retained backup catalog.");
        BackupRestoreCommand.AssertHostStartupAllowedAt(environment.DataDirectory);
        var pending = await BackupRestoreCommand.ExecuteAsync(new("status"), environment);
        Check(pending.Outcome == "pending" && pending.PendingArchiveId == archive.Id, "Interrupted recovery could not be discovered without a passphrase.");
        await BackupRestoreCommand.ExecuteAsync(new("rollback", ConfirmedArchiveId: archive.Id, Confirmation: "RESTORE"), environment);
        Check(await CountAsync(data, "Administrators") == 2 && !File.Exists(Path.Combine(environment.DataDirectory, "backups", "restore-journal.json")),
            "Rollback lost the original database or journal cleanup.");
        Check(await CountAsync(data, "SecurityProfiles") == 0 && await CountAsync(data, "SecurityProfileAssignments") == 0 &&
              await CountAsync(data, "SecurityProfileExceptions") == 0, "Rollback retained profile data from the restored archive.");
        Check(await CountAsync(data, "EndpointWindowsMaintenance") == 0, "Rollback retained Windows maintenance data from the restored archive.");

        var second = await BackupRestoreCommand.ExecuteAsync(apply, environment);
        Check(second.Outcome == "restored", "Restore could not run after a successful rollback.");
        // A real live Core retains writable SQLite handles. Commit must use a SQLite read transaction,
        // rather than opening the live database as an isolated file with restrictive sharing.
        await using var app = CoreHost.Build(["--SentinelAI:DataDirectory=" + environment.DataDirectory],
            configureBuilder: builder => { builder.Logging.ClearProviders(); builder.Services.AddSingleton<IBackupKeyProtection>(new TestProtection()); });
        app.Urls.Clear(); app.Urls.Add("http://127.0.0.1:0"); await app.StartAsync(); state = RecoveryServiceState.Running;
        var restoredVerification = await app.Services.GetRequiredService<ResponseCaseStore>().FindVerificationAsync(ArchivedDefenderCaseId, default);
        var archivedCase = archivedVerification.Detail;
        var restoredCase = restoredVerification?.Detail;
        Check(restoredCase is not null && restoredCase.Case == archivedCase.Case && restoredCase.CreatedBy == archivedCase.CreatedBy &&
              restoredCase.Defender == archivedCase.Defender, "Restore changed the archived case details or the original Defender link.");
        Check(restoredCase!.Tasks.SequenceEqual(archivedCase.Tasks) && restoredCase.Comments.SequenceEqual(archivedCase.Comments) &&
              restoredCase.Links.SequenceEqual(archivedCase.Links), "Restore changed the archived case task, comment, or manual link.");
        Check(restoredVerification!.Checks.SequenceEqual(archivedVerification.Checks),
            "Restore changed the archived verification request, its actor, or the inventory evidence for its exact linked alert.");
        var restoredProfile = await app.Services.GetRequiredService<SecurityProfileStore>()
            .FindAsync(ArchivedSecurityProfileId, 0, SecurityProfileContract.DefaultLimit, default);
        var archivedDevice = archivedProfile.Devices.Single();
        Check(restoredProfile is { Total: 1, Devices: [var restoredDevice] } && restoredProfile.Profile == archivedProfile.Profile &&
              restoredProfile.RuleIds.SequenceEqual(archivedProfile.RuleIds) && restoredDevice.EndpointId == archivedDevice.EndpointId &&
              restoredDevice.Name == archivedDevice.Name && restoredDevice.Active &&
              restoredDevice.Requirements.SequenceEqual(archivedDevice.Requirements),
            "Restore changed the archived profile, assignment, measurements, or time-limited exception.");
        var maintenance = await app.Services.GetRequiredService<WindowsMaintenanceStore>().FindAsync(archivedMaintenance.EndpointId, default);
        Check(maintenance?.Report is { } restoredMaintenance &&
              JsonSerializer.Serialize(restoredMaintenance, WindowsMaintenanceContract.Json) ==
                  JsonSerializer.Serialize(archivedMaintenance, WindowsMaintenanceContract.Json) &&
              maintenance.Endpoint.ReceivedUtc == archivedMaintenance.CollectedUtc.AddMinutes(1),
            "Restore changed the archived Windows maintenance observation or its Core receipt time.");
        var committed = await BackupRestoreCommand.ExecuteAsync(new("commit", ConfirmedArchiveId: archive.Id, Confirmation: "RESTORE"), environment);
        Check(committed.Outcome == "committed", "Healthy live Core identity could not commit restored data.");
        var backups = app.Services.GetRequiredService<BackupService>();
        Check((await backups.StartJobAsync(null, default)).Outcome == BackupMutationOutcome.Accepted,
            "A backup could not be queued after restoring an older point.");
        using (var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15)))
        {
            BackupStatus status;
            do { await Task.Delay(20, deadline.Token); status = await backups.GetStatusAsync(deadline.Token); } while (status.Busy);
            Check(status.LastAttempt?.Outcome == "succeeded" && status.Archives.Count == 3 &&
                  status.Archives.Any(item => item.ArchiveId == archive.Id) && status.Archives.Any(item => item.ArchiveId == newer.Id),
                "Creating a backup after restore lost newer retained archives or failed on their catalog entries.");
        }
        await app.StopAsync(); state = RecoveryServiceState.Stopped;
        Check((await BackupRestoreCommand.ExecuteAsync(new("status"), environment)).Outcome == "ready", "Committed recovery still appeared pending.");
    }

    private static async Task VerifyTerminalCleanupAsync(string root, string snapshot, Archive archive, string keyFile, byte[] key)
    {
        foreach (var phase in new[] { "committed", "rolledBack" })
        {
            var data = Clone(root, "terminal-" + phase, snapshot, await IdentityAsync(snapshot), key);
            await SqlAsync(data, "INSERT INTO Administrators VALUES('after-snapshot','synthetic-test-hash');");
            var state = RecoveryServiceState.Stopped;
            var environment = new BackupRestoreEnvironment(Path.GetDirectoryName(data)!, () => state, new TestProtection());
            var preview = await BackupRestoreCommand.ExecuteAsync(Preview(archive, keyFile), environment);
            await BackupRestoreCommand.ExecuteAsync(Apply(Preview(archive, keyFile), preview.Preview!), environment);
            var faulting = environment with { Checkpoint = point => { if (point == phase) throw new IOException("Synthetic cleanup interruption."); } };
            if (phase == "committed") state = RecoveryServiceState.Running;
            await RejectAsync(() => BackupRestoreCommand.ExecuteAsync(new(phase == "committed" ? "commit" : "rollback",
                    ConfirmedArchiveId: archive.Id, Confirmation: "RESTORE"), faulting), "Terminal cleanup fault was not exercised.");
            // Emulate a process exit after cleanup has already removed one of several safety files.
            File.Delete(Path.Combine(environment.DataDirectory, "backups", "restore-old.db"));
            var completed = await BackupRestoreCommand.ExecuteAsync(new("status"), environment);
            Check(completed.Outcome == phase && (await BackupRestoreCommand.ExecuteAsync(new("status"), environment)).Outcome == "ready",
                "A committed/rolled-back restore could not finish interrupted cleanup.");
            Check(await CountAsync(data, "Administrators") == (phase == "committed" ? 1 : 2), "Retrying terminal cleanup changed the selected database point.");
        }
    }

    private static async Task VerifyInterruptedAsync(string root, string snapshot, Archive archive, string keyFile, byte[] key, string phase)
    {
        var identity = await IdentityAsync(snapshot);
        var data = Clone(root, "crash-" + phase, snapshot, identity, key);
        await SqlAsync(data, "INSERT INTO Administrators VALUES('after-snapshot','synthetic-test-hash');");
        var environment = new BackupRestoreEnvironment(Path.GetDirectoryName(data)!, () => RecoveryServiceState.Stopped,
            new TestProtection(), point => { if (point == phase) throw new IOException("Synthetic interruption."); });
        var preview = await BackupRestoreCommand.ExecuteAsync(Preview(archive, keyFile), environment);
        await RejectAsync(() => BackupRestoreCommand.ExecuteAsync(Apply(Preview(archive, keyFile), preview.Preview!), environment),
            "The synthetic recovery interruption was ignored.");
        var recovering = environment with { Checkpoint = null };
        Check((await BackupRestoreCommand.ExecuteAsync(new("status"), recovering)).Outcome == "pending", "An interrupted phase lost its durable journal: " + phase);
        if (phase != "applied")
            await RejectAsync(() => { BackupRestoreCommand.AssertHostStartupAllowedAt(environment.DataDirectory); return Task.CompletedTask; },
                "Core could start against an incomplete restore: " + phase);
        await BackupRestoreCommand.ExecuteAsync(new("rollback", ConfirmedArchiveId: archive.Id, Confirmation: "RESTORE"), recovering);
        Check(await CountAsync(data, "Administrators") == 2 && (await BackupRestoreCommand.ExecuteAsync(new("status"), recovering)).Outcome == "ready",
            "Crash rollback did not recover the original data: " + phase);
    }

    private static async Task VerifyCorruptAndMissingAsync(string root, string snapshot, Archive archive, string keyFile, byte[] key)
    {
        foreach (var missing in new[] { false, true })
        {
            var data = Clone(root, missing ? "missing" : "corrupt", snapshot, await IdentityAsync(snapshot), key);
            if (missing) File.Delete(data); else await File.WriteAllBytesAsync(data, []);
            var environment = new BackupRestoreEnvironment(Path.GetDirectoryName(data)!, () => RecoveryServiceState.Stopped, new TestProtection());
            var preview = await BackupRestoreCommand.ExecuteAsync(Preview(archive, keyFile), environment);
            Check(preview.Outcome == "verified", "Authenticated local anchor could not recover a corrupt/missing DB.");
            Check((await BackupRestoreCommand.ExecuteAsync(Apply(Preview(archive, keyFile), preview.Preview!), environment)).Outcome == "restored",
                "Restore could not replace a corrupt/missing DB.");
            await BackupRestoreCommand.ExecuteAsync(new("rollback", ConfirmedArchiveId: archive.Id, Confirmation: "RESTORE"), environment);
            Check(missing ? !File.Exists(data) : new FileInfo(data).Length == 0, "Rollback did not retain the exact original corrupt/missing state.");
        }
    }

    private static async Task VerifyPartialCorruptionAsync(string root, string snapshot, Archive archive,
        string keyFile, byte[] key, Fixture source)
    {
        var scenario = 0;
        foreach (var damage in new[] { "DROP TABLE BackupArchives;", "ALTER TABLE BackupArchives DROP COLUMN Sha256;" })
        {
            var data = Clone(root, "partial-corruption-" + scenario++, snapshot, source.Identity, key);
            var floor = DateTimeOffset.UtcNow.AddDays(3).UtcTicks;
            await SqlAsync(data, "INSERT INTO Administrators VALUES('after-snapshot','synthetic-test-hash');" +
                "INSERT OR IGNORE INTO LicenseState(Singleton,HighWaterUtcTicks,LastAttemptSucceeded,ClockRollbackDetected) VALUES(1,1,0,0);" +
                $"UPDATE LicenseState SET HighWaterUtcTicks={floor},ClockRollbackDetected=1;" +
                $"UPDATE EndpointEnrollments SET RemovedUtcTicks=1 WHERE InstallationId='{source.Endpoints[0].InstallationId:D}';" + damage);
            var state = RecoveryServiceState.Stopped;
            var environment = new BackupRestoreEnvironment(Path.GetDirectoryName(data)!, () => state, new TestProtection());
            var request = Preview(archive, keyFile);
            var preview = await BackupRestoreCommand.ExecuteAsync(request, environment);
            Check(preview.Outcome == "verified", "Partial catalog corruption prevented authenticated recovery preview.");
            var restored = await BackupRestoreCommand.ExecuteAsync(Apply(request, preview.Preview!), environment);
            Check(restored.Outcome == "restored" && await CountAsync(data, "Administrators") == 1,
                "Partial catalog corruption prevented restoration of the intact database point.");
            Check(await ScalarAsync(data, "SELECT HighWaterUtcTicks FROM LicenseState WHERE Singleton=1;") >= floor &&
                  await ScalarAsync(data, "SELECT ClockRollbackDetected FROM LicenseState WHERE Singleton=1;") == 1 &&
                  await ScalarAsync(data, $"SELECT COUNT(*) FROM EndpointEnrollments WHERE InstallationId='{source.Endpoints[0].InstallationId:D}' AND RemovedUtcTicks IS NOT NULL;") == 1,
                "Recovery of partial corruption discarded readable revocations or license-clock protections.");
            _ = await CoreBackupDatabase.InspectAsync(data);
            state = RecoveryServiceState.Running;
            Check((await BackupRestoreCommand.ExecuteAsync(new("commit", ConfirmedArchiveId: archive.Id, Confirmation: "RESTORE"), environment)).Outcome == "committed",
                "Recovery of partial corruption could not commit verified restored data.");
        }
    }

    private static void VerifyGenericAclRights()
    {
        if (!OperatingSystem.IsWindows()) return;
        var method = typeof(BackupRestoreCommand).GetMethod("ValidateSecurity",
            System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!;
        foreach (var access in new[] { "GA", "GW" })
        {
            try
            {
                method.Invoke(null, ["O:BAG:BAD:P(A;;" + access + ";;;BU)(A;;FA;;;BA)(A;;FA;;;SY)"]);
                throw new InvalidOperationException("Recovery accepted generic write/all access for ordinary users.");
            }
            catch (System.Reflection.TargetInvocationException error) when (error.InnerException is InvalidDataException)
            { _checks++; }
        }
    }

    private static async Task VerifyMigrationAsync(string root, string snapshot, Archive archive, string keyFile, byte[] key,
        ResponseCaseRemediationCheck archivedCheck, SecurityProfileDetail archivedProfile)
    {
        var target = await CreateDatabaseAsync(Path.Combine(root, "migration"), endpoints: 1);
        var environment = new BackupRestoreEnvironment(Path.GetDirectoryName(target.Database)!, () => RecoveryServiceState.Stopped, new TestProtection());
        var request = Preview(archive, keyFile) with { Mode = "migration" };
        var preview = await BackupRestoreCommand.ExecuteAsync(request, environment);
        Check(preview.Outcome == "verified", "Fresh owned local migration target was refused.");
        var applied = await BackupRestoreCommand.ExecuteAsync(Apply(request, preview.Preview!) with { Confirmation = "MIGRATE" }, environment);
        Check(applied.Outcome == "restored", "Explicit migration did not restore the archive.");
        Check((await IdentityAsync(target.Database)) == await IdentityAsync(snapshot), "Migration did not retain the recovered organization/Core identity.");
        await using (var connection = Open(target.Database))
        {
            await connection.OpenAsync(); await using var query = connection.CreateCommand();
            query.CommandText = "SELECT CredentialHash,CoreInstallationId,OrganizationId FROM EndpointEnrollments WHERE InstallationId=$id AND RemovedUtcTicks IS NULL;";
            query.Parameters.AddWithValue("$id", target.Endpoints[0].InstallationId.ToString("D"));
            await using var reader = await query.ExecuteReaderAsync();
            var identity = await IdentityAsync(snapshot);
            Check(await reader.ReadAsync() && reader.GetString(1) == identity.CoreInstallationId.ToString("D") && reader.GetString(2) == identity.OrganizationId.ToString("D") &&
                CryptographicOperations.FixedTimeEquals((byte[])reader.GetValue(0), SHA256.HashData(Convert.FromHexString(target.Endpoints[0].AgentCredential))),
                "Migration lost the new central Agent credential or left it bound to the replaced identity.");
        }
        Check(await ScalarAsync(target.Database, "SELECT COUNT(*) FROM EndpointEnrollments WHERE RemovedUtcTicks IS NULL;") == 1,
            "Migration silently retained old remote credentials as active.");
        await using (var app = CoreHost.Build(["--SentinelAI:DataDirectory=" + environment.DataDirectory]))
        {
            var migrated = await app.Services.GetRequiredService<ResponseCaseStore>().FindVerificationAsync(ArchivedDefenderCaseId, default);
            var unavailable = archivedCheck with { Status = "unavailable", CollectedUtc = null, ReceivedUtc = null };
            Check(migrated?.Checks is [var check] && check == unavailable,
                "Migration attributed archived verification evidence to an active endpoint after retiring its original endpoint.");
            var profiles = app.Services.GetRequiredService<SecurityProfileStore>();
            var migratedProfile = await profiles.FindAsync(ArchivedSecurityProfileId, 0, SecurityProfileContract.DefaultLimit, default);
            var archivedDevice = archivedProfile.Devices.Single();
            var inactiveRequirements = archivedDevice.Requirements.Select(requirement => requirement with
            {
                Status = "unknown", CollectedUtc = null, ReceivedUtc = null,
                Exception = requirement.Exception is { } exception ? exception with { State = "inactive" } : null
            });
            Check(migratedProfile is { Total: 1, Devices: [var migratedDevice] } && migratedProfile.Profile == archivedProfile.Profile &&
                  migratedProfile.RuleIds.SequenceEqual(archivedProfile.RuleIds) && migratedDevice.EndpointId == archivedDevice.EndpointId &&
                  !migratedDevice.Active && migratedDevice.Requirements.SequenceEqual(inactiveRequirements),
                "Migration changed the profile scope or presented archived measurements and exceptions as active for the retired endpoint.");
        }
        await BackupRestoreCommand.ExecuteAsync(new("rollback", ConfirmedArchiveId: archive.Id, Confirmation: "MIGRATE"), environment);
        Check((await IdentityAsync(target.Database)) == target.Identity && !File.Exists(Path.Combine(environment.DataDirectory, "backups", "backup-identity.json")),
            "Migration rollback did not restore the fresh destination identity and remove its new anchor.");

        // A restart between anchor publication and the journal's next write must remain reversible.
        var faulting = environment with { Checkpoint = point => { if (point == "anchorWritten") throw new IOException("Synthetic interruption."); } };
        var again = await BackupRestoreCommand.ExecuteAsync(request, faulting);
        await RejectAsync(() => BackupRestoreCommand.ExecuteAsync(Apply(request, again.Preview!) with { Confirmation = "MIGRATE" }, faulting),
            "Migration anchor crash was not exercised.");
        await BackupRestoreCommand.ExecuteAsync(new("rollback", ConfirmedArchiveId: archive.Id, Confirmation: "MIGRATE"), environment);
        Check(!File.Exists(Path.Combine(environment.DataDirectory, "backups", "backup-identity.json")), "Interrupted migration left a foreign identity anchor after rollback.");
        // A one-device business installation is not necessarily a fresh destination.
        var oldAlert = Guid.NewGuid();
        await SqlAsync(target.Database, $"INSERT INTO TrackedAlerts(AlertId,EndpointId,EndpointName,RuleId,Title,Severity,Status,FirstObservedUtcTicks,LastObservedUtcTicks,CreatedUtcTicks,UpdatedUtcTicks,StatusChangedUtcTicks,Version,Reason,EvidenceJson,RecommendedAction) VALUES('{oldAlert:D}','{target.Endpoints[0].EndpointId:D}','synthetic','test','synthetic','low','open',1,1,1,1,1,1,'test','[]','test');");
        Check((await BackupRestoreCommand.ExecuteAsync(request, environment)).Outcome == "identityMismatch",
            "Migration treated an established one-device database as a fresh destination.");
        await SqlAsync(target.Database, $"DELETE FROM TrackedAlerts WHERE AlertId = '{oldAlert:D}';");
        Check((await BackupRestoreCommand.ExecuteAsync(request, environment)).Outcome == "verified",
            "The migration fixture did not return to a fresh destination before testing a configured profile.");

        await using (var app = CoreHost.Build(["--SentinelAI:DataDirectory=" + environment.DataDirectory]))
        {
            var profileId = Guid.NewGuid();
            var profiles = app.Services.GetRequiredService<SecurityProfileStore>();
            var created = await profiles.CreateAsync(profileId, new("Destination firewall policy", null, ["SA-FW-002"], false),
                Administrator, default);
            Check(created.Outcome == SecurityProfileWriteOutcome.Saved, "Could not configure a profile on the migration destination.");
            Check((await BackupRestoreCommand.ExecuteAsync(request, environment)).Outcome == "identityMismatch" &&
                  await profiles.FindAsync(profileId, 0, SecurityProfileContract.DefaultLimit, default) is not null,
                "Migration accepted a destination with a configured security profile.");
        }
    }

    private static async Task VerifyRejectionsAsync(string root, string snapshot, Archive archive, string keyFile, byte[] key)
    {
        var data = Clone(root, "reject", snapshot, await IdentityAsync(snapshot), key);
        var environment = new BackupRestoreEnvironment(Path.GetDirectoryName(data)!, () => RecoveryServiceState.Stopped, new TestProtection());
        var original = await File.ReadAllBytesAsync(data);
        await RejectAsync(() => BackupRestoreCommand.ExecuteAsync(Preview(archive, keyFile) with { Passphrase = "Wrong-test-password!" }, environment), "Wrong recovery password succeeded.");
        var changed = Path.Combine(root, "tampered.sab"); var bytes = await File.ReadAllBytesAsync(archive.Path); bytes[^1] ^= 1;
        await File.WriteAllBytesAsync(changed, bytes); Private(changed);
        await RejectAsync(() => BackupRestoreCommand.ExecuteAsync(Preview(archive with { Path = changed }, keyFile), environment), "Tampered encrypted archive succeeded.");
        var other = await CreateDatabaseAsync(Path.Combine(root, "foreign"), endpoints: 0);
        BackupIdentityAnchor.Ensure(Path.Combine(Path.GetDirectoryName(other.Database)!, "backups"), other.Identity, key);
        var foreign = new BackupRestoreEnvironment(Path.GetDirectoryName(other.Database)!, () => RecoveryServiceState.Stopped, new TestProtection());
        Check((await BackupRestoreCommand.ExecuteAsync(Preview(archive, keyFile), foreign)).Outcome == "identityMismatch", "Foreign Core identity was accepted as same-machine recovery.");
        var afterRejectedRecovery = await File.ReadAllBytesAsync(data);
        Check(original.AsSpan().SequenceEqual(afterRejectedRecovery), "Rejected recovery modified the destination DB.");
        // A key-holder-created archive still must contain a structurally valid application database.
        var broken = Path.Combine(root, "foreign-key.db"); File.Copy(snapshot, broken); Private(broken);
        await SqlAsync(broken, "PRAGMA foreign_keys=OFF; INSERT INTO AlertStatusHistory(AlertId,Status,ChangedUtcTicks,ChangedBy) VALUES('missing-alert','open',1,'synthetic');");
        var bad = await CreateArchiveAsync(root, "foreign-key", broken, key);
        await RejectAsync(() => BackupRestoreCommand.ExecuteAsync(Preview(bad, keyFile), environment), "A foreign-key-damaged backup was accepted.");
    }

    private static async Task AddRetainedArchiveAsync(string database, Archive archive, byte[] key)
    {
        var path = Path.Combine(Path.GetDirectoryName(database)!, "backups", archive.Id.ToString("N") + ".sab");
        File.Copy(archive.Path, path); Private(path);
        await using var connection = Open(database); await connection.OpenAsync(); await using var command = connection.CreateCommand();
        command.CommandText = "INSERT INTO BackupArchives(ArchiveId,CreatedUtcTicks,SizeBytes,Sha256,RecoveryKeyId,VerificationState,VerifiedUtcTicks) VALUES($id,$now,$size,$sha,$key,'verified',$now);";
        command.Parameters.AddWithValue("$id", archive.Id.ToString("D")); command.Parameters.AddWithValue("$now", DateTimeOffset.UtcNow.UtcTicks);
        command.Parameters.AddWithValue("$size", new FileInfo(path).Length); command.Parameters.AddWithValue("$sha", Convert.ToHexStringLower(SHA256.HashData(await File.ReadAllBytesAsync(path))));
        command.Parameters.AddWithValue("$key", BackupArchive.KeyId(key)); await command.ExecuteNonQueryAsync();
    }

    private sealed record Fixture(string Database, CoreIdentity Identity, IReadOnlyList<EnrollmentResponse> Endpoints);
    private sealed record Archive(Guid Id, string Path);
    private static async Task VerifyLegacyArchiveAsync(string root, string snapshot, string keyFile,
        byte[] key, Fixture source)
    {
        const string DropControlledOperations = """
            DROP TABLE TicketDeliveries;
            DROP TABLE TicketIntegrationPolicy;
            DROP TABLE ControlledActions;
            """;
        const string DropResponseCaseWork = """
            DROP TABLE ResponseCaseVerificationRequests;
            DROP TABLE ResponseCaseLinks;
            DROP TABLE ResponseCaseComments;
            DROP TABLE ResponseCaseTasks;
            DROP TABLE ResponseCaseDetails;
            """;
        var legacy = Path.Combine(root, "legacy.db");
        File.Copy(snapshot, legacy); Private(legacy);
        await SqlAsync(legacy, DropControlledOperations + DropResponseCaseWork + """
            ALTER TABLE EndpointInventories DROP COLUMN ReceivedUtcTicks;
            DROP TABLE SecurityProfileExceptions;
            DROP TABLE SecurityProfileAssignments;
            DROP TABLE SecurityProfileRequirements;
            DROP TABLE SecurityProfiles;
            DROP TABLE EndpointWindowsMaintenance;
            DROP TABLE RiskHistoryBaselines;
            DROP TABLE RiskHistoryEndpointPoints;
            DROP TABLE RiskHistoryCaptures;
            DROP TABLE RiskHistoryPolicies;
            """);
        var archive = await CreateArchiveAsync(root, "legacy", legacy, key);
        var data = Clone(root, "legacy-recovery", snapshot, source.Identity, key);
        var directory = Path.GetDirectoryName(data)!;
        var environment = new BackupRestoreEnvironment(directory, () => RecoveryServiceState.Stopped, new TestProtection());
        var request = Preview(archive, keyFile);
        var preview = await BackupRestoreCommand.ExecuteAsync(request, environment);
        Check(preview is { Outcome: "verified", Preview: not null }, "An archive without risk history, response workflow, or profiles was rejected.");
        var restored = await BackupRestoreCommand.ExecuteAsync(Apply(request, preview.Preview!), environment);
        Check(restored.Outcome == "restored", "An archive without risk history, response workflow, or profiles could not be applied.");
        await using var app = CoreHost.Build(["--SentinelAI:DataDirectory=" + directory]);
        await app.Services.GetRequiredService<InventoryStore>().InitializeAsync();
        await app.Services.GetRequiredService<RiskHistoryStore>().InitializeAsync(default);
        var profiles = app.Services.GetRequiredService<SecurityProfileStore>();
        await profiles.InitializeAsync(default);
        Check((await profiles.ListAsync(default)).Profiles.Count == 0 &&
              await profiles.FindAsync(ArchivedSecurityProfileId, 0, SecurityProfileContract.DefaultLimit, default) is null &&
              await CountAsync(data, "SecurityProfileRequirements") == 0 && await CountAsync(data, "SecurityProfileAssignments") == 0 &&
              await CountAsync(data, "SecurityProfileExceptions") == 0,
            "Initializing profiles after restoring a legacy archive invented requirements, assignments, or exceptions.");
        var defenderCases = app.Services.GetRequiredService<DefenderCaseStore>();
        var cases = app.Services.GetRequiredService<ResponseCaseStore>();
        await defenderCases.InitializeAsync(default);
        await cases.InitializeAsync();
        var actions = app.Services.GetRequiredService<ControlledActionStore>();
        var tickets = app.Services.GetRequiredService<TicketIntegrationStore>();
        await actions.InitializeAsync(default);
        await tickets.InitializeAsync(default);
        Check((await actions.ListAsync(0, 25, default)).Total == 0 && (await tickets.ListAsync(0, 25, default)).Total == 0 &&
              await tickets.GetSettingsAsync(default) is { Enabled: false, DestinationOrigin: null, HasSecret: false },
            "Initializing operations after restoring a legacy archive invented prior operations or enabled delivery.");
        var maintenance = app.Services.GetRequiredService<WindowsMaintenanceStore>();
        await maintenance.InitializeAsync(default);
        Check(await maintenance.FindAsync(source.Endpoints[0].EndpointId, default) is { Report: null, Endpoint.ReportFreshness: "missing" } &&
              await CountAsync(data, "EndpointWindowsMaintenance") == 0,
            "Initializing Windows maintenance after restoring a legacy archive invented prior observations.");
        Check(await CountAsync(data, "RiskHistoryCaptures") == 0 && await CountAsync(data, "RiskHistoryEndpointPoints") == 0,
            "Initializing history after restoring a legacy archive invented past measurements.");
        var legacyCase = await cases.FindAsync(ArchivedDefenderCaseId);
        Check(legacyCase is { Case: { Version: 1, Status: "open" }, Tasks.Count: 0, Comments.Count: 0, Links.Count: 0 } &&
              legacyCase.Case.CaseId == ArchivedDefenderCaseId && legacyCase.CreatedBy == Administrator &&
              legacyCase.Defender == new DefenderCaseOrigin(source.Endpoints[0].EndpointId, ArchivedDefenderDetectionId),
            "Initializing response work after restoring a legacy archive changed the Defender case identity or origin.");
        Check(await CountAsync(data, "ResponseCaseVerificationRequests") == 0 && await ScalarAsync(data, $"""
            SELECT COUNT(*) FROM EndpointInventories
            WHERE EndpointId = '{source.Endpoints[0].EndpointId:D}' AND ReceivedUtcTicks IS NULL;
            """) == 1, "Initializing verification after recovery invented a request or receipt for legacy inventory.");

        await SqlAsync(data, DropControlledOperations + DropResponseCaseWork + "DROP TABLE DefenderCaseLinks; DROP TABLE ResponseCases;");
        await defenderCases.InitializeAsync(default);
        await cases.InitializeAsync();
        Check(await CountAsync(data, "ResponseCases") == 0 && await CountAsync(data, "DefenderCaseLinks") == 0 &&
              await cases.FindAsync(ArchivedDefenderCaseId) is null,
            "Initializing case stores on a schema that predates Defender response created unexpected cases or links.");
    }

    private static async Task<Fixture> CreateDatabaseAsync(string data, int endpoints, bool captureHistory = false, TimeProvider? clock = null)
    {
        await using var app = CoreHost.Build(["--SentinelAI:DataDirectory=" + data],
            configureBuilder: builder =>
            {
                builder.Logging.ClearProviders();
                builder.Services.AddSingleton<IBackupKeyProtection>(new TestProtection());
                if (clock is not null)
                    builder.Services.AddSingleton(clock);
                if (captureHistory)
                    builder.Services.Remove(builder.Services.Single(service => service.ServiceType == typeof(IHostedService) &&
                        service.ImplementationType == typeof(RiskHistoryWorker)));
            });
        app.Urls.Clear(); app.Urls.Add("http://127.0.0.1:0"); await app.StartAsync();
        var enrollments = app.Services.GetRequiredService<EnrollmentStore>(); var found = new List<EnrollmentResponse>();
        for (var index = 0; index < endpoints; index++)
        {
            var token = await enrollments.IssueTokenAsync();
            var result = await enrollments.TryEnrollAsync(new EnrollmentRequest(Guid.NewGuid(), token.Token), overLocalNetwork: index != 0);
            var item = result.Response ?? throw new InvalidOperationException("Synthetic enrollment failed."); found.Add(item);
            await app.Services.GetRequiredService<DeviceStore>().RecordEnrolledHeartbeatAsync(item.InstallationId);
        }
        if (captureHistory)
            Check(await app.Services.GetRequiredService<RiskHistoryStore>().CaptureAsync(), "The archived fixture did not record a fleet sample.");
        _ = await enrollments.IssueTokenAsync();
        var identity = await enrollments.GetCoreIdentityAsync(); await app.StopAsync();
        var database = app.Services.GetRequiredService<AdminStore>().DatabasePath;
        BackupStorage.CreatePrivateDirectory(Path.Combine(data, "backups"));
        Private(database);
        return new(database, identity, found);
    }
    private static string Clone(string root, string name, string snapshot, CoreIdentity identity, byte[] key)
    {
        var directory = Path.Combine(root, name); BackupStorage.CreatePrivateDirectory(directory);
        var database = Path.Combine(directory, "sentinelai.db"); File.Copy(snapshot, database); Private(database);
        var backups = Path.Combine(directory, "backups"); BackupStorage.CreatePrivateDirectory(backups); BackupIdentityAnchor.Ensure(backups, identity, key);
        return database;
    }
    private static async Task<Archive> CreateArchiveAsync(string root, string name, string database, byte[] key)
    {
        var identity = await IdentityAsync(database); var id = Guid.NewGuid();
        var configuration = Encoding.UTF8.GetBytes("{\"format\":\"sentinelai-core-configuration-reference-v1\",\"loopbackOrigin\":null,\"localNetworkPort\":null,\"localNetworkCertificateSha256\":null}");
        var manifest = new BackupManifest(1, id, DateTimeOffset.UtcNow, identity.CoreInstallationId, identity.OrganizationId, "1.0.0",
            BackupArchive.KeyId(key), new FileInfo(database).Length, Convert.ToHexStringLower(SHA256.HashData(await File.ReadAllBytesAsync(database))),
            Convert.ToHexStringLower(SHA256.HashData(configuration)));
        var payload = Path.Combine(root, name + ".payload");
        await using (var output = File.Create(payload)) await BackupPackage.CreateAsync(output, database, manifest, configuration);
        Private(payload);
        var archive = Path.Combine(root, name + ".sab");
        await using (var input = File.OpenRead(payload)) await using (var output = File.Create(archive))
            await BackupArchive.EncryptAsync(input, output, key);
        Private(archive); File.Delete(payload); return new(id, archive);
    }
    private static BackupRecoveryRequest Preview(Archive archive, string keyFile) => new("preview", archive.Path, keyFile, Password);
    private static BackupRecoveryRequest Apply(BackupRecoveryRequest preview, BackupRecoveryPreview verified) => preview with
    { Operation = "restore", ConfirmedArchiveId = verified.ArchiveId, ExpectedArchiveSha256 = verified.ArchiveSha256, Confirmation = "RESTORE" };
    private static async Task<CoreIdentity> IdentityAsync(string database)
    {
        await using var connection = Open(database); await connection.OpenAsync(); await using var command = connection.CreateCommand();
        command.CommandText = "SELECT CoreInstallationId,OrganizationId FROM CoreIdentity WHERE Singleton=1;";
        await using var reader = await command.ExecuteReaderAsync(); if (!await reader.ReadAsync()) throw new InvalidOperationException();
        return new(Guid.Parse(reader.GetString(0)), Guid.Parse(reader.GetString(1)));
    }
    private static async Task SqlAsync(string database, string sql)
    { await using var connection = Open(database); await connection.OpenAsync(); await using var command = connection.CreateCommand(); command.CommandText = sql; await command.ExecuteNonQueryAsync(); }
    private static async Task<long> ScalarAsync(string database, string sql)
    { await using var connection = Open(database); await connection.OpenAsync(); await using var command = connection.CreateCommand(); command.CommandText = sql; return Convert.ToInt64(await command.ExecuteScalarAsync()); }
    private static Task<long> CountAsync(string database, string table) => ScalarAsync(database, "SELECT COUNT(*) FROM " + table + ";");
    private static SqliteConnection Open(string database) => new(new SqliteConnectionStringBuilder { DataSource = database, Mode = SqliteOpenMode.ReadWrite, Pooling = false }.ToString());
    private static void Private(string path)
    {
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            return;
        }
        // Match installed mutable Core files. Runner-profile inheritance deliberately
        // does not satisfy production recovery's administrators/SYSTEM/service boundary.
        var security = new FileSecurity();
        security.SetAccessRuleProtection(true, false);
        security.SetOwner(new SecurityIdentifier("S-1-5-32-544"));
        foreach (var sid in new[] { "S-1-5-18", "S-1-5-32-544" })
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid), FileSystemRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier("S-1-5-80-1772522954-4099193962-4247269631-2556497313-4219375900"),
            FileSystemRights.Modify, AccessControlType.Allow));
        new FileInfo(path).SetAccessControl(security);
    }
    private static void Check(bool condition, string message) { _checks++; if (!condition) throw new InvalidOperationException(message); }
    private sealed class FixtureTimeProvider(DateTimeOffset utcNow) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => utcNow;
        public void Advance(TimeSpan duration) => utcNow += duration;
    }
    private static async Task RejectAsync(Func<Task> action, string message)
    {
        try { await action(); }
        catch (Exception exception) when (exception is InvalidDataException or IOException or CryptographicException or JsonException or InvalidOperationException or SqliteException or ArgumentException)
        { _checks++; return; }
        throw new InvalidOperationException(message);
    }
    private sealed class TestProtection : IBackupKeyProtection
    {
        public bool IsSupported => true;
        public byte[] Protect(ReadOnlySpan<byte> value) => value.ToArray().Select(item => (byte)(item ^ 0xA5)).ToArray();
        public byte[] Unprotect(ReadOnlySpan<byte> value) => Protect(value);
    }
}
