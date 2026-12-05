using System.Security.Cryptography;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Identity;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using SentinelAI.Contracts.OperatorAccess;
using SentinelAI.Core;
using SentinelAI.Core.Backups;
using SentinelAI.Core.OperatorAccess;
using SentinelAI.Core.Persistence;
using SentinelAI.Core.Recovery;

internal static partial class BackupRestoreTests
{
    private static async Task VerifyOperatorAccessRecoveryAsync(string root, string snapshot, string keyFile, byte[] key,
        CoreIdentity identity)
    {
        var oldDatabase = Path.Combine(root, "before-operator-access.db");
        File.Copy(snapshot, oldDatabase);
        Private(oldDatabase);
        await SqlAsync(oldDatabase, "DROP TABLE OperatorRecoveryCodes; DROP TABLE OperatorAccounts;");
        var legacyArchive = await CreateArchiveAsync(root, "before-operator-access", oldDatabase, key);

        using var protection = new OperatorAccountStoreTests.FixtureProtection();
        var legacyTarget = Clone(root, "operator-legacy-target", oldDatabase, identity, key);
        await ApplyOperatorArchiveAsync(legacyTarget, legacyArchive, keyFile);
        await using (var app = BuildOperatorRecoveryCore(legacyTarget, protection))
        {
            await StartOperatorRecoveryCoreAsync(app);
            var store = app.Services.GetRequiredService<OperatorAccountStore>();
            var legacy = await app.Services.GetRequiredService<AdminStore>().FindByUsernameAsync(Administrator);
            Check(await store.ListAsync() is [{ IsOwner: true, Enabled: true, MfaState: "optional", Version: 1 } owner] &&
                  owner.Username == Administrator && owner.PasswordHash == legacy?.PasswordHash,
                "Starting a Core recovered from a legacy archive changed the bootstrap owner or its password.");
            await app.StopAsync();
        }

        var live = Clone(root, "operator-source", snapshot, identity, key);
        var secret = RandomNumberGenerator.GetBytes(20);
        var usedBeforeBackup = RandomNumberGenerator.GetBytes(32);
        var usedAfterBackup = RandomNumberGenerator.GetBytes(32);
        var unused = RandomNumberGenerator.GetBytes(32);
        try
        {
            OperatorAccount archivedOwner;
            OperatorAccount archivedTechnician;
            await using (var app = BuildOperatorRecoveryCore(live, protection))
            {
                var store = app.Services.GetRequiredService<OperatorAccountStore>();
                var owner = (await store.FindByUsernameAsync(Administrator))!;
                archivedOwner = (await store.EnrollMfaAsync(owner.AccountId, owner.SecurityVersion, secret, 120,
                    [usedBeforeBackup, usedAfterBackup, unused]))!;
                Check(archivedOwner is { MfaState: "configured" } &&
                      await store.TryConsumeRecoveryCodeAsync(owner.AccountId, archivedOwner.SecurityVersion, usedBeforeBackup),
                    "Could not seed the archived owner with an enrolled factor and two unused recovery codes.");
                var password = app.Services.GetRequiredService<IPasswordHasher<AdminRecord>>();
                const string technicianName = "synthetic-recovery-tech";
                var created = await store.CreateAsync(technicianName,
                    password.HashPassword(new(technicianName, string.Empty), "Synthetic technician recovery-only!"), OperatorAccessContract.Technician);
                Check(created is { Outcome: OperatorAccountWriteOutcome.Saved, Account: not null }, "Could not seed an archived technician.");
                archivedTechnician = created.Account!;
            }
            SqliteConnection.ClearAllPools();
            var modern = await CreateArchiveAsync(root, "with-operator-access", live, key);

            string currentOwnerPassword;
            OperatorAccount latestOwner;
            await using (var app = BuildOperatorRecoveryCore(live, protection))
            {
                var store = app.Services.GetRequiredService<OperatorAccountStore>();
                var hasher = app.Services.GetRequiredService<IPasswordHasher<AdminRecord>>();
                Check(await store.TryAcceptTotpAsync(archivedOwner.AccountId, archivedOwner.SecurityVersion, 121) &&
                      await store.TryConsumeRecoveryCodeAsync(archivedOwner.AccountId, archivedOwner.SecurityVersion, usedAfterBackup),
                    "Could not advance the post-backup MFA replay state.");
                currentOwnerPassword = hasher.HashPassword(new(Administrator, string.Empty), "Synthetic post-backup owner password!");
                var rotated = await store.ResetPasswordAsync(archivedOwner.AccountId, archivedOwner.Version, currentOwnerPassword);
                Check(rotated is { Outcome: OperatorAccountWriteOutcome.Saved, Account: { LastTotpStep: 121, MfaState: "configured" } },
                    "Could not change the live owner credentials after the backup.");
                latestOwner = rotated.Account!;
                Check((await store.UpdateAsync(archivedTechnician.AccountId, archivedTechnician.Version, OperatorAccessContract.Reader, false))
                          .Outcome == OperatorAccountWriteOutcome.Saved, "Could not disable the live technician after the backup.");
            }
            SqliteConnection.ClearAllPools();

            foreach (var (name, archive) in new[] { ("restore-modern-operator-access", modern), ("restore-legacy-operator-access", legacyArchive) })
            {
                var data = Clone(root, name, live, identity, key);
                await ApplyOperatorArchiveAsync(data, archive, keyFile);
                await using var app = BuildOperatorRecoveryCore(data, protection);
                await StartOperatorRecoveryCoreAsync(app);
                var store = app.Services.GetRequiredService<OperatorAccountStore>();
                var owner = (await store.FindAsync(latestOwner.AccountId))!;
                var legacy = await app.Services.GetRequiredService<AdminStore>().FindByUsernameAsync(Administrator);
                Check(owner is { IsOwner: true, MfaState: "configured", LastTotpStep: 121 } &&
                      owner.PasswordHash == currentOwnerPassword && legacy?.PasswordHash == currentOwnerPassword &&
                      owner.SecurityVersion == latestOwner.SecurityVersion &&
                      await store.FindAsync(archivedTechnician.AccountId) is { Enabled: false, Role: OperatorAccessContract.Reader },
                    "Recovering business data replaced current operator credentials, disabled access, or legacy owner setup state.");
                var decrypted = store.TryUnprotectMfaSecret(owner);
                try { Check(decrypted is not null && decrypted.AsSpan().SequenceEqual(secret), "Same-computer recovery did not retain the authenticator."); }
                finally { if (decrypted is not null) CryptographicOperations.ZeroMemory(decrypted); }
                Check(!await store.TryAcceptTotpAsync(owner.AccountId, owner.SecurityVersion, 121) &&
                      !await store.TryConsumeRecoveryCodeAsync(owner.AccountId, owner.SecurityVersion, usedAfterBackup) &&
                      await store.TryConsumeRecoveryCodeAsync(owner.AccountId, owner.SecurityVersion, unused),
                    "Recovering business data revived an accepted TOTP step or a used recovery code.");
                await app.StopAsync();
            }

            var corrupt = Clone(root, "operator-unreadable-target", live, identity, key);
            await SqlAsync(corrupt, "DROP TABLE OperatorRecoveryCodes;");
            await ApplyOperatorArchiveAsync(corrupt, modern, keyFile);
            await using (var app = BuildOperatorRecoveryCore(corrupt, protection))
            {
                var store = app.Services.GetRequiredService<OperatorAccountStore>();
                var owner = await store.FindAsync(archivedOwner.AccountId);
                Check(owner is { MfaState: "configured", LastTotpStep: 120 } && owner.PasswordHash == archivedOwner.PasswordHash &&
                      await store.TryConsumeRecoveryCodeAsync(owner.AccountId, owner.SecurityVersion, unused),
                    "Recovery could not use the archive when the current registry was incomplete.");
            }

            var fresh = await CreateDatabaseAsync(Path.Combine(root, "operator-migration-target"), endpoints: 0);
            var migration = Preview(modern, keyFile) with { Mode = "migration" };
            var destination = new BackupRestoreEnvironment(Path.GetDirectoryName(fresh.Database)!, () => RecoveryServiceState.Stopped, new TestProtection());
            var preview = await BackupRestoreCommand.ExecuteAsync(migration, destination);
            Check(preview is { Outcome: "verified", Preview: not null }, "A fresh migration destination refused the operator archive.");
            Check((await BackupRestoreCommand.ExecuteAsync(Apply(migration, preview.Preview!) with { Confirmation = "MIGRATE" }, destination))
                      .Outcome == "restored", "The portable operator archive could not be migrated.");
            using var otherMachine = new OperatorAccountStoreTests.FixtureProtection();
            await using (var app = BuildOperatorRecoveryCore(fresh.Database, otherMachine))
            {
                var store = app.Services.GetRequiredService<OperatorAccountStore>();
                var owner = (await store.FindAsync(archivedOwner.AccountId))!;
                Check(owner is { MfaState: "configured", LastTotpStep: 120 } && owner.PasswordHash == archivedOwner.PasswordHash &&
                      store.TryUnprotectMfaSecret(owner) is null &&
                      !await store.TryConsumeRecoveryCodeAsync(owner.AccountId, owner.SecurityVersion, usedBeforeBackup) &&
                      await store.TryConsumeRecoveryCodeAsync(owner.AccountId, owner.SecurityVersion, unused) &&
                      !await store.TryConsumeRecoveryCodeAsync(owner.AccountId, owner.SecurityVersion, unused),
                    "Migrating Core discarded the archived MFA requirement or did not retain valid one-time recovery codes.");
            }
            SqliteConnection.ClearAllPools();
            await BackupRestoreCommand.ExecuteAsync(new("rollback", ConfirmedArchiveId: modern.Id, Confirmation: "MIGRATE"), destination);
            await using (var app = BuildOperatorRecoveryCore(fresh.Database, otherMachine))
            {
                var store = app.Services.GetRequiredService<OperatorAccountStore>();
                Check((await store.CreateAsync("configured-destination", currentOwnerPassword, OperatorAccessContract.Reader)).Outcome ==
                      OperatorAccountWriteOutcome.Saved &&
                      (await BackupRestoreCommand.ExecuteAsync(migration, destination)).Outcome == "identityMismatch",
                    "Migration accepted a target with configured operator accounts.");
            }

            var incomplete = Path.Combine(root, "incomplete-operator-archive.db");
            File.Copy(live, incomplete); Private(incomplete);
            await SqlAsync(incomplete, "DROP TABLE OperatorRecoveryCodes;");
            var damagedArchive = await CreateArchiveAsync(root, "incomplete-operator-archive", incomplete, key);
            await RejectAsync(() => BackupRestoreCommand.ExecuteAsync(Preview(damagedArchive, keyFile), destination),
                "Preview accepted an account archive with a missing recovery-code table.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
            CryptographicOperations.ZeroMemory(usedBeforeBackup);
            CryptographicOperations.ZeroMemory(usedAfterBackup);
            CryptographicOperations.ZeroMemory(unused);
        }
    }

    private static WebApplication BuildOperatorRecoveryCore(string database, IOperatorMfaSecretProtection protection) =>
        CoreHost.Build(["--SentinelAI:DataDirectory=" + Path.GetDirectoryName(database)], configureBuilder: builder =>
        {
            builder.Logging.ClearProviders();
            builder.Services.AddSingleton<IBackupKeyProtection>(new TestProtection());
            builder.Services.AddSingleton(protection);
        });

    private static Task StartOperatorRecoveryCoreAsync(WebApplication app)
    {
        app.Urls.Clear();
        app.Urls.Add("http://127.0.0.1:0");
        return app.StartAsync();
    }

    private static async Task ApplyOperatorArchiveAsync(string target, Archive archive, string keyFile)
    {
        var environment = new BackupRestoreEnvironment(Path.GetDirectoryName(target)!, () => RecoveryServiceState.Stopped, new TestProtection());
        var request = Preview(archive, keyFile);
        var preview = await BackupRestoreCommand.ExecuteAsync(request, environment);
        Check(preview is { Outcome: "verified", Preview: not null }, "The operator archive could not be verified.");
        var apply = await BackupRestoreCommand.ExecuteAsync(Apply(request, preview.Preview!), environment);
        Check(apply is { Outcome: "restored" } && apply.PendingArchiveId == archive.Id, "The operator archive could not be restored.");
    }
}
