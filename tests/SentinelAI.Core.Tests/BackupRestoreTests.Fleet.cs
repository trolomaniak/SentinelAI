using System.Security.Cryptography;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using SentinelAI.Contracts.Fleet;
using SentinelAI.Core.Fleet;
using SentinelAI.Core.Recovery;

internal static partial class BackupRestoreTests
{
    private static async Task VerifyFleetRecoveryAsync(string root, string snapshot, string keyFile, byte[] key, Fixture source)
    {
        var oldDatabase = Path.Combine(root, "before-fleet.db");
        File.Copy(snapshot, oldDatabase);
        Private(oldDatabase);
        await SqlAsync(oldDatabase, """
            DROP TABLE IF EXISTS FleetEnrollmentPlacements;
            DROP TABLE IF EXISTS FleetDeviceAssignments;
            DROP TABLE IF EXISTS FleetGroups;
            """);
        var legacy = await CreateArchiveAsync(root, "before-fleet", oldDatabase, key);

        var live = Clone(root, "fleet-source", snapshot, source.Identity, key);
        var groupId = Guid.NewGuid();
        var endpointId = source.Endpoints[0].EndpointId;
        var placement = new FleetPlacement(groupId, "Synthetic archive owner", "high");
        await using (var app = BuildAuditRecoveryCore(live))
        {
            var fleet = app.Services.GetRequiredService<FleetStore>();
            Check((await fleet.CreateGroupAsync(groupId, "Synthetic archive group")).Outcome == FleetWriteOutcome.Saved &&
                  (await fleet.SetDeviceMetadataAsync(endpointId, 0, placement)).Metadata?.Version == 1,
                "Could not seed the archived fleet group and endpoint metadata.");
        }
        var planId = await SeedFleetRecoveryPlanAsync(live, groupId);
        SqliteConnection.ClearAllPools();
        var modern = await CreateArchiveAsync(root, "with-fleet", live, key);
        await using (var app = BuildAuditRecoveryCore(live))
        {
            var fleet = app.Services.GetRequiredService<FleetStore>();
            Check((await fleet.UpdateGroupAsync(groupId, 1, "Synthetic later group")).Outcome == FleetWriteOutcome.Saved &&
                  (await fleet.SetDeviceMetadataAsync(endpointId, 1, placement with { Owner = "Synthetic later owner" })).Metadata?.Version == 2,
                "Could not change the live fleet metadata after its backup.");
        }
        SqliteConnection.ClearAllPools();

        var same = Clone(root, "fleet-recovery", live, source.Identity, key);
        await ApplyOperatorArchiveAsync(same, modern, keyFile);
        await using (var app = BuildAuditRecoveryCore(same))
        {
            await StartOperatorRecoveryCoreAsync(app);
            var fleet = app.Services.GetRequiredService<FleetStore>();
            Check((await fleet.UpdateGroupAsync(groupId, 1, "Synthetic archive group")) is
                      { Outcome: FleetWriteOutcome.Saved, Group: { Version: 1, ActiveDevices: 1, UnusedCodes: 0 } } &&
                  (await fleet.SetDeviceMetadataAsync(endpointId, 1, placement)).Metadata == new FleetDeviceMetadata(endpointId, 1, placement) &&
                  await ScalarAsync(same, $"SELECT COUNT(*) FROM EnrollmentTokens WHERE TokenId = '{planId:D}' AND RevokedUtcTicks IS NOT NULL;") == 1,
                "Restoring business data did not restore its archived fleet placement or left a planned code usable.");
            await app.StopAsync();
        }

        var prior = Clone(root, "fleet-legacy-recovery", live, source.Identity, key);
        await ApplyOperatorArchiveAsync(prior, legacy, keyFile);
        await using (var app = BuildAuditRecoveryCore(prior))
        {
            await StartOperatorRecoveryCoreAsync(app);
            var fleet = app.Services.GetRequiredService<FleetStore>();
            Check(await CountAsync(prior, "FleetGroups") == 0 && await CountAsync(prior, "FleetDeviceAssignments") == 0 &&
                  (await fleet.SetDeviceMetadataAsync(endpointId, 0, new())).Metadata?.Version == 0,
                "Restoring a pre-fleet backup invented fleet data or changed an unassigned endpoint.");
            await app.StopAsync();
        }

        var fresh = await CreateDatabaseAsync(Path.Combine(root, "fleet-set-migration-target"), endpoints: 0);
        var migration = Preview(modern, keyFile) with { Mode = "migration" };
        var environment = new BackupRestoreEnvironment(Path.GetDirectoryName(fresh.Database)!, () => RecoveryServiceState.Stopped, new TestProtection());
        Check((await BackupRestoreCommand.ExecuteAsync(migration, environment)).Outcome == "verified",
            "A new local installation could not preview migration of fleet metadata.");
        await using (var app = BuildAuditRecoveryCore(fresh.Database))
        {
            var fleet = app.Services.GetRequiredService<FleetStore>();
            Check((await fleet.CreateGroupAsync(Guid.NewGuid(), "Synthetic target group")).Outcome == FleetWriteOutcome.Saved &&
                  (await BackupRestoreCommand.ExecuteAsync(migration, environment)).Outcome == "identityMismatch",
                "Migration could overwrite an existing destination with configured fleet data.");
        }

        var invalid = Path.Combine(root, "fleet-orphan-plan.db");
        File.Copy(live, invalid);
        Private(invalid);
        await SqlAsync(invalid, $"DELETE FROM EnrollmentTokens WHERE TokenId = '{planId:D}';");
        var invalidArchive = await CreateArchiveAsync(root, "fleet-orphan-plan", invalid, key);
        await RejectAsync(() => BackupRestoreCommand.ExecuteAsync(Preview(invalidArchive, keyFile), environment),
            "A backup with a fleet placement for a missing token could be recovered.");

        foreach (var table in new[] { "FleetDeviceAssignments", "FleetEnrollmentPlacements" })
        {
            var duplicate = Path.Combine(root, $"fleet-duplicate-{table}.db");
            File.Copy(live, duplicate);
            Private(duplicate);
            await SqlAsync(duplicate, $"""
                CREATE TABLE FleetDuplicateFixture AS SELECT * FROM {table};
                INSERT INTO FleetDuplicateFixture SELECT * FROM {table};
                DROP TABLE {table};
                ALTER TABLE FleetDuplicateFixture RENAME TO {table};
                """);
            await RejectAsync(() => CoreBackupDatabase.InspectAsync(duplicate),
                "A backup with duplicate fleet assignments or planned codes could be recovered.");
        }
    }

    private static async Task<Guid> SeedFleetRecoveryPlanAsync(string database, Guid groupId)
    {
        var tokenId = Guid.NewGuid();
        await using var connection = Open(database);
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO EnrollmentTokens (TokenHash, ExpiresUtcTicks, CoreInstallationId, OrganizationId, TokenId)
            SELECT $hash, $expires, CoreInstallationId, OrganizationId, $token FROM CoreIdentity WHERE Singleton = 1;
            INSERT INTO FleetEnrollmentPlacements (TokenId, GroupId, Owner, Criticality)
            VALUES ($token, $group, 'Synthetic archive owner', 'high');
            """;
        command.Parameters.AddWithValue("$hash", RandomNumberGenerator.GetBytes(32));
        command.Parameters.AddWithValue("$expires", DateTimeOffset.UtcNow.AddHours(2).UtcTicks);
        command.Parameters.AddWithValue("$token", tokenId.ToString("D"));
        command.Parameters.AddWithValue("$group", groupId.ToString("D"));
        await command.ExecuteNonQueryAsync();
        return tokenId;
    }
}
