using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Identity;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using SentinelAI.Contracts.Fleet;
using SentinelAI.Core.Fleet;
using SentinelAI.Core.Persistence;

internal static class FleetStoreTests
{
    internal static async Task RunAsync()
    {
        var directory = Path.Combine(Path.GetTempPath(), "sentinelai-fleet-store-" + Guid.NewGuid().ToString("N"));
        try
        {
            var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["SentinelAI:DataDirectory"] = directory
            }).Build();
            var admins = new AdminStore(configuration, new PasswordHasher<AdminRecord>(), NullLogger<AdminStore>.Instance);
            await admins.InitializeWithCredentialsAsync("Synthetic-fleet-admin", "Synthetic test password only!");
            await new EnrollmentStore(admins).InitializeAsync();
            var clock = new FleetTime(DateTimeOffset.UtcNow);
            var store = new FleetStore(admins, clock);
            await store.InitializeAsync();

            var groupId = Guid.NewGuid();
            const string name = "Zespół Łódź";
            var group = await store.CreateGroupAsync(groupId, name);
            Check(group is { Outcome: FleetWriteOutcome.Saved, Group: { Version: 1, Name: name } } &&
                  await store.CreateGroupAsync(groupId, name) == group,
                "Group creation did not preserve the synthetic identity across an identical retry.");
            Check((await store.CreateGroupAsync(Guid.NewGuid(), name.ToUpperInvariant().Normalize(NormalizationForm.FormD))).Outcome ==
                      FleetWriteOutcome.Conflict &&
                  (await store.CreateGroupAsync(Guid.NewGuid(), "Synthetic\nGroup")).Outcome == FleetWriteOutcome.Rejected,
                "The group name check accepted a canonical duplicate or a prohibited line break.");
            var edits = await Task.WhenAll(Task.Run(() => store.UpdateGroupAsync(groupId, 1, "Zespół terenowy")),
                Task.Run(() => store.UpdateGroupAsync(groupId, 1, "Zespół biurowy")));
            Check(edits.Count(item => item.Outcome == FleetWriteOutcome.Conflict) == 1 &&
                  edits.Count(item => item is { Outcome: FleetWriteOutcome.Saved, Group.Version: 2 }) == 1,
                "Two group updates overwrote the same expected version.");

            await using var connection = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = admins.DatabasePath, Mode = SqliteOpenMode.ReadWrite, Pooling = false, ForeignKeys = true
            }.ToString());
            await connection.OpenAsync();
            var endpoint = await SeedEndpointAsync(connection);
            Check((await store.SetDeviceMetadataAsync(endpoint, 0, new())).Metadata?.Version == 0 &&
                  (await store.SetDeviceMetadataAsync(endpoint, 0, new(Guid.NewGuid(), "Synthetic operator", "high"))).Outcome ==
                      FleetWriteOutcome.Rejected &&
                  (await store.SetDeviceMetadataAsync(endpoint, 0, new(groupId, "Synthetic\u202eInvalid", "high"))).Outcome ==
                      FleetWriteOutcome.Rejected,
                "Unknown groups, an unassigned device or unsafe owner text produced unexpected metadata.");
            var placement = new FleetPlacement(groupId, "Zespół wsparcia", "critical");
            var assigned = await store.SetDeviceMetadataAsync(endpoint, 0, placement);
            Check(assigned == new FleetDeviceWriteResult(FleetWriteOutcome.Saved, new FleetDeviceMetadata(endpoint, 1, placement)) &&
                  await store.SetDeviceMetadataAsync(endpoint, 1, placement) == assigned &&
                  (await store.SetDeviceMetadataAsync(endpoint, 0, new())).Outcome == FleetWriteOutcome.Conflict,
                "Assigning metadata did not check the original version or preserve the resulting placement.");
            var cleared = await store.SetDeviceMetadataAsync(endpoint, 1, new());
            Check(cleared is { Outcome: FleetWriteOutcome.Saved, Metadata.Version: 2 } &&
                  (await store.SetDeviceMetadataAsync(endpoint, 0, placement)).Outcome == FleetWriteOutcome.Conflict &&
                  (await store.SetDeviceMetadataAsync(endpoint, 2, placement)).Metadata?.Version == 3,
                "Clearing metadata reset the version or permitted a stale assignment.");

            var token = await SeedPlannedCodeAsync(connection, groupId, clock.GetUtcNow().AddHours(1));
            var busy = await store.DeleteGroupAsync(groupId, 2);
            Check(busy is { Outcome: FleetWriteOutcome.InUse, Group: { ActiveDevices: 1, UnusedCodes: 1 } },
                "Deleting a group ignored an active endpoint or unused planned code.");
            var fromPlan = await SeedEndpointAsync(connection);
            using (var transaction = connection.BeginTransaction(deferred: false))
            {
                Check(await FleetStore.ValidatePlacementAsync(connection, transaction, placement, default) &&
                      !await FleetStore.ValidatePlacementAsync(connection, transaction, placement with { Criticality = "unknown" }, default),
                    "Enrollment placement did not apply the same validation as the editor.");
                await FleetStore.ApplyEnrollmentPlacementAsync(connection, transaction, token, fromPlan, default);
                transaction.Commit();
            }
            var inherited = new FleetPlacement(groupId, "Synthetic deployment owner", "standard");
            Check((await store.SetDeviceMetadataAsync(fromPlan, 1, inherited)).Metadata == new FleetDeviceMetadata(fromPlan, 1, inherited),
                "Enrollment did not copy the full planned metadata under the caller's transaction.");

            await using (var retire = connection.CreateCommand())
            {
                retire.CommandText = "UPDATE EndpointEnrollments SET RemovedUtcTicks = $now;";
                retire.Parameters.AddWithValue("$now", clock.GetUtcNow().UtcTicks);
                await retire.ExecuteNonQueryAsync();
            }
            Check((await store.SetDeviceMetadataAsync(endpoint, 3, new())).Outcome == FleetWriteOutcome.NotFound &&
                  (await store.DeleteGroupAsync(groupId, 2)) is { Outcome: FleetWriteOutcome.InUse, Group.UnusedCodes: 1 },
                "A retired device was still editable or the code guard disappeared during retirement.");
            clock.UtcNow = clock.GetUtcNow().AddHours(1);
            Check((await store.DeleteGroupAsync(groupId, 2)).Outcome == FleetWriteOutcome.Saved,
                "An expired enrollment or retired endpoint prevented deleting the empty group.");
            await using (var verify = connection.CreateCommand())
            {
                verify.CommandText = """
                    SELECT (SELECT COUNT(*) FROM FleetGroups) = 0 AND (SELECT COUNT(*) FROM FleetEnrollmentPlacements) = 0
                        AND (SELECT COUNT(*) FROM FleetDeviceAssignments WHERE GroupId IS NULL AND Owner IS NOT NULL) = 2;
                    """;
                Check((long)(await verify.ExecuteScalarAsync())! == 1L, "Cleanup lost retired ownership or retained invalid group references.");
            }

            await VerifyCapacityAsync(store);
            await FleetStore.ValidateBackupAsync(connection, default);
            using (var transaction = connection.BeginTransaction(deferred: true))
                Check(!await FleetStore.IsFreshMigrationTargetAsync(connection, transaction, default),
                    "A migration target with configured fleet data still appeared fresh.");
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(directory)) Directory.Delete(directory, recursive: true);
        }

        Console.WriteLine("Fleet store tests passed (identity, canonical group names, concurrency, protected deletion, placement, capacity and backup validation).");
    }

    private static async Task VerifyCapacityAsync(FleetStore store)
    {
        for (var index = 0; index < FleetContract.MaximumGroups; index++)
            Check((await store.CreateGroupAsync(Guid.NewGuid(), $"Synthetic group {index}")).Outcome == FleetWriteOutcome.Saved,
                "A valid group below capacity was refused.");
        Check((await store.CreateGroupAsync(Guid.NewGuid(), "Synthetic group over capacity")).Outcome == FleetWriteOutcome.Capacity,
            "The group registry exceeded its configured bound.");
    }

    private static async Task<Guid> SeedEndpointAsync(SqliteConnection connection)
    {
        var endpoint = Guid.NewGuid();
        await using var insert = connection.CreateCommand();
        insert.CommandText = """
            INSERT INTO EndpointEnrollments (InstallationId, EndpointId, CoreInstallationId, OrganizationId, CredentialHash, EnrolledOverLocalNetwork)
            SELECT $installation, $endpoint, CoreInstallationId, OrganizationId, $hash, 1 FROM CoreIdentity WHERE Singleton = 1;
            """;
        insert.Parameters.AddWithValue("$installation", Guid.NewGuid().ToString("D"));
        insert.Parameters.AddWithValue("$endpoint", endpoint.ToString("D"));
        insert.Parameters.AddWithValue("$hash", RandomNumberGenerator.GetBytes(32));
        await insert.ExecuteNonQueryAsync();
        return endpoint;
    }

    private static async Task<Guid> SeedPlannedCodeAsync(SqliteConnection connection, Guid groupId, DateTimeOffset expires)
    {
        var token = Guid.NewGuid();
        await using var insert = connection.CreateCommand();
        insert.CommandText = """
            INSERT INTO EnrollmentTokens (TokenHash, ExpiresUtcTicks, CoreInstallationId, OrganizationId, TokenId)
            SELECT $hash, $expires, CoreInstallationId, OrganizationId, $token FROM CoreIdentity WHERE Singleton = 1;
            INSERT INTO FleetEnrollmentPlacements (TokenId, GroupId, Owner, Criticality)
            VALUES ($token, $group, 'Synthetic deployment owner', 'standard');
            """;
        insert.Parameters.AddWithValue("$hash", RandomNumberGenerator.GetBytes(32));
        insert.Parameters.AddWithValue("$expires", expires.UtcTicks);
        insert.Parameters.AddWithValue("$group", groupId.ToString("D"));
        insert.Parameters.AddWithValue("$token", token.ToString("D"));
        await insert.ExecuteNonQueryAsync();
        return token;
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException("Fleet store test: " + message);
    }

    private sealed class FleetTime(DateTimeOffset now) : TimeProvider
    {
        public DateTimeOffset UtcNow { get; set; } = now;
        public override DateTimeOffset GetUtcNow() => UtcNow;
    }
}
