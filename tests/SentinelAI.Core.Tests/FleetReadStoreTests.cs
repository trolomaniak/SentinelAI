using System.Text.Json;
using Microsoft.AspNetCore.Identity;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using SentinelAI.Contracts.Fleet;
using SentinelAI.Core;
using SentinelAI.Core.Fleet;
using SentinelAI.Core.Persistence;
using SentinelAI.Cryptography;
using SentinelAI.Updates;

internal static class FleetReadStoreTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 7, 0, 0, 0, TimeSpan.Zero);
    private const string PrivateMarker = "synthetic-full-inventory-do-not-project";
    private const string Offered = "2.0.2";

    public static async Task RunAsync()
    {
        var directory = Path.Combine(Path.GetTempPath(), $"sentinelai-fleet-read-{Guid.NewGuid():N}");
        Directory.CreateDirectory(directory);
        try
        {
            var packageDirectory = Path.Combine(directory, "offer");
            Directory.CreateDirectory(packageDirectory);
            var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["SentinelAI:DataDirectory"] = directory,
                ["SentinelAI:RiskScoring:InventoryFreshForHours"] = "2",
                ["SentinelAI:AgentUpdate:Directory"] = packageDirectory
            }).Build();
            var releases = new FleetAgentRelease(AgentUpdatePackage.Load(config));
            await VerifyOfferAsync(packageDirectory, releases);
            var admins = new AdminStore(config, new PasswordHasher<AdminRecord>(), NullLogger<AdminStore>.Instance);
            var fixture = await SeedAsync(admins.DatabasePath);
            var store = new FleetReadStore(admins, new Clock(), RiskScoringOptions.Load(config), releases);
            await VerifyReadAsync(store, fixture);
            await VerifyLegacyCodeCountsAsync(admins.DatabasePath, store, fixture.Group);
            Console.WriteLine("Fleet read and Agent offer tests passed.");
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            Directory.Delete(directory, recursive: true);
        }
    }

    private static async Task VerifyOfferAsync(string directory, FleetAgentRelease release)
    {
        var manifest = Path.Combine(directory, AgentUpdatePackage.ManifestFileName);
        var package = Path.Combine(directory, AgentUpdatePackage.PackageFileName);
        Check(await release.ReadAsync(default) == new FleetAgentOffer("notOffered", null), "An absent Agent package was reported as available.");
        await File.WriteAllBytesAsync(manifest, BuildEnvelope("sentinelai-agent-win-x64"));
        Check(await release.ReadAsync(default) == new FleetAgentOffer("notOffered", null), "A manifest without a companion package was offered.");
        await File.WriteAllBytesAsync(package, [1]);
        await File.WriteAllBytesAsync(manifest, new byte[AgentUpdatePackage.MaximumManifestBytes + 1]);
        Check(await release.ReadAsync(default) == new FleetAgentOffer("unavailable", null), "An oversized envelope was reported as absence or trusted evidence.");
        await File.WriteAllBytesAsync(manifest, BuildEnvelope("sentinelai-core-win-x64"));
        Check(await release.ReadAsync(default) == new FleetAgentOffer("unavailable", null), "A Core manifest was shown as an Agent offer.");
        await File.WriteAllTextAsync(manifest, "{ invalid");
        Check(await release.ReadAsync(default) == new FleetAgentOffer("unavailable", null), "A malformed Agent envelope was shown as a version.");
        await File.WriteAllBytesAsync(manifest, BuildEnvelope("sentinelai-agent-win-x64"));
        Check(await release.ReadAsync(default) == new FleetAgentOffer("offered", Offered),
            "The advertised version of the structurally valid synthetic envelope was lost.");
        Check(FleetAgentRelease.Classify(new("offered", Offered), "2.0.2.9", true) == "current" &&
              FleetAgentRelease.Classify(new("offered", Offered), "2.0.2.65536", true) == "unknown" &&
              FleetAgentRelease.Classify(new("offered", Offered), "2.0.2-rc", true) == "unknown" &&
              FleetAgentRelease.Classify(new("unavailable", null), "2.0.2.0", true) == "unknown" &&
              FleetAgentRelease.Classify(new("notOffered", null), null, false) == "notOffered",
            "Version comparisons asserted an update state without comparable evidence.");
    }

    private static byte[] BuildEnvelope(string artifactId) => UpdateManifestFormat.SerializeSigned(
        new UpdateManifest(Offered, artifactId, "https://synthetic.example.invalid/agent.zip",
            new string('0', 64), 1, "pilot", "development"), "synthetic-fleet", new byte[MlDsa65Signature.SignatureBytes]);

    private static async Task VerifyReadAsync(FleetReadStore store, Fixture fixture)
    {
        var unfiltered = new FleetReadQuery(string.Empty, null, false, null, null, 0, 100);
        var page = await store.ListAsync(unfiltered);
        Check(page is { AgentOffer: { State: "offered", Version: Offered }, Total: 8, Offset: 0, Limit: 100 } &&
              page.EvaluatedUtc == Now && page.DeploymentSummary == new FleetDeploymentSummary(8, 1, 1, 4, 2, 2) &&
              page.Devices.All(device => device.EndpointId != fixture.Retired), "The global counts or active-endpoint filter were incorrect.");

        var group = page.Groups.Single(item => item.GroupId == fixture.Group);
        Check(group is { Name: "Zespół Północ", Version: 2, ActiveDevices: 2, UnusedCodes: 1 } &&
              page.Groups.Single(item => item.GroupId == fixture.EmptyGroup) is { ActiveDevices: 0, UnusedCodes: 0 },
            "Group counts included retired devices, used, revoked or expired codes, or omitted an empty group.");
        var devices = page.Devices.ToDictionary(device => device.EndpointId);
        Check(devices[fixture.Behind] is { Name: "Żółty%_device", AgentVersion: "2.0.1.0", UpdateState: "behind",
                DeploymentState: "reporting", Placement: { Criticality: "high", Owner: "Małgorzata" }, GroupName: "Zespół Północ",
                Version: 3, Remote: true } && devices[fixture.Behind].LastSeenUtc == Now.AddMinutes(-5) &&
              devices[fixture.Behind].InventoryCollectedUtc == Now.AddHours(-2),
            "The fleet row lost its metadata or made an inclusive freshness boundary stale.");
        Check(devices[fixture.Current] is { UpdateState: "current", AgentVersion: "2.0.2.9" } &&
              devices[fixture.Ahead] is { UpdateState: "ahead", Version: 0, Placement: { GroupId: null } } &&
              devices[fixture.Legacy] is { Name: "starszy", DeploymentState: "reporting", Remote: false, UpdateState: "unknown" } &&
              devices[fixture.Stale] is { UpdateState: "unknown", DeploymentState: "stale", AgentVersion: "2.0.2.0" } &&
              devices[fixture.Future] is { UpdateState: "unknown", DeploymentState: "stale" } &&
              devices[fixture.Waiting] is { DeploymentState: "waitingForInventory", InventoryCollectedUtc: null } &&
              devices[fixture.Never] is { DeploymentState: "neverReported", LastSeenUtc: null },
            "Deployment, legacy and version states were conflated.");
        Check(!JsonSerializer.Serialize(page).Contains(PrivateMarker, StringComparison.Ordinal), "Full inventory data was projected into a fleet page.");

        var filtered = await store.ListAsync(unfiltered with { Search = "żÓŁTY%_", GroupId = fixture.Group, Criticality = "high", Limit = 1 });
        Check(filtered.Total == 1 && filtered.Devices is [{ EndpointId: var id }] && id == fixture.Behind &&
              filtered.DeploymentSummary == page.DeploymentSummary && filtered.Groups.SequenceEqual(page.Groups),
            "Unicode or literal-character search failed, or the filtered view narrowed the global counters.");
        Check((await store.ListAsync(unfiltered with { Search = "małgor" })).Total == 1 &&
              (await store.ListAsync(unfiltered with { Search = "zesPÓŁ" })).Total == 2,
            "Searching the normalized owner or group did not use literal text.");
        var ungrouped = await store.ListAsync(unfiltered with { Ungrouped = true, DeploymentState = "reporting", Limit = 1, Offset = 1 });
        Check(ungrouped.Total == 2 && ungrouped.Devices.Count == 1 && ungrouped.Devices[0].Placement.GroupId is null &&
              (await store.ListAsync(unfiltered with { Offset = 9, Limit = 1 })) is { Total: 8, Devices.Count: 0 },
            "Server filtering or paging lost the exact matching total.");
    }

    private static async Task<Fixture> SeedAsync(string databasePath)
    {
        await using var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = databasePath }.ToString());
        await connection.OpenAsync();
        await using var schema = connection.CreateCommand();
        schema.CommandText = """
            CREATE TABLE EndpointEnrollments (EndpointId TEXT PRIMARY KEY, InstallationId TEXT UNIQUE, RemovedUtcTicks INTEGER,
                EnrolledOverLocalNetwork INTEGER);
            CREATE TABLE Devices (InstallationId TEXT PRIMARY KEY, LastSeenUtcTicks INTEGER);
            CREATE TABLE EndpointInventories (EndpointId TEXT PRIMARY KEY, CollectedUtcTicks INTEGER, ReportJson TEXT);
            CREATE TABLE FleetDeviceAssignments (EndpointId TEXT PRIMARY KEY, GroupId TEXT, Owner TEXT, Criticality TEXT, Version INTEGER);
            CREATE TABLE FleetGroups (GroupId TEXT PRIMARY KEY, Name TEXT, NameKey TEXT, Version INTEGER);
            CREATE TABLE FleetEnrollmentPlacements (TokenId TEXT PRIMARY KEY, GroupId TEXT, Owner TEXT, Criticality TEXT);
            CREATE TABLE EnrollmentTokens (TokenId TEXT, ConsumedUtcTicks INTEGER, RevokedUtcTicks INTEGER, ExpiresUtcTicks INTEGER);
            """;
        await schema.ExecuteNonQueryAsync();
        var group = Guid.NewGuid();
        var empty = Guid.NewGuid();
        await ExecuteAsync(connection, """
            INSERT INTO FleetGroups VALUES ($group, 'Zespół Północ', 'ZESPÓŁ PÓŁNOC', 2),
                ($empty, 'Pusta', 'PUSTA', 1);
            """, ("$group", group.ToString("D")), ("$empty", empty.ToString("D")));

        var behind = await InsertDeviceAsync(connection, "Żółty%_device", "2.0.1.0", Now.AddMinutes(-5), Now.AddHours(-2), remote: true);
        var current = await InsertDeviceAsync(connection, "Test-current", "2.0.2.9", Now.AddMinutes(-1), Now.AddHours(-1), remote: true);
        var ahead = await InsertDeviceAsync(connection, "Test-ahead", "2.0.3", Now.AddMinutes(-3), Now.AddHours(-1));
        var legacy = await InsertDeviceAsync(connection, "starszy", "legacy", Now.AddMinutes(-2), Now.AddHours(-1), camelCase: true);
        var stale = await InsertDeviceAsync(connection, "Test-stale", "2.0.2.0", Now.AddMinutes(-6), Now.AddHours(-2).AddTicks(-1));
        var future = await InsertDeviceAsync(connection, "Test-future", "2.0.2.0", Now.AddSeconds(1), Now.AddSeconds(1));
        var waiting = await InsertDeviceAsync(connection, null, null, Now, null);
        var never = await InsertDeviceAsync(connection, null, null, null, null);
        var retired = await InsertDeviceAsync(connection, "Test-retired", "2.0.2.0", Now, Now, retired: true);
        await ExecuteAsync(connection, """
            INSERT INTO FleetDeviceAssignments VALUES ($behind, $group, 'Małgorzata', 'high', 3),
                ($current, $group, NULL, NULL, 1), ($retired, $group, NULL, NULL, 1);
            """, ("$behind", behind.ToString("D")), ("$group", group.ToString("D")), ("$current", current.ToString("D")),
            ("$retired", retired.ToString("D")));
        await ExecuteAsync(connection, """
            INSERT INTO EnrollmentTokens VALUES ('pending', NULL, NULL, $expires), ('ungrouped', NULL, NULL, $expires),
                (NULL, NULL, NULL, $expires), ('expired', NULL, NULL, $now),
                ('used', $now, NULL, $expires), ('revoked', NULL, $now, $expires);
            INSERT INTO FleetEnrollmentPlacements VALUES ('pending', $group, NULL, NULL), ('expired', $group, NULL, NULL),
                ('used', $group, NULL, NULL), ('revoked', $group, NULL, NULL);
            """, ("$expires", Now.AddDays(1).UtcTicks), ("$now", Now.UtcTicks), ("$group", group.ToString("D")));
        return new(group, empty, behind, current, ahead, legacy, stale, future, waiting, never, retired);
    }

    private static async Task VerifyLegacyCodeCountsAsync(string path, FleetReadStore store, Guid groupId)
    {
        await using var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path }.ToString());
        await connection.OpenAsync();
        await ExecuteAsync(connection, """
            WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i < $count)
            INSERT INTO EnrollmentTokens (TokenId, ExpiresUtcTicks)
            SELECT printf('10000000-0000-0000-0000-%012x', i), $expires FROM n;
            """, ("$count", FleetContract.MaximumPendingCodes), ("$expires", Now.AddMinutes(1).UtcTicks));
        var page = await store.ListAsync(new FleetReadQuery(string.Empty, groupId, false, null, null, 0, 1));
        Check(page.DeploymentSummary.UnusedCodes == FleetContract.MaximumPendingCodes + 2 &&
              page.Groups.Single(group => group.GroupId == groupId).UnusedCodes == 1,
            "The quota for newly planned codes truncated the count of existing enrollment codes.");
    }

    private static async Task<Guid> InsertDeviceAsync(SqliteConnection connection, string? name, string? version,
        DateTimeOffset? seen, DateTimeOffset? inventory, bool? remote = null, bool retired = false, bool camelCase = false)
    {
        var endpoint = Guid.NewGuid();
        var installation = Guid.NewGuid().ToString("D");
        await ExecuteAsync(connection, "INSERT INTO EndpointEnrollments VALUES ($endpoint, $install, $removed, $remote);",
            ("$endpoint", endpoint.ToString("D")), ("$install", installation), ("$removed", retired ? Now.UtcTicks : null),
            ("$remote", remote));
        if (seen is { } heartbeat)
            await ExecuteAsync(connection, "INSERT INTO Devices VALUES ($install, $seen);",
                ("$install", installation), ("$seen", heartbeat.UtcTicks));
        if (inventory is { } collected)
        {
            object payload = camelCase ? new { hostname = name, agentVersion = version, hidden = PrivateMarker } :
                new { Hostname = name, AgentVersion = version, Hidden = PrivateMarker };
            await ExecuteAsync(connection, "INSERT INTO EndpointInventories VALUES ($endpoint, $collected, $json);",
                ("$endpoint", endpoint.ToString("D")), ("$collected", collected.UtcTicks), ("$json", JsonSerializer.Serialize(payload)));
        }
        return endpoint;
    }

    private static async Task ExecuteAsync(SqliteConnection connection, string sql, params (string Name, object? Value)[] parameters)
    {
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        foreach (var (name, value) in parameters)
            command.Parameters.AddWithValue(name, value ?? DBNull.Value);
        await command.ExecuteNonQueryAsync();
    }

    private static void Check(bool success, string reason)
    {
        if (!success) throw new InvalidOperationException("Fleet read: " + reason);
    }

    private sealed record Fixture(Guid Group, Guid EmptyGroup, Guid Behind, Guid Current, Guid Ahead, Guid Legacy,
        Guid Stale, Guid Future, Guid Waiting, Guid Never, Guid Retired);

    private sealed class Clock : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => Now;
    }
}
