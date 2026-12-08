using System.Text;
using Microsoft.Data.Sqlite;
using SentinelAI.Contracts.Fleet;
using SentinelAI.Contracts.SecurityEvents;
using SentinelAI.Core.Persistence;

namespace SentinelAI.Core.Fleet;

internal enum FleetWriteOutcome { Saved, NotFound, Conflict, Rejected, Capacity, InUse }
internal sealed record FleetGroupWriteResult(FleetWriteOutcome Outcome, FleetGroup? Group = null);
internal sealed record FleetDeviceWriteResult(FleetWriteOutcome Outcome, FleetDeviceMetadata? Metadata = null);

internal sealed partial class FleetStore(AdminStore admins, TimeProvider time)
{
    private const string Schema = """
        CREATE TABLE IF NOT EXISTS FleetGroups (
            GroupId TEXT NOT NULL PRIMARY KEY,
            Name TEXT NOT NULL,
            NameKey TEXT NOT NULL UNIQUE,
            Version INTEGER NOT NULL CHECK (typeof(Version) = 'integer' AND Version > 0)
        );
        CREATE TABLE IF NOT EXISTS FleetDeviceAssignments (
            EndpointId TEXT NOT NULL PRIMARY KEY REFERENCES EndpointEnrollments(EndpointId),
            GroupId TEXT REFERENCES FleetGroups(GroupId),
            Owner TEXT,
            Criticality TEXT CHECK (Criticality IN ('low', 'standard', 'high', 'critical')),
            Version INTEGER NOT NULL CHECK (typeof(Version) = 'integer' AND Version > 0)
        );
        CREATE INDEX IF NOT EXISTS IX_FleetDeviceAssignments_Group ON FleetDeviceAssignments(GroupId);
        CREATE TABLE IF NOT EXISTS FleetEnrollmentPlacements (
            TokenId TEXT NOT NULL PRIMARY KEY,
            GroupId TEXT REFERENCES FleetGroups(GroupId),
            Owner TEXT,
            Criticality TEXT CHECK (Criticality IN ('low', 'standard', 'high', 'critical'))
        );
        CREATE INDEX IF NOT EXISTS IX_FleetEnrollmentPlacements_Group ON FleetEnrollmentPlacements(GroupId);
        """;

    internal async Task InitializeAsync(CancellationToken cancellationToken = default)
    {
        await using var connection = await OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction(deferred: false);
        await using var command = Command(connection, transaction, Schema);
        await command.ExecuteNonQueryAsync(cancellationToken);
        transaction.Commit();
    }

    internal async Task<FleetGroupWriteResult> CreateGroupAsync(Guid groupId, string name, CancellationToken cancellationToken = default)
    {
        if (groupId == Guid.Empty || !IsGroupName(name)) return new(FleetWriteOutcome.Rejected);
        var id = groupId.ToString("D");
        var key = NameKey(name);
        await using var connection = await OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction(deferred: false);
        var existing = await ReadGroupAsync(connection, transaction, groupId, cancellationToken);
        if (existing is not null)
            return existing.Name == name ? new(FleetWriteOutcome.Saved, existing) : new(FleetWriteOutcome.Conflict, existing);
        if (await HasNameAsync(connection, transaction, key, id, cancellationToken)) return new(FleetWriteOutcome.Conflict);
        await using var count = Command(connection, transaction, "SELECT COUNT(*) FROM FleetGroups;");
        if ((long)(await count.ExecuteScalarAsync(cancellationToken))! >= FleetContract.MaximumGroups)
            return new(FleetWriteOutcome.Capacity);

        await using var insert = Command(connection, transaction, """
            INSERT INTO FleetGroups (GroupId, Name, NameKey, Version) VALUES ($id, $name, $key, 1);
            """, ("$id", id), ("$name", name), ("$key", key));
        await insert.ExecuteNonQueryAsync(cancellationToken);
        transaction.Commit();
        return new(FleetWriteOutcome.Saved, new FleetGroup(groupId, name, 1));
    }

    internal async Task<FleetGroupWriteResult> UpdateGroupAsync(Guid groupId, long expectedVersion, string name,
        CancellationToken cancellationToken = default)
    {
        if (groupId == Guid.Empty || expectedVersion < 1 || !IsGroupName(name)) return new(FleetWriteOutcome.Rejected);
        var id = groupId.ToString("D");
        var key = NameKey(name);
        await using var connection = await OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction(deferred: false);
        var group = await ReadGroupAsync(connection, transaction, groupId, cancellationToken);
        if (group is null) return new(FleetWriteOutcome.NotFound);
        if (group.Version != expectedVersion) return new(FleetWriteOutcome.Conflict, group);
        if (group.Name == name) return new(FleetWriteOutcome.Saved, group);
        if (group.Version == long.MaxValue) return new(FleetWriteOutcome.Rejected, group);
        if (await HasNameAsync(connection, transaction, key, id, cancellationToken)) return new(FleetWriteOutcome.Conflict, group);

        await using var update = Command(connection, transaction, """
            UPDATE FleetGroups SET Name = $name, NameKey = $key, Version = Version + 1 WHERE GroupId = $id;
            """, ("$id", id), ("$name", name), ("$key", key));
        await update.ExecuteNonQueryAsync(cancellationToken);
        transaction.Commit();
        return new(FleetWriteOutcome.Saved, group with { Name = name, Version = group.Version + 1 });
    }

    internal async Task<FleetGroupWriteResult> DeleteGroupAsync(Guid groupId, long expectedVersion,
        CancellationToken cancellationToken = default)
    {
        if (groupId == Guid.Empty || expectedVersion < 1) return new(FleetWriteOutcome.Rejected);
        await using var connection = await OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction(deferred: false);
        var group = await ReadGroupAsync(connection, transaction, groupId, cancellationToken);
        if (group is null) return new(FleetWriteOutcome.NotFound);
        if (group.Version != expectedVersion) return new(FleetWriteOutcome.Conflict, group);
        if (group.ActiveDevices > 0 || group.UnusedCodes > 0) return new(FleetWriteOutcome.InUse, group);

        // The lock still holds. No active device or unused code can arrive between checking and releasing older references.
        await using var delete = Command(connection, transaction, """
            UPDATE FleetDeviceAssignments SET GroupId = NULL,
                Version = CASE WHEN Version < 9223372036854775807 THEN Version + 1 ELSE Version END WHERE GroupId = $id;
            DELETE FROM FleetEnrollmentPlacements WHERE GroupId = $id;
            DELETE FROM FleetGroups WHERE GroupId = $id;
            """, ("$id", groupId.ToString("D")));
        await delete.ExecuteNonQueryAsync(cancellationToken);
        transaction.Commit();
        return new(FleetWriteOutcome.Saved);
    }

    internal async Task<FleetDeviceWriteResult> SetDeviceMetadataAsync(Guid endpointId, long expectedVersion, FleetPlacement placement,
        CancellationToken cancellationToken = default)
    {
        if (endpointId == Guid.Empty || expectedVersion < 0 || !IsPlacement(placement)) return new(FleetWriteOutcome.Rejected);
        await using var connection = await OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction(deferred: false);
        var current = await ReadMetadataAsync(connection, transaction, endpointId, cancellationToken);
        if (current is null) return new(FleetWriteOutcome.NotFound);
        if (current.Version != expectedVersion) return new(FleetWriteOutcome.Conflict, current);
        if (current.Placement == placement) return new(FleetWriteOutcome.Saved, current);
        if (current.Version == long.MaxValue || !await ValidatePlacementAsync(connection, transaction, placement, cancellationToken))
            return new(FleetWriteOutcome.Rejected, current);

        var next = new FleetDeviceMetadata(endpointId, current.Version + 1, placement);
        await using var write = Command(connection, transaction, """
            INSERT INTO FleetDeviceAssignments (EndpointId, GroupId, Owner, Criticality, Version)
            VALUES ($id, $group, $owner, $criticality, $version)
            ON CONFLICT(EndpointId) DO UPDATE SET GroupId = excluded.GroupId, Owner = excluded.Owner,
                Criticality = excluded.Criticality, Version = excluded.Version;
            """, ("$id", endpointId.ToString("D")), ("$group", placement.GroupId?.ToString("D")),
            ("$owner", placement.Owner), ("$criticality", placement.Criticality), ("$version", next.Version));
        await write.ExecuteNonQueryAsync(cancellationToken);
        transaction.Commit();
        return new(FleetWriteOutcome.Saved, next);
    }

    internal static async Task<bool> ValidatePlacementAsync(SqliteConnection connection, SqliteTransaction transaction,
        FleetPlacement placement, CancellationToken cancellationToken)
    {
        if (!IsPlacement(placement)) return false;
        if (placement.GroupId is not { } groupId) return true;
        await using var query = Command(connection, transaction, "SELECT 1 FROM FleetGroups WHERE GroupId = $id;", ("$id", groupId.ToString("D")));
        return await query.ExecuteScalarAsync(cancellationToken) is not null;
    }

    internal static async Task ApplyEnrollmentPlacementAsync(SqliteConnection connection, SqliteTransaction transaction,
        Guid tokenId, Guid endpointId, CancellationToken cancellationToken)
    {
        await using var write = Command(connection, transaction, """
            INSERT INTO FleetDeviceAssignments (EndpointId, GroupId, Owner, Criticality, Version)
            SELECT $endpoint, GroupId, Owner, Criticality, 1 FROM FleetEnrollmentPlacements WHERE TokenId = $token;
            """, ("$endpoint", endpointId.ToString("D")), ("$token", tokenId.ToString("D")));
        await write.ExecuteNonQueryAsync(cancellationToken);
    }

    private async Task<FleetGroup?> ReadGroupAsync(SqliteConnection connection, SqliteTransaction transaction, Guid id,
        CancellationToken cancellationToken)
    {
        await using var query = Command(connection, transaction, """
            SELECT g.Name, g.Version,
                (SELECT COUNT(*) FROM FleetDeviceAssignments a JOIN EndpointEnrollments e ON a.EndpointId = e.EndpointId
                    WHERE a.GroupId = g.GroupId AND e.RemovedUtcTicks IS NULL),
                (SELECT COUNT(*) FROM FleetEnrollmentPlacements p JOIN EnrollmentTokens t ON p.TokenId = t.TokenId
                    WHERE p.GroupId = g.GroupId AND t.ConsumedUtcTicks IS NULL AND t.RevokedUtcTicks IS NULL AND t.ExpiresUtcTicks > $now)
            FROM FleetGroups g WHERE g.GroupId = $id;
            """, ("$id", id.ToString("D")), ("$now", time.GetUtcNow().UtcTicks));
        await using var reader = await query.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken)
            ? new FleetGroup(id, reader.GetString(0), reader.GetInt64(1), reader.GetInt64(2), reader.GetInt64(3)) : null;
    }

    private static async Task<FleetDeviceMetadata?> ReadMetadataAsync(SqliteConnection connection, SqliteTransaction transaction, Guid id,
        CancellationToken cancellationToken)
    {
        await using var query = Command(connection, transaction, """
            SELECT COALESCE(a.Version, 0), a.GroupId, a.Owner, a.Criticality
            FROM EndpointEnrollments e LEFT JOIN FleetDeviceAssignments a ON e.EndpointId = a.EndpointId
            WHERE e.EndpointId = $endpoint AND e.RemovedUtcTicks IS NULL;
            """, ("$endpoint", id.ToString("D")));
        await using var reader = await query.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken) ? new FleetDeviceMetadata(id, reader.GetInt64(0), ReadPlacement(reader, 1)) : null;
    }

    private static async Task<bool> HasNameAsync(SqliteConnection connection, SqliteTransaction transaction, string key, string id,
        CancellationToken cancellationToken)
    {
        await using var query = Command(connection, transaction, "SELECT 1 FROM FleetGroups WHERE NameKey = $key AND GroupId <> $id;",
            ("$key", key), ("$id", id));
        return await query.ExecuteScalarAsync(cancellationToken) is not null;
    }

    private static FleetPlacement ReadPlacement(SqliteDataReader reader, int index) => new(
        reader.IsDBNull(index) ? null : Guid.ParseExact(reader.GetString(index), "D"),
        reader.IsDBNull(index + 1) ? null : reader.GetString(index + 1), reader.IsDBNull(index + 2) ? null : reader.GetString(index + 2));

    private static bool IsGroupName(string? name) => FleetContract.IsText(name, FleetContract.MaximumGroupNameLength) &&
        SecurityEventContract.IsBoundedText(name, FleetContract.MaximumGroupNameLength);
    private static bool IsPlacement(FleetPlacement? placement) => FleetContract.IsPlacement(placement) &&
        (placement!.Owner is null || SecurityEventContract.IsBoundedText(placement.Owner, FleetContract.MaximumOwnerLength));
    private static string NameKey(string name) => name.Normalize(NormalizationForm.FormKC).ToUpperInvariant();

    private async Task<SqliteConnection> OpenAsync(CancellationToken cancellationToken)
    {
        var connection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = admins.DatabasePath, Mode = SqliteOpenMode.ReadWrite, DefaultTimeout = 30, ForeignKeys = true
        }.ToString());
        try
        {
            await connection.OpenAsync(cancellationToken);
            return connection;
        }
        catch
        {
            await connection.DisposeAsync();
            throw;
        }
    }

    private static SqliteCommand Command(SqliteConnection connection, SqliteTransaction? transaction, string sql,
        params (string Name, object? Value)[] parameters)
    {
        var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = sql;
        foreach (var (name, value) in parameters) command.Parameters.AddWithValue(name, value ?? DBNull.Value);
        return command;
    }
}
