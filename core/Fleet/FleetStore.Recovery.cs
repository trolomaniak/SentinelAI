using Microsoft.Data.Sqlite;
using SentinelAI.Contracts.Fleet;

namespace SentinelAI.Core.Fleet;

internal sealed partial class FleetStore
{
    internal static async Task ValidateBackupAsync(SqliteConnection connection, CancellationToken cancellationToken)
    {
        if (!await HasFleetSchemaAsync(connection, null, cancellationToken)) return;

        var groups = new HashSet<Guid>();
        var names = new HashSet<string>(StringComparer.Ordinal);
        await using (var query = Command(connection, null, """
            SELECT GroupId, Name, NameKey, Version FROM FleetGroups ORDER BY GroupId LIMIT $limit;
            """, ("$limit", FleetContract.MaximumGroups + 1)))
        await using (var rows = await query.ExecuteReaderAsync(cancellationToken))
        {
            while (await rows.ReadAsync(cancellationToken))
            {
                var name = rows.GetValue(1) as string;
                if (!TryReadId(rows, 0, out var groupId) || !groups.Add(groupId) || groups.Count > FleetContract.MaximumGroups ||
                    !IsGroupName(name) || rows.GetValue(2) is not string key || NameKey(name!) != key || !names.Add(key) ||
                    rows.GetValue(3) is not long version || version < 1)
                    throw InvalidFleet();
            }
        }

        var assignedEndpoints = new HashSet<Guid>();
        await using (var query = Command(connection, null, """
            SELECT a.EndpointId, a.GroupId, a.Owner, a.Criticality, a.Version, e.EndpointId
            FROM FleetDeviceAssignments a LEFT JOIN EndpointEnrollments e ON e.EndpointId = a.EndpointId;
            """))
        await using (var rows = await query.ExecuteReaderAsync(cancellationToken))
        {
            while (await rows.ReadAsync(cancellationToken))
            {
                if (!TryReadId(rows, 0, out var endpointId) || !assignedEndpoints.Add(endpointId) || rows.IsDBNull(5) ||
                    rows.GetValue(4) is not long version || version < 1 ||
                    !IsStoredPlacement(rows, groups)) throw InvalidFleet();
            }
        }

        await using (var query = Command(connection, null, """
            SELECT p.TokenId, p.GroupId, p.Owner, p.Criticality, t.TokenId FROM FleetEnrollmentPlacements p
            LEFT JOIN EnrollmentTokens t ON t.TokenId = p.TokenId LIMIT $limit;
            """, ("$limit", FleetContract.MaximumPendingCodes + 1)))
        await using (var rows = await query.ExecuteReaderAsync(cancellationToken))
        {
            var plannedTokens = new HashSet<Guid>();
            while (await rows.ReadAsync(cancellationToken))
            {
                if (!TryReadId(rows, 0, out var tokenId) || !plannedTokens.Add(tokenId) ||
                    plannedTokens.Count > FleetContract.MaximumPendingCodes || rows.IsDBNull(4) ||
                    !IsStoredPlacement(rows, groups)) throw InvalidFleet();
            }
        }
    }

    internal static async Task<bool> IsFreshMigrationTargetAsync(SqliteConnection connection, SqliteTransaction transaction,
        CancellationToken cancellationToken)
    {
        try
        {
            if (!await HasFleetSchemaAsync(connection, transaction, cancellationToken)) return true;
            await using var query = Command(connection, transaction, """
                SELECT NOT EXISTS (SELECT 1 FROM FleetGroups) AND NOT EXISTS (SELECT 1 FROM FleetDeviceAssignments)
                    AND NOT EXISTS (SELECT 1 FROM FleetEnrollmentPlacements);
                """);
            return (long)(await query.ExecuteScalarAsync(cancellationToken))! == 1;
        }
        catch (Exception exception) when (exception is InvalidDataException or SqliteException)
        {
            return false;
        }
    }

    private static async Task<bool> HasFleetSchemaAsync(SqliteConnection connection, SqliteTransaction? transaction,
        CancellationToken cancellationToken)
    {
        await using var query = Command(connection, transaction, """
            SELECT COUNT(*) FROM sqlite_schema WHERE type = 'table' AND name IN
                ('FleetGroups', 'FleetDeviceAssignments', 'FleetEnrollmentPlacements');
            """);
        var count = (long)(await query.ExecuteScalarAsync(cancellationToken))!;
        return count switch { 0 => false, 3 => true, _ => throw InvalidFleet() };
    }

    private static bool IsStoredPlacement(SqliteDataReader rows, HashSet<Guid> groups)
    {
        var owner = rows.GetValue(2);
        var criticality = rows.GetValue(3);
        return (rows.IsDBNull(1) || TryReadId(rows, 1, out var groupId) && groups.Contains(groupId)) &&
            (owner is DBNull || owner is string name && IsPlacement(new FleetPlacement(Owner: name))) &&
            (criticality is DBNull || criticality is string value && FleetContract.IsCriticality(value));
    }

    private static bool TryReadId(SqliteDataReader rows, int column, out Guid id)
    {
        id = Guid.Empty;
        return rows.GetValue(column) is string text && Guid.TryParseExact(text, "D", out id) && id != Guid.Empty && text == id.ToString("D");
    }

    private static InvalidDataException InvalidFleet() => new("Fleet metadata cannot be recovered safely.");
}
