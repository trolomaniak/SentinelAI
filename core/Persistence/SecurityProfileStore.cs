using System.Globalization;
using Microsoft.Data.Sqlite;
using SentinelAI.Contracts.SecurityEvents;
using SentinelAI.Contracts.SecurityProfiles;

namespace SentinelAI.Core.Persistence;

internal enum SecurityProfileWriteOutcome { Saved, NotFound, Conflict, Rejected }

internal sealed record SecurityProfileWriteResult(SecurityProfileWriteOutcome Outcome, SecurityProfileSummary? Profile = null);

internal sealed partial class SecurityProfileStore(AdminStore admins, RiskScoringOptions risk, TimeProvider time)
{
    private const int MaximumEndpointNameLength = 128;
    private const string DateFormat = "yyyy-MM-dd";
    private const string SelectProfiles = """
        SELECT p.ProfileId, p.Version, p.Name, p.Description, p.Archived,
               (SELECT COUNT(*) FROM SecurityProfileAssignments a WHERE a.ProfileId = p.ProfileId),
               p.CreatedUtcTicks, p.UpdatedUtcTicks, p.CreatedBy
        FROM SecurityProfiles p
        """;
    private const string SelectHostname = """
        CASE WHEN json_valid(i.ReportJson) THEN
            CASE WHEN json_type(i.ReportJson, '$.Hostname') = 'text' THEN json_extract(i.ReportJson, '$.Hostname') END
        END
        """;

    internal async Task InitializeAsync(CancellationToken cancellationToken = default)
    {
        await using var connection = await OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction(deferred: false);
        await using var command = Command(connection, transaction, """
            CREATE TABLE IF NOT EXISTS RiskPolicyOverrides (Field TEXT PRIMARY KEY, Value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS RiskPolicyChanges (
                Revision INTEGER PRIMARY KEY AUTOINCREMENT, ChangedUtcTicks INTEGER NOT NULL, Actor TEXT NOT NULL,
                Field TEXT NOT NULL, Previous TEXT NOT NULL, Current TEXT NOT NULL, Reset INTEGER NOT NULL, Rationale TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS ProfileExceptionChanges (
                Sequence INTEGER PRIMARY KEY AUTOINCREMENT, ChangedUtcTicks INTEGER NOT NULL, Actor TEXT NOT NULL,
                ProfileId TEXT NOT NULL, EndpointId TEXT NOT NULL, RuleId TEXT NOT NULL, Operation TEXT NOT NULL,
                Previous TEXT, Current TEXT
            );
            CREATE TABLE IF NOT EXISTS SecurityProfiles (
                ProfileId TEXT NOT NULL PRIMARY KEY,
                Version INTEGER NOT NULL CHECK (Version >= 1),
                Name TEXT NOT NULL,
                Description TEXT,
                Archived INTEGER NOT NULL CHECK (Archived IN (0,1)),
                CreatedUtcTicks INTEGER NOT NULL,
                CreatedBy TEXT NOT NULL,
                UpdatedUtcTicks INTEGER NOT NULL,
                UpdatedBy TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS SecurityProfileRequirements (
                ProfileId TEXT NOT NULL REFERENCES SecurityProfiles(ProfileId) ON DELETE CASCADE,
                RuleId TEXT NOT NULL,
                PRIMARY KEY (ProfileId, RuleId)
            );
            CREATE TABLE IF NOT EXISTS SecurityProfileAssignments (
                EndpointId TEXT NOT NULL PRIMARY KEY REFERENCES EndpointEnrollments(EndpointId),
                ProfileId TEXT NOT NULL REFERENCES SecurityProfiles(ProfileId),
                AssignedUtcTicks INTEGER NOT NULL,
                AssignedBy TEXT NOT NULL,
                UNIQUE (ProfileId, EndpointId)
            );
            CREATE TABLE IF NOT EXISTS SecurityProfileExceptions (
                ProfileId TEXT NOT NULL,
                EndpointId TEXT NOT NULL,
                RuleId TEXT NOT NULL,
                Reason TEXT NOT NULL,
                ExpiresOn TEXT NOT NULL,
                GrantedUtcTicks INTEGER NOT NULL,
                GrantedBy TEXT NOT NULL,
                RevokedUtcTicks INTEGER,
                RevokedBy TEXT,
                PRIMARY KEY (ProfileId, EndpointId, RuleId),
                CHECK ((RevokedUtcTicks IS NULL) = (RevokedBy IS NULL)),
                FOREIGN KEY (ProfileId, EndpointId) REFERENCES SecurityProfileAssignments(ProfileId, EndpointId) ON DELETE CASCADE,
                FOREIGN KEY (ProfileId, RuleId) REFERENCES SecurityProfileRequirements(ProfileId, RuleId) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS SecurityProfileExceptionsByRequirement ON SecurityProfileExceptions(ProfileId, RuleId);
            """);
        await command.ExecuteNonQueryAsync(cancellationToken);
        // A new installation baseline must also be compatible with persisted administrator edits.
        try
        {
            await ReadScorerAsync(connection, transaction, risk.Scorer, cancellationToken);
        }
        catch (Exception error) when (error is InvalidOperationException or ArgumentException or InvalidDataException)
        {
            throw new InvalidOperationException(
                "The installed risk policy and stored overrides conflict. Restore the previous baseline and review overrides in Desktop.", error);
        }
        await transaction.CommitAsync(cancellationToken);
    }

    internal async Task<SecurityProfilesIndex> ListAsync(CancellationToken cancellationToken = default)
    {
        await using var connection = await OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction(deferred: true);
        await using var command = Command(connection, transaction, SelectProfiles + """

            ORDER BY p.Archived, p.Name COLLATE NOCASE, p.ProfileId LIMIT $limit;
            """, ("$limit", SecurityProfileContract.MaximumProfiles));
        var profiles = new List<SecurityProfileSummary>();
        await using (var reader = await command.ExecuteReaderAsync(cancellationToken))
            while (await reader.ReadAsync(cancellationToken)) profiles.Add(ReadStoredProfile(reader).Summary);
        await transaction.CommitAsync(cancellationToken);
        return new(SecurityProfileObservations.Controls, profiles);
    }

    internal async Task<SecurityProfileDetail?> FindAsync(Guid id, int offset, int limit, CancellationToken cancellationToken = default)
    {
        await using var connection = await OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction(deferred: true);
        var now = time.GetUtcNow();
        var profile = await ReadProfileAsync(connection, transaction, id, cancellationToken);
        if (profile is null) return null;

        var ruleIds = await ReadRulesAsync(connection, transaction, id, cancellationToken);
        var devices = new List<AssignedDevice>(limit);
        await using (var command = Command(connection, transaction, "SELECT e.EndpointId, e.RemovedUtcTicks IS NULL, " + SelectHostname + """

            FROM SecurityProfileAssignments a
            JOIN EndpointEnrollments e ON e.EndpointId = a.EndpointId
            LEFT JOIN EndpointInventories i ON i.EndpointId = e.EndpointId
            WHERE a.ProfileId = $id ORDER BY a.EndpointId LIMIT $limit OFFSET $offset;
            """, ("$id", Key(id)), ("$limit", limit), ("$offset", offset)))
        await using (var reader = await command.ExecuteReaderAsync(cancellationToken))
        {
            while (await reader.ReadAsync(cancellationToken))
            {
                var endpoint = Guid.ParseExact(reader.GetString(0), "D");
                devices.Add(new(endpoint, EndpointName(endpoint, OptionalText(reader, 2)), reader.GetBoolean(1)));
            }
        }

        var results = new List<SecurityProfileDevice>(devices.Count);
        foreach (var device in devices)
        {
            var exceptions = await ReadExceptionsAsync(connection, transaction, id, device, now, cancellationToken);
            var observations = device.Active
                ? await SecurityProfileObservations.ReadAsync(connection, transaction, device.EndpointId, ruleIds, now,
                    risk.InventoryFreshForHours, cancellationToken)
                : ruleIds.Select(rule => new SecurityProfileRequirementResult(rule, "unknown", null, null, null)).ToArray();
            var requirements = observations.Select(observation => observation with { Exception = exceptions.GetValueOrDefault(observation.RuleId) }).ToArray();
            results.Add(new(device.EndpointId, device.Name, device.Active, requirements));
        }

        await transaction.CommitAsync(cancellationToken);
        return new(profile.Summary, now, ruleIds, offset, limit, profile.Summary.DeviceCount, results);
    }

    internal async Task<SecurityProfileCandidates> CandidatesAsync(string search, CancellationToken cancellationToken = default)
    {
        await using var connection = await OpenAsync(cancellationToken);
        connection.CreateFunction<string, string?, string, bool>("profile_candidate_matches", CandidateMatches, isDeterministic: true);
        using var transaction = connection.BeginTransaction(deferred: true);
        await using var command = Command(connection, transaction, """
            WITH candidates AS (
                SELECT e.EndpointId,
            """ + SelectHostname + """
                AS Hostname FROM EndpointEnrollments e
                LEFT JOIN EndpointInventories i ON i.EndpointId = e.EndpointId
                LEFT JOIN SecurityProfileAssignments a ON a.EndpointId = e.EndpointId
                WHERE e.RemovedUtcTicks IS NULL AND a.EndpointId IS NULL
            )
            SELECT EndpointId, Hostname FROM candidates
            WHERE $search = '' OR profile_candidate_matches(EndpointId, Hostname, $search)
            ORDER BY EndpointId LIMIT $limit;
            """, ("$search", search), ("$limit", SecurityProfileContract.MaximumCandidates + 1));
        var candidates = new List<SecurityProfileCandidate>(SecurityProfileContract.MaximumCandidates);
        bool hasMore;
        await using (var reader = await command.ExecuteReaderAsync(cancellationToken))
        {
            while (candidates.Count < SecurityProfileContract.MaximumCandidates && await reader.ReadAsync(cancellationToken))
            {
                var endpoint = Guid.ParseExact(reader.GetString(0), "D");
                candidates.Add(new(endpoint, EndpointName(endpoint, OptionalText(reader, 1))));
            }
            hasMore = candidates.Count == SecurityProfileContract.MaximumCandidates && await reader.ReadAsync(cancellationToken);
        }

        await transaction.CommitAsync(cancellationToken);
        return new(candidates, hasMore);
    }

    private static bool CandidateMatches(string endpoint, string? hostname, string search) =>
        endpoint.Contains(search, StringComparison.OrdinalIgnoreCase) ||
        EndpointName(Guid.ParseExact(endpoint, "D"), hostname).Contains(search, StringComparison.OrdinalIgnoreCase);

    private static string EndpointName(Guid endpoint, string? hostname)
    {
        if (hostname is { Length: > 0 })
        {
            var length = Math.Min(hostname.Length, MaximumEndpointNameLength);
            if (char.IsHighSurrogate(hostname[length - 1])) length--;
            var bounded = hostname[..length].Trim();
            if (SecurityEventContract.IsBoundedText(bounded, MaximumEndpointNameLength)) return bounded;
        }
        return SecurityEventStore.PlaceholderEndpointName(endpoint);
    }

    private static async Task<StoredProfile?> ReadProfileAsync(SqliteConnection connection, SqliteTransaction transaction,
        Guid id, CancellationToken cancellationToken)
    {
        await using var command = Command(connection, transaction, SelectProfiles + " WHERE p.ProfileId = $id;", ("$id", Key(id)));
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken) ? ReadStoredProfile(reader) : null;
    }

    private static StoredProfile ReadStoredProfile(SqliteDataReader reader) => new(
        new SecurityProfileSummary(Guid.ParseExact(reader.GetString(0), "D"), reader.GetInt64(1), reader.GetString(2),
            OptionalText(reader, 3), reader.GetBoolean(4), reader.GetInt32(5), ReadUtc(reader, 6), ReadUtc(reader, 7)), reader.GetString(8));

    private static async Task<IReadOnlyList<string>> ReadRulesAsync(SqliteConnection connection, SqliteTransaction transaction,
        Guid id, CancellationToken cancellationToken)
    {
        await using var command = Command(connection, transaction, """
            SELECT RuleId FROM SecurityProfileRequirements WHERE ProfileId = $id LIMIT $limit;
            """, ("$id", Key(id)), ("$limit", SecurityProfileContract.RuleIds.Count + 1));
        var rules = new HashSet<string>(StringComparer.Ordinal);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken)) rules.Add(reader.GetString(0));
        var ordered = SecurityProfileContract.RuleIds.Where(rules.Contains).ToArray();
        if (ordered.Length != rules.Count || ordered.Length == 0)
            throw new InvalidDataException("Stored profile requirements are invalid.");
        return ordered;
    }

    private static async Task<Dictionary<string, SecurityProfileException>> ReadExceptionsAsync(SqliteConnection connection,
        SqliteTransaction transaction, Guid id, AssignedDevice device, DateTimeOffset now, CancellationToken cancellationToken)
    {
        await using var command = Command(connection, transaction, """
            SELECT RuleId, Reason, ExpiresOn, GrantedUtcTicks, GrantedBy, RevokedUtcTicks, RevokedBy
            FROM SecurityProfileExceptions WHERE ProfileId = $id AND EndpointId = $endpoint LIMIT $limit;
            """, ("$id", Key(id)), ("$endpoint", Key(device.EndpointId)), ("$limit", SecurityProfileContract.RuleIds.Count));
        var result = new Dictionary<string, SecurityProfileException>(StringComparer.Ordinal);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            var expires = DateOnly.ParseExact(reader.GetString(2), DateFormat, CultureInfo.InvariantCulture);
            var granted = ReadUtc(reader, 3);
            var revoked = reader.IsDBNull(5) ? (DateTimeOffset?)null : ReadUtc(reader, 5);
            var state = revoked.HasValue ? "revoked" : Today(now) >= expires ? "expired" :
                !device.Active || now < granted ? "inactive" : "active";
            result.Add(reader.GetString(0), new(reader.GetString(1), expires, granted, reader.GetString(4), revoked,
                OptionalText(reader, 6), state));
        }
        return result;
    }

    private async Task<SqliteConnection> OpenAsync(CancellationToken cancellationToken)
    {
        var connection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = admins.DatabasePath,
            Mode = SqliteOpenMode.ReadWrite,
            ForeignKeys = true,
            DefaultTimeout = 30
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

    private static SqliteCommand Command(SqliteConnection connection, SqliteTransaction transaction, string sql,
        params (string Name, object? Value)[] parameters)
    {
        var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = sql;
        foreach (var (name, value) in parameters) command.Parameters.AddWithValue(name, value ?? DBNull.Value);
        return command;
    }

    private static string Key(Guid value) => value.ToString("D");
    private static DateOnly Today(DateTimeOffset now) => DateOnly.FromDateTime(now.UtcDateTime);
    private static string? OptionalText(SqliteDataReader reader, int ordinal) => reader.IsDBNull(ordinal) ? null : reader.GetString(ordinal);
    private static DateTimeOffset ReadUtc(SqliteDataReader reader, int ordinal) => new(reader.GetInt64(ordinal), TimeSpan.Zero);
    private sealed record StoredProfile(SecurityProfileSummary Summary, string CreatedBy);
    private sealed record AssignedDevice(Guid EndpointId, string Name, bool Active);
}
