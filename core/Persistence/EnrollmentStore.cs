using System.Security.Cryptography;
using Microsoft.Data.Sqlite;
using SentinelAI.Contracts.Enrollment;
using SentinelAI.Contracts.Fleet;
using SentinelAI.Core.Fleet;

namespace SentinelAI.Core.Persistence;

public sealed record CoreIdentity(Guid CoreInstallationId, Guid OrganizationId);

public sealed record EndpointEnrollment(
    Guid InstallationId,
    Guid EndpointId,
    Guid CoreInstallationId,
    Guid OrganizationId);

public enum EnrollmentOutcome
{
    Enrolled,
    InvalidCredential,
    AlreadyEnrolled
}

public sealed record EnrollmentAttempt(EnrollmentOutcome Outcome, EnrollmentResponse? Response)
{
    public override string ToString() => nameof(EnrollmentAttempt);
}

// MVP-2 enrollment codes: each carries one token with an identifier so unused codes can be listed and revoked.
public enum EndpointRemoval { Removed, NotFound, CentralComputer }

public sealed record IssuedEnrollmentCode(Guid Id, string Token, DateTimeOffset ExpiresUtc);
public sealed record UnusedEnrollmentCode(Guid Id, DateTimeOffset CreatedUtc, DateTimeOffset ExpiresUtc);

public sealed class EnrollmentStore(AdminStore admins)
{
    public static readonly TimeSpan TokenLifetime = TimeSpan.FromMinutes(10);
    public const int MaximumCodesPerBatch = 50;
    public static readonly TimeSpan MinimumCodeLifetime = TimeSpan.FromHours(1);
    public static readonly TimeSpan MaximumCodeLifetime = TimeSpan.FromDays(7);

    public async Task InitializeAsync(CancellationToken cancellationToken = default)
    {
        await using var connection = CreateConnection();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction(deferred: false);
        await using var schema = connection.CreateCommand();
        schema.Transaction = transaction;
        schema.CommandText = """
            CREATE TABLE IF NOT EXISTS CoreIdentity (
                Singleton INTEGER PRIMARY KEY CHECK (Singleton = 1),
                CoreInstallationId TEXT NOT NULL,
                OrganizationId TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS EnrollmentTokens (
                TokenHash BLOB PRIMARY KEY,
                ExpiresUtcTicks INTEGER NOT NULL,
                ConsumedUtcTicks INTEGER,
                CoreInstallationId TEXT NOT NULL,
                OrganizationId TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS EndpointEnrollments (
                InstallationId TEXT PRIMARY KEY,
                EndpointId TEXT NOT NULL UNIQUE,
                CoreInstallationId TEXT NOT NULL,
                OrganizationId TEXT NOT NULL,
                CredentialHash BLOB NOT NULL
            );
            INSERT OR IGNORE INTO CoreIdentity (Singleton, CoreInstallationId, OrganizationId)
            VALUES (1, $coreInstallationId, $organizationId);
            """;
        schema.Parameters.AddWithValue("$coreInstallationId", Guid.NewGuid().ToString("D"));
        schema.Parameters.AddWithValue("$organizationId", Guid.NewGuid().ToString("D"));
        await schema.ExecuteNonQueryAsync(cancellationToken);
        // Additive MVP-2 columns; existing rows keep their meaning (no identifier, not revoked, not removed).
        await AddColumnAsync(connection, transaction, "EnrollmentTokens", "TokenId", "TEXT", cancellationToken);
        await AddColumnAsync(connection, transaction, "EnrollmentTokens", "CreatedUtcTicks", "INTEGER", cancellationToken);
        await AddColumnAsync(connection, transaction, "EnrollmentTokens", "RevokedUtcTicks", "INTEGER", cancellationToken);
        await AddColumnAsync(connection, transaction, "EndpointEnrollments", "RemovedUtcTicks", "INTEGER", cancellationToken);
        // 1 when the Agent enrolled over the local-network listener, 0 over loopback (the central computer's own Agent);
        // NULL for enrollments from before MVP-2, which are treated as the central computer's own.
        await AddColumnAsync(connection, transaction, "EndpointEnrollments", "EnrolledOverLocalNetwork", "INTEGER", cancellationToken);
        await using (var index = connection.CreateCommand())
        {
            index.Transaction = transaction;
            index.CommandText = "CREATE UNIQUE INDEX IF NOT EXISTS EnrollmentTokensById ON EnrollmentTokens (TokenId) WHERE TokenId IS NOT NULL;";
            await index.ExecuteNonQueryAsync(cancellationToken);
        }

        transaction.Commit();
    }

    private static async Task AddColumnAsync(SqliteConnection connection, SqliteTransaction transaction,
        string table, string column, string type, CancellationToken cancellationToken)
    {
        await using var columns = connection.CreateCommand();
        columns.Transaction = transaction;
        columns.CommandText = $"SELECT COUNT(*) FROM pragma_table_info('{table}') WHERE name = '{column}';";
        if ((long)(await columns.ExecuteScalarAsync(cancellationToken))! != 0) return;
        await using var alter = connection.CreateCommand();
        alter.Transaction = transaction;
        alter.CommandText = $"ALTER TABLE {table} ADD COLUMN {column} {type};";
        await alter.ExecuteNonQueryAsync(cancellationToken);
    }

    // Issues 1 to 50 one-use codes valid for 1 hour to 7 days, in one transaction. Only token hashes are stored.
    public async Task<IReadOnlyList<IssuedEnrollmentCode>> IssueCodesAsync(
        int count, TimeSpan lifetime, CancellationToken cancellationToken = default) =>
        (await IssueCodesCoreAsync(count, lifetime, null, cancellationToken))!;

    internal Task<IReadOnlyList<IssuedEnrollmentCode>?> IssuePlannedCodesAsync(int count, TimeSpan lifetime,
        FleetPlacement placement, CancellationToken cancellationToken) => IssueCodesCoreAsync(count, lifetime, placement, cancellationToken);

    private async Task<IReadOnlyList<IssuedEnrollmentCode>?> IssueCodesCoreAsync(
        int count, TimeSpan lifetime, FleetPlacement? placement, CancellationToken cancellationToken)
    {
        if (count is < 1 or > MaximumCodesPerBatch) throw new ArgumentOutOfRangeException(nameof(count));
        if (lifetime < MinimumCodeLifetime || lifetime > MaximumCodeLifetime) throw new ArgumentOutOfRangeException(nameof(lifetime));
        var identity = await GetCoreIdentityAsync(cancellationToken);
        var codes = new List<IssuedEnrollmentCode>(count);
        await using var connection = CreateConnection();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction(deferred: false);
        var now = DateTimeOffset.UtcNow;
        var expires = now.Add(lifetime);
        if (placement is not null &&
            (!await FleetStore.ValidatePlacementAsync(connection, transaction, placement, cancellationToken) ||
             !await HasPlannedCodeCapacityAsync(connection, transaction, count, now.UtcTicks, cancellationToken))) return null;
        for (var index = 0; index < count; index++)
        {
            var token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
            var id = Guid.NewGuid();
            await using var insert = connection.CreateCommand();
            insert.Transaction = transaction;
            insert.CommandText = """
                INSERT INTO EnrollmentTokens
                    (TokenHash, ExpiresUtcTicks, CoreInstallationId, OrganizationId, TokenId, CreatedUtcTicks)
                VALUES ($hash, $expires, $coreInstallationId, $organizationId, $id, $created);
                """;
            insert.Parameters.AddWithValue("$hash", SHA256.HashData(Convert.FromHexString(token)));
            insert.Parameters.AddWithValue("$expires", expires.UtcDateTime.Ticks);
            insert.Parameters.AddWithValue("$coreInstallationId", identity.CoreInstallationId.ToString("D"));
            insert.Parameters.AddWithValue("$organizationId", identity.OrganizationId.ToString("D"));
            insert.Parameters.AddWithValue("$id", id.ToString("D"));
            insert.Parameters.AddWithValue("$created", now.UtcDateTime.Ticks);
            await insert.ExecuteNonQueryAsync(cancellationToken);
            if (placement is not null)
                await SavePlannedCodeAsync(connection, transaction, id, placement, cancellationToken);
            codes.Add(new IssuedEnrollmentCode(id, token, expires));
        }

        transaction.Commit();
        return codes;
    }

    private static async Task<bool> HasPlannedCodeCapacityAsync(SqliteConnection connection, SqliteTransaction transaction,
        int count, long nowTicks, CancellationToken cancellationToken)
    {
        await using var prune = connection.CreateCommand();
        prune.Transaction = transaction;
        prune.CommandText = """
            DELETE FROM FleetEnrollmentPlacements AS plan WHERE NOT EXISTS (
                SELECT 1 FROM EnrollmentTokens AS token WHERE token.TokenId = plan.TokenId
                    AND token.RevokedUtcTicks IS NULL AND token.ConsumedUtcTicks IS NULL AND token.ExpiresUtcTicks > $now);
            """;
        prune.Parameters.AddWithValue("$now", nowTicks);
        await prune.ExecuteNonQueryAsync(cancellationToken);
        await using var available = connection.CreateCommand();
        available.Transaction = transaction;
        // Keep planned issuance within the existing client's bounded list of usable codes.
        available.CommandText = """
            SELECT COUNT(*) FROM EnrollmentTokens WHERE TokenId IS NOT NULL AND ConsumedUtcTicks IS NULL
                AND RevokedUtcTicks IS NULL AND ExpiresUtcTicks > $now;
            """;
        available.Parameters.AddWithValue("$now", nowTicks);
        var existing = (long)(await available.ExecuteScalarAsync(cancellationToken) ?? 0L);
        return existing <= FleetContract.MaximumPendingCodes - count;
    }

    private static async Task SavePlannedCodeAsync(SqliteConnection connection, SqliteTransaction transaction, Guid id,
        FleetPlacement placement, CancellationToken cancellationToken)
    {
        await using var insert = connection.CreateCommand();
        insert.Transaction = transaction;
        insert.CommandText = """
            INSERT INTO FleetEnrollmentPlacements (TokenId, GroupId, Owner, Criticality)
            VALUES ($id, $group, $owner, $criticality);
            """;
        insert.Parameters.AddWithValue("$id", id.ToString("D"));
        insert.Parameters.AddWithValue("$group", (object?)placement.GroupId?.ToString("D") ?? DBNull.Value);
        insert.Parameters.AddWithValue("$owner", (object?)placement.Owner ?? DBNull.Value);
        insert.Parameters.AddWithValue("$criticality", (object?)placement.Criticality ?? DBNull.Value);
        await insert.ExecuteNonQueryAsync(cancellationToken);
    }

    // Codes that can still enroll a computer: not used, not revoked and not expired.
    public async Task<IReadOnlyList<UnusedEnrollmentCode>> ListUnusedCodesAsync(CancellationToken cancellationToken = default)
    {
        await using var connection = CreateConnection();
        await connection.OpenAsync(cancellationToken);
        await using var query = connection.CreateCommand();
        query.CommandText = """
            SELECT TokenId, CreatedUtcTicks, ExpiresUtcTicks FROM EnrollmentTokens
            WHERE TokenId IS NOT NULL AND ConsumedUtcTicks IS NULL AND RevokedUtcTicks IS NULL AND ExpiresUtcTicks > $now
            ORDER BY ExpiresUtcTicks, TokenId;
            """;
        query.Parameters.AddWithValue("$now", DateTimeOffset.UtcNow.UtcDateTime.Ticks);
        var codes = new List<UnusedEnrollmentCode>();
        await using var reader = await query.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            codes.Add(new UnusedEnrollmentCode(Guid.Parse(reader.GetString(0)),
                new DateTimeOffset(reader.GetInt64(1), TimeSpan.Zero), new DateTimeOffset(reader.GetInt64(2), TimeSpan.Zero)));
        }

        return codes;
    }

    // Revokes an unused code. A used, expired or unknown code is reported as not found.
    public async Task<bool> RevokeCodeAsync(Guid id, CancellationToken cancellationToken = default)
    {
        if (id == Guid.Empty) return false;
        await using var connection = CreateConnection();
        await connection.OpenAsync(cancellationToken);
        await using var update = connection.CreateCommand();
        update.CommandText = """
            UPDATE EnrollmentTokens SET RevokedUtcTicks = $now
            WHERE TokenId = $id AND ConsumedUtcTicks IS NULL AND RevokedUtcTicks IS NULL AND ExpiresUtcTicks > $now;
            """;
        update.Parameters.AddWithValue("$now", DateTimeOffset.UtcNow.UtcDateTime.Ticks);
        update.Parameters.AddWithValue("$id", id.ToString("D"));
        return await update.ExecuteNonQueryAsync(cancellationToken) == 1;
    }

    // Lets the Agent Setup refuse an expired, used or revoked code before it changes anything; never consumes it.
    public async Task<bool> IsTokenUsableAsync(string? token, CancellationToken cancellationToken = default)
    {
        if (!TryDecodeSecret(token, out var tokenBytes)) return false;
        await using var connection = CreateConnection();
        await connection.OpenAsync(cancellationToken);
        await using var query = connection.CreateCommand();
        query.CommandText = """
            SELECT 1 FROM EnrollmentTokens
            WHERE TokenHash = $hash AND ConsumedUtcTicks IS NULL AND RevokedUtcTicks IS NULL AND ExpiresUtcTicks > $now;
            """;
        query.Parameters.AddWithValue("$hash", SHA256.HashData(tokenBytes));
        query.Parameters.AddWithValue("$now", DateTimeOffset.UtcNow.UtcDateTime.Ticks);
        return await query.ExecuteScalarAsync(cancellationToken) is not null;
    }

    // "Remove computer": the endpoint's Agent credential stops authenticating and the endpoint leaves the device,
    // risk and report views. Its stored history is kept. The central computer's own Agent, which enrolled over
    // loopback, is never removed: nothing could enroll it again.
    public async Task<EndpointRemoval> RemoveEndpointAsync(Guid endpointId, CancellationToken cancellationToken = default)
    {
        if (endpointId == Guid.Empty) return EndpointRemoval.NotFound;
        await using var connection = CreateConnection();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction(deferred: false);
        await using (var query = connection.CreateCommand())
        {
            query.Transaction = transaction;
            query.CommandText = "SELECT EnrolledOverLocalNetwork FROM EndpointEnrollments WHERE EndpointId = $endpointId AND RemovedUtcTicks IS NULL;";
            query.Parameters.AddWithValue("$endpointId", endpointId.ToString("D"));
            var channel = await query.ExecuteScalarAsync(cancellationToken);
            if (channel is null) return EndpointRemoval.NotFound;
            if (channel is not 1L) return EndpointRemoval.CentralComputer;
        }

        await using (var update = connection.CreateCommand())
        {
            update.Transaction = transaction;
            update.CommandText = "UPDATE EndpointEnrollments SET RemovedUtcTicks = $now WHERE EndpointId = $endpointId AND RemovedUtcTicks IS NULL;";
            update.Parameters.AddWithValue("$now", DateTimeOffset.UtcNow.UtcDateTime.Ticks);
            update.Parameters.AddWithValue("$endpointId", endpointId.ToString("D"));
            if (await update.ExecuteNonQueryAsync(cancellationToken) != 1) return EndpointRemoval.NotFound;
        }

        await SoftwareInventoryWriter.RemoveEndpointProjectionAsync(connection, transaction, endpointId, cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        return EndpointRemoval.Removed;
    }

    public async Task<CoreIdentity> GetCoreIdentityAsync(CancellationToken cancellationToken = default)
    {
        await using var connection = CreateConnection();
        await connection.OpenAsync(cancellationToken);
        await using var query = connection.CreateCommand();
        query.CommandText = "SELECT CoreInstallationId, OrganizationId FROM CoreIdentity WHERE Singleton = 1;";
        await using var reader = await query.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken))
        {
            throw new InvalidOperationException("Core installation identity has not been initialized.");
        }

        return new CoreIdentity(Guid.Parse(reader.GetString(0)), Guid.Parse(reader.GetString(1)));
    }

    public async Task<EnrollmentTokenResponse> IssueTokenAsync(
        TimeSpan? lifetime = null,
        CancellationToken cancellationToken = default)
    {
        var duration = lifetime ?? TokenLifetime;
        if (duration <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(lifetime));
        }

        var identity = await GetCoreIdentityAsync(cancellationToken);
        var token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        var expires = DateTimeOffset.UtcNow.Add(duration);
        await using var connection = CreateConnection();
        await connection.OpenAsync(cancellationToken);
        await using var insert = connection.CreateCommand();
        insert.CommandText = """
            INSERT INTO EnrollmentTokens
                (TokenHash, ExpiresUtcTicks, CoreInstallationId, OrganizationId)
            VALUES ($hash, $expires, $coreInstallationId, $organizationId);
            """;
        insert.Parameters.AddWithValue("$hash", SHA256.HashData(Convert.FromHexString(token)));
        insert.Parameters.AddWithValue("$expires", expires.UtcDateTime.Ticks);
        insert.Parameters.AddWithValue("$coreInstallationId", identity.CoreInstallationId.ToString("D"));
        insert.Parameters.AddWithValue("$organizationId", identity.OrganizationId.ToString("D"));
        await insert.ExecuteNonQueryAsync(cancellationToken);
        return new EnrollmentTokenResponse(token, expires, identity.CoreInstallationId, identity.OrganizationId);
    }

    /// <param name="overLocalNetwork">The request arrived on the local-network listener, not on loopback.</param>
    public async Task<EnrollmentAttempt> TryEnrollAsync(
        EnrollmentRequest request,
        CancellationToken cancellationToken = default,
        bool overLocalNetwork = false)
    {
        if (request.InstallationId == Guid.Empty || !TryDecodeSecret(request.EnrollmentToken, out var tokenBytes))
        {
            return new EnrollmentAttempt(EnrollmentOutcome.InvalidCredential, null);
        }

        var tokenHash = SHA256.HashData(tokenBytes);
        await using var connection = CreateConnection();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction(deferred: false);
        var nowTicks = DateTimeOffset.UtcNow.UtcTicks;

        long expiresTicks;
        string coreInstallationId;
        string organizationId;
        Guid? tokenId;
        await using (var tokenQuery = connection.CreateCommand())
        {
            tokenQuery.Transaction = transaction;
            tokenQuery.CommandText = """
                SELECT ExpiresUtcTicks, CoreInstallationId, OrganizationId, TokenId
                FROM EnrollmentTokens
                WHERE TokenHash = $hash AND ConsumedUtcTicks IS NULL AND RevokedUtcTicks IS NULL;
                """;
            tokenQuery.Parameters.AddWithValue("$hash", tokenHash);
            await using var reader = await tokenQuery.ExecuteReaderAsync(cancellationToken);
            if (!await reader.ReadAsync(cancellationToken))
            {
                return new EnrollmentAttempt(EnrollmentOutcome.InvalidCredential, null);
            }

            expiresTicks = reader.GetInt64(0);
            coreInstallationId = reader.GetString(1);
            organizationId = reader.GetString(2);
            tokenId = !reader.IsDBNull(3) && Guid.TryParseExact(reader.GetString(3), "D", out var parsedId) ? parsedId : null;
        }

        if (expiresTicks <= nowTicks)
        {
            return new EnrollmentAttempt(EnrollmentOutcome.InvalidCredential, null);
        }

        var installationId = request.InstallationId.ToString("D");
        await using (var existing = connection.CreateCommand())
        {
            existing.Transaction = transaction;
            existing.CommandText = "SELECT 1 FROM EndpointEnrollments WHERE InstallationId = $installationId;";
            existing.Parameters.AddWithValue("$installationId", installationId);
            if (await existing.ExecuteScalarAsync(cancellationToken) is not null)
            {
                return new EnrollmentAttempt(EnrollmentOutcome.AlreadyEnrolled, null);
            }
        }

        var endpointId = Guid.NewGuid();
        var credential = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        await using (var enrollmentInsert = connection.CreateCommand())
        {
            enrollmentInsert.Transaction = transaction;
            enrollmentInsert.CommandText = """
                INSERT INTO EndpointEnrollments
                    (InstallationId, EndpointId, CoreInstallationId, OrganizationId, CredentialHash, EnrolledOverLocalNetwork)
                VALUES ($installationId, $endpointId, $coreInstallationId, $organizationId, $credentialHash, $overLocalNetwork);
                """;
            enrollmentInsert.Parameters.AddWithValue("$overLocalNetwork", overLocalNetwork ? 1 : 0);
            enrollmentInsert.Parameters.AddWithValue("$installationId", installationId);
            enrollmentInsert.Parameters.AddWithValue("$endpointId", endpointId.ToString("D"));
            enrollmentInsert.Parameters.AddWithValue("$coreInstallationId", coreInstallationId);
            enrollmentInsert.Parameters.AddWithValue("$organizationId", organizationId);
            enrollmentInsert.Parameters.AddWithValue("$credentialHash", SHA256.HashData(Convert.FromHexString(credential)));
            await enrollmentInsert.ExecuteNonQueryAsync(cancellationToken);
        }

        await using (var deviceUpdate = connection.CreateCommand())
        {
            deviceUpdate.Transaction = transaction;
            deviceUpdate.CommandText = """
                UPDATE Devices SET EnrollmentStatus = $enrolled
                WHERE InstallationId = $installationId;
                """;
            deviceUpdate.Parameters.AddWithValue("$installationId", installationId);
            deviceUpdate.Parameters.AddWithValue("$enrolled", DeviceEnrollmentStatus.Enrolled);
            await deviceUpdate.ExecuteNonQueryAsync(cancellationToken);
        }

        await using (var consume = connection.CreateCommand())
        {
            consume.Transaction = transaction;
            consume.CommandText = """
                UPDATE EnrollmentTokens SET ConsumedUtcTicks = $now
                WHERE TokenHash = $hash AND ConsumedUtcTicks IS NULL AND RevokedUtcTicks IS NULL;
                """;
            consume.Parameters.AddWithValue("$now", nowTicks);
            consume.Parameters.AddWithValue("$hash", tokenHash);
            if (await consume.ExecuteNonQueryAsync(cancellationToken) != 1)
            {
                throw new InvalidOperationException("The enrollment credential could not be consumed.");
            }
        }

        if (tokenId is { } plannedCodeId)
        {
            await FleetStore.ApplyEnrollmentPlacementAsync(connection, transaction, plannedCodeId, endpointId, cancellationToken);
            await using var clearPlan = connection.CreateCommand();
            clearPlan.Transaction = transaction;
            clearPlan.CommandText = "DELETE FROM FleetEnrollmentPlacements WHERE TokenId = $id;";
            clearPlan.Parameters.AddWithValue("$id", plannedCodeId.ToString("D"));
            await clearPlan.ExecuteNonQueryAsync(cancellationToken);
        }

        transaction.Commit();
        return new EnrollmentAttempt(EnrollmentOutcome.Enrolled,
            new EnrollmentResponse(request.InstallationId, endpointId,
                Guid.Parse(coreInstallationId), Guid.Parse(organizationId), credential));
    }

    public async Task<EndpointEnrollment?> FindByInstallationIdAsync(
        Guid installationId,
        CancellationToken cancellationToken = default)
    {
        await using var connection = CreateConnection();
        await connection.OpenAsync(cancellationToken);
        await using var query = connection.CreateCommand();
        query.CommandText = """
            SELECT EndpointId, CoreInstallationId, OrganizationId
            FROM EndpointEnrollments WHERE InstallationId = $installationId;
            """;
        query.Parameters.AddWithValue("$installationId", installationId.ToString("D"));
        await using var reader = await query.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken))
        {
            return null;
        }

        return new EndpointEnrollment(installationId, Guid.Parse(reader.GetString(0)),
            Guid.Parse(reader.GetString(1)), Guid.Parse(reader.GetString(2)));
    }

    public async Task<bool> AuthenticateAsync(
        Guid installationId,
        Guid endpointId,
        string credential,
        CancellationToken cancellationToken = default)
    {
        if (installationId == Guid.Empty || endpointId == Guid.Empty ||
            !TryDecodeSecret(credential, out var credentialBytes))
        {
            return false;
        }

        await using var connection = CreateConnection();
        await connection.OpenAsync(cancellationToken);
        await using var query = connection.CreateCommand();
        query.CommandText = """
            SELECT CredentialHash FROM EndpointEnrollments
            WHERE InstallationId = $installationId AND EndpointId = $endpointId AND RemovedUtcTicks IS NULL;
            """;
        query.Parameters.AddWithValue("$installationId", installationId.ToString("D"));
        query.Parameters.AddWithValue("$endpointId", endpointId.ToString("D"));
        var storedHash = await query.ExecuteScalarAsync(cancellationToken) as byte[];
        return storedHash is { Length: 32 } && CryptographicOperations.FixedTimeEquals(
            storedHash, SHA256.HashData(credentialBytes));
    }

    public async Task<bool> AuthenticateEndpointAsync(
        Guid endpointId,
        string credential,
        CancellationToken cancellationToken = default)
    {
        if (endpointId == Guid.Empty || !TryDecodeSecret(credential, out var credentialBytes))
        {
            return false;
        }

        await using var connection = CreateConnection();
        await connection.OpenAsync(cancellationToken);
        await using var query = connection.CreateCommand();
        query.CommandText = """
            SELECT CredentialHash FROM EndpointEnrollments
            WHERE EndpointId = $endpointId AND RemovedUtcTicks IS NULL;
            """;
        query.Parameters.AddWithValue("$endpointId", endpointId.ToString("D"));
        var storedHash = await query.ExecuteScalarAsync(cancellationToken) as byte[];
        return storedHash is { Length: 32 } && CryptographicOperations.FixedTimeEquals(
            storedHash, SHA256.HashData(credentialBytes));
    }

    private static bool TryDecodeSecret(string? text, out byte[] bytes)
    {
        bytes = [];
        if (text is not { Length: 64 })
        {
            return false;
        }

        try
        {
            bytes = Convert.FromHexString(text);
            return bytes.Length == 32;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    private SqliteConnection CreateConnection()
    {
        var connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = admins.DatabasePath,
            Mode = SqliteOpenMode.ReadWrite,
            DefaultTimeout = 30
        };
        return new SqliteConnection(connectionString.ToString());
    }
}
