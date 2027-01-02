using Microsoft.Data.Sqlite;
using SentinelAI.Contracts.OperatorAccess;
using SentinelAI.Core.OperatorAccess;

namespace SentinelAI.Core.Persistence;

internal sealed record OperatorAccount(Guid AccountId, string Username, string PasswordHash, string Role, bool IsOwner,
    bool Enabled, long Version, long SecurityVersion, bool MfaEnrollmentRequired, byte[]? ProtectedTotpSecret, long? LastTotpStep,
    DateTimeOffset? LastSignInUtc = null, string? DisplayName = null, bool MustChangePassword = false)
{
    internal string MfaState => ProtectedTotpSecret is not null ? "configured" :
        MfaEnrollmentRequired ? "enrollmentRequired" : "optional";

    public override string ToString() => nameof(OperatorAccount);
}

internal enum OperatorAccountWriteOutcome { Saved, NotFound, Conflict, Rejected, Capacity, Unauthorized }
internal sealed record OperatorAccountWriteResult(OperatorAccountWriteOutcome Outcome, OperatorAccount? Account = null);
internal sealed record OperatorMutationActor(Guid AccountId, long SecurityVersion);

internal sealed partial class OperatorAccountStore(AdminStore admins, IOperatorMfaSecretProtection mfaProtection)
{
    private const int MaximumPasswordHashLength = 4096;
    private readonly IOperatorMfaSecretProtection _mfaProtection = mfaProtection;
    private const string LegacySelect = """
        SELECT AccountId, Username, PasswordHash, Role, IsOwner, Enabled, Version, SecurityVersion,
               MfaEnrollmentRequired, ProtectedTotpSecret, LastTotpStep, LastSignInUtcTicks
        FROM OperatorAccounts
        """;
    private static readonly string SelectAccount = LegacySelect.Replace("LastSignInUtcTicks",
        "LastSignInUtcTicks, DisplayName, MustChangePassword", StringComparison.Ordinal);
    private const string Schema = """
        CREATE TABLE IF NOT EXISTS OperatorAccounts (
            AccountId TEXT NOT NULL PRIMARY KEY,
            Username TEXT NOT NULL COLLATE NOCASE UNIQUE,
            PasswordHash TEXT NOT NULL,
            Role TEXT NOT NULL CHECK (Role IN ('administrator','technician','reader')),
            IsOwner INTEGER NOT NULL CHECK (IsOwner IN (0,1)),
            Enabled INTEGER NOT NULL CHECK (Enabled IN (0,1)),
            Version INTEGER NOT NULL CHECK (typeof(Version) = 'integer' AND Version > 0),
            SecurityVersion INTEGER NOT NULL CHECK (typeof(SecurityVersion) = 'integer' AND SecurityVersion > 0),
            MfaEnrollmentRequired INTEGER NOT NULL CHECK (MfaEnrollmentRequired IN (0,1)),
            ProtectedTotpSecret BLOB,
            LastTotpStep INTEGER CHECK (LastTotpStep >= 0),
            LastSignInUtcTicks INTEGER,
            CHECK (IsOwner = 0 OR (Role = 'administrator' AND Enabled = 1)),
            CHECK (ProtectedTotpSecret IS NULL OR MfaEnrollmentRequired = 0),
            CHECK ((ProtectedTotpSecret IS NULL) = (LastTotpStep IS NULL))
        );
        CREATE UNIQUE INDEX IF NOT EXISTS IX_OperatorAccounts_Owner ON OperatorAccounts(IsOwner) WHERE IsOwner = 1;
        CREATE TABLE IF NOT EXISTS OperatorPasswordFailures (
            AccountId TEXT PRIMARY KEY NOT NULL REFERENCES OperatorAccounts(AccountId) ON DELETE CASCADE,
            Failures INTEGER NOT NULL CHECK (Failures BETWEEN 1 AND 5),
            FirstUtcTicks INTEGER NOT NULL,
            LockedUntilTicks INTEGER
        );
        CREATE TABLE IF NOT EXISTS OperatorRecoveryCodes (
            AccountId TEXT NOT NULL REFERENCES OperatorAccounts(AccountId) ON DELETE CASCADE,
            CodeHash BLOB NOT NULL CHECK (typeof(CodeHash) = 'blob' AND length(CodeHash) = 32),
            PRIMARY KEY (AccountId, CodeHash)
        );
        """;

    internal async Task InitializeAsync(CancellationToken cancellationToken = default)
    {
        await using var connection = await OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction(deferred: false);
        await using var schema = Command(connection, transaction, Schema);
        await schema.ExecuteNonQueryAsync(cancellationToken);
        await EnsureIdentityColumnsAsync(connection, transaction, cancellationToken);

        if (await CountAsync(connection, transaction, cancellationToken) == 0)
            await ImportLegacyAccountsAsync(connection, transaction, cancellationToken);

        await using var owner = Command(connection, transaction, "SELECT 1 FROM OperatorAccounts WHERE IsOwner = 1;");
        if (await owner.ExecuteScalarAsync(cancellationToken) is null)
            throw new InvalidDataException("The installation has no operator owner.");

        transaction.Commit();
    }

    private static async Task ImportLegacyAccountsAsync(SqliteConnection connection, SqliteTransaction transaction,
        CancellationToken cancellationToken)
    {
        // Setup normally initializes exactly one legacy administrator. Preserve every pre-existing identity if an
        // older installation has several rows, using the first legacy row for the installation owner.
        var legacy = new List<AdminRecord>();
        await using (var read = Command(connection, transaction, """
            SELECT Username, PasswordHash FROM Administrators ORDER BY rowid LIMIT $limit;
            """, ("$limit", OperatorAccessContract.MaximumAccounts + 1)))
        await using (var reader = await read.ExecuteReaderAsync(cancellationToken))
        {
            while (await reader.ReadAsync(cancellationToken)) legacy.Add(new(reader.GetString(0), reader.GetString(1)));
        }

        if (legacy.Count is 0 or > OperatorAccessContract.MaximumAccounts)
            throw new InvalidDataException("The existing administrator registry cannot be initialized for operator access.");

        for (var index = 0; index < legacy.Count; index++)
        {
            var admin = legacy[index];
            await InsertAsync(connection, transaction, new OperatorAccount(Guid.NewGuid(), admin.Username, admin.PasswordHash,
                OperatorAccessContract.Administrator, index == 0, true, 1, 1, false, null, null), cancellationToken);
        }
    }

    internal async Task<OperatorAccount?> FindByUsernameAsync(string username, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(username)) return null;
        await using var connection = await OpenAsync(cancellationToken);
        await using var query = Command(connection, null, SelectAccount + " WHERE Username = $name;", ("$name", username.Trim()));
        await using var reader = await query.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken) ? ReadAccount(reader) : null;
    }

    internal async Task<OperatorAccount?> FindAsync(Guid id, CancellationToken cancellationToken = default)
    {
        if (id == Guid.Empty) return null;
        await using var connection = await OpenAsync(cancellationToken);
        return await ReadAsync(connection, null, id, cancellationToken);
    }

    internal async Task<IReadOnlyList<OperatorAccount>> ListAsync(CancellationToken cancellationToken = default)
    {
        await using var connection = await OpenAsync(cancellationToken);
        await using var command = Command(connection, null, SelectAccount + """

            ORDER BY IsOwner DESC, Username COLLATE NOCASE, AccountId LIMIT $limit;
            """, ("$limit", OperatorAccessContract.MaximumAccounts));
        var accounts = new List<OperatorAccount>();
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken)) accounts.Add(ReadAccount(reader));
        return accounts;
    }

    internal async Task<OperatorAccountWriteResult> CreateAsync(string username, string passwordHash, string role,
        CancellationToken cancellationToken = default, OperatorMutationActor? actor = null)
    {
        if (!OperatorAccessContract.IsNewUsername(username) || !OperatorAccessContract.IsRole(role) || !ValidPasswordHash(passwordHash))
            return new(OperatorAccountWriteOutcome.Rejected);

        await using var connection = await OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction(deferred: false);
        if (!await CanMutateAsAsync(connection, transaction, actor, cancellationToken))
            return new(OperatorAccountWriteOutcome.Unauthorized);
        await using var exists = Command(connection, transaction, "SELECT 1 FROM OperatorAccounts WHERE Username=$name;", ("$name", username));
        if (await exists.ExecuteScalarAsync(cancellationToken) is not null)
            return new(OperatorAccountWriteOutcome.Conflict);
        if (await CountAsync(connection, transaction, cancellationToken) >= OperatorAccessContract.MaximumAccounts)
            return new(OperatorAccountWriteOutcome.Capacity);

        var account = new OperatorAccount(Guid.NewGuid(), username, passwordHash, role, false, true, 1, 1, true, null, null);
        await InsertAsync(connection, transaction, account, cancellationToken);
        transaction.Commit();
        return new(OperatorAccountWriteOutcome.Saved, account);
    }

    internal Task<OperatorAccountWriteResult> UpdateAsync(Guid id, long expectedVersion, string role, bool enabled,
        CancellationToken cancellationToken = default, OperatorMutationActor? actor = null, string? displayName = null) =>
        ChangeAsync(id, expectedVersion, account =>
        {
            if (!OperatorAccessContract.IsRole(role) || account.IsOwner && (!enabled || role != OperatorAccessContract.Administrator))
                return null;
            if (!OperatorAccessContract.IsDisplayName(displayName)) return null;
            var name = displayName switch { null => account.DisplayName, "" => null, _ => displayName };
            return account.Role == role && account.Enabled == enabled && account.DisplayName == name ? account :
                account with { Role = role, Enabled = enabled, DisplayName = name };
        }, cancellationToken, actor);

    internal Task<OperatorAccountWriteResult> ResetPasswordAsync(Guid id, long expectedVersion, string passwordHash,
        CancellationToken cancellationToken = default, OperatorMutationActor? actor = null, DateTimeOffset? selfChangeUtc = null) =>
        ChangeAsync(id, expectedVersion, account => ValidPasswordHash(passwordHash) ? account with
        {
            PasswordHash = passwordHash, MustChangePassword = actor is not null && actor.AccountId != id
        } : null,
        cancellationToken, actor, mirrorOwnerPassword: true, selfChangeUtc: selfChangeUtc);

    internal async Task<bool> TryUpgradePasswordHashAsync(OperatorAccount verifiedAccount, string passwordHash,
        CancellationToken cancellationToken = default)
    {
        if (!ValidPasswordHash(passwordHash)) return false;
        await using var connection = await OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction(deferred: false);
        // The password itself is unchanged, so existing sessions and pending MFA challenges stay valid.
        await using var update = Command(connection, transaction, """
            UPDATE OperatorAccounts SET PasswordHash = $hash
            WHERE AccountId = $id AND Enabled = 1 AND SecurityVersion = $security AND PasswordHash = $verifiedHash;
            """, ("$hash", passwordHash), ("$id", verifiedAccount.AccountId.ToString("D")),
            ("$security", verifiedAccount.SecurityVersion), ("$verifiedHash", verifiedAccount.PasswordHash));
        if (await update.ExecuteNonQueryAsync(cancellationToken) != 1) return false;
        // A pre-migration account can still have a copy of the same hash in the legacy table.
        var mirrored = await UpdateLegacyPasswordHashAsync(connection, transaction, verifiedAccount.Username, passwordHash,
            verifiedAccount.IsOwner ? null : verifiedAccount.PasswordHash, cancellationToken);
        if (verifiedAccount.IsOwner && mirrored != 1)
            throw new InvalidDataException("The legacy administrator owner is unavailable.");
        transaction.Commit();
        return true;
    }

    internal Task<OperatorAccountWriteResult> ResetMfaAsync(Guid id, long expectedVersion,
        CancellationToken cancellationToken = default, OperatorMutationActor? actor = null) => ChangeAsync(id, expectedVersion, account => account with
        {
            ProtectedTotpSecret = null, LastTotpStep = null, MfaEnrollmentRequired = true
        }, cancellationToken, actor, removeRecoveryCodes: true);

    internal Task<OperatorAccountWriteResult> RevokeSessionsAsync(Guid id, long expectedVersion,
        CancellationToken cancellationToken = default, OperatorMutationActor? actor = null) =>
        ChangeAsync(id, expectedVersion, account => account with { }, cancellationToken, actor);

    internal async Task<bool> RecordSignInAsync(Guid id, long expectedSecurityVersion, DateTimeOffset now,
        CancellationToken cancellationToken = default)
    {
        await using var connection = await OpenAsync(cancellationToken);
        await using var command = Command(connection, null, """
            UPDATE OperatorAccounts SET LastSignInUtcTicks = CASE
                WHEN LastSignInUtcTicks IS NULL OR LastSignInUtcTicks < $now THEN $now ELSE LastSignInUtcTicks END
            WHERE AccountId = $id AND Enabled = 1 AND SecurityVersion = $security AND MustChangePassword = 0
                AND NOT EXISTS (SELECT 1 FROM OperatorPasswordFailures WHERE AccountId=$id AND LockedUntilTicks > $now);
            """, ("$id", id.ToString("D")), ("$security", expectedSecurityVersion), ("$now", now.UtcTicks));
        return await command.ExecuteNonQueryAsync(cancellationToken) == 1;
    }

    private async Task<OperatorAccountWriteResult> ChangeAsync(Guid id, long expectedVersion,
        Func<OperatorAccount, OperatorAccount?> change, CancellationToken cancellationToken, OperatorMutationActor? actor,
        bool mirrorOwnerPassword = false, bool removeRecoveryCodes = false, DateTimeOffset? selfChangeUtc = null)
    {
        if (id == Guid.Empty || expectedVersion < 1) return new(OperatorAccountWriteOutcome.Rejected);
        await using var connection = await OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction(deferred: false);
        if (!await CanMutateAsAsync(connection, transaction, actor, cancellationToken))
            return new(OperatorAccountWriteOutcome.Unauthorized);
        var current = await ReadAsync(connection, transaction, id, cancellationToken);
        if (current is null) return new(OperatorAccountWriteOutcome.NotFound);
        if (current.IsOwner && actor is not null && actor.AccountId != id) return new(OperatorAccountWriteOutcome.Unauthorized);
        if (current.Version != expectedVersion) return new(OperatorAccountWriteOutcome.Conflict, current);

        if (selfChangeUtc is { } at)
        {
            await using var locked = Command(connection, transaction,
                "SELECT 1 FROM OperatorPasswordFailures WHERE AccountId=$id AND LockedUntilTicks > $now;",
                ("$id", id.ToString("D")), ("$now", at.UtcTicks));
            if (!current.Enabled || await locked.ExecuteScalarAsync(cancellationToken) is not null)
                return new(OperatorAccountWriteOutcome.Unauthorized);
        }
        var next = change(current);
        if (next is null) return new(OperatorAccountWriteOutcome.Rejected, current);
        if (ReferenceEquals(next, current)) return new(OperatorAccountWriteOutcome.Saved, current);
        if (current.Version == long.MaxValue || current.SecurityVersion == long.MaxValue)
            return new(OperatorAccountWriteOutcome.Rejected, current);

        next = next with { Version = current.Version + 1, SecurityVersion = current.SecurityVersion + 1 };
        await SaveAsync(connection, transaction, next, cancellationToken);
        if (removeRecoveryCodes)
            await DeleteRecoveryCodesAsync(connection, transaction, id, cancellationToken);
        if (mirrorOwnerPassword)
            await ClearFailuresAsync(connection, transaction, id, cancellationToken);
        if (mirrorOwnerPassword && next.IsOwner &&
            await UpdateLegacyPasswordHashAsync(connection, transaction, next.Username, next.PasswordHash, null, cancellationToken) != 1)
            throw new InvalidDataException("The legacy administrator owner is unavailable.");

        transaction.Commit();
        return new(OperatorAccountWriteOutcome.Saved, next);
    }

    private static async Task<int> UpdateLegacyPasswordHashAsync(SqliteConnection connection, SqliteTransaction transaction,
        string username, string passwordHash, string? verifiedHash, CancellationToken cancellationToken)
    {
        await using var mirror = Command(connection, transaction, """
            UPDATE Administrators SET PasswordHash = $hash
            WHERE Username = $name AND ($verifiedHash IS NULL OR PasswordHash = $verifiedHash);
            """, ("$name", username), ("$hash", passwordHash), ("$verifiedHash", verifiedHash));
        return await mirror.ExecuteNonQueryAsync(cancellationToken);
    }

    private static async Task<bool> CanMutateAsAsync(SqliteConnection connection, SqliteTransaction transaction,
        OperatorMutationActor? actor, CancellationToken cancellationToken)
    {
        if (actor is null) return true;
        await using var check = Command(connection, transaction, """
            SELECT 1 FROM OperatorAccounts WHERE AccountId = $id AND Role = 'administrator' AND Enabled = 1 AND SecurityVersion = $security;
            """, ("$id", actor.AccountId.ToString("D")), ("$security", actor.SecurityVersion));
        return await check.ExecuteScalarAsync(cancellationToken) is not null;
    }

    private static async Task InsertAsync(SqliteConnection connection, SqliteTransaction transaction, OperatorAccount account,
        CancellationToken cancellationToken)
    {
        await using var insert = Command(connection, transaction, """
            INSERT INTO OperatorAccounts (AccountId, Username, PasswordHash, Role, IsOwner, Enabled, Version, SecurityVersion,
                MfaEnrollmentRequired, ProtectedTotpSecret, LastTotpStep, LastSignInUtcTicks, DisplayName, MustChangePassword)
            VALUES ($id, $name, $hash, $role, $owner, $enabled, $version, $security, $required, $secret, $step, $lastSignIn, $display, $must);
            """, ("$id", account.AccountId.ToString("D")), ("$name", account.Username), ("$hash", account.PasswordHash),
            ("$role", account.Role), ("$owner", account.IsOwner), ("$enabled", account.Enabled), ("$version", account.Version),
            ("$security", account.SecurityVersion), ("$required", account.MfaEnrollmentRequired), ("$secret", account.ProtectedTotpSecret),
            ("$step", account.LastTotpStep), ("$display", account.DisplayName), ("$must", account.MustChangePassword),
            ("$lastSignIn", account.LastSignInUtc?.UtcTicks));
        await insert.ExecuteNonQueryAsync(cancellationToken);
    }

    private static async Task SaveAsync(SqliteConnection connection, SqliteTransaction transaction, OperatorAccount account,
        CancellationToken cancellationToken)
    {
        await using var update = Command(connection, transaction, """
            UPDATE OperatorAccounts SET PasswordHash = $hash, Role = $role, Enabled = $enabled, Version = $version,
                SecurityVersion = $security, MfaEnrollmentRequired = $required, ProtectedTotpSecret = $secret, LastTotpStep = $step,
                DisplayName = $display, MustChangePassword = $must
            WHERE AccountId = $id;
            """, ("$id", account.AccountId.ToString("D")), ("$hash", account.PasswordHash), ("$role", account.Role),
            ("$enabled", account.Enabled), ("$version", account.Version), ("$security", account.SecurityVersion),
            ("$required", account.MfaEnrollmentRequired), ("$secret", account.ProtectedTotpSecret), ("$step", account.LastTotpStep),
            ("$display", account.DisplayName), ("$must", account.MustChangePassword));
        await update.ExecuteNonQueryAsync(cancellationToken);
    }

    private static async Task<long> CountAsync(SqliteConnection connection, SqliteTransaction transaction, CancellationToken cancellationToken)
    {
        await using var count = Command(connection, transaction, "SELECT COUNT(*) FROM OperatorAccounts;");
        return (long)(await count.ExecuteScalarAsync(cancellationToken))!;
    }

    private static async Task<OperatorAccount?> ReadAsync(SqliteConnection connection, SqliteTransaction? transaction, Guid id,
        CancellationToken cancellationToken)
    {
        await using var query = Command(connection, transaction, SelectAccount + " WHERE AccountId = $id;", ("$id", id.ToString("D")));
        await using var reader = await query.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken) ? ReadAccount(reader) : null;
    }

    private static OperatorAccount ReadAccount(SqliteDataReader reader) => new(Guid.ParseExact(reader.GetString(0), "D"),
        reader.GetString(1), reader.GetString(2), reader.GetString(3), reader.GetBoolean(4), reader.GetBoolean(5),
        reader.GetInt64(6), reader.GetInt64(7), reader.GetBoolean(8), reader.IsDBNull(9) ? null : reader.GetFieldValue<byte[]>(9),
        reader.IsDBNull(10) ? null : reader.GetInt64(10), reader.IsDBNull(11) ? null : new DateTimeOffset(reader.GetInt64(11), TimeSpan.Zero),
        reader.FieldCount > 12 && !reader.IsDBNull(12) ? reader.GetString(12) : null,
        reader.FieldCount > 13 && reader.GetBoolean(13));

    private static bool ValidPasswordHash(string? value) => value is { Length: > 0 and <= MaximumPasswordHashLength } &&
        !string.IsNullOrWhiteSpace(value);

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
