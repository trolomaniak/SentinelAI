using Microsoft.Data.Sqlite;
using SentinelAI.Contracts.OperatorAccess;

namespace SentinelAI.Core.Persistence;

internal sealed partial class OperatorAccountStore
{
    internal static async Task ValidateBackupAsync(SqliteConnection connection, CancellationToken cancellationToken) =>
        _ = await ReadRecoveryRegistryAsync(connection, null, cancellationToken);

    internal static async Task<bool> IsFreshMigrationTargetAsync(SqliteConnection connection, SqliteTransaction transaction,
        CancellationToken cancellationToken)
    {
        try
        {
            var registry = await ReadRecoveryRegistryAsync(connection, transaction, cancellationToken);
            return registry is null || registry.Accounts is
                [{ IsOwner: true, Enabled: true, Version: 1, SecurityVersion: 1, MfaState: "optional" }];
        }
        catch (Exception exception) when (exception is InvalidDataException or SqliteException)
        {
            // An incomplete registry is not a fresh installation that migration may replace.
            return false;
        }
    }

    internal static async Task PreserveReadableRegistryAsync(SqliteConnection source, SqliteConnection destination,
        SqliteTransaction destinationTransaction, CancellationToken cancellationToken)
    {
        RecoveryRegistry? registry;
        try
        {
            await source.OpenAsync(cancellationToken);
            using var read = source.BeginTransaction(deferred: true);
            registry = await ReadRecoveryRegistryAsync(source, read, cancellationToken);
            read.Commit();
        }
        catch (Exception exception) when (exception is IOException or InvalidDataException or SqliteException)
        {
            // The archive remains the source of operator credentials when current state cannot be validated.
            return;
        }
        if (registry is null) return;

        await using var replace = Command(destination, destinationTransaction, Schema + """

            DELETE FROM OperatorRecoveryCodes;
            DELETE FROM OperatorAccounts;
            """);
        await replace.ExecuteNonQueryAsync(cancellationToken);
        await EnsureIdentityColumnsAsync(destination, destinationTransaction, cancellationToken);
        foreach (var account in registry.Accounts)
            await InsertAsync(destination, destinationTransaction, account, cancellationToken);
        foreach (var (accountId, hash) in registry.RecoveryCodes)
        {
            await using var insert = Command(destination, destinationTransaction, """
                INSERT INTO OperatorRecoveryCodes (AccountId, CodeHash) VALUES ($id, $hash);
                """, ("$id", accountId.ToString("D")), ("$hash", hash));
            await insert.ExecuteNonQueryAsync(cancellationToken);
        }

        var owner = registry.Accounts.Single(account => account.IsOwner);
        await using var mirror = Command(destination, destinationTransaction, """
            INSERT INTO Administrators (Username, PasswordHash) VALUES ($name, $hash)
            ON CONFLICT(Username) DO UPDATE SET PasswordHash = excluded.PasswordHash;
            """, ("$name", owner.Username), ("$hash", owner.PasswordHash));
        await mirror.ExecuteNonQueryAsync(cancellationToken);
    }

    private static async Task<RecoveryRegistry?> ReadRecoveryRegistryAsync(SqliteConnection connection, SqliteTransaction? transaction,
        CancellationToken cancellationToken)
    {
        await using (var exists = Command(connection, transaction, """
            SELECT COUNT(*) FROM sqlite_schema WHERE type = 'table' AND name IN ('OperatorAccounts', 'OperatorRecoveryCodes');
            """))
        {
            var tableCount = (long)(await exists.ExecuteScalarAsync(cancellationToken))!;
            if (tableCount == 0) return null;
            if (tableCount != 2) throw InvalidRegistry();
        }

        await using (var bounds = Command(connection, transaction, """
            SELECT 1 FROM OperatorAccounts
            WHERE typeof(AccountId) <> 'text' OR length(AccountId) <> 36 OR typeof(Username) <> 'text'
                OR length(Username) NOT BETWEEN 1 AND $maxName OR typeof(PasswordHash) <> 'text'
                OR length(PasswordHash) NOT BETWEEN 1 AND $maxHash
                OR (ProtectedTotpSecret IS NOT NULL AND
                    (typeof(ProtectedTotpSecret) <> 'blob' OR length(ProtectedTotpSecret) NOT BETWEEN 1 AND $maxSecret))
                OR (LastSignInUtcTicks IS NOT NULL AND
                    (typeof(LastSignInUtcTicks) <> 'integer' OR LastSignInUtcTicks NOT BETWEEN 1 AND $maxTime))
            LIMIT 1;
            """, ("$maxName", OperatorAccessContract.MaximumLegacyUsernameLength), ("$maxHash", MaximumPasswordHashLength),
            ("$maxSecret", MaximumProtectedSecretLength), ("$maxTime", DateTimeOffset.MaxValue.UtcTicks)))
        {
            if (await bounds.ExecuteScalarAsync(cancellationToken) is not null) throw InvalidRegistry();
        }

        var accounts = new Dictionary<Guid, OperatorAccount>();
        var extended = await HasIdentityColumnsAsync(connection, transaction, cancellationToken);
        await using (var query = Command(connection, transaction, (extended ? SelectAccount : LegacySelect) + " LIMIT $limit;",
            ("$limit", OperatorAccessContract.MaximumAccounts + 1)))
        await using (var reader = await query.ExecuteReaderAsync(cancellationToken))
        {
            while (await reader.ReadAsync(cancellationToken))
            {
                if (!Guid.TryParseExact(reader.GetString(0), "D", out var id) || id == Guid.Empty ||
                    reader.GetInt64(4) is not (0 or 1) || reader.GetInt64(5) is not (0 or 1) || reader.GetInt64(8) is not (0 or 1))
                    throw InvalidRegistry();
                var account = ReadAccount(reader);
                if (extended && reader.GetInt64(13) is not (0 or 1) ||
                    !OperatorAccessContract.IsDisplayName(account.DisplayName) || !OperatorAccessContract.IsRole(account.Role) || !ValidPasswordHash(account.PasswordHash) ||
                    account.Version < 1 || account.SecurityVersion < 1 || account.IsOwner &&
                    (!account.Enabled || account.Role != OperatorAccessContract.Administrator) ||
                    (account.ProtectedTotpSecret is null) != (account.LastTotpStep is null) ||
                    account.ProtectedTotpSecret is not null && (account.MfaEnrollmentRequired || account.LastTotpStep < 0) ||
                    !accounts.TryAdd(id, account))
                    throw InvalidRegistry();
            }
        }
        if (accounts.Count is 0 or > OperatorAccessContract.MaximumAccounts || accounts.Values.Count(account => account.IsOwner) != 1)
            throw InvalidRegistry();

        var owner = accounts.Values.Single(account => account.IsOwner);
        await using (var legacy = Command(connection, transaction, """
            SELECT 1 FROM Administrators WHERE Username = $name AND PasswordHash = $hash;
            """, ("$name", owner.Username), ("$hash", owner.PasswordHash)))
        {
            if (await legacy.ExecuteScalarAsync(cancellationToken) is null) throw InvalidRegistry();
        }

        var codes = new List<(Guid AccountId, byte[] Hash)>();
        var counts = new Dictionary<Guid, int>();
        await using (var query = Command(connection, transaction, """
            SELECT AccountId, CASE WHEN typeof(CodeHash) = 'blob' AND length(CodeHash) = $hashLength THEN CodeHash END
            FROM OperatorRecoveryCodes LIMIT $limit;
            """, ("$hashLength", RecoveryHashLength), ("$limit", OperatorAccessContract.MaximumAccounts * MaximumRecoveryCodes + 1)))
        await using (var reader = await query.ExecuteReaderAsync(cancellationToken))
        {
            while (await reader.ReadAsync(cancellationToken))
            {
                if (reader.IsDBNull(1) || !Guid.TryParseExact(reader.GetString(0), "D", out var accountId) ||
                    !accounts.TryGetValue(accountId, out var account) || account.ProtectedTotpSecret is null)
                    throw InvalidRegistry();
                var count = counts.GetValueOrDefault(accountId) + 1;
                if (count > MaximumRecoveryCodes) throw InvalidRegistry();
                counts[accountId] = count;
                codes.Add((accountId, reader.GetFieldValue<byte[]>(1)));
            }
        }

        return new(accounts.Values.ToArray(), codes);
    }

    private static InvalidDataException InvalidRegistry() => new("The operator account registry cannot be recovered safely.");

    private sealed record RecoveryRegistry(IReadOnlyList<OperatorAccount> Accounts, IReadOnlyList<(Guid AccountId, byte[] Hash)> RecoveryCodes);
}
