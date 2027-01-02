using System.Security.Cryptography;
using Microsoft.Data.Sqlite;
using SentinelAI.Core.OperatorAccess;

namespace SentinelAI.Core.Persistence;

internal sealed partial class OperatorAccountStore
{
    private const int MaximumProtectedSecretLength = 8192;
    private const int MaximumRecoveryCodes = 16;
    private const int RecoveryHashLength = 32;

    internal byte[]? TryUnprotectMfaSecret(OperatorAccount account)
    {
        if (account.ProtectedTotpSecret is not { Length: > 0 and <= MaximumProtectedSecretLength } protectedSecret ||
            !_mfaProtection.IsSupported)
            return null;

        try
        {
            var secret = _mfaProtection.Unprotect(protectedSecret);
            if (secret.Length is OperatorMfa.SecretLength or OperatorMfa.LegacySecretLength) return secret;
            CryptographicOperations.ZeroMemory(secret);
        }
        catch (CryptographicException)
        {
            // A database restored on another machine may still authenticate using an unused recovery code.
        }
        return null;
    }

    internal async Task<OperatorAccount?> EnrollMfaAsync(Guid id, long expectedSecurityVersion, ReadOnlyMemory<byte> secret,
        long initialTotpStep, IReadOnlyList<byte[]> recoveryCodeHashes, CancellationToken cancellationToken = default)
    {
        if (!_mfaProtection.IsSupported || secret.Length != OperatorMfa.SecretLength || initialTotpStep < 0 ||
            recoveryCodeHashes.Count is 0 or > MaximumRecoveryCodes ||
            recoveryCodeHashes.Any(hash => hash is not { Length: RecoveryHashLength }) ||
            recoveryCodeHashes.Select(Convert.ToHexString).Distinct(StringComparer.Ordinal).Count() != recoveryCodeHashes.Count)
            return null;

        byte[] ciphertext;
        try { ciphertext = _mfaProtection.Protect(secret.Span); }
        catch (CryptographicException) { return null; }
        if (ciphertext.Length is 0 or > MaximumProtectedSecretLength) return null;

        await using var connection = await OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction(deferred: false);
        var current = await ReadAsync(connection, transaction, id, cancellationToken);
        if (current is not { Enabled: true, ProtectedTotpSecret: null } || current.SecurityVersion != expectedSecurityVersion ||
            current.Version == long.MaxValue || current.SecurityVersion == long.MaxValue)
            return null;

        var next = current with
        {
            Version = current.Version + 1, SecurityVersion = current.SecurityVersion + 1, MfaEnrollmentRequired = false,
            ProtectedTotpSecret = ciphertext, LastTotpStep = initialTotpStep
        };
        await SaveAsync(connection, transaction, next, cancellationToken);
        await DeleteRecoveryCodesAsync(connection, transaction, id, cancellationToken);
        foreach (var hash in recoveryCodeHashes)
        {
            await using var insert = Command(connection, transaction, """
                INSERT INTO OperatorRecoveryCodes (AccountId, CodeHash) VALUES ($id, $hash);
                """, ("$id", id.ToString("D")), ("$hash", hash));
            await insert.ExecuteNonQueryAsync(cancellationToken);
        }

        transaction.Commit();
        return next;
    }

    internal async Task<bool> RotateRecoveryCodesAsync(Guid id, long securityVersion, long expectedVersion,
        IReadOnlyList<OperatorRecoveryCode> codes, CancellationToken token)
    {
        if (codes.Count != OperatorMfa.RecoveryCodeCount || codes.Any(item => item.Hash.Length != RecoveryHashLength) ||
            codes.Select(item => Convert.ToHexString(item.Hash)).Distinct(StringComparer.Ordinal).Count() != codes.Count)
            return false;
        await using var db = await OpenAsync(token);
        using var tx = db.BeginTransaction(deferred: false);
        var account = await ReadAsync(db, tx, id, token);
        if (account is not { Enabled: true, ProtectedTotpSecret: not null } || account.SecurityVersion != securityVersion ||
            account.Version != expectedVersion || account.Version == long.MaxValue) return false;

        await DeleteRecoveryCodesAsync(db, tx, id, token);
        foreach (var item in codes)
        {
            await using var insert = Command(db, tx,
                "INSERT INTO OperatorRecoveryCodes (AccountId, CodeHash) VALUES ($id, $hash);",
                ("$id", id.ToString("D")), ("$hash", item.Hash));
            await insert.ExecuteNonQueryAsync(token);
        }
        await SaveAsync(db, tx, account with { Version = account.Version + 1 }, token);
        tx.Commit();
        return true;
    }

    internal async Task<bool> TryAcceptTotpAsync(Guid id, long expectedSecurityVersion, long step,
        CancellationToken cancellationToken = default)
    {
        if (step < 0) return false;
        await using var connection = await OpenAsync(cancellationToken);
        await using var update = Command(connection, null, """
            UPDATE OperatorAccounts SET LastTotpStep = $step
            WHERE AccountId = $id AND Enabled = 1 AND SecurityVersion = $security
                AND ProtectedTotpSecret IS NOT NULL AND LastTotpStep < $step;
            """, ("$id", id.ToString("D")), ("$security", expectedSecurityVersion), ("$step", step));
        return await update.ExecuteNonQueryAsync(cancellationToken) == 1;
    }

    internal async Task<bool> TryConsumeRecoveryCodeAsync(Guid id, long expectedSecurityVersion, ReadOnlyMemory<byte> hash,
        CancellationToken cancellationToken = default, Func<bool>? permitConsumption = null)
    {
        if (hash.Length != RecoveryHashLength) return false;
        await using var connection = await OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction(deferred: false);
        byte[]? matched = null;
        await using (var query = Command(connection, transaction, """
            SELECT r.CodeHash FROM OperatorRecoveryCodes AS r
            JOIN OperatorAccounts AS a ON a.AccountId = r.AccountId
            WHERE r.AccountId = $id AND a.Enabled = 1 AND a.SecurityVersion = $security AND a.ProtectedTotpSecret IS NOT NULL
            LIMIT $limit;
            """, ("$id", id.ToString("D")), ("$security", expectedSecurityVersion), ("$limit", MaximumRecoveryCodes)))
        await using (var reader = await query.ExecuteReaderAsync(cancellationToken))
        {
            while (await reader.ReadAsync(cancellationToken))
            {
                var stored = reader.GetFieldValue<byte[]>(0);
                if (CryptographicOperations.FixedTimeEquals(stored, hash.Span)) matched = stored;
            }
        }
        if (matched is null || permitConsumption?.Invoke() == false) return false;

        await using var delete = Command(connection, transaction, """
            DELETE FROM OperatorRecoveryCodes WHERE AccountId = $id AND CodeHash = $hash;
            """, ("$id", id.ToString("D")), ("$hash", matched));
        var consumed = await delete.ExecuteNonQueryAsync(cancellationToken) == 1;
        transaction.Commit();
        return consumed;
    }

    private static async Task DeleteRecoveryCodesAsync(SqliteConnection connection, SqliteTransaction transaction, Guid id,
        CancellationToken cancellationToken)
    {
        await using var delete = Command(connection, transaction, "DELETE FROM OperatorRecoveryCodes WHERE AccountId = $id;",
            ("$id", id.ToString("D")));
        await delete.ExecuteNonQueryAsync(cancellationToken);
    }
}
