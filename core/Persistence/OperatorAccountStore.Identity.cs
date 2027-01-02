using Microsoft.Data.Sqlite;

namespace SentinelAI.Core.Persistence;

internal sealed partial class OperatorAccountStore
{
    private static async Task<bool> HasIdentityColumnsAsync(SqliteConnection db, SqliteTransaction? tx, CancellationToken token)
    {
        await using var columns = Command(db, tx, """
            SELECT count(*) FROM pragma_table_info('OperatorAccounts') WHERE name IN ('DisplayName', 'MustChangePassword');
            """);
        return await columns.ExecuteScalarAsync(token) switch
        {
            0L => false, 2L => true, _ => throw new InvalidDataException("Incomplete operator registry.")
        };
    }

    private static async Task EnsureIdentityColumnsAsync(SqliteConnection db, SqliteTransaction tx, CancellationToken token)
    {
        if (await HasIdentityColumnsAsync(db, tx, token)) return;
        await using var extend = Command(db, tx, """
            ALTER TABLE OperatorAccounts ADD COLUMN DisplayName TEXT;
            ALTER TABLE OperatorAccounts ADD COLUMN MustChangePassword INTEGER NOT NULL DEFAULT 0 CHECK (MustChangePassword IN (0,1));
            """);
        await extend.ExecuteNonQueryAsync(token);
    }

    private static async Task ClearFailuresAsync(SqliteConnection db, SqliteTransaction tx, Guid id, CancellationToken token)
    {
        await using var clear = Command(db, tx, "DELETE FROM OperatorPasswordFailures WHERE AccountId=$id;", ("$id", id.ToString("D")));
        await clear.ExecuteNonQueryAsync(token);
    }

    // Serialize the result after password verification so concurrent failures cannot lose increments.
    // Attempts during a lock never prolong it. Unknown and disabled identities get no persistent counter.
    internal async Task<bool> AcceptPasswordResultAsync(OperatorAccount verified, bool correct, DateTimeOffset now, CancellationToken token)
    {
        await using var db = await OpenAsync(token);
        using var tx = db.BeginTransaction(deferred: false);
        var account = await ReadAsync(db, tx, verified.AccountId, token);
        if (account is not { Enabled: true } || account.SecurityVersion != verified.SecurityVersion) return false;
        int count = 0;
        var first = now.UtcTicks;
        var key = verified.AccountId.ToString("D");
        await using (var read = Command(db, tx, """
            SELECT Failures, FirstUtcTicks, LockedUntilTicks FROM OperatorPasswordFailures WHERE AccountId=$id;
            """, ("$id", key)))
        await using (var reader = await read.ExecuteReaderAsync(token))
        {
            if (await reader.ReadAsync(token))
            {
                if (!reader.IsDBNull(2) && reader.GetInt64(2) > now.UtcTicks) return false;
                if (reader.IsDBNull(2) && reader.GetInt64(1) > now.AddMinutes(-15).UtcTicks)
                {
                    count = reader.GetInt32(0);
                    first = reader.GetInt64(1);
                }
            }
        }
        if (correct)
            await ClearFailuresAsync(db, tx, verified.AccountId, token);
        else
        {
            await using var record = Command(db, tx, """
                INSERT INTO OperatorPasswordFailures (AccountId,Failures,FirstUtcTicks,LockedUntilTicks)
                VALUES ($id,$failures,$first,$until) ON CONFLICT(AccountId) DO UPDATE SET
                    Failures=$failures, FirstUtcTicks=$first, LockedUntilTicks=$until;
                """, ("$id", key), ("$failures", count + 1), ("$first", first),
                ("$until", count == 4 ? now.AddMinutes(5).UtcTicks : null));
            await record.ExecuteNonQueryAsync(token);
        }
        tx.Commit();
        return correct;
    }
}
