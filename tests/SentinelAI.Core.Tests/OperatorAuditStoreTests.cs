using Microsoft.AspNetCore.Identity;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using SentinelAI.Contracts.Auditing;
using SentinelAI.Core.Auditing;
using SentinelAI.Core.Persistence;

internal static class OperatorAuditStoreTests
{
    private const int ProtectedEntries = AuditContract.MaximumEntries - AuditContract.MaximumAuthenticationAttemptsWithoutSession;

    internal static async Task RunAsync()
    {
        var directory = Path.Combine(Path.GetTempPath(), "sentinelai-audit-store-" + Guid.NewGuid().ToString("N"));
        try
        {
            var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["SentinelAI:DataDirectory"] = directory
            }).Build();
            var admins = new AdminStore(configuration, new PasswordHasher<AdminRecord>(), NullLogger<AdminStore>.Instance);
            await admins.InitializeWithCredentialsAsync("Synthetic-audit-admin", "Synthetic test password only!");
            var now = new DateTimeOffset(2099, 6, 8, 9, 0, 0, TimeSpan.Zero);
            var clock = new AuditTime(now);
            var store = new OperatorAuditStore(admins, clock);
            await store.InitializeAsync();

            var signIn = await store.BeginAsync("auth.login", null, null, null);
            Check((await store.ReadAsync(5, null, null)).Items is [{ Outcome: "started", Actor: null, StatusCode: null } started] &&
                  started.EventId == signIn && started.OccurredUtc == now,
                "Admission was not durable before completion.");
            var actor = new AuditActor(Guid.NewGuid(), "Synthetic Audit Operator", "administrator");
            Check(await store.CompleteAsync(signIn, "accepted", 202, actor) &&
                  !await store.CompleteAsync(signIn, "succeeded", 200, null) &&
                  !await store.CompleteAsync(Guid.NewGuid(), "failed", 500, null), "The result was written more than once or added a missing event.");

            var target = Guid.NewGuid();
            var edit = await store.BeginAsync("case.edit", "case", target, actor);
            var attempts = await Task.WhenAll(
                Task.Run(() => store.CompleteAsync(edit, "succeeded", 200, null)),
                Task.Run(() => store.CompleteAsync(edit, "failed", 500, null)));
            Check(attempts.Count(completed => completed) == 1, "Concurrent completions rewrote an already finalized outcome.");
            var first = await store.ReadAsync(1, null, null);
            Check(first.Items is [{ } latest] && latest.EventId == edit && latest.TargetId == target && latest.Actor == actor &&
                  first.NextBefore == latest.Sequence, "A bounded first page dropped its actor, target, or cursor.");

            clock.UtcNow = now.AddTicks(1);
            var invalidName = new AuditActor(actor.AccountId, "Synthetic\u2028new line", "invalid-role");
            var abandoned = await store.BeginAsync("operator.password", "operator", null, invalidName);
            var second = await store.ReadAsync(1, first.NextBefore, null);
            Check(second.Items is [{ Outcome: "accepted", StatusCode: 202 } older] && older.EventId == signIn && older.Actor == actor &&
                  second.NextBefore is null, "Adding a new event disrupted pagination or removed the authenticated login actor.");

            var restarted = new OperatorAuditStore(admins, clock);
            await restarted.InitializeAsync();
            Check((await restarted.ReadAsync(5, null, "operator.password")).Items is
                  [{ Outcome: "interrupted", StatusCode: null, Actor.Username: null, Actor.Role: null } interrupted] &&
                  interrupted.EventId == abandoned && interrupted.Actor?.AccountId == actor.AccountId &&
                  !await restarted.CompleteAsync(abandoned, "succeeded", 200, null),
                "Restart invented a result or retained noncanonical actor text.");
            var counts = await restarted.SummarizeAsync(now.AddMinutes(-1), now);
            Check(counts.Count == 2 && counts.Sum(count => count.Count) == 2 && counts[0] == new AuditActionCount("auth.login", "accepted", 1),
                "Diagnostics aggregates included an event after the declared snapshot time or missed admitted outcomes.");

            clock.UtcNow = now.AddDays(AuditContract.RetentionDays).AddTicks(1);
            Check((await restarted.ReadAsync(10, null, null)).Items is [{ Outcome: "interrupted" }],
                "Audit reads returned activity older than the UTC retention window.");
            var longName = new string('ą', AuditContract.MaximumActorNameLength - 1) + "\U0001F642suffix";
            var retained = await restarted.BeginAsync("auth.logout", null, null, actor with { Username = longName });
            Check((await restarted.ReadAsync(10, null, "auth.logout")).Items is [{ Actor.Username: { } name } entry] &&
                  entry.EventId == retained && name == new string('ą', AuditContract.MaximumActorNameLength - 1),
                "The displayed actor name crossed the bound or cut a surrogate pair.");
            await VerifyCapacityAsync(restarted, admins.DatabasePath, clock.UtcNow, retained);
            await VerifyAuthenticationQuotaAsync(restarted, admins.DatabasePath, clock.UtcNow, actor);
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(directory)) Directory.Delete(directory, recursive: true);
        }

        Console.WriteLine("Operator audit store tests passed (durable admission, write-once outcome, cursor, retention, actor minimization and aggregates).");
    }

    private static async Task VerifyCapacityAsync(OperatorAuditStore store, string database, DateTimeOffset now, Guid oldest)
    {
        await using var connection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = database, Mode = SqliteOpenMode.ReadWrite, Pooling = false
        }.ToString());
        await connection.OpenAsync();
        await using var query = connection.CreateCommand();
        query.CommandText = """
            WITH RECURSIVE seed(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM seed WHERE n < $size)
            INSERT INTO OperatorAudit (EventId, OccurredUtcTicks, Action, Outcome)
            SELECT printf('00000000-0000-4000-8000-%012x', n), $now, 'auth.logout', 'succeeded' FROM seed;
            """;
        query.Parameters.AddWithValue("$size", ProtectedEntries);
        query.Parameters.AddWithValue("$now", now.UtcTicks);
        await query.ExecuteNonQueryAsync();
        var previous = (await store.ReadAsync(1, null, null)).Items.Single();
        var newest = await store.BeginAsync("auth.logout", null, null, null);
        query.Parameters.Clear();
        query.CommandText = "SELECT COUNT(*) FROM OperatorAudit;";
        Check((long)(await query.ExecuteScalarAsync())! == ProtectedEntries &&
              (await store.ReadAsync(1, null, null)).Items.Single() is { } current && current.EventId == newest &&
              current.Sequence > previous.Sequence && !await store.CompleteAsync(oldest, "succeeded", 200, null),
            "Writing at capacity did not bound the stored history or keep pagination monotonic.");
    }

    private static async Task VerifyAuthenticationQuotaAsync(OperatorAuditStore store, string database, DateTimeOffset now, AuditActor actor)
    {
        var caseEdit = await store.BeginAsync("case.edit", "case", Guid.NewGuid(), actor);
        var recovery = await store.BeginAsync("backup.restore", "backup", Guid.NewGuid(), null);
        var knownAttempt = await store.BeginAsync("auth.login", null, null, actor);
        Check(await store.CompleteAsync(knownAttempt, "accepted", 202, null), "The password-only step could not record an MFA challenge.");
        var authenticated = await store.BeginAsync("auth.mfa", null, null, actor);
        Check(await store.CompleteAsync(authenticated, "succeeded", 200, null), "Finishing authentication could not move an event into the protected history.");
        await using var connection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = database, Mode = SqliteOpenMode.ReadWrite, Pooling = false
        }.ToString());
        await connection.OpenAsync();
        var protectedFloor = await ReadProtectedFloorAsync(connection);
        await using var query = connection.CreateCommand();
        query.CommandText = """
            WITH RECURSIVE seed(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM seed WHERE n < $size)
            INSERT INTO OperatorAudit (EventId, OccurredUtcTicks, Action, ActorAccountId, Outcome, StatusCode)
            SELECT printf('00000000-0000-4000-8001-%012x', n), $now,
                   CASE WHEN n % 2 = 0 THEN 'auth.mfa' ELSE 'auth.login' END,
                   CASE WHEN n % 2 = 0 THEN NULL ELSE $actor END,
                   CASE WHEN n % 2 = 0 THEN 'rejected' ELSE 'accepted' END,
                   CASE WHEN n % 2 = 0 THEN 401 ELSE 202 END FROM seed;
            """;
        query.Parameters.AddWithValue("$size", AuditContract.MaximumAuthenticationAttemptsWithoutSession + 1);
        query.Parameters.AddWithValue("$now", now.UtcTicks);
        query.Parameters.AddWithValue("$actor", actor.AccountId!.Value.ToString("D"));
        await query.ExecuteNonQueryAsync();
        await store.TrimAsync(default);
        query.Parameters.Clear();
        query.CommandText = "SELECT COUNT(*) FROM OperatorAudit;";
        Check((long)(await query.ExecuteScalarAsync())! == AuditContract.MaximumEntries &&
              await ReadProtectedFloorAsync(connection) == protectedFloor &&
              (await store.ReadAsync(1, null, "case.edit")).Items.Single().EventId == caseEdit &&
              (await store.ReadAsync(1, null, "backup.restore")).Items.Single().EventId == recovery,
            "Authentication without a session displaced protected history or removed a System recovery entry.");
        query.CommandText = """
            SELECT COUNT(*) FROM OperatorAudit WHERE Action IN ('auth.login','auth.mfa') AND (ActorAccountId IS NULL OR Outcome <> 'succeeded');
            """;
        Check((long)(await query.ExecuteScalarAsync())! == AuditContract.MaximumAuthenticationAttemptsWithoutSession,
            "The attempt bucket exceeded its capacity after known and anonymous authentication attempts.");
        query.CommandText = "SELECT COUNT(*) FROM OperatorAudit WHERE EventId IN ($attempt, $success);";
        query.Parameters.AddWithValue("$attempt", knownAttempt.ToString("D"));
        query.Parameters.AddWithValue("$success", authenticated.ToString("D"));
        Check((long)(await query.ExecuteScalarAsync())! == 1, "An incomplete challenge survived rotation or completed sign-in was removed.");
        query.CommandText = "SELECT COUNT(*) FROM OperatorAudit WHERE EventId = $success AND Outcome = 'succeeded';";
        query.Parameters.RemoveAt("$attempt");
        Check((long)(await query.ExecuteScalarAsync())! == 1, "The retained authentication row was not the verified session.");

        await using var offline = new SqliteConnection(connection.ConnectionString);
        var expiredRecovery = Guid.NewGuid();
        await OperatorAuditStore.RecordCompletedRecoveryAsync(offline, expiredRecovery, Guid.NewGuid(), now.AddTicks(-1), now, default);
        Check(await ReadProtectedFloorAsync(connection) == protectedFloor &&
              (await store.ReadAsync(1, null, "backup.restore")).Items.Single().EventId == recovery,
            "Retrying an older recovery resurrected an entry below the protected count limit.");
    }

    private static async Task<long> ReadProtectedFloorAsync(SqliteConnection connection)
    {
        await using var query = connection.CreateCommand();
        query.CommandText = """
            SELECT MIN(Sequence) FROM OperatorAudit WHERE Action NOT IN ('auth.login','auth.mfa') OR
                (ActorAccountId IS NOT NULL AND Outcome = 'succeeded');
            """;
        return (long)(await query.ExecuteScalarAsync())!;
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException("Operator audit store test: " + message);
    }

    private sealed class AuditTime(DateTimeOffset utcNow) : TimeProvider
    {
        public DateTimeOffset UtcNow { get; set; } = utcNow;
        public override DateTimeOffset GetUtcNow() => UtcNow;
    }
}
