using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using SentinelAI.Contracts.EndpointTelemetry;
using SentinelAI.Contracts.Enrollment;
using SentinelAI.Contracts.WindowsControls;
using SentinelAI.Core;
using SentinelAI.Core.Auditing;
using SentinelAI.Core.Backups;
using SentinelAI.Core.Persistence;
using SentinelAI.Core.Recovery;

internal static class LocalAdministratorHistoryTests
{
    private const string FirstSid = "S-1-5-21-1700-1700-1700-1000";
    private const string SecondSid = "S-1-5-21-1700-1700-1700-1001";
    private const string ThirdSid = "S-1-5-21-1700-1700-1700-1002";
    private const string Unavailable = TelemetryAvailability.Unavailable;
    private const string Collected = TelemetryAvailability.Collected;

    internal static async Task RunAsync()
    {
        var directory = Directory.CreateTempSubdirectory("sentinelai-local-admin-history-");
        try
        {
            var clock = new TestClock(DateTimeOffset.UtcNow.AddDays(-2));
            await using var core = CoreHost.Build([$"--SentinelAI:DataDirectory={directory.FullName}", "--urls=http://127.0.0.1:0"],
                builder =>
                {
                    builder.Logging.ClearProviders();
                    builder.Services.AddSingleton<TimeProvider>(clock);
                });
            await core.StartAsync();
            var enrollments = core.Services.GetRequiredService<EnrollmentStore>();
            var ticket = await enrollments.IssueTokenAsync();
            var enrollment = await enrollments.TryEnrollAsync(new EnrollmentRequest(Guid.NewGuid(), ticket.Token));
            var endpoint = enrollment.Response?.EndpointId ?? throw new InvalidOperationException("Synthetic enrollment failed.");
            var telemetry = core.Services.GetRequiredService<EndpointTelemetryStore>();
            var reads = core.Services.GetRequiredService<WindowsControlsReadStore>();
            var database = core.Services.GetRequiredService<AdminStore>().DatabasePath;

            var first = Sample(endpoint, clock.UtcNow.AddMinutes(-1), [FirstSid, SecondSid]);
            Check(await telemetry.RecordLatestAsync(first), "A legacy telemetry report was not accepted.");
            var original = await ReadAsync();
            Check(original is { Freshness: "missing", HistoryCoverage: "partial", Total: 0 },
                "The first complete list fabricated a comparison or additional controls.");

            clock.Advance(TimeSpan.FromMinutes(10));
            var second = Sample(endpoint, clock.UtcNow.AddMinutes(-1), [ThirdSid, SecondSid]);
            Check(await telemetry.RecordLatestAsync(second), "A complete replacement report was not accepted.");
            var changed = await ReadAsync();
            Check(changed is { Freshness: "missing", HistoryCoverage: "continuous", Total: 1 } &&
                changed.Changes[0] is { AddedSids: [ThirdSid], RemovedSids: [FirstSid] } &&
                changed.Changes[0].PreviousCollectedUtc == first.CollectedUtc &&
                changed.Changes[0].CollectedUtc == second.CollectedUtc && changed.Changes[0].ReceivedUtc == clock.UtcNow,
                "The observed differences lost their ordered membership or interval timestamps.");
            Check(!await telemetry.RecordLatestAsync(first) && !await telemetry.RecordLatestAsync(second) &&
                (await ReadAsync()).Total == 1, "An older or equal observation changed history.");

            clock.Advance(TimeSpan.FromMinutes(10));
            var sameMembership = second with { CollectedUtc = clock.UtcNow.AddMinutes(-1), LocalAdministrators =
                new(Collected, 2, [new(SecondSid, "local", "user"), new(ThirdSid, "domain", "group")]) };
            Check(await telemetry.RecordLatestAsync(sameMembership) &&
                await ReadAsync() is { HistoryCoverage: "continuous", Total: 1 },
                "Ordering and classification produced a false membership change.");

            await using (var connection = await OpenAsync(database))
            await using (var legacy = connection.CreateCommand())
            {
                legacy.CommandText = "UPDATE EndpointSecurityTelemetry SET ReceivedUtcTicks = $invalid WHERE EndpointId = $endpoint;";
                legacy.Parameters.AddWithValue("$invalid", long.MaxValue);
                legacy.Parameters.AddWithValue("$endpoint", endpoint.ToString("D"));
                await legacy.ExecuteNonQueryAsync();
            }
            await WriteNextAsync([SecondSid, ThirdSid]);
            Check(await ReadAsync() is { HistoryCoverage: "partial", Total: 1 },
                "An invalid legacy receipt blocked a new report or fabricated a membership difference.");

            await WriteNextAsync([SecondSid, "S-1-5-21-1700-1700-1700-01002"]);
            Check(await ReadAsync() is { HistoryCoverage: "partial", Total: 1 },
                "A noncanonical spelling created a false membership difference.");

            clock.Advance(TimeSpan.FromMinutes(10));
            var partial = Sample(endpoint, clock.UtcNow.AddMinutes(-1), Enumerable.Range(1, 64)
                .Select(index => $"S-1-5-21-1700-1700-1700-{index + 2000}").ToArray());
            Check(await telemetry.RecordLatestAsync(partial with
                { LocalAdministrators = partial.LocalAdministrators with { MemberCount = 65 } }) &&
                await ReadAsync() is { HistoryCoverage: "partial", Total: 1 },
                "A truncated list was treated as a complete membership measurement.");
            await WriteNextAsync([FirstSid]);
            Check(await ReadAsync() is { HistoryCoverage: "partial", Total: 1 },
                "A complete list fabricated changes across an incomplete observation.");
            await WriteNextAsync([SecondSid]);
            Check(await ReadAsync() is { HistoryCoverage: "continuous", Total: 2 },
                "The complete observation after a gap did not become the next baseline.");

            clock.Advance(TimeSpan.FromHours(4));
            await WriteNextAsync([ThirdSid]);
            Check(await ReadAsync() is { HistoryCoverage: "partial", Total: 2 }, "A long observation gap generated a change.");
            clock.Advance(TimeSpan.FromMinutes(10));
            Check(await telemetry.RecordLatestAsync(Sample(endpoint, clock.UtcNow.AddMinutes(2), [FirstSid])) &&
                await ReadAsync() is { HistoryCoverage: "partial", Total: 2 },
                "A tolerated future-dated Agent timestamp supplied trusted membership history.");
            await WriteNextAsync([SecondSid]);
            Check(await ReadAsync() is { HistoryCoverage: "partial", Total: 2 },
                "A future-at-receipt observation became the next baseline.");

            // The staged database already marks the reset before Core can receive another report.
            await using (var connection = await OpenAsync(database))
            {
                using var transaction = connection.BeginTransaction(deferred: false);
                // The restore clock can lag behind retained timestamps after a system clock adjustment.
                await LocalAdministratorHistory.PrepareForRecoveryAsync(connection, transaction, clock.UtcNow.AddMinutes(-2), default);
                transaction.Commit();
            }
            await WriteNextAsync([ThirdSid]);
            Check(await ReadAsync() is { HistoryCoverage: "partial", Total: 2 }, "Restored data supplied a false comparison after clock rollback and before audit commit.");
            await WriteNextAsync([FirstSid]);
            Check(await ReadAsync() is { HistoryCoverage: "continuous", Total: 3 }, "Fresh measurements did not resume comparison after restore.");

            await using (var connection = new SqliteConnection(ConnectionString(database)))
                await OperatorAuditStore.RecordCompletedRecoveryAsync(connection, Guid.NewGuid(), Guid.NewGuid(),
                    clock.UtcNow, clock.UtcNow, default);
            Check((await ReadAsync()).HistoryCoverage == "partial", "A later committed restore left the earlier comparison current.");
            await WriteNextAsync([SecondSid]);
            Check(await ReadAsync() is { HistoryCoverage: "partial", Total: 3 }, "A known restore boundary did not reset the baseline.");
            await WriteNextAsync([FirstSid]);

            for (var index = 0; index < LocalAdministratorHistory.MaximumChangesPerEndpoint + 2; index++)
                await WriteNextAsync(index % 2 == 0 ? [SecondSid] : [FirstSid]);
            var page = await reads.GetAsync(endpoint, 1, 1, default);
            Check(page is { HistoryCoverage: "continuous", Total: LocalAdministratorHistory.MaximumChangesPerEndpoint, Changes.Count: 1 }
                && WindowsControlContract.IsValid(page) && page.Changes[0].CollectedUtc < (await ReadAsync()).Changes[0].CollectedUtc,
                "Bounded history lost its count, ordering or page size.");

            await VerifyBackupAsync(core.Services.GetRequiredService<AdminStore>(), directory.FullName);
            clock.Advance(TimeSpan.FromDays(31));
            Check(await ReadAsync() is { HistoryCoverage: "partial", Total: 0 },
                "Old membership evidence escaped the read-retention cutoff.");
            await WriteNextAsync([ThirdSid]);
            await using (var pruned = await OpenAsync(database))
            await using (var count = pruned.CreateCommand())
            {
                count.CommandText = "SELECT COUNT(*) FROM LocalAdministratorChanges;";
                Check(await count.ExecuteScalarAsync() is 0L, "Expired history was not pruned from the database.");
            }
            await core.StopAsync();

            async Task<WindowsControlView> ReadAsync() => await reads.GetAsync(endpoint, 0, 25, default) is { } view &&
                WindowsControlContract.IsValid(view) ? view : throw new InvalidOperationException("Invalid Windows controls history.");

            async Task WriteNextAsync(string[] sids)
            {
                clock.Advance(TimeSpan.FromMinutes(10));
                Check(await telemetry.RecordLatestAsync(Sample(endpoint, clock.UtcNow.AddMinutes(-1), sids)),
                    "The newest synthetic observation was not stored.");
            }
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            directory.Delete(recursive: true);
        }
        Console.WriteLine("Local administrator history tests passed (complete samples, gaps, rollback and recovery, sparse paging, retention and backup compatibility).");
    }

    private static EndpointTelemetryReport Sample(Guid endpoint, DateTimeOffset collected, string[] sids) =>
        new(1, endpoint, collected, new(Unavailable), new(Unavailable), new(Unavailable),
            new(Collected, sids.Length, sids.Select(sid => new LocalAdministratorMember(sid)).ToArray()),
            new(Unavailable, Unavailable), new(Unavailable), new(Unavailable), new(Unavailable));

    private static async Task VerifyBackupAsync(AdminStore admins, string directory)
    {
        var current = Path.Combine(directory, "synthetic-current.db");
        var old = Path.Combine(directory, "synthetic-old.db");
        var invalid = Path.Combine(directory, "synthetic-invalid.db");
        await new SqliteBackupSnapshotSource(admins).CreateAsync(current, default);
        File.Copy(current, old);
        File.Copy(current, invalid);
        await using (var previous = await OpenAsync(old))
        await using (var damaged = await OpenAsync(invalid))
        {
            await using var remove = previous.CreateCommand();
            remove.CommandText = "DROP TABLE LocalAdministratorChanges; DROP TABLE LocalAdministratorContinuity; DROP TABLE LocalAdministratorRecovery;";
            await remove.ExecuteNonQueryAsync();
            await using var corrupt = damaged.CreateCommand();
            corrupt.CommandText = "UPDATE LocalAdministratorChanges SET AddedSidsJson = RemovedSidsJson;";
            await corrupt.ExecuteNonQueryAsync();
        }
        _ = await CoreBackupDatabase.InspectAsync(old, default);
        _ = await CoreBackupDatabase.InspectAsync(current, default);
        try
        {
            _ = await CoreBackupDatabase.InspectAsync(invalid, default);
        }
        catch (InvalidDataException)
        {
            return;
        }
        throw new InvalidOperationException("The backup inspector accepted contradictory membership changes.");
    }

    private static string ConnectionString(string path) => new SqliteConnectionStringBuilder
        { DataSource = path, Pooling = false, ForeignKeys = true }.ToString();

    private static async Task<SqliteConnection> OpenAsync(string path)
    {
        var connection = new SqliteConnection(ConnectionString(path));
        await connection.OpenAsync();
        return connection;
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private sealed class TestClock(DateTimeOffset now) : TimeProvider
    {
        internal DateTimeOffset UtcNow { get; private set; } = now;
        public override DateTimeOffset GetUtcNow() => UtcNow;
        internal void Advance(TimeSpan interval) => UtcNow += interval;
    }
}
