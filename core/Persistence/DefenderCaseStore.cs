using Microsoft.Data.Sqlite;
using SentinelAI.Contracts.DefenderDetections;

namespace SentinelAI.Core.Persistence;

internal enum DefenderCaseCreateOutcome { Created, Existing, NotFound, Capacity }

internal sealed record DefenderCaseCreateResult(DefenderCaseCreateOutcome Outcome, DefenderCaseReference? Case = null);

/// <summary>One durable local case per Defender detection on an enrolled endpoint.</summary>
internal sealed class DefenderCaseStore(AdminStore admins, SecurityEventRetention retention, TimeProvider time)
{
    internal async Task InitializeAsync(CancellationToken cancellationToken = default)
    {
        await using var connection = CreateConnection();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction(deferred: false);
        await using var create = connection.CreateCommand();
        create.Transaction = transaction;
        create.CommandText = """
            CREATE TABLE IF NOT EXISTS ResponseCases (
                CaseId TEXT NOT NULL PRIMARY KEY,
                CreatedUtcTicks INTEGER NOT NULL,
                CreatedBy TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS DefenderCaseLinks (
                EndpointId TEXT NOT NULL,
                DetectionId TEXT NOT NULL,
                CaseId TEXT NOT NULL UNIQUE REFERENCES ResponseCases(CaseId),
                PRIMARY KEY (EndpointId, DetectionId)
            );
            """;
        await create.ExecuteNonQueryAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);
    }

    internal async Task<DefenderCaseCreateResult> CreateAsync(Guid endpointId, Guid detectionId, string actor,
        CancellationToken cancellationToken = default)
    {
        if (endpointId == Guid.Empty || detectionId == Guid.Empty)
            return new(DefenderCaseCreateOutcome.NotFound);
        ArgumentException.ThrowIfNullOrWhiteSpace(actor);

        await using var connection = CreateConnection();
        await connection.OpenAsync(cancellationToken);
        // Serializes first creation and retirement with the eligibility checks and writes.
        using var transaction = connection.BeginTransaction(deferred: false);
        if (!await DefenderResponseReadStore.IsActiveEndpointAsync(connection, transaction, endpointId, cancellationToken))
            return new(DefenderCaseCreateOutcome.NotFound);
        if (await FindAsync(connection, transaction, endpointId, detectionId, cancellationToken) is { } existing)
            return new(DefenderCaseCreateOutcome.Existing, existing);

        var now = time.GetUtcNow().ToUniversalTime();
        var cutoff = now.UtcTicks - retention.MaxAge.Ticks;
        if (!await DefenderResponseReadStore.HasRetainedEventsAsync(connection, transaction, endpointId, detectionId,
                cutoff, cancellationToken))
            return new(DefenderCaseCreateOutcome.NotFound);

        await using (var count = connection.CreateCommand())
        {
            count.Transaction = transaction;
            count.CommandText = "SELECT COUNT(*) FROM ResponseCases;";
            if ((long)(await count.ExecuteScalarAsync(cancellationToken))! >= DefenderResponseContract.MaximumCases)
                return new(DefenderCaseCreateOutcome.Capacity);
        }

        var created = new DefenderCaseReference(Guid.NewGuid(), now);
        await using (var insert = connection.CreateCommand())
        {
            insert.Transaction = transaction;
            insert.CommandText = """
                INSERT INTO ResponseCases (CaseId, CreatedUtcTicks, CreatedBy)
                VALUES ($case, $created, $actor);
                INSERT INTO DefenderCaseLinks (EndpointId, DetectionId, CaseId)
                VALUES ($endpoint, $detection, $case);
                """;
            insert.Parameters.AddWithValue("$case", created.CaseId.ToString("D"));
            insert.Parameters.AddWithValue("$created", created.CreatedUtc.UtcTicks);
            insert.Parameters.AddWithValue("$actor", actor);
            insert.Parameters.AddWithValue("$endpoint", endpointId.ToString("D"));
            insert.Parameters.AddWithValue("$detection", detectionId.ToString("D"));
            await insert.ExecuteNonQueryAsync(cancellationToken);
        }
        await transaction.CommitAsync(cancellationToken);
        return new(DefenderCaseCreateOutcome.Created, created);
    }

    internal static async Task<DefenderCaseReference?> FindAsync(SqliteConnection connection, SqliteTransaction transaction,
        Guid endpointId, Guid detectionId, CancellationToken cancellationToken)
    {
        await using var query = connection.CreateCommand();
        query.Transaction = transaction;
        query.CommandText = """
            SELECT c.CaseId, c.CreatedUtcTicks
            FROM DefenderCaseLinks AS l
            JOIN ResponseCases AS c ON c.CaseId = l.CaseId
            WHERE l.EndpointId = $endpoint AND l.DetectionId = $detection;
            """;
        query.Parameters.AddWithValue("$endpoint", endpointId.ToString("D"));
        query.Parameters.AddWithValue("$detection", detectionId.ToString("D"));
        await using var reader = await query.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken)
            ? new DefenderCaseReference(Guid.ParseExact(reader.GetString(0), "D"), new DateTimeOffset(reader.GetInt64(1), TimeSpan.Zero))
            : null;
    }

    private SqliteConnection CreateConnection() => new(new SqliteConnectionStringBuilder
    {
        DataSource = admins.DatabasePath,
        Mode = SqliteOpenMode.ReadWrite,
        ForeignKeys = true,
        DefaultTimeout = 30
    }.ToString());
}
