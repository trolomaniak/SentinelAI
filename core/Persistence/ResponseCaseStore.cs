using System.Globalization;
using Microsoft.Data.Sqlite;
using SentinelAI.Contracts.ResponseCases;
using SentinelAI.Contracts.WindowsMaintenance;

namespace SentinelAI.Core.Persistence;

internal enum ResponseCaseWriteOutcome { Saved, Conflict, NotFound, Capacity, MissingLink }

internal sealed record ResponseCaseWriteResult(ResponseCaseWriteOutcome Outcome, ResponseCaseDetail? Detail = null);

internal sealed partial class ResponseCaseStore(AdminStore admins, TimeProvider time, RiskScoringOptions risk)
{
    private const string DateFormat = "yyyy-MM-dd";

    // Defender-origin cases predate this register and acquire details on their first edit.
    private const string CaseSelect = """
        SELECT c.CaseId, c.CreatedBy, c.CreatedUtcTicks,
               COALESCE(d.Title, 'Defender detection'),
               d.Owner, d.DueDate, COALESCE(f.Phase, d.Status, 'open'),
               COALESCE(d.Version, 1),
               COALESCE(d.UpdatedUtcTicks, c.CreatedUtcTicks) AS UpdatedUtcTicks,
               (SELECT COUNT(*) FROM ResponseCaseTasks t WHERE t.CaseId = c.CaseId AND t.Status <> 'done'),
               (SELECT COUNT(*) FROM ResponseCaseTasks t WHERE t.CaseId = c.CaseId),
               CASE WHEN COALESCE(d.Status, 'open') <> 'closed' AND
                         (d.DueDate < $today OR (d.DueDate = $today AND f.DueTimeUtc < $minute) OR EXISTS (
                             SELECT 1 FROM ResponseCaseTasks t
                             WHERE t.CaseId = c.CaseId AND t.Status <> 'done' AND t.DueDate < $today
                         ))
                    THEN 1 ELSE 0 END AS IsOverdue, f.Priority, f.Description, f.Tags, f.DueTimeUtc,
               s.AssignedTicks, s.StartTicks, s.ResponseTicks, s.ResolutionTicks, s.RespondedTicks, s.EscalatedTicks
        FROM ResponseCases c
        LEFT JOIN ResponseCaseDetails d ON d.CaseId = c.CaseId
        LEFT JOIN TicketFields f ON f.CaseId = c.CaseId
        LEFT JOIN TicketTimers s ON s.CaseId = c.CaseId
        """;

    internal async Task InitializeAsync(CancellationToken cancellationToken = default)
    {
        await using var connection = await OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction(deferred: false);
        await using var command = Command(connection, transaction, """
            CREATE TABLE IF NOT EXISTS ResponseCaseDetails (
                CaseId TEXT NOT NULL PRIMARY KEY REFERENCES ResponseCases(CaseId),
                Title TEXT NOT NULL,
                Owner TEXT,
                DueDate TEXT,
                Status TEXT NOT NULL CHECK (Status IN ('open', 'inProgress', 'closed')),
                Version INTEGER NOT NULL CHECK (Version >= 1),
                UpdatedUtcTicks INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS TicketFields (
                CaseId TEXT NOT NULL PRIMARY KEY REFERENCES ResponseCases(CaseId),
                Priority TEXT NOT NULL CHECK (Priority IN ('P1','P2','P3','P4')),
                Description TEXT NOT NULL,
                Tags TEXT NOT NULL,
                DueTimeUtc TEXT,
                Phase TEXT CHECK (Phase IN ('waiting','resolved'))
            );
            CREATE TABLE IF NOT EXISTS TicketAutomation (
                Singleton INTEGER PRIMARY KEY CHECK (Singleton = 1),
                Policy TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS TicketTimers (
                CaseId TEXT PRIMARY KEY NOT NULL REFERENCES ResponseCases(CaseId),
                AssignedTicks INTEGER,
                StartTicks INTEGER,
                ResponseTicks INTEGER,
                ResolutionTicks INTEGER,
                RespondedTicks INTEGER,
                EscalatedTicks INTEGER
            );
            CREATE TABLE IF NOT EXISTS TicketAlertCycles (
                AlertId TEXT PRIMARY KEY NOT NULL,
                SequenceId INTEGER NOT NULL,
                CaseId TEXT NOT NULL REFERENCES ResponseCases(CaseId)
            );
            CREATE TABLE IF NOT EXISTS TicketHistory (
                CaseId TEXT NOT NULL REFERENCES ResponseCases(CaseId),
                Version INTEGER NOT NULL,
                ChangedUtcTicks INTEGER NOT NULL,
                Actor TEXT,
                ChangeJson TEXT NOT NULL,
                PRIMARY KEY (CaseId, Version)
            );
            CREATE TABLE IF NOT EXISTS ResponseCaseTasks (
                TaskId TEXT NOT NULL PRIMARY KEY,
                CaseId TEXT NOT NULL REFERENCES ResponseCases(CaseId),
                Title TEXT NOT NULL,
                Owner TEXT,
                DueDate TEXT,
                Status TEXT NOT NULL CHECK (Status IN ('todo', 'inProgress', 'done')),
                CreatedUtcTicks INTEGER NOT NULL,
                UpdatedUtcTicks INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS IX_ResponseCaseTasks_Case ON ResponseCaseTasks (CaseId, Status, DueDate);
            CREATE TABLE IF NOT EXISTS ResponseCaseComments (
                CommentId TEXT NOT NULL PRIMARY KEY,
                CaseId TEXT NOT NULL REFERENCES ResponseCases(CaseId),
                CaseVersion INTEGER NOT NULL,
                Text TEXT NOT NULL,
                Author TEXT NOT NULL,
                CreatedUtcTicks INTEGER NOT NULL,
                UNIQUE (CaseId, CaseVersion)
            );
            CREATE TABLE IF NOT EXISTS ResponseCaseLinks (
                CaseId TEXT NOT NULL REFERENCES ResponseCases(CaseId),
                Kind TEXT NOT NULL CHECK (Kind IN ('endpoint', 'alert', 'risk')),
                TargetId TEXT NOT NULL,
                LinkedUtcTicks INTEGER NOT NULL,
                PRIMARY KEY (CaseId, Kind, TargetId)
            );
            CREATE INDEX IF NOT EXISTS IX_ResponseCaseLinks_Target ON ResponseCaseLinks (Kind, TargetId, CaseId);
            CREATE TABLE IF NOT EXISTS ResponseCaseVerificationRequests (
                CaseId TEXT NOT NULL,
                Kind TEXT NOT NULL DEFAULT 'alert' CHECK (Kind = 'alert'),
                AlertId TEXT NOT NULL,
                RequestedUtcTicks INTEGER NOT NULL,
                RequestedBy TEXT NOT NULL,
                BaselineCollectedUtcTicks INTEGER,
                PRIMARY KEY (CaseId, AlertId),
                FOREIGN KEY (CaseId, Kind, AlertId) REFERENCES ResponseCaseLinks(CaseId, Kind, TargetId) ON DELETE CASCADE
            );
            """);
        await command.ExecuteNonQueryAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);
    }

    internal async Task<ResponseCasePage> ListAsync(string search, string? status, bool overdue, int offset,
        int limit, CancellationToken cancellationToken = default, bool legacy = false, string? priority = null,
        string? queue = null, string? actor = null)
    {
        var now = time.GetUtcNow();
        var today = Today(now);
        await using var connection = await OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction(deferred: true);
        await using var query = Command(connection, transaction, CaseSelect + """

            ORDER BY IsOverdue DESC, UpdatedUtcTicks DESC, c.CaseId ASC
            LIMIT $maximum;
            """, ("$today", FormatDate(today)), ("$minute", legacy ? "" : Minute(now)), ("$maximum", ResponseCaseContract.MaximumCases));
        await using var reader = await query.ExecuteReaderAsync(cancellationToken);
        var items = new List<ResponseCaseSummary>(limit);
        var total = 0;
        var newlyAssigned = 0;
        var highPriority = 0;
        while (await reader.ReadAsync(cancellationToken))
        {
            var row = ReadCase(reader);
            var item = row.Summary;
            if (legacy) item = item with { Ticket = null, Status = ResponseCaseContract.LegacyStatus(item.Status) };
            if (queue is not null)
            {
                var active = item.Status is not ("resolved" or "closed");
                var mine = active && actor is not null && string.Equals(item.Owner, actor, StringComparison.OrdinalIgnoreCase);
                var assigned = mine && !reader.IsDBNull(16) && ReadUtc(reader, 16) > now.AddDays(-1);
                var high = active && item.Ticket?.Priority is "P1" or "P2";
                if (assigned) newlyAssigned++;
                if (high) highPriority++;
                if (!reader.IsDBNull(17))
                    item = item with { Sla = TicketSla.Evaluate(now, ReadUtc(reader, 17), ReadUtc(reader, 18),
                        ReadUtc(reader, 19), reader.IsDBNull(20) ? null : ReadUtc(reader, 20),
                        reader.IsDBNull(21) ? null : ReadUtc(reader, 21), item.Status) };
                var matches = queue switch
                {
                    "mine" => mine, "assigned" => assigned, "high" => high,
                    "unassigned" => active && item.Owner is null,
                    "overdue" => item.Overdue || item.Sla?.State == "overdue",
                    "atRisk" => item.Sla?.State == "atRisk",
                    _ => queue == "all"
                };
                if (!matches) continue;
            }
            if (priority is not null && (item.Ticket ?? TicketFields.Default).Priority != priority ||
                (status is not null && item.Status != status) || (overdue && !item.Overdue) ||
                !Matches(item, search) && (legacy || !row.CreatedBy.Contains(search, StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            if (total >= offset && items.Count < limit)
                items.Add(item);
            total++;
        }

        return new ResponseCasePage(today, offset, limit, total, items,
            queue is null ? null : new(newlyAssigned, highPriority));
    }

    internal async Task<ResponseCaseDetail?> FindAsync(Guid id, CancellationToken cancellationToken = default)
    {
        await using var connection = await OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction(deferred: true);
        return await ReadDetailAsync(connection, transaction, id, time.GetUtcNow(), cancellationToken);
    }

    private static bool Matches(ResponseCaseSummary item, string search)
        => search.Length == 0
            || (item.Ticket?.Tags.Contains(search, StringComparison.OrdinalIgnoreCase) ?? false)
            || (item.Ticket?.Description.Contains(search, StringComparison.OrdinalIgnoreCase) ?? false)
            || item.Title.Contains(search, StringComparison.OrdinalIgnoreCase)
            || (item.Owner?.Contains(search, StringComparison.OrdinalIgnoreCase) ?? false)
            || item.CaseId.ToString("D").Contains(search, StringComparison.OrdinalIgnoreCase);

    private static async Task<ResponseCaseDetail?> ReadDetailAsync(SqliteConnection connection,
        SqliteTransaction transaction, Guid id, DateTimeOffset now, CancellationToken cancellationToken)
    {
        var today = Today(now);
        var row = await ReadCaseAsync(connection, transaction, id, now, cancellationToken);
        if (row is null)
            return null;

        var caseId = id.ToString("D");
        DefenderCaseOrigin? defender;
        await using (var query = Command(connection, transaction, """
            SELECT EndpointId, DetectionId FROM DefenderCaseLinks WHERE CaseId = $case;
            """, ("$case", caseId)))
        await using (var reader = await query.ExecuteReaderAsync(cancellationToken))
        {
            defender = await reader.ReadAsync(cancellationToken) ? new DefenderCaseOrigin(
                ReadId(reader, 0), ReadId(reader, 1)) : null;
        }

        await using var taskQuery = Command(connection, transaction, """
            SELECT TaskId, Title, Owner, DueDate, Status, CreatedUtcTicks, UpdatedUtcTicks
            FROM ResponseCaseTasks WHERE CaseId = $case
            ORDER BY CreatedUtcTicks, TaskId
            LIMIT $limit;
            """, ("$case", caseId), ("$limit", ResponseCaseContract.MaximumTasks));
        var tasks = await ReadRowsAsync(taskQuery, reader => ReadTask(reader, today), cancellationToken);

        await using var commentQuery = Command(connection, transaction, """
            SELECT CommentId, Text, Author, CreatedUtcTicks
            FROM ResponseCaseComments WHERE CaseId = $case
            ORDER BY CaseVersion
            LIMIT $limit;
            """, ("$case", caseId), ("$limit", ResponseCaseContract.MaximumComments));
        var comments = await ReadRowsAsync(commentQuery, reader => new ResponseCaseComment(ReadId(reader, 0),
            reader.GetString(1), reader.GetString(2), ReadUtc(reader, 3)), cancellationToken);

        await using var linkQuery = Command(connection, transaction, """
            SELECT Kind, TargetId, LinkedUtcTicks
            FROM ResponseCaseLinks WHERE CaseId = $case
            ORDER BY Kind, TargetId
            LIMIT $limit;
            """, ("$case", caseId), ("$limit", ResponseCaseContract.MaximumLinks));
        var links = await ReadRowsAsync(linkQuery,
            reader => new ResponseCaseLink(reader.GetString(0), ReadId(reader, 1), ReadUtc(reader, 2)), cancellationToken);

        return new ResponseCaseDetail(row.Summary, row.CreatedBy, today, defender, tasks, comments, links);
    }

    private static async Task<CaseRow?> ReadCaseAsync(SqliteConnection connection, SqliteTransaction transaction,
        Guid id, DateTimeOffset now, CancellationToken cancellationToken)
    {
        await using var query = Command(connection, transaction, CaseSelect + """

            WHERE c.CaseId = $case;
            """, ("$case", id.ToString("D")), ("$today", FormatDate(Today(now))), ("$minute", Minute(now)));
        await using var reader = await query.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken) ? ReadCase(reader) : null;
    }

    private static CaseRow ReadCase(SqliteDataReader reader)
        => new(new ResponseCaseSummary(ReadId(reader, 0), reader.GetInt64(7), reader.GetString(3),
            ReadOptionalText(reader, 4), ReadDate(reader, 5), reader.GetString(6), ReadUtc(reader, 2),
            ReadUtc(reader, 8), reader.GetBoolean(11), reader.GetInt32(9), reader.GetInt32(10),
            reader.IsDBNull(12) ? null : new TicketFields(reader.GetString(12), reader.GetString(13),
                reader.GetString(14), ReadOptionalText(reader, 15))), reader.GetString(1));

    internal static async Task<(IReadOnlyList<WindowsMaintenancePlanCase> Cases, bool More)> ReadMaintenanceCasesAsync(
        SqliteConnection connection, SqliteTransaction transaction, Guid endpointId, DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        const int maximum = WindowsMaintenanceReadContract.MaximumRelatedCases;
        await using var query = Command(connection, transaction, CaseSelect + """

            JOIN ResponseCaseLinks l ON l.CaseId = c.CaseId AND l.Kind = 'endpoint' AND l.TargetId = $endpoint
            WHERE COALESCE(d.Status, 'open') <> 'closed'
            ORDER BY IsOverdue DESC, d.DueDate IS NULL, d.DueDate, UpdatedUtcTicks DESC, c.CaseId
            LIMIT $limit;
            """, ("$endpoint", endpointId.ToString("D")), ("$today", FormatDate(Today(now))), ("$minute", Minute(now)), ("$limit", maximum + 1));
        var cases = new List<WindowsMaintenancePlanCase>(maximum);
        await using var reader = await query.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            if (cases.Count == maximum) return (cases, true);
            var item = ReadCase(reader).Summary;
            cases.Add(new(item.CaseId, item.Title, item.Owner, item.DueDate, ResponseCaseContract.LegacyStatus(item.Status), item.OpenTaskCount));
        }

        return (cases, false);
    }

    private static ResponseTask ReadTask(SqliteDataReader reader, DateOnly today)
    {
        var dueDate = ReadDate(reader, 3);
        var status = reader.GetString(4);
        return new ResponseTask(ReadId(reader, 0), reader.GetString(1), ReadOptionalText(reader, 2), dueDate,
            status, ReadUtc(reader, 5), ReadUtc(reader, 6), status != "done" && dueDate < today);
    }

    private static async Task<List<T>> ReadRowsAsync<T>(SqliteCommand query, Func<SqliteDataReader, T> read,
        CancellationToken cancellationToken)
    {
        var rows = new List<T>();
        await using var reader = await query.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
            rows.Add(read(reader));
        return rows;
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
        foreach (var (name, value) in parameters)
            command.Parameters.AddWithValue(name, value ?? DBNull.Value);
        return command;
    }

    private static string Minute(DateTimeOffset now) => now.UtcDateTime.ToString("HH:mm", CultureInfo.InvariantCulture);
    private static DateOnly Today(DateTimeOffset now) => DateOnly.FromDateTime(now.UtcDateTime);
    private static string? FormatDate(DateOnly? date) => date?.ToString(DateFormat, CultureInfo.InvariantCulture);
    private static DateOnly? ReadDate(SqliteDataReader reader, int ordinal) => reader.IsDBNull(ordinal)
        ? null : DateOnly.ParseExact(reader.GetString(ordinal), DateFormat, CultureInfo.InvariantCulture);
    private static string? ReadOptionalText(SqliteDataReader reader, int ordinal) => reader.IsDBNull(ordinal)
        ? null : reader.GetString(ordinal);
    private static Guid ReadId(SqliteDataReader reader, int ordinal) => Guid.ParseExact(reader.GetString(ordinal), "D");
    private static DateTimeOffset ReadUtc(SqliteDataReader reader, int ordinal)
        => new(reader.GetInt64(ordinal), TimeSpan.Zero);

    private sealed record CaseRow(ResponseCaseSummary Summary, string CreatedBy);
}
