using System.Security.Cryptography;
using System.Text;
using Microsoft.Data.Sqlite;
using SentinelAI.Contracts.Operations;
using SentinelAI.Core.Notifications;
using SentinelAI.Core.Persistence;

namespace SentinelAI.Core.Operations;

internal sealed partial class TicketIntegrationStore(AdminStore admins, INotificationCredentialProtection protection,
    ITicketWebhookSender sender, TimeProvider time, IHostApplicationLifetime lifetime)
{
    private const int MaximumDeliveries = OperationsContract.MaximumHistoryEntries;
    private const int MaximumDestinationLength = 2048;
    private const int MaximumProtectedCredentialBytes = 16_384;
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private readonly SemaphoreSlim _outboundGate = new(1, 1);

    private const string Schema = """
        CREATE TABLE IF NOT EXISTS TicketIntegrationPolicy (
            Singleton INTEGER NOT NULL PRIMARY KEY CHECK (Singleton = 1),
            Version INTEGER NOT NULL CHECK (Version >= 1),
            Enabled INTEGER NOT NULL CHECK (Enabled IN (0, 1)),
            DestinationOrigin TEXT,
            ProtectedDestination BLOB,
            ProtectedSecret BLOB,
            CHECK ((DestinationOrigin IS NULL) = (ProtectedDestination IS NULL)),
            CHECK (ProtectedSecret IS NULL OR ProtectedDestination IS NOT NULL),
            CHECK (Enabled = 0 OR (ProtectedDestination IS NOT NULL AND ProtectedSecret IS NOT NULL))
        );
        INSERT OR IGNORE INTO TicketIntegrationPolicy(Singleton, Version, Enabled) VALUES (1, 1, 0);
        CREATE TABLE IF NOT EXISTS TicketDeliveries (
            DeliveryId TEXT NOT NULL PRIMARY KEY,
            CaseId TEXT NOT NULL REFERENCES ResponseCases(CaseId),
            CaseVersion INTEGER NOT NULL CHECK (CaseVersion >= 1),
            PolicyVersion INTEGER NOT NULL CHECK (PolicyVersion >= 1),
            DestinationHash TEXT NOT NULL,
            Status TEXT NOT NULL CHECK (Status IN ('sending', 'delivered', 'failed', 'unknown')),
            RequestedUtcTicks INTEGER NOT NULL CHECK (RequestedUtcTicks > 0),
            CompletedUtcTicks INTEGER,
            HttpStatus INTEGER,
            UNIQUE (CaseId, DestinationHash),
            CHECK ((Status = 'sending') = (CompletedUtcTicks IS NULL)),
            CHECK (CompletedUtcTicks IS NULL OR CompletedUtcTicks >= RequestedUtcTicks)
        ) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS IX_TicketDeliveries_Requested ON TicketDeliveries(RequestedUtcTicks DESC, DeliveryId);
        """;

    internal async Task InitializeAsync(CancellationToken token)
    {
        await using var connection = await OpenAsync(token);
        using var transaction = connection.BeginTransaction(deferred: false);
        await using var schema = Command(connection, transaction, Schema);
        await schema.ExecuteNonQueryAsync(token);
        await MarkInterruptedAsync(connection, transaction, time.GetUtcNow(), token);
        await transaction.CommitAsync(token);
    }

    internal async Task<TicketIntegrationSettings> GetSettingsAsync(CancellationToken token)
    {
        await using var connection = await OpenAsync(token);
        return (await ReadPolicyAsync(connection, null, token)).Public;
    }

    internal async Task<TicketIntegrationSettings?> UpdateSettingsAsync(TicketIntegrationUpdate input, CancellationToken token)
    {
        if (input.ExpectedVersion < 1 || input.ClearDestination && input.Destination is not null ||
            input.ClearSecret && input.Secret is not null ||
            input.Destination is { } raw && !TryReadDestination(raw, out _) ||
            input.Secret is { } secret && !ValidSecret(secret))
            throw new ArgumentException("Invalid ticket integration settings.");

        if (!await _outboundGate.WaitAsync(0, token)) return null;
        try
        {
            await using var connection = await OpenAsync(token);
            using var transaction = connection.BeginTransaction(deferred: false);
            var current = await ReadPolicyAsync(connection, transaction, token);
            if (input.ExpectedVersion != current.Version || current.Version == long.MaxValue) return null;

            var destination = current.ProtectedDestination;
            var destinationOrigin = current.DestinationOrigin;
            var protectedSecret = current.ProtectedSecret;
            if (input.ClearDestination)
            {
                destination = null;
                destinationOrigin = null;
                protectedSecret = null;
            }
            else if (input.Destination is { } url && TryReadDestination(url, out var uri))
            {
                destination = Protect(uri!.AbsoluteUri);
                destinationOrigin = uri.GetLeftPart(UriPartial.Authority);
                // Credentials for a prior recipient require an explicit entry for a new destination.
                protectedSecret = null;
            }
            if (input.ClearSecret) protectedSecret = null;
            if (input.Secret is { } replacement)
            {
                if (destination is null) throw new ArgumentException("A ticket webhook destination is required.");
                protectedSecret = Protect(replacement);
            }
            if (input.Enabled && (destination is null || protectedSecret is null || !protection.IsSupported))
                throw new ArgumentException("An HTTPS destination and signing secret are required to enable ticket delivery.");

            await using var update = Command(connection, transaction, """
                UPDATE TicketIntegrationPolicy SET Version=Version+1, Enabled=$enabled, DestinationOrigin=$origin,
                    ProtectedDestination=$destination, ProtectedSecret=$secret WHERE Singleton=1;
                """, ("$enabled", input.Enabled ? 1 : 0), ("$origin", destinationOrigin),
                ("$destination", destination), ("$secret", protectedSecret));
            await update.ExecuteNonQueryAsync(token);
            await transaction.CommitAsync(token);
            return new(current.Version + 1, input.Enabled, destinationOrigin, protectedSecret is not null);
        }
        finally { _outboundGate.Release(); }
    }

    private byte[] Protect(string value)
    {
        if (!protection.IsSupported) throw new ArgumentException("Ticket integration credentials are unavailable.");
        var bytes = StrictUtf8.GetBytes(value);
        try
        {
            var protectedBytes = protection.Protect(bytes);
            if (protectedBytes.Length is < 1 or > MaximumProtectedCredentialBytes)
                throw new ArgumentException("Ticket integration credentials are unavailable.");
            return protectedBytes;
        }
        catch (CryptographicException) { throw new ArgumentException("Ticket integration credentials are unavailable."); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    private static bool ValidSecret(string value)
    {
        if (value.Length is < 1 or > 512 || value.Any(char.IsControl)) return false;
        try { return StrictUtf8.GetByteCount(value) is >= 16 and <= 512; }
        catch (EncoderFallbackException) { return false; }
    }

    private static bool TryReadDestination(string value, out Uri? uri) =>
        Uri.TryCreate(value, UriKind.Absolute, out uri) && value.Length <= MaximumDestinationLength && value == value.Trim() &&
        NotificationNetwork.IsValidWebhookUri(uri) && uri.AbsoluteUri.Length <= MaximumDestinationLength &&
        OperationsContract.IsValid(new TicketIntegrationSettings(1, false, uri.GetLeftPart(UriPartial.Authority), false));

    private sealed record Policy(long Version, bool Enabled, string? DestinationOrigin, byte[]? ProtectedDestination, byte[]? ProtectedSecret)
    {
        public TicketIntegrationSettings Public => new(Version, Enabled, DestinationOrigin, ProtectedSecret is not null);
    }

    private static async Task<Policy> ReadPolicyAsync(SqliteConnection connection, SqliteTransaction? transaction, CancellationToken token)
    {
        await using var query = Command(connection, transaction, """
            SELECT Version, Enabled, DestinationOrigin, ProtectedDestination, ProtectedSecret
            FROM TicketIntegrationPolicy WHERE Singleton=1;
            """);
        await using var row = await query.ExecuteReaderAsync(token);
        if (!await row.ReadAsync(token)) throw new InvalidDataException("Ticket integration policy is unavailable.");
        return new(row.GetInt64(0), row.GetBoolean(1), row.IsDBNull(2) ? null : row.GetString(2),
            row.IsDBNull(3) ? null : (byte[])row[3], row.IsDBNull(4) ? null : (byte[])row[4]);
    }

    private async Task<SqliteConnection> OpenAsync(CancellationToken token)
    {
        var connection = new SqliteConnection(new SqliteConnectionStringBuilder
        { DataSource = admins.DatabasePath, Mode = SqliteOpenMode.ReadWrite, ForeignKeys = true, DefaultTimeout = 5 }.ToString());
        try { await connection.OpenAsync(token); return connection; }
        catch { await connection.DisposeAsync(); throw; }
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
