using System.Text.Json;
using Microsoft.Data.Sqlite;
using SentinelAI.Contracts.ResponseCases;

namespace SentinelAI.Core.Persistence;

internal sealed partial class ResponseCaseStore
{
    internal async Task<TicketAutomationPolicy> GetPolicyAsync(CancellationToken token)
    {
        await using var connection = await OpenAsync(token);
        using var transaction = connection.BeginTransaction(deferred: true);
        return await PolicyAsync(connection, transaction, token);
    }

    private static async Task<TicketAutomationPolicy> PolicyAsync(SqliteConnection connection,
        SqliteTransaction transaction, CancellationToken token)
    {
        await using var read = Command(connection, transaction, "SELECT Policy FROM TicketAutomation WHERE Singleton = 1;");
        if (await read.ExecuteScalarAsync(token) is not string json) return TicketAutomationPolicy.Default;
        var policy = JsonSerializer.Deserialize<TicketAutomationPolicy>(json);
        return policy is not null && policy.IsValid() ? policy : throw new InvalidDataException("Invalid ticket policy.");
    }

    internal async Task<TicketAutomationPolicy?> SavePolicyAsync(TicketAutomationPolicy input, CancellationToken token)
    {
        if (!input.IsValid()) throw new ArgumentException("Invalid ticket policy.", nameof(input));
        await using var connection = await OpenAsync(token);
        using var transaction = connection.BeginTransaction(deferred: false);
        var previous = await PolicyAsync(connection, transaction, token);
        if (previous.Version != input.Version) return null;
        if (previous == input) return previous;
        var policy = input with { Version = checked(input.Version + 1) };
        await using var write = Command(connection, transaction, """
            INSERT INTO TicketAutomation (Singleton, Policy) VALUES (1, $policy)
            ON CONFLICT(Singleton) DO UPDATE SET Policy = excluded.Policy;
            """, ("$policy", JsonSerializer.Serialize(policy)));
        await write.ExecuteNonQueryAsync(token);
        await transaction.CommitAsync(token);
        return policy;
    }

    private static async Task UpdateTimersAsync(SqliteConnection connection, SqliteTransaction transaction, Guid id,
        ResponseCaseSummary? previous, ResponseCaseInput input, DateTimeOffset now, CancellationToken token)
    {
        var key = id.ToString("D");
        var reset = previous is null ||
            (previous.Status is "closed" or "resolved" && input.Status is not ("closed" or "resolved"));
        var changed = !string.Equals(previous?.Owner, input.Owner, StringComparison.OrdinalIgnoreCase);
        var responded = input.Status != "open";
        if (!reset && !changed && !responded) return;
        var policy = reset ? await PolicyAsync(connection, transaction, token) : null;
        var start = policy is { Enabled: true } && input.Status is not ("closed" or "resolved");
        if (previous is null && !start && !changed) return;
        // Only a new work cycle resets absolute targets. Reassignment never buys more time.
        await using var write = Command(connection, transaction, """
            INSERT INTO TicketTimers (CaseId, AssignedTicks, StartTicks, ResponseTicks, ResolutionTicks, RespondedTicks)
            VALUES ($case, $assigned, $start, $response, $resolution, $responded)
            ON CONFLICT(CaseId) DO UPDATE SET
                AssignedTicks = CASE WHEN $changed THEN excluded.AssignedTicks ELSE AssignedTicks END,
                StartTicks = CASE WHEN $reset THEN excluded.StartTicks ELSE StartTicks END,
                ResponseTicks = CASE WHEN $reset THEN excluded.ResponseTicks ELSE ResponseTicks END,
                ResolutionTicks = CASE WHEN $reset THEN excluded.ResolutionTicks ELSE ResolutionTicks END,
                RespondedTicks = CASE WHEN $reset THEN excluded.RespondedTicks ELSE coalesce(RespondedTicks, excluded.RespondedTicks) END,
                EscalatedTicks = CASE WHEN $reset THEN NULL ELSE EscalatedTicks END;
            """, ("$case", key), ("$assigned", input.Owner is null ? null : now.UtcTicks), ("$changed", changed),
            ("$reset", reset), ("$start", start ? now.UtcTicks : null),
            ("$response", start ? now.AddMinutes(policy!.ResponseMinutes).UtcTicks : null),
            ("$resolution", start ? now.AddMinutes(policy!.ResolutionMinutes).UtcTicks : null),
            ("$responded", responded ? now.UtcTicks : null));
        await write.ExecuteNonQueryAsync(token);
    }
}
