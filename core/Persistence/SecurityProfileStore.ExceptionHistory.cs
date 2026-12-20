using System.Globalization;
using Microsoft.Data.Sqlite;
using SentinelAI.Contracts.SecurityProfiles;
using SentinelAI.Core.Reports;

namespace SentinelAI.Core.Persistence;

internal sealed partial class SecurityProfileStore
{
    internal static async Task<IReadOnlyList<ReportProfileException>> ReportExceptionsAsync(
        SqliteConnection connection, SqliteTransaction transaction, DateTimeOffset now, CancellationToken token)
    {
        await using var query = Command(connection, transaction, """
            SELECT x.EndpointId, x.RuleId, x.ExpiresOn
            FROM SecurityProfileExceptions x JOIN EndpointEnrollments e ON e.EndpointId=x.EndpointId
            WHERE e.RemovedUtcTicks IS NULL AND x.RevokedUtcTicks IS NULL AND x.GrantedUtcTicks <= $now AND x.ExpiresOn > $today
            ORDER BY x.ExpiresOn, x.EndpointId, x.RuleId LIMIT $limit;
            """, ("$now", now.UtcTicks), ("$today", Today(now).ToString(DateFormat, CultureInfo.InvariantCulture)),
            ("$limit", SecurityProfileContract.MaximumExceptions + 1));
        var result = new List<ReportProfileException>();
        await using var reader = await query.ExecuteReaderAsync(token);
        while (await reader.ReadAsync(token))
        {
            if (result.Count >= SecurityProfileContract.MaximumExceptions) throw new ReportCapacityException();
            var rule = reader.GetString(1);
            if (!SecurityProfileContract.RuleIds.Contains(rule)) throw new InvalidDataException("Invalid exception scope.");
            result.Add(new(Guid.ParseExact(reader.GetString(0), "D"), rule,
                DateOnly.ParseExact(reader.GetString(2), DateFormat, CultureInfo.InvariantCulture)));
        }
        return result;
    }

    // Record the old row before replacement, revocation or a cascading delete. The caller owns the transaction.
    private static async Task RecordExceptionsAsync(SqliteConnection connection, SqliteTransaction transaction,
        Guid profile, string? endpoint, string? rule, string operation, SecurityProfileExceptionInput? proposal,
        DateTimeOffset now, string actor, CancellationToken token)
    {
        await using var save = Command(connection, transaction, """
            INSERT INTO ProfileExceptionChanges(ChangedUtcTicks, Actor, ProfileId, EndpointId, RuleId, Operation, Previous, Current)
            SELECT $time, $actor, $profile, COALESCE(x.EndpointId, $endpoint), COALESCE(x.RuleId, $rule), $op,
                CASE WHEN x.RuleId IS NOT NULL THEN json_object('reason',x.Reason,'expiresOn',x.ExpiresOn,
                    'grantedBy',x.GrantedBy,'grantedUtcTicks',x.GrantedUtcTicks,
                    'revokedBy',x.RevokedBy,'revokedUtcTicks',x.RevokedUtcTicks) END,
                CASE WHEN $op='grant' THEN json_object('reason',$reason,'expiresOn',$expiry,
                        'grantedBy',$actor,'grantedUtcTicks',$time)
                     WHEN $op='revoke' THEN json_object('reason',x.Reason,'expiresOn',x.ExpiresOn,
                        'grantedBy',x.GrantedBy,'grantedUtcTicks',x.GrantedUtcTicks,
                        'revokedBy',$actor,'revokedUtcTicks',MAX($time,x.GrantedUtcTicks)) END
            FROM (SELECT 1) LEFT JOIN SecurityProfileExceptions x ON x.ProfileId=$profile
                AND ($endpoint IS NULL OR x.EndpointId=$endpoint) AND ($rule IS NULL OR x.RuleId=$rule)
            WHERE $op='grant' OR (x.RuleId IS NOT NULL AND ($op<>'revoke' OR x.RevokedUtcTicks IS NULL));
            DELETE FROM ProfileExceptionChanges WHERE Sequence <= (SELECT MAX(Sequence)-50000 FROM ProfileExceptionChanges);
            """, ("$profile", Key(profile)), ("$endpoint", endpoint), ("$rule", rule), ("$op", operation),
            ("$actor", actor), ("$time", now.UtcTicks), ("$reason", proposal?.Reason),
            ("$expiry", proposal?.ExpiresOn.ToString(DateFormat, CultureInfo.InvariantCulture)));
        await save.ExecuteNonQueryAsync(token);
    }
}
