using Microsoft.Data.Sqlite;

namespace SentinelAI.Core.Auditing;

internal sealed class OperatorAuditRetentionWorker(OperatorAuditStore audit, TimeProvider time,
    ILogger<OperatorAuditRetentionWorker> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromHours(1), time);
        while (await timer.WaitForNextTickAsync(stoppingToken))
        {
            try { await audit.TrimAsync(stoppingToken); }
            catch (Exception exception) when (exception is SqliteException or IOException or UnauthorizedAccessException)
            {
                logger.LogWarning("Unable to prune expired operator audit entries.");
            }
        }
    }
}
