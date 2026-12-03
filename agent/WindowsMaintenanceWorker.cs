using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using SentinelAI.Contracts.WindowsMaintenance;

namespace SentinelAI.Agent;

public interface IWindowsMaintenanceUploader
{
    Task<TelemetryUploadOutcome> SendAsync(WindowsMaintenanceReport report, EnrollmentState enrollment,
        CancellationToken cancellationToken);
}

public sealed class HttpWindowsMaintenanceUploader(HttpClient httpClient, AgentOptions options) : IWindowsMaintenanceUploader
{
    public Task<TelemetryUploadOutcome> SendAsync(WindowsMaintenanceReport report, EnrollmentState enrollment,
        CancellationToken cancellationToken) =>
        TelemetryReportUpload.SendAsync(httpClient, options.WindowsMaintenanceUrl, report, WindowsMaintenanceContract.Json,
            enrollment, cancellationToken);
}

/// <summary>Independently collects Windows maintenance observations for an acknowledged Agent link.</summary>
public sealed class WindowsMaintenanceWorker(
    AgentLink link,
    WindowsMaintenanceCollector collector,
    IWindowsMaintenanceUploader uploader,
    TimeProvider time,
    ILogger<WindowsMaintenanceWorker> logger) : BackgroundService
{
    private static readonly TimeSpan CollectionInterval = TimeSpan.FromHours(6);
    private static readonly TimeSpan RetryInterval = TimeSpan.FromMinutes(5);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        Guid? endpointId = null;
        WindowsMaintenanceReport? report = null;
        long collectedAt = 0;
        long? attemptedAt = null;
        var delay = TimeSpan.Zero;

        while (!stoppingToken.IsCancellationRequested)
        {
            var changed = link.Changed;
            var enrollment = link.Current;
            if (enrollment is null)
            {
                await changed.WaitAsync(stoppingToken).ConfigureAwait(false);
                continue;
            }

            if (endpointId != enrollment.EndpointId)
            {
                endpointId = enrollment.EndpointId;
                attemptedAt = null;
                report = null;
            }

            var remaining = attemptedAt is { } last ? delay - time.GetElapsedTime(last) : TimeSpan.Zero;
            if (remaining > TimeSpan.Zero)
            {
                using var wait = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
                await Task.WhenAny(Task.Delay(remaining, time, wait.Token),
                    changed.WaitAsync(wait.Token)).ConfigureAwait(false);
                await wait.CancelAsync().ConfigureAwait(false);
                continue;
            }

            try
            {
                // Retry the existing observation on transient delivery errors. Avoid repeating a catalog query
                // on each failed HTTP attempt, and replace the observation when the next collection is due.
                if (report is null || time.GetElapsedTime(collectedAt) >= CollectionInterval)
                {
                    collectedAt = time.GetTimestamp();
                    report = await collector.CollectAsync(enrollment.EndpointId, stoppingToken).ConfigureAwait(false);
                }

                if (link.Current is not { } current || current.EndpointId != enrollment.EndpointId)
                {
                    continue;
                }

                var outcome = await uploader.SendAsync(report, current, stoppingToken).ConfigureAwait(false);
                delay = outcome.Result == UploadResult.Failed ? RetryInterval : CollectionInterval;
                if (outcome.Result == UploadResult.Failed)
                {
                    logger.LogWarning("Windows maintenance delivery failed with HTTP {StatusCode}", outcome.StatusCode);
                }
                else if (outcome.Result == UploadResult.Incompatible)
                {
                    logger.LogDebug("Windows maintenance delivery was rejected with HTTP {StatusCode}", outcome.StatusCode);
                }
            }
            catch (Exception exception) when (exception is not OperationCanceledException || !stoppingToken.IsCancellationRequested)
            {
                logger.LogWarning("Windows maintenance observation or delivery failed");
                delay = RetryInterval;
            }

            attemptedAt = time.GetTimestamp();
        }
    }
}
