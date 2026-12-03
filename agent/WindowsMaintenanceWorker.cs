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

public sealed record WindowsMaintenanceTimings(TimeSpan CollectionInterval, TimeSpan RetryInterval, TimeSpan SnapshotPollInterval);

/// <summary>Independently collects Windows maintenance observations for an acknowledged Agent link.</summary>
public sealed class WindowsMaintenanceWorker(
    AgentLink link,
    WindowsMaintenanceCollector collector,
    IWindowsMaintenanceUploader uploader,
    TimeProvider time,
    ILogger<WindowsMaintenanceWorker> logger,
    WindowsMaintenanceTimings? timings = null) : BackgroundService
{
    private readonly WindowsMaintenanceTimings _timings =
        timings ?? new(TimeSpan.FromHours(6), TimeSpan.FromMinutes(5), TimeSpan.FromSeconds(30));

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        Guid? endpointId = null;
        WindowsMaintenanceReport? report = null;
        WindowsMaintenanceUpdateSnapshot? snapshot = null;
        long collectedAt = 0;
        long? attemptedAt = null;
        long? polledAt = null;
        UploadResult? lastResult = null;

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
                polledAt = null;
                lastResult = null;
                report = null;
                snapshot = null;
            }

            var delay = lastResult == UploadResult.Failed ? _timings.RetryInterval : _timings.CollectionInterval;
            var remaining = Remaining(attemptedAt, delay);
            // After a successful upload, a changed protected snapshot can advance the next report. Keep
            // the normal backoff for transport failures and Core versions without maintenance support.
            var canPoll = collector.UsesProtectedSnapshot &&
                (remaining <= TimeSpan.Zero || lastResult == UploadResult.Accepted);
            if (canPoll && Remaining(polledAt, _timings.SnapshotPollInterval) <= TimeSpan.Zero)
            {
                snapshot = await collector.ReadProtectedSnapshotAsync(stoppingToken).ConfigureAwait(false);
                polledAt = time.GetTimestamp();
                remaining = Remaining(attemptedAt, delay);
            }

            var snapshotChanged = collector.UsesProtectedSnapshot && report is not null &&
                snapshot?.CollectedUtc != report.UpdatesCollectedUtc;
            if (remaining > TimeSpan.Zero && !(lastResult == UploadResult.Accepted && snapshotChanged))
            {
                var untilPoll = Remaining(polledAt, _timings.SnapshotPollInterval);
                if (canPoll && untilPoll < remaining)
                    remaining = untilPoll;
                using var wait = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
                await Task.WhenAny(Task.Delay(remaining > TimeSpan.Zero ? remaining : TimeSpan.Zero, time, wait.Token),
                    changed.WaitAsync(wait.Token)).ConfigureAwait(false);
                await wait.CancelAsync().ConfigureAwait(false);
                continue;
            }

            try
            {
                // Retry existing evidence unless a newer reading or the periodic refresh is due.
                if (report is null || snapshotChanged || time.GetElapsedTime(collectedAt) >= _timings.CollectionInterval)
                {
                    collectedAt = time.GetTimestamp();
                    report = await collector.CollectAsync(enrollment.EndpointId, snapshot, stoppingToken).ConfigureAwait(false);
                    // A wall-clock correction can invalidate a previously read snapshot.
                    if (report.UpdatesCollectedUtc is null) snapshot = null;
                }

                if (link.Current is not { } current || current.EndpointId != enrollment.EndpointId)
                {
                    continue;
                }

                var outcome = await uploader.SendAsync(report, current, stoppingToken).ConfigureAwait(false);
                lastResult = outcome.Result;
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
                lastResult = UploadResult.Failed;
            }

            attemptedAt = time.GetTimestamp();
        }
    }

    private TimeSpan Remaining(long? last, TimeSpan interval) =>
        last is { } timestamp ? interval - time.GetElapsedTime(timestamp) : TimeSpan.Zero;
}
