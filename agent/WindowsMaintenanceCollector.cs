using SentinelAI.Contracts.EndpointTelemetry;
using SentinelAI.Contracts.WindowsMaintenance;
using static SentinelAI.Agent.BoundedTelemetryReads;

namespace SentinelAI.Agent;

public sealed record WindowsBootObservation(string Availability, DateTimeOffset? LastBootUtc = null);

public interface IWindowsMaintenanceSource
{
    MissingWindowsUpdates ReadMissingUpdates(DateTimeOffset collectedUtc);
    WindowsUpdateFailures ReadFailures(DateTimeOffset collectedUtc);
    PendingRebootTelemetry ReadRestartMarkers();
    WindowsBootObservation ReadLastBoot(DateTimeOffset collectedUtc);
}

public sealed class WindowsMaintenanceCollector(
    IWindowsMaintenanceSource source, TimeProvider time, TimeSpan? deadline = null)
{
    private readonly BoundedTelemetryReads _reads = new(4);
    private readonly TimeSpan _deadline = deadline ?? EndpointTelemetryCollector.DefaultDeadline;

    public async Task<WindowsMaintenanceReport> CollectAsync(Guid endpointId, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var collectedUtc = time.GetUtcNow().ToUniversalTime();
        const string unavailable = TelemetryAvailability.Unavailable;
        var missing = _reads.Start(0, () => source.ReadMissingUpdates(collectedUtc), a => new MissingWindowsUpdates(a));
        var failures = _reads.Start(1, () => source.ReadFailures(collectedUtc), a => new WindowsUpdateFailures(a));
        var markers = _reads.Start(2, source.ReadRestartMarkers, a => new PendingRebootTelemetry(a));
        var boot = _reads.Start(3, () => source.ReadLastBoot(collectedUtc), a => new WindowsBootObservation(a));
        await WaitAsync([missing, failures, markers, boot], _deadline, time, cancellationToken).ConfigureAwait(false);

        var restartMarkers = Result(markers, new PendingRebootTelemetry(unavailable), ValidMarkers);
        var lastBoot = Result(boot, new WindowsBootObservation(unavailable), section =>
            WindowsMaintenanceContract.IsValid(new WindowsRestartObservation(unavailable, section.Availability,
                section.LastBootUtc), collectedUtc));
        return new WindowsMaintenanceReport(WindowsMaintenanceContract.CurrentSchemaVersion, endpointId, collectedUtc,
            Result(missing, new MissingWindowsUpdates(unavailable), section =>
                WindowsMaintenanceContract.IsValid(section, collectedUtc)),
            Result(failures, new WindowsUpdateFailures(unavailable), section =>
                WindowsMaintenanceContract.IsValid(section, collectedUtc)),
            new WindowsRestartObservation(restartMarkers.Availability, lastBoot.Availability, lastBoot.LastBootUtc,
                restartMarkers.ComponentBasedServicing, restartMarkers.WindowsUpdate, restartMarkers.PendingFileRenameOperations));
    }

    private static bool ValidMarkers(PendingRebootTelemetry section) =>
        EndpointTelemetryContract.IsValid(section) &&
        (section.Availability != TelemetryAvailability.Collected || section.ComponentBasedServicing.HasValue ||
         section.WindowsUpdate.HasValue || section.PendingFileRenameOperations.HasValue);
}
