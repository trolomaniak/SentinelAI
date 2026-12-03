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

public sealed class WindowsMaintenanceCollector
{
    private readonly IWindowsMaintenanceSource _source;
    private readonly TimeProvider _time;
    private readonly WindowsMaintenanceSnapshotReader? _snapshotReader;
    private readonly TimeSpan _deadline;
    private readonly BoundedTelemetryReads _reads = new(4);

    public WindowsMaintenanceCollector(IWindowsMaintenanceSource source, TimeProvider time, TimeSpan? deadline = null)
        : this(source, time, null, deadline)
    {
    }

    internal WindowsMaintenanceCollector(IWindowsMaintenanceSource source, TimeProvider time,
        WindowsMaintenanceSnapshotReader? snapshotReader, TimeSpan? deadline = null)
    {
        _source = source;
        _time = time;
        _snapshotReader = snapshotReader;
        _deadline = deadline ?? EndpointTelemetryCollector.DefaultDeadline;
    }

    internal bool UsesProtectedSnapshot => _snapshotReader is not null;

    internal async Task<WindowsMaintenanceUpdateSnapshot?> ReadProtectedSnapshotAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (_snapshotReader is null) return null;
        // This slot is used for the Windows Update catalog only when running without an installed snapshot reader.
        var read = _reads.Start(0, _snapshotReader.Read, _ => null);
        await WaitAsync([read], _deadline, _time, cancellationToken).ConfigureAwait(false);
        return read.IsCompletedSuccessfully && read.Result is { } snapshot && snapshot.CollectedUtc <= _time.GetUtcNow()
            ? snapshot : null;
    }

    public async Task<WindowsMaintenanceReport> CollectAsync(Guid endpointId, CancellationToken cancellationToken)
    {
        var snapshot = await ReadProtectedSnapshotAsync(cancellationToken).ConfigureAwait(false);
        return await CollectAsync(endpointId, snapshot, cancellationToken).ConfigureAwait(false);
    }

    internal async Task<WindowsMaintenanceReport> CollectAsync(Guid endpointId, WindowsMaintenanceUpdateSnapshot? snapshot,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var collectedUtc = _time.GetUtcNow().ToUniversalTime();
        if (snapshot?.CollectedUtc > collectedUtc) snapshot = null;
        var updatesCollectedUtc = snapshot?.CollectedUtc;
        const string unavailable = TelemetryAvailability.Unavailable;
        var missing = UsesProtectedSnapshot
            ? Task.FromResult(snapshot?.MissingUpdates)
            : _reads.Start(0, () => _source.ReadMissingUpdates(collectedUtc), a => new MissingWindowsUpdates(a));
        var failures = UsesProtectedSnapshot
            ? Task.FromResult(snapshot?.Failures)
            : _reads.Start(1, () => _source.ReadFailures(collectedUtc), a => new WindowsUpdateFailures(a));
        var markers = _reads.Start(2, _source.ReadRestartMarkers, a => new PendingRebootTelemetry(a));
        var boot = _reads.Start(3, () => _source.ReadLastBoot(collectedUtc), a => new WindowsBootObservation(a));
        await WaitAsync([missing, failures, markers, boot], _deadline, _time, cancellationToken).ConfigureAwait(false);

        var restartMarkers = Result(markers, new PendingRebootTelemetry(unavailable), ValidMarkers);
        var lastBoot = Result(boot, new WindowsBootObservation(unavailable), section =>
            WindowsMaintenanceContract.IsValid(new WindowsRestartObservation(unavailable, section.Availability,
                section.LastBootUtc), collectedUtc));
        return new WindowsMaintenanceReport(WindowsMaintenanceContract.CurrentSchemaVersion, endpointId, collectedUtc,
            Result(missing, new MissingWindowsUpdates(unavailable), section =>
                WindowsMaintenanceContract.IsValid(section, updatesCollectedUtc ?? collectedUtc)),
            Result(failures, new WindowsUpdateFailures(unavailable), section =>
                WindowsMaintenanceContract.IsValid(section, updatesCollectedUtc ?? collectedUtc)),
            new WindowsRestartObservation(restartMarkers.Availability, lastBoot.Availability, lastBoot.LastBootUtc,
                restartMarkers.ComponentBasedServicing, restartMarkers.WindowsUpdate, restartMarkers.PendingFileRenameOperations),
            updatesCollectedUtc);
    }

    private static bool ValidMarkers(PendingRebootTelemetry section) =>
        EndpointTelemetryContract.IsValid(section) &&
        (section.Availability != TelemetryAvailability.Collected || section.ComponentBasedServicing.HasValue ||
         section.WindowsUpdate.HasValue || section.PendingFileRenameOperations.HasValue);
}
