using SentinelAI.Contracts.EndpointTelemetry;
using static SentinelAI.Agent.BoundedTelemetryReads;

namespace SentinelAI.Agent;

/// <summary>
/// Reads one telemetry section each. Implementations return a section with its availability and may throw;
/// <see cref="EndpointTelemetryCollector"/> turns a failure into an Unknown section of the matching availability.
/// </summary>
public interface IEndpointTelemetrySource
{
    BitLockerTelemetry ReadBitLocker();
    AntivirusTelemetry ReadAntivirus();
    DefenderTelemetry ReadDefender();
    LocalAdministratorsTelemetry ReadLocalAdministrators();
    WindowsUpdateTelemetry ReadWindowsUpdate(DateTimeOffset collectedUtc);
    PendingRebootTelemetry ReadPendingReboot();
    SecurityServicesTelemetry ReadServices();
    InstalledSoftwareTelemetry ReadSoftware();
}

/// <summary>Non-Windows hosts provide none of the Windows sources.</summary>
public sealed class UnsupportedEndpointTelemetrySource : IEndpointTelemetrySource
{
    private const string Unsupported = TelemetryAvailability.Unsupported;
    public BitLockerTelemetry ReadBitLocker() => new(Unsupported);
    public AntivirusTelemetry ReadAntivirus() => new(Unsupported);
    public DefenderTelemetry ReadDefender() => new(Unsupported);
    public LocalAdministratorsTelemetry ReadLocalAdministrators() => new(Unsupported);
    public WindowsUpdateTelemetry ReadWindowsUpdate(DateTimeOffset collectedUtc) => new(Unsupported, Unsupported);
    public PendingRebootTelemetry ReadPendingReboot() => new(Unsupported);
    public SecurityServicesTelemetry ReadServices() => new(Unsupported);
    public InstalledSoftwareTelemetry ReadSoftware() => new(Unsupported);
}

/// <summary>
/// Collects one report. Each section is read on its own dedicated thread, and the whole collection waits at most
/// <see cref="Deadline"/>. A section that does not finish in time is reported Unavailable; its thread is kept rather
/// than abandoned and replaced, so a hung platform source occupies at most one thread per section until it returns.
/// A section that throws, or returns values the contract rejects, is reported without values.
/// </summary>
public sealed class EndpointTelemetryCollector
{
    public static readonly TimeSpan DefaultDeadline = TimeSpan.FromSeconds(30);

    private readonly IEndpointTelemetrySource _source;
    private readonly TimeProvider _time;
    private readonly BoundedTelemetryReads _reads = new(8);

    public EndpointTelemetryCollector(IEndpointTelemetrySource source, TimeProvider time, TimeSpan? deadline = null)
    {
        _source = source ?? throw new ArgumentNullException(nameof(source));
        _time = time ?? throw new ArgumentNullException(nameof(time));
        Deadline = deadline ?? DefaultDeadline;
        if (Deadline <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(deadline));
    }

    public TimeSpan Deadline { get; }

    /// <summary>Sections still running after an earlier deadline; they are reported Unavailable until they return.</summary>
    public int LingeringSections => _reads.PendingCount;

    public async Task<EndpointTelemetryReport> CollectAsync(Guid endpointId, CancellationToken cancellationToken)
    {
        if (endpointId == Guid.Empty) throw new ArgumentException("An endpoint ID is required.", nameof(endpointId));
        var collectedUtc = _time.GetUtcNow().ToUniversalTime();
        const string unavailable = TelemetryAvailability.Unavailable;
        var bitLocker = _reads.Start(0, _source.ReadBitLocker, a => new BitLockerTelemetry(a));
        var antivirus = _reads.Start(1, _source.ReadAntivirus, a => new AntivirusTelemetry(a));
        var defender = _reads.Start(2, _source.ReadDefender, a => new DefenderTelemetry(a));
        var administrators = _reads.Start(3, _source.ReadLocalAdministrators, a => new LocalAdministratorsTelemetry(a));
        var update = _reads.Start(4, () => _source.ReadWindowsUpdate(collectedUtc), a => new WindowsUpdateTelemetry(a, a));
        var reboot = _reads.Start(5, _source.ReadPendingReboot, a => new PendingRebootTelemetry(a));
        var services = _reads.Start(6, _source.ReadServices, a => new SecurityServicesTelemetry(a));
        var software = _reads.Start(7, _source.ReadSoftware, a => new InstalledSoftwareTelemetry(a));
        await WaitAsync([bitLocker, antivirus, defender, administrators, update, reboot, services, software],
            Deadline, _time, cancellationToken).ConfigureAwait(false);

        return new EndpointTelemetryReport(EndpointTelemetryContract.CurrentSchemaVersion, endpointId, collectedUtc,
            Result(bitLocker, new BitLockerTelemetry(unavailable), EndpointTelemetryContract.IsValid),
            Result(antivirus, new AntivirusTelemetry(unavailable), EndpointTelemetryContract.IsValid),
            Result(defender, new DefenderTelemetry(unavailable), EndpointTelemetryContract.IsValid),
            Result(administrators, new LocalAdministratorsTelemetry(unavailable), EndpointTelemetryContract.IsValid),
            Result(update, new WindowsUpdateTelemetry(unavailable, unavailable),
                section => EndpointTelemetryContract.IsValid(section, collectedUtc)),
            Result(reboot, new PendingRebootTelemetry(unavailable), EndpointTelemetryContract.IsValid),
            Result(services, new SecurityServicesTelemetry(unavailable), EndpointTelemetryContract.IsValid),
            Result(software, new InstalledSoftwareTelemetry(unavailable), EndpointTelemetryContract.IsValid));
    }
}
