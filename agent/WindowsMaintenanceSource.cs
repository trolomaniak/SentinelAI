using System.Globalization;
using System.Runtime.Versioning;
using SentinelAI.Contracts.EndpointTelemetry;
using SentinelAI.Contracts.WindowsMaintenance;
using SentinelAI.WindowsMaintenance;

namespace SentinelAI.Agent;

[SupportedOSPlatform("windows")]
public sealed class WindowsMaintenanceSource(WindowsEndpointTelemetrySource telemetry) : IWindowsMaintenanceSource
{
    private readonly WindowsUpdateCatalogSource _catalog = new();

    public MissingWindowsUpdates ReadMissingUpdates(DateTimeOffset collectedUtc) => _catalog.ReadMissingUpdates(collectedUtc);

    public WindowsUpdateFailures ReadFailures(DateTimeOffset collectedUtc) => _catalog.ReadFailures(collectedUtc);

    public PendingRebootTelemetry ReadRestartMarkers() => telemetry.ReadPendingReboot();

    public WindowsBootObservation ReadLastBoot(DateTimeOffset collectedUtc)
    {
        var rows = WmiQuery.Run(@"root\CIMV2", "SELECT LastBootUpTime FROM Win32_OperatingSystem",
            ["LastBootUpTime"], maximumRows: 1, packetPrivacy: false);
        var boot = rows.Count == 1 ? WmiDateTime.Parse(rows[0]["LastBootUpTime"]) : null;
        return boot is { } value && value > DateTimeOffset.UnixEpoch && value <= collectedUtc
            ? new WindowsBootObservation(TelemetryAvailability.Collected, value)
            : new WindowsBootObservation(TelemetryAvailability.Unavailable);
    }
}

internal static class WmiDateTime
{
    internal static DateTimeOffset? Parse(object? value)
    {
        // DMTF timestamp: local date and time, microseconds, then a signed UTC offset in minutes.
        if (value is not string { Length: 25 } text || text[21] is not ('+' or '-') ||
            !DateTime.TryParseExact(text.AsSpan(0, 21), "yyyyMMddHHmmss.ffffff", CultureInfo.InvariantCulture,
                DateTimeStyles.None, out var clock) ||
            !int.TryParse(text.AsSpan(22), NumberStyles.None, CultureInfo.InvariantCulture, out var minutes) || minutes > 14 * 60)
        {
            return null;
        }

        var offset = TimeSpan.FromMinutes(text[21] == '-' ? -minutes : minutes);
        try
        {
            return new DateTimeOffset(clock, offset).ToUniversalTime();
        }
        catch (ArgumentOutOfRangeException)
        {
            return null;
        }
    }
}
