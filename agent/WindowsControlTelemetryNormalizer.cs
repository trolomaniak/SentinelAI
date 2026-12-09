using SentinelAI.Contracts.EndpointTelemetry;
using SentinelAI.Contracts.WindowsControls;

namespace SentinelAI.Agent;

internal static class WindowsControlTelemetryNormalizer
{
    // The Defender provider lists all configured rules, whereas SentinelAI retains only the selected controls.
    internal const int MaximumAsrEntries = 128;
    private const int MaximumDeviceGuardServices = 32;
    private const uint TbsTpmNotFound = 0x8028400F;
    private const uint TbsAccessDenied = 0x80284012;

    internal static AsrTelemetry Asr(object? rawIds, object? rawActions)
    {
        if (rawIds is not Array { Rank: 1, Length: <= MaximumAsrEntries } ids ||
            rawActions is not Array { Rank: 1 } actions || ids.Length != actions.Length)
            return new(TelemetryAvailability.Unavailable);

        var modes = new Dictionary<Guid, string?>(ids.Length);
        var firstId = ids.GetLowerBound(0);
        var firstAction = actions.GetLowerBound(0);
        for (var index = 0; index < ids.Length; index++)
        {
            if (ids.GetValue(firstId + index) is not string { Length: 36 or 38 } text ||
                !Guid.TryParse(text, out var id) || id == Guid.Empty ||
                !modes.TryAdd(id, AsrMode(actions.GetValue(firstAction + index))))
                return new(TelemetryAvailability.Unavailable);
        }

        var rules = WindowsControlContract.SelectedAsrRuleIds.Select(id =>
            new AsrRuleObservation(id, modes.TryGetValue(Guid.ParseExact(id, "D"), out var mode) ? mode : "notConfigured"));
        return new(TelemetryAvailability.Collected, Array.AsReadOnly(rules.ToArray()));
    }

    private static string? AsrMode(object? mode) => EndpointTelemetryNormalizer.AsInteger(mode) switch
    {
        0 => "disabled",
        1 => "block",
        2 => "audit",
        6 => "warn",
        _ => null
    };

    internal static bool? SecureBoot(object? registryValue) => registryValue switch
    {
        0 => false,
        1 => true,
        _ => null
    };

    internal static TpmTelemetry Tpm(uint result, uint version) => result switch
    {
        0 => new(TelemetryAvailability.Collected, true, version switch { 1 => "1.2", 2 => "2.0", _ => null }),
        TbsTpmNotFound => new(TelemetryAvailability.Collected, false),
        TbsAccessDenied => new(TelemetryAvailability.AccessDenied),
        _ => new(TelemetryAvailability.Unavailable)
    };

    internal static bool? CredentialGuard(object? services)
    {
        if (services is not Array { Rank: 1, Length: <= MaximumDeviceGuardServices } values) return null;

        // Microsoft defines 0 as no services and 1 as Credential Guard; other codes describe distinct features.
        var codes = new HashSet<long>();
        foreach (var value in values)
        {
            if (EndpointTelemetryNormalizer.AsInteger(value) is not { } code || code is < 0 or > uint.MaxValue)
                return null;
            codes.Add(code);
        }
        return codes.Contains(0) && codes.Count > 1 ? null : codes.Contains(1);
    }

    internal static DefenderDefinitionsTelemetry DefenderDefinitions(object? rawVersion, object? rawUpdated, object? rawOutOfDate,
        DefenderTelemetry status, DateTimeOffset collectedUtc)
    {
        var version = rawVersion is string text && WindowsControlContract.IsDefinitionVersion(text) &&
            !text.All(c => c is '0' or '.') ? text : null;
        var sourceTime = WmiDateTime.Parse(rawUpdated);
        var updated = sourceTime > DateTimeOffset.UnixEpoch && sourceTime <= collectedUtc ? sourceTime : null;
        return new(status.Availability, version, updated, status.SignatureAgeDays, status.RunningMode,
            EndpointTelemetryNormalizer.Boolean(rawOutOfDate));
    }
}
