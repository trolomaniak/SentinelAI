using System.Globalization;
using SentinelAI.Contracts.EndpointTelemetry;
using SentinelAI.Contracts.SecurityEvents;

namespace SentinelAI.Contracts.WindowsControls;

/// <summary>Optional Windows sources in the v1 Agent upload. Each source carries its own availability.</summary>
public sealed record WindowsControlTelemetry(AsrTelemetry Asr, SecureBootTelemetry SecureBoot, TpmTelemetry Tpm,
    CredentialGuardTelemetry CredentialGuard, DefenderDefinitionsTelemetry DefenderDefinitions);

public sealed record AsrTelemetry(string Availability, IReadOnlyList<AsrRuleObservation>? Rules = null);
public sealed record AsrRuleObservation(string RuleId, string? Mode = null);
public sealed record SecureBootTelemetry(string Availability, bool? Enabled = null);
public sealed record TpmTelemetry(string Availability, bool? Present = null, string? Specification = null);
public sealed record CredentialGuardTelemetry(string Availability, bool? Configured = null, bool? Running = null);
public sealed record DefenderDefinitionsTelemetry(string Availability, string? Version = null, DateTimeOffset? UpdatedUtc = null,
    int? AgeDays = null, string? RunningMode = null, bool? OutOfDate = null);

/// <summary>Observed membership differences between two complete samples of the same active endpoint.</summary>
public sealed record LocalAdministratorChange(DateTimeOffset PreviousCollectedUtc, DateTimeOffset CollectedUtc,
    DateTimeOffset ReceivedUtc, IReadOnlyList<string> AddedSids, IReadOnlyList<string> RemovedSids)
{
    public override string ToString() => nameof(LocalAdministratorChange);
}

public sealed record WindowsControlView(Guid EndpointId, DateTimeOffset GeneratedUtc, string Freshness,
    DateTimeOffset? CollectedUtc, DateTimeOffset? ReceivedUtc, WindowsControlTelemetry? Controls,
    string HistoryCoverage, IReadOnlyList<LocalAdministratorChange> Changes, long Total, int Offset, int Limit)
{
    public override string ToString() => nameof(WindowsControlView);
}

public static class WindowsControlContract
{
    public const string AsrOfficeChildProcesses = "d4f940ab-401b-4efc-aadc-ad5f3c50688a";
    public const string AsrOfficeExecutableContent = "3b576869-a4ec-4529-8536-b80a7769e899";
    public const string AsrEmailExecutableContent = "be9ba2d9-53ea-4cdc-84e5-9b1eeee46550";
    public static IReadOnlyList<string> SelectedAsrRuleIds { get; } = Array.AsReadOnly(new[]
        { AsrOfficeChildProcesses, AsrOfficeExecutableContent, AsrEmailExecutableContent });

    public const int FreshHours = 3;
    public const int HistoryRetentionDays = 30;
    public const int DefaultPageSize = 25;
    public const int MaximumPageSize = 50;
    public const int MaximumOffset = 10_000;
    public const int MaximumChangesPerEndpoint = 200;
    public const int MaximumDefinitionVersionLength = 64;

    public static bool IsValid(WindowsControlTelemetry? telemetry, DateTimeOffset collectedUtc) => telemetry is not null &&
        IsValid(telemetry.Asr) && IsValid(telemetry.SecureBoot) && IsValid(telemetry.Tpm) &&
        IsValid(telemetry.CredentialGuard) && IsValid(telemetry.DefenderDefinitions, collectedUtc);

    public static bool IsValid(AsrTelemetry? section)
    {
        if (section is null || !Gate(section.Availability, section.Rules)) return false;
        if (section.Availability != TelemetryAvailability.Collected) return true;
        if (section.Rules is not { } rules || rules.Count != SelectedAsrRuleIds.Count) return false;

        var ids = new HashSet<string>(StringComparer.Ordinal);
        return rules.All(rule => rule is not null && SelectedAsrRuleIds.Contains(rule.RuleId, StringComparer.Ordinal) &&
            ids.Add(rule.RuleId) && rule.Mode is null or "disabled" or "block" or "audit" or "warn" or "notConfigured");
    }

    public static bool IsValid(SecureBootTelemetry? section) => section is not null && Gate(section.Availability, section.Enabled);

    public static bool IsValid(TpmTelemetry? section) => section is not null && Gate(section.Availability, section.Present, section.Specification) &&
        (section.Specification is null || section.Present == true && section.Specification is ("1.2" or "2.0"));

    public static bool IsValid(CredentialGuardTelemetry? section) => section is not null && Gate(section.Availability, section.Configured, section.Running);

    public static bool IsValid(DefenderDefinitionsTelemetry? section, DateTimeOffset collectedUtc) => section is not null &&
        Gate(section.Availability, section.Version, section.UpdatedUtc, section.AgeDays, section.RunningMode, section.OutOfDate) &&
        IsDefinitionVersion(section.Version) &&
        (section.UpdatedUtc is not { } updated || IsUtc(updated) && updated <= collectedUtc) &&
        section.AgeDays is null or (>= 0 and <= EndpointTelemetryContract.MaxSignatureAgeDays) &&
        (section.RunningMode is null || DefenderRunningModes.All.Contains(section.RunningMode, StringComparer.Ordinal));

    public static bool IsDefinitionVersion(string? version) => version is null ||
        version.Length <= MaximumDefinitionVersionLength && version.All(character => char.IsAsciiDigit(character) || character == '.') &&
        Version.TryParse(version, out _);

    public static bool IsCanonicalAdministratorSid(string? sid)
    {
        if (!SecurityEventContract.IsValidSid(sid)) return false;
        var parts = sid!.Split('-');
        if (parts[2].Length > 1 && parts[2][0] == '0') return false;
        for (var index = 3; index < parts.Length; index++)
        {
            var part = parts[index];
            if (part.Length > 1 && part[0] == '0' || !uint.TryParse(part, NumberStyles.None, CultureInfo.InvariantCulture, out _))
                return false;
        }
        return true;
    }

    public static bool IsValid(LocalAdministratorChange? change)
    {
        if (change is null || !IsUtc(change.PreviousCollectedUtc) || !IsUtc(change.CollectedUtc) || !IsUtc(change.ReceivedUtc) ||
            change.PreviousCollectedUtc >= change.CollectedUtc || change.CollectedUtc > change.ReceivedUtc ||
            change.ReceivedUtc - change.PreviousCollectedUtc > TimeSpan.FromHours(FreshHours) ||
            change.AddedSids is not { } added || change.RemovedSids is not { } removed ||
            added.Count > EndpointTelemetryContract.MaxAdministratorMembers || removed.Count > EndpointTelemetryContract.MaxAdministratorMembers ||
            added.Count + removed.Count == 0)
            return false;

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        return added.Concat(removed).All(sid => IsCanonicalAdministratorSid(sid) && seen.Add(sid));
    }

    public static bool IsValid(WindowsControlView? view)
    {
        if (view is null || view.EndpointId == Guid.Empty || !IsUtc(view.GeneratedUtc) ||
            view.HistoryCoverage is not ("missing" or "partial" or "continuous") ||
            view.Offset is < 0 or > MaximumOffset || view.Limit is < 1 or > MaximumPageSize ||
            view.Total is < 0 or > MaximumChangesPerEndpoint ||
            view.Changes is not { } changes || changes.Count != Math.Min(view.Limit, Math.Max(0, view.Total - view.Offset)))
            return false;

        if (view.Controls is null)
        {
            if (view.Freshness != "missing" || view.CollectedUtc is not null || view.ReceivedUtc is not null) return false;
        }
        else if (view.CollectedUtc is not { } collected || view.ReceivedUtc is not { } received || !IsUtc(collected) ||
                 !IsUtc(received) || collected - received > EndpointTelemetryContract.MaxClockSkew ||
                 view.Freshness != ControlFreshness(collected, received, view.GeneratedUtc) || !IsValid(view.Controls, collected))
        {
            return false;
        }

        DateTimeOffset? previousChange = null;
        foreach (var change in changes)
        {
            if (!IsValid(change) || change.ReceivedUtc > view.GeneratedUtc ||
                view.GeneratedUtc - change.ReceivedUtc > TimeSpan.FromDays(HistoryRetentionDays) ||
                previousChange is { } previous && change.CollectedUtc >= previous)
                return false;
            previousChange = change.CollectedUtc;
        }
        return true;
    }

    public static string ControlFreshness(DateTimeOffset collectedUtc, DateTimeOffset receivedUtc, DateTimeOffset generatedUtc) =>
        collectedUtc > generatedUtc || receivedUtc > generatedUtc ? "future"
        : generatedUtc - collectedUtc > TimeSpan.FromHours(FreshHours) ? "stale" : "current";

    private static bool Gate(string? availability, params object?[] values) => availability is not null &&
        TelemetryAvailability.All.Contains(availability, StringComparer.Ordinal) &&
        (availability == TelemetryAvailability.Collected || values.All(value => value is null));

    private static bool IsUtc(DateTimeOffset value) => value.Offset == TimeSpan.Zero && value > DateTimeOffset.UnixEpoch;
}
