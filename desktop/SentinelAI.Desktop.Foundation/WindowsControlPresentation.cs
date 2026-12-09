using System.Globalization;
using SentinelAI.Contracts.EndpointTelemetry;
using SentinelAI.Contracts.WindowsControls;
using static SentinelAI.Localization.Localizer;

namespace SentinelAI.Desktop.Foundation;

public sealed class WindowsControlPresentation
{
    internal WindowsControlPresentation(WindowsControlView view)
    {
        EndpointId = view.EndpointId;
        Total = view.Total;
        Offset = view.Offset;
        Limit = view.Limit;
        Facts = Array.AsReadOnly(ControlFacts(view).ToArray());
        Changes = Array.AsReadOnly(view.Changes.Select(change => new LocalAdministratorChangeRow(
            F("Observed between {0} and {1}", DeviceRow.Timestamp(change.PreviousCollectedUtc), DeviceRow.Timestamp(change.CollectedUtc)),
            F("Received by Core at {0}", DeviceRow.Timestamp(change.ReceivedUtc)),
            Members(change.AddedSids), Members(change.RemovedSids))).ToArray());
        FreshnessText = view.Freshness switch
        {
            "current" => T("Windows controls observation is current."),
            "stale" => T("Windows controls observation is stale."),
            "future" => T("The Windows controls timestamp is ahead of Core's clock."),
            _ => T("Waiting for a Windows controls report from the Agent.")
        };
        HistoryStatusText = view.HistoryCoverage switch
        {
            "continuous" => T("The latest local Administrators snapshots were comparable."),
            "partial" => T("Local Administrators history has gaps or is waiting for comparable snapshots."),
            _ => T("Waiting for a local Administrators snapshot.")
        };
        PageText = view.Changes.Count == 0 ? T("No retained membership differences on this page.")
            : F("Showing changes {0}–{1} of {2}", view.Offset + 1, view.Offset + view.Changes.Count, view.Total);
    }

    public Guid EndpointId { get; }
    public long Total { get; }
    public int Offset { get; }
    public int Limit { get; }
    public string FreshnessText { get; }
    public string HistoryStatusText { get; }
    public string PageText { get; }
    public IReadOnlyList<DisplayFact> Facts { get; }
    public IReadOnlyList<LocalAdministratorChangeRow> Changes { get; }

    private static IEnumerable<DisplayFact> ControlFacts(WindowsControlView view)
    {
        var controls = view.Controls;
        yield return new(T("Windows controls collected"), Time(view.CollectedUtc));
        yield return new(T("Windows controls received by Core"), Time(view.ReceivedUtc));
        yield return new(T("ASR source"), Source(controls?.Asr.Availability));
        yield return new(T("ASR — Office child processes"),
            RuleMode(controls, WindowsControlContract.AsrOfficeChildProcesses));
        yield return new(T("ASR — Office executable content"),
            RuleMode(controls, WindowsControlContract.AsrOfficeExecutableContent));
        yield return new(T("ASR — email and webmail executable content"),
            RuleMode(controls, WindowsControlContract.AsrEmailExecutableContent));
        yield return new(T("Secure Boot source"), Source(controls?.SecureBoot.Availability));
        yield return new(T("Secure Boot"), Flag(controls?.SecureBoot.Enabled, T("Enabled"), T("Disabled")));
        yield return new(T("TPM source"), Source(controls?.Tpm.Availability));
        yield return new(T("Trusted Platform Module (TPM)"), Flag(controls?.Tpm.Present, T("Present"), T("Not present")));
        yield return new(T("TPM specification"), DeviceRow.Known(controls?.Tpm.Specification));
        yield return new(T("Credential Guard source"), Source(controls?.CredentialGuard.Availability));
        yield return new(T("Credential Guard configuration"), Flag(controls?.CredentialGuard.Configured, T("Configured"), T("Not configured")));
        yield return new(T("Credential Guard runtime state"), Flag(controls?.CredentialGuard.Running, T("Running"), T("Not running")));
        yield return new(T("Defender definitions source"), Source(controls?.DefenderDefinitions.Availability));
        yield return new(T("Defender definition version"), DeviceRow.Known(controls?.DefenderDefinitions.Version));
        yield return new(T("Defender definitions last updated"), Time(controls?.DefenderDefinitions.UpdatedUtc));
        yield return new(T("Defender definition age (days)"), controls?.DefenderDefinitions.AgeDays?.ToString(CultureInfo.InvariantCulture) ?? T("Unknown"));
        yield return new(T("Defender definition status"), Flag(controls?.DefenderDefinitions.OutOfDate, T("Reported out of date"), T("Reported current")));
        yield return new(T("Microsoft Defender mode"), controls?.DefenderDefinitions.RunningMode switch
        {
            "normal" => T("Active"),
            "passive" => T("Passive"),
            "edrBlock" => T("EDR block mode"),
            "sxsPassive" => T("Side-by-side passive"),
            _ => T("Unknown")
        });
    }

    private static string RuleMode(WindowsControlTelemetry? controls, string ruleId) =>
        controls?.Asr.Rules?.FirstOrDefault(rule => rule.RuleId == ruleId)?.Mode switch
        {
            "disabled" => T("Disabled"),
            "block" => T("Block mode"),
            "audit" => T("Audit mode"),
            "warn" => T("Warn mode"),
            "notConfigured" => T("Not configured"),
            _ => T("Unknown")
        };

    private static string Source(string? availability) => availability switch
    {
        TelemetryAvailability.Collected => T("Collected"),
        TelemetryAvailability.Unsupported => T("Unsupported"),
        TelemetryAvailability.AccessDenied => T("Access denied"),
        TelemetryAvailability.Unavailable => T("Unavailable"),
        _ => T("Not reported")
    };

    private static string Time(DateTimeOffset? time) => time is not null ? DeviceRow.Timestamp(time) : T("Unknown");
    private static string Flag(bool? value, string whenTrue, string whenFalse) => value switch
    {
        true => whenTrue,
        false => whenFalse,
        null => T("Unknown")
    };
    private static string Members(IReadOnlyList<string> ids) => ids.Count == 0 ? T("None") : string.Join(Environment.NewLine, ids);
}

public sealed record LocalAdministratorChangeRow(string ObservationText, string ReceivedText, string AddedText, string RemovedText);
