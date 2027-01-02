using System.Globalization;
using SentinelAI.Contracts.ResponseCases;
using static SentinelAI.Localization.Localizer;

namespace SentinelAI.Desktop.Foundation;

public sealed partial class ResponseCasesViewModel
{
    private string _queue = "all";
    private long? _policyVersion;
    private bool _automationEnabled, _groupByEndpoint, _reopen, _escalate;
    private string _severity = "high", _assignee = "", _responseMinutes = "", _resolutionMinutes = "";

    public IReadOnlyList<ResponseCaseOption> Queues { get; } = [
        new("all", T("All tickets")), new("mine", T("My tickets")), new("unassigned", T("Unassigned")),
        new("overdue", T("Overdue")), new("atRisk", T("SLA at risk")), new("assigned", T("Newly assigned")),
        new("high", T("High priority"))];
    public string Queue
    {
        get => _queue;
        set { if (TicketAutomationPolicy.IsQueue(value)) Edit(ref _queue, value, ShowsList); }
    }

    public string Notices => _page?.Notices is { } counts
        ? F("Assigned to me in the last 24 hours · {0}   High priority · {1}", counts.NewlyAssigned, counts.HighPriority)
        : "";

    private static string SlaLabel(TicketSla? sla)
    {
        if (sla is null) return "";
        var state = sla.State switch
        {
            "atRisk" => T("SLA at risk"), "overdue" => T("SLA overdue"),
            "complete" => T("SLA stopped"), _ => T("SLA on track")
        };
        var targets = F("Response by {0} · Resolution by {1}", Timestamp(sla.ResponseDueUtc), Timestamp(sla.ResolutionDueUtc));
        return state + " · " + targets +
            (sla.RespondedUtc is { } response ? " · " + F("Responded {0}", Timestamp(response)) : "") +
            (sla.EscalatedUtc is { } escalation ? " · " + F("Escalated {0}", Timestamp(escalation)) : "");
    }

    public bool CanManageAutomation => _client is ITicketAutomationClient { CanManageTicketAutomation: true };
    public bool PolicyLoaded => _policyVersion.HasValue && CanManageAutomation;
    public IReadOnlyList<ResponseCaseOption> Severities { get; } = [
        new("info", T("Info")), new("low", T("Low")), new("medium", T("Medium")),
        new("high", T("High")), new("critical", T("Critical"))];
    public bool AutomationEnabled { get => _automationEnabled; set => Edit(ref _automationEnabled, value, PolicyLoaded); }
    public bool GroupByEndpoint { get => _groupByEndpoint; set => Edit(ref _groupByEndpoint, value, PolicyLoaded); }
    public bool Reopen { get => _reopen; set => Edit(ref _reopen, value, PolicyLoaded); }
    public bool Escalate { get => _escalate; set => Edit(ref _escalate, value, PolicyLoaded); }
    public string MinimumSeverity
    {
        get => _severity;
        set { if (TicketAutomationPolicy.SeverityRank(value) >= 0) Edit(ref _severity, value, PolicyLoaded); }
    }
    public string DefaultAssignee { get => _assignee; set => Edit(ref _assignee, value ?? "", PolicyLoaded); }
    public string ResponseMinutes { get => _responseMinutes; set => Edit(ref _responseMinutes, value ?? "", PolicyLoaded); }
    public string ResolutionMinutes { get => _resolutionMinutes; set => Edit(ref _resolutionMinutes, value ?? "", PolicyLoaded); }

    private void SetPolicy(TicketAutomationPolicy? policy)
    {
        _policyVersion = policy?.Version;
        policy ??= TicketAutomationPolicy.Default;
        _automationEnabled = policy.Enabled;
        _severity = policy.MinimumSeverity;
        _assignee = policy.DefaultAssignee ?? "";
        _responseMinutes = policy.ResponseMinutes.ToString(CultureInfo.InvariantCulture);
        _resolutionMinutes = policy.ResolutionMinutes.ToString(CultureInfo.InvariantCulture);
        _groupByEndpoint = policy.GroupByEndpoint;
        _reopen = policy.Reopen;
        _escalate = policy.Escalate;
    }

    public Task LoadAutomationAsync()
    {
        lock (_gate)
        {
            if (!CanCreate || _client is not ITicketAutomationClient { CanManageTicketAutomation: true } admin)
                return Task.CompletedTask;
            SetPolicy(null);
            return RunAsync(T("Loading automation settings…"), false, admin.GetTicketPolicyAsync, PublishPolicy);
        }
    }

    public Task SaveAutomationAsync()
    {
        lock (_gate)
        {
            if (!CanCreate || _policyVersion is not { } version ||
                _client is not ITicketAutomationClient { CanManageTicketAutomation: true } admin) return Task.CompletedTask;
            int.TryParse(_responseMinutes, NumberStyles.None, CultureInfo.InvariantCulture, out var response);
            int.TryParse(_resolutionMinutes, NumberStyles.None, CultureInfo.InvariantCulture, out var resolution);
            var input = new TicketAutomationPolicy(version, _automationEnabled, _severity, OptionalOwner(_assignee),
                response, resolution, _groupByEndpoint, _reopen, _escalate);
            if (!input.IsValid())
            {
                Feedback(T("Check the assignee and enter 1–43200 minutes. Resolution must allow at least as much time as response."));
                return Task.CompletedTask;
            }
            return RunAsync(T("Saving automation settings…"), true, token => admin.SaveTicketPolicyAsync(input, token), result =>
            {
                PublishPolicy(result);
                if (PolicyLoaded) _statusText = T("Automation settings saved.");
            });
        }
    }

    private void PublishPolicy(ResponseCasesResult<TicketAutomationPolicy> result)
    {
        if (result is { Outcome: ResponseCasesOutcome.Success, Value: { } policy } && policy.IsValid())
            SetPolicy(policy);
        else
        {
            SetPolicy(null);
            _statusText = result.Outcome == ResponseCasesOutcome.Conflict
                ? T("Another administrator changed the settings. Reload them before editing.")
                : T("Automation settings are unavailable. Reload to try again.");
        }
    }
}
