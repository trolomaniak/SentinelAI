using SentinelAI.Contracts.ResponseCases;
using static SentinelAI.Localization.Localizer;

namespace SentinelAI.Desktop.Foundation;

public sealed record ResponseCaseVerificationRow(ResponseCaseRemediationCheck Check, string Title, string TargetText,
    string StatusText, string RequestText, string EvidenceText, bool CanRequest);

public sealed partial class ResponseCasesViewModel
{
    private ResponseCaseVerificationWorkspace? _verification;
    private IReadOnlyList<ResponseCaseVerificationRow> _verificationChecks = [];

    public bool HasVerification { get { lock (_gate) return _verification is not null; } }
    public IReadOnlyList<ResponseCaseVerificationRow> VerificationChecks { get { lock (_gate) return _verificationChecks; } }
    public string VerificationStatusText
    {
        get
        {
            lock (_gate)
            {
                if (_detail is null) return string.Empty;
                if (_verification is null) return T("Verification is unavailable. Reload the case to check again.");
                return _verificationChecks.Count == 0 ? T("Link an alert to verify the remediation on its computer.")
                    : F("Results assessed at {0}", Timestamp(_verification.EvaluatedUtc));
            }
        }
    }

    public Task RequestVerificationAsync(Guid alertId)
    {
        lock (_gate)
        {
            if (!CanWrite || _editingCase || _editingTask || !_verificationChecks.Any(row => row.Check.AlertId == alertId && row.CanRequest))
                return Task.CompletedTask;

            var current = _detail!.Case;
            var write = new ResponseCaseVerificationRequest(current.Version, alertId);
            return RunAsync(T("Requesting remediation verification…"), true,
                token => _client.RequestResponseCaseVerificationAsync(current.CaseId, write, token), result =>
                {
                    if (result is { Outcome: ResponseCasesOutcome.Success, Value: { } workspace } &&
                        workspace.Detail.Case.CaseId == current.CaseId && workspace.Detail.Case.Version == current.Version + 1 &&
                        workspace.Checks.Any(check => check.AlertId == alertId && check.RequestedUtc is not null))
                    {
                        PublishDetail(workspace.Detail);
                        PublishVerification(workspace);
                    }
                    else ReportCaseWriteFailure(result.Outcome == ResponseCasesOutcome.Success ? ResponseCasesOutcome.InvalidResponse : result.Outcome);
                });
        }
    }

    private async Task<ResponseCasesResult<CaseWorkspace>> ReadCaseWorkspaceAsync(Guid id, CancellationToken token)
    {
        var verification = await _client.GetResponseCaseVerificationAsync(id, token);
        if (verification is { Outcome: ResponseCasesOutcome.Success, Value: { } workspace })
            return new(ResponseCasesOutcome.Success, new(workspace.Detail, workspace));

        if (verification.Outcome != ResponseCasesOutcome.NotFound) return new(verification.Outcome);

        // Earlier Core versions keep the case workspace available through the original response shape.
        var detail = await _client.GetResponseCaseAsync(id, token);
        return new(detail.Outcome, detail.Value is { } value ? new(value) : null);
    }

    private async Task<ResponseCasesResult<CaseWorkspace>> WriteCaseWorkspaceAsync(Guid id,
        Func<CancellationToken, Task<ResponseCasesResult<ResponseCaseDetail>>> request, long? expectedVersion, CancellationToken token)
    {
        var receipt = await request(token);
        if (receipt.Outcome != ResponseCasesOutcome.Success) return new(receipt.Outcome);
        if (receipt.Value is not { } detail || detail.Case.CaseId != id ||
            expectedVersion is { } version && (detail.Case.Version < version || detail.Case.Version - version > 1))
            return new(ResponseCasesOutcome.InvalidResponse);

        var verification = await _client.GetResponseCaseVerificationAsync(id, token);
        if (verification.Outcome is ResponseCasesOutcome.Unauthenticated or ResponseCasesOutcome.UntrustedConnection)
            return new(verification.Outcome);

        // The case edit has its own receipt. A failed or concurrently advanced verification read
        // must never replace that receipt or attach checks for a different version.
        var matching = verification is { Outcome: ResponseCasesOutcome.Success, Value: { } workspace } &&
                       workspace.Detail.Case.CaseId == id && workspace.Detail.Case.Version == detail.Case.Version &&
                       workspace.Checks.Select(check => check.AlertId).ToHashSet()
                           .SetEquals(detail.Links.Where(link => link.Kind == "alert").Select(link => link.TargetId))
            ? workspace : null;
        return new(ResponseCasesOutcome.Success, new(detail, matching));
    }

    private void PublishVerification(ResponseCaseVerificationWorkspace? workspace)
    {
        _verification = workspace;
        _verificationChecks = workspace is null ? [] : Array.AsReadOnly(workspace.Checks.Select(VerificationRow).ToArray());
    }

    private static ResponseCaseVerificationRow VerificationRow(ResponseCaseRemediationCheck check)
    {
        var alert = check.AlertId.ToString("D");
        var target = check.EndpointId is { } endpoint
            ? F("Rule {0} · computer {1} · alert {2}", check.RuleId, endpoint.ToString("D"), alert)
            : F("Alert ID {0}", alert);
        var request = check.RequestedUtc is { } requested
            ? F("Requested at {0} by {1}", Timestamp(requested), check.RequestedBy) : string.Empty;
        var evidence = check.CollectedUtc is { } collected && check.ReceivedUtc is { } received
            ? F("Collected {0} · received {1}", Timestamp(collected), Timestamp(received)) : string.Empty;
        var status = check.Status switch
        {
            "notRequested" => T("Verification not requested"),
            "unsupported" => T("Verification unavailable for this alert type"),
            "unavailable" => T("Alert or computer is unavailable"),
            "waiting" => T("Waiting for a new observation"),
            "stale" => T("The recorded observation is too old"),
            "unknown" => T("The observation did not establish the result"),
            "detected" => T("The issue was still detected"),
            "verified" => T("The repair was verified"),
            _ => string.Empty
        };
        var canRequest = check.Status is "notRequested" or "waiting" or "stale" or "unknown" or "detected" or "verified";
        return new(check, check.Title ?? check.RuleId ?? T("Linked alert unavailable"), target, status, request, evidence, canRequest);
    }

    private sealed record CaseWorkspace(ResponseCaseDetail Detail, ResponseCaseVerificationWorkspace? Verification = null);
}
