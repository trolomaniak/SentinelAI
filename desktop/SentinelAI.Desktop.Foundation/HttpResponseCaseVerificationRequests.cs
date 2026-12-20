using System.Text.Json;
using SentinelAI.Contracts.ResponseCases;

namespace SentinelAI.Desktop.Foundation;

public sealed partial class HttpAuthenticationClient
{
    public Task<ResponseCasesResult<ResponseCaseVerificationWorkspace>> GetResponseCaseVerificationAsync(Guid caseId,
        CancellationToken cancellationToken) => caseId == Guid.Empty
        ? RejectedVerification()
        : SendResponseCaseAsync(HttpMethod.Get, VerificationPath(caseId), null, root => ParseCaseVerification(root, caseId), cancellationToken);

    public Task<ResponseCasesResult<ResponseCaseVerificationWorkspace>> RequestResponseCaseVerificationAsync(Guid caseId,
        ResponseCaseVerificationRequest write, CancellationToken cancellationToken)
    {
        if (caseId == Guid.Empty || write.AlertId == Guid.Empty || write.ExpectedVersion is <= 0 or long.MaxValue)
            return RejectedVerification();

        return SendResponseCaseAsync(HttpMethod.Post, VerificationPath(caseId), JsonSerializer.SerializeToUtf8Bytes(write, ResponseCaseJson), root =>
        {
            var workspace = ParseCaseVerification(root, caseId);
            if (workspace.Detail.Case.Version != write.ExpectedVersion + 1 ||
                !workspace.Checks.Any(check => check.AlertId == write.AlertId && check.RequestedUtc is not null))
                throw new InvalidResponseException();
            return workspace;
        }, cancellationToken);
    }

    private static string VerificationPath(Guid caseId) => $"{ResponseCasesPath}/{caseId:D}/verification";

    private static Task<ResponseCasesResult<ResponseCaseVerificationWorkspace>> RejectedVerification() =>
        Task.FromResult(new ResponseCasesResult<ResponseCaseVerificationWorkspace>(ResponseCasesOutcome.Rejected));

    private static ResponseCaseVerificationWorkspace ParseCaseVerification(JsonElement root, Guid caseId)
    {
        var fields = CoverageFields(root, "detail", "evaluatedUtc", "checks");
        var detail = ParseResponseCase(fields["detail"], caseId);
        var evaluated = ResponseUtcDate(fields["evaluatedUtc"]);
        var linkedAlerts = detail.Links.Where(link => link.Kind == "alert").Select(link => link.TargetId).ToHashSet();
        var checks = CoverageArray(fields["checks"], linkedAlerts.Count).Select(item => ParseVerificationCheck(item, evaluated)).ToArray();
        foreach (var check in checks)
            if (!linkedAlerts.Remove(check.AlertId)) throw new InvalidResponseException();
        return new(detail, evaluated, Array.AsReadOnly(checks));
    }

    private static ResponseCaseRemediationCheck ParseVerificationCheck(JsonElement root, DateTimeOffset evaluated)
    {
        var fields = CoverageFields(root, "alertId", "endpointId", "ruleId", "title", "status", "requestedUtc", "requestedBy", "collectedUtc", "receivedUtc");
        var alert = RiskId(fields["alertId"]);
        var endpoint = fields["endpointId"].ValueKind == JsonValueKind.Null ? (Guid?)null : RiskId(fields["endpointId"]);
        var rule = RiskOptionalText(fields["ruleId"], 64, false);
        var title = RiskOptionalText(fields["title"], 256, false);
        var status = CoverageChoice(fields, "status", "notRequested", "unsupported", "unavailable", "waiting", "stale", "unknown", "detected", "verified");
        var requested = OptionalResponseUtcDate(fields["requestedUtc"]);
        var actor = RiskOptionalText(fields["requestedBy"], MaximumUsernameCharacters, false);
        var collected = OptionalResponseUtcDate(fields["collectedUtc"]);
        var received = OptionalResponseUtcDate(fields["receivedUtc"]);

        if ((endpoint is null) != (rule is null) || endpoint is null && (status != "unavailable" || title is not null) ||
            (requested is null) != (actor is null) || (collected is null) != (received is null))
            throw new InvalidResponseException();

        var valid = status switch
        {
            "notRequested" or "unsupported" => requested is null && collected is null,
            "unavailable" => collected is null,
            "waiting" => requested is not null && collected is null,
            _ => requested is { } requestTime && collected is { } collectionTime && received is { } receiptTime &&
                 requestTime < collectionTime && collectionTime <= receiptTime && receiptTime <= evaluated
        };
        if (!valid) throw new InvalidResponseException();

        return new(alert, endpoint, rule, title, status, requested, actor, collected, received);
    }
}
