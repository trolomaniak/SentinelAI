using System.Text.Json;
using System.Text.Json.Serialization;
using SentinelAI.Contracts.ResponseCases;
using SentinelAI.Contracts.SecurityEvents;

namespace SentinelAI.Desktop.Foundation;

public sealed partial class HttpAuthenticationClient
{
    private static readonly JsonSerializerOptions TicketJson = new(JsonSerializerDefaults.Web)
    {
        AllowDuplicateProperties = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true,
        RespectNullableAnnotations = true,
        PropertyNameCaseInsensitive = false,
        NumberHandling = JsonNumberHandling.Strict,
        MaxDepth = 6
    };

    private static T ReadTicketJson<T>(JsonElement root) where T : class
    {
        try { return root.Deserialize<T>(TicketJson) ?? throw new InvalidResponseException(); }
        catch (JsonException) { throw new InvalidResponseException(); }
    }

    public Task<ResponseCasesResult<TicketHistory>> GetTicketHistoryAsync(Guid caseId, long? before, CancellationToken cancellationToken)
    {
        if (caseId == Guid.Empty || before <= 0)
            return Task.FromResult(new ResponseCasesResult<TicketHistory>(ResponseCasesOutcome.Rejected));
        var path = $"{ResponseCasesPath}/{caseId:D}/history";
        if (before.HasValue) path += FormattableString.Invariant($"?before={before}");
        return SendResponseCaseAsync(HttpMethod.Get, path, null, root =>
        {
            var page = ReadTicketJson<TicketHistory>(root);
            if (page.CaseId != caseId || page.Version < 1 || page.Items.Count > ResponseCaseContract.HistoryPageSize ||
                page.More && page.Items.Count != ResponseCaseContract.HistoryPageSize)
                throw new InvalidResponseException();
            var expected = Math.Min(page.Version, (before ?? long.MaxValue) - 1);
            foreach (var item in page.Items)
            {
                if (item is null || item.Version < 1 || item.Version != expected-- || item.ChangedUtc.Offset != TimeSpan.Zero ||
                    (item.Change.Action == "baseline" ? item.Actor is not null :
                        !SecurityEventContract.IsBoundedText(item.Actor, MaximumUsernameCharacters)) ||
                    !ValidTicketChange(item.Change)) throw new InvalidResponseException();
            }
            return page;
        }, cancellationToken, maximumDepth: 6);
    }

    private static bool ValidTicketChange(TicketChange change)
    {
        var target = change.TargetId.HasValue && change.TargetId != Guid.Empty;
        return change.Action switch
        {
            "created" or "baseline" or "edited" => ValidResponseCaseInput(change.Fields),
            "autoCreated" or "autoLinked" or "autoReopened" or "recurrence" =>
                target && change.Text is { } severity && TicketAutomationPolicy.SeverityRank(severity) >= 0 &&
                ValidResponseCaseInput(change.Fields),
            "responseBreached" or "resolutionBreached" => change.Fields?.Ticket?.Priority == "P1" &&
                ValidResponseCaseInput(change.Fields),
            "taskAdded" => target && ValidResponseTaskInput(change.Task),
            "taskEdited" => target && ValidResponseTaskInput(change.Task) && ValidResponseTaskInput(change.PreviousTask),
            "comment" => target && ResponseCaseContract.IsComment(change.Text),
            "linked" or "unlinked" => target && ResponseCaseContract.IsLinkKind(change.Text),
            "verification" => target,
            _ => false
        };
    }
}
