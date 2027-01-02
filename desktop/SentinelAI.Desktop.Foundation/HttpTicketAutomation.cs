using System.Text.Json;
using SentinelAI.Contracts.ResponseCases;

namespace SentinelAI.Desktop.Foundation;

public interface ITicketAutomationClient
{
    bool CanManageTicketAutomation { get; }
    Task<ResponseCasesResult<TicketAutomationPolicy>> GetTicketPolicyAsync(CancellationToken token);
    Task<ResponseCasesResult<TicketAutomationPolicy>> SaveTicketPolicyAsync(TicketAutomationPolicy policy, CancellationToken token);
}

public sealed partial class HttpAuthenticationClient : ITicketAutomationClient
{
    public bool CanManageTicketAutomation
    {
        get { lock (_gate) return _token is not null && _role == OperatorRole.Administrator; }
    }

    public Task<ResponseCasesResult<TicketAutomationPolicy>> GetTicketPolicyAsync(CancellationToken token) =>
        SendPolicyAsync(null, token);

    public Task<ResponseCasesResult<TicketAutomationPolicy>> SaveTicketPolicyAsync(TicketAutomationPolicy policy, CancellationToken token) =>
        SendPolicyAsync(policy, token);

    private Task<ResponseCasesResult<TicketAutomationPolicy>> SendPolicyAsync(TicketAutomationPolicy? input, CancellationToken token)
    {
        if (!CanManageTicketAutomation || input is not null && !input.IsValid())
            return Task.FromResult(new ResponseCasesResult<TicketAutomationPolicy>(ResponseCasesOutcome.Rejected));
        return SendResponseCaseAsync(input is null ? HttpMethod.Get : HttpMethod.Put, ResponseCasesPath + "/automation",
            input is null ? null : JsonSerializer.SerializeToUtf8Bytes(input, TicketJson), root =>
            {
                var policy = ReadTicketJson<TicketAutomationPolicy>(root);
                if (!policy.IsValid() || input is not null && (policy.Version < input.Version ||
                    policy.Version > input.Version + 1 || input != (policy with { Version = input.Version })))
                    throw new InvalidResponseException();
                return policy;
            }, token);
    }

    private static TicketSla ParseSla(JsonElement element, string status)
    {
        var sla = ReadTicketJson<TicketSla>(element);
        if (sla.State is not ("complete" or "onTrack" or "atRisk" or "overdue") ||
            (status is "closed" or "resolved") != (sla.State == "complete") ||
            sla.StartedUtc.Offset != TimeSpan.Zero || sla.ResponseDueUtc.Offset != TimeSpan.Zero ||
            sla.ResolutionDueUtc.Offset != TimeSpan.Zero ||
            sla.RespondedUtc is { } response && response.Offset != TimeSpan.Zero ||
            sla.EscalatedUtc is { } escalation && escalation.Offset != TimeSpan.Zero ||
            sla.ResponseDueUtc <= sla.StartedUtc || sla.ResolutionDueUtc < sla.ResponseDueUtc ||
            sla.ResolutionDueUtc - sla.StartedUtc > TimeSpan.FromDays(30))
            throw new InvalidResponseException();
        return sla;
    }
}
