using SentinelAI.Core.Notifications;

namespace SentinelAI.Core.Operations;

internal sealed record TicketWebhookPayload(Guid DeliveryId, Guid CaseId, long CaseVersion, string CaseStatus, DateOnly? DueDate)
{
    public string Type => "ticket.create.v1";
}

internal sealed record TicketTransportResult(string Status, int? HttpStatus = null);

internal interface ITicketWebhookSender
{
    Task<TicketTransportResult> SendTicketAsync(TicketWebhookPayload payload, NotificationDestination destination,
        CancellationToken cancellationToken);
}
