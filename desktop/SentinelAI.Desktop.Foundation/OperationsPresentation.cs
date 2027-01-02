using System.Globalization;
using SentinelAI.Contracts.Operations;
using static SentinelAI.Localization.Localizer;

namespace SentinelAI.Desktop.Foundation;

public sealed record OperationsTargetChoice(Guid Id, string Label, long Version = 0, string? Status = null, DateOnly? DueDate = null);
public sealed record OperationsKindChoice(string Kind, string Label);
public sealed record OperationsHistoryRow(string Summary, string Status, string Details);

internal static class OperationsPresentation
{
    internal static string Kind(string kind) => kind switch
    {
        OperationsContract.CheckReporting => T("Check reporting"),
        OperationsContract.CheckWindowsControls => T("Check Windows controls"),
        _ => T("Unknown")
    };

    internal static OperationsHistoryRow Action(ControlledActionEntry entry) => new(
        F("{0} · {1}", Kind(entry.Kind), entry.EndpointId.ToString("D")),
        ActionStatus(entry),
        Details(entry.ActionId, entry.RequestedUtc, entry.CompletedUtc, entry.Evidence is { } evidence
            ? Evidence(entry.Kind, evidence) : null));

    internal static OperationsHistoryRow Delivery(TicketDeliveryView entry) => new(
        F("Case {0} · version {1}", entry.CaseId.ToString("D"), Number(entry.CaseVersion)),
        DeliveryStatus(entry),
        Details(entry.DeliveryId, entry.RequestedUtc, entry.CompletedUtc,
            F("Ticket settings version {0}", Number(entry.PolicyVersion))));

    internal static string ActionStatus(ControlledActionEntry entry) => entry.Status switch
    {
        "started" => T("Check in progress."),
        "completed" when entry.Evidence is { } evidence => F("Check completed. Evidence was {0}.", EvidenceState(evidence.State)),
        "failed" => T("Check failed."),
        "interrupted" => T("Check was interrupted."),
        _ => T("Unknown")
    };

    internal static string DeliveryStatus(TicketDeliveryView entry)
    {
        var status = entry.Status switch
        {
            "sending" => T("Delivery in progress."),
            "delivered" => T("Webhook accepted the delivery."),
            "failed" => T("Ticket delivery failed."),
            "unknown" => T("Ticket delivery outcome is unknown. Check the recipient system."),
            _ => T("Unknown")
        };
        return entry.HttpStatus is { } code ? F("{0} · HTTP {1}", status, Number(code)) : status;
    }

    internal static string Preview(OperationsTargetChoice responseCase, TicketIntegrationSettings settings) =>
        string.Join(Environment.NewLine,
            F("Target webhook {0}", settings.DestinationOrigin),
            F("Case {0} · version {1}", responseCase.Id.ToString("D"), Number(responseCase.Version)),
            F("Case status {0}", CaseStatus(responseCase.Status)),
            F("Due date {0}", responseCase.DueDate?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) ?? T("No due date")),
            T("The delivery also includes a generated request ID and the ticket event type."));

    private static string CaseStatus(string? status) => status switch
    {
        // Preview the three statuses understood by the external ticket.create.v1 adapter.
        "open" => T("Open"),
        "inProgress" or "waiting" or "resolved" => T("In progress"),
        "closed" => T("Closed"),
        _ => T("Unknown")
    };

    private static string EvidenceState(string state) => state switch
    {
        "current" => T("current"), "partial" => T("partial"), "stale" => T("stale"),
        "future" => T("future-dated"), "missing" => T("missing"), _ => T("unknown")
    };

    private static string Evidence(string kind, ControlledActionEvidence evidence)
    {
        var evaluated = F("Evaluated at {0}", DeviceRow.Timestamp(evidence.EvaluatedUtc));
        return kind == OperationsContract.CheckReporting
            ? string.Join(Environment.NewLine, evaluated,
                F("Last heartbeat {0}", DeviceRow.Timestamp(evidence.HeartbeatUtc)),
                F("Last inventory {0}", DeviceRow.Timestamp(evidence.InventoryUtc)))
            : string.Join(Environment.NewLine, evaluated,
                F("Windows controls collected {0}", DeviceRow.Timestamp(evidence.ControlsCollectedUtc)),
                F("Available control sources {0} of 5", evidence.AvailableControls is { } count ? Number(count) : T("Unknown")));
    }

    private static string Details(Guid id, DateTimeOffset requested, DateTimeOffset? completed, string? extra)
    {
        var lines = new List<string> { F("Request ID {0}", id.ToString("D")), F("Requested at {0}", DeviceRow.Timestamp(requested)) };
        if (completed is not null) lines.Add(F("Completed at {0}", DeviceRow.Timestamp(completed)));
        if (extra is not null) lines.Add(extra);
        return string.Join(Environment.NewLine, lines);
    }

    private static string Number(long value) => value.ToString(CultureInfo.InvariantCulture);
}
