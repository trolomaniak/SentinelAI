using System.Globalization;
using SentinelAI.Contracts.ResponseCases;
using static SentinelAI.Localization.Localizer;

namespace SentinelAI.Desktop.Foundation;

public sealed partial class ResponseCasesViewModel
{
    private string? _filterPriority;
    private string _priority = "P3";
    private string _description = "";
    private string _tags = "";
    private string _dueTime = "";
    private long? _olderBefore;

    public IReadOnlyList<string> Priorities { get; } = ["P1", "P2", "P3", "P4"];
    public IReadOnlyList<ResponseCaseOption> FilterPriorities { get; } = [
        new("", T("All priorities")), new("P1", "P1"), new("P2", "P2"), new("P3", "P3"), new("P4", "P4")];
    public string FilterPriority
    {
        get => _filterPriority ?? "";
        set
        {
            if (string.IsNullOrEmpty(value) || ResponseCaseContract.IsPriority(value))
                Edit(ref _filterPriority, string.IsNullOrEmpty(value) ? null : value, ShowsList);
        }
    }

    public string Priority
    {
        get => _priority;
        set { if (ResponseCaseContract.IsPriority(value)) Edit(ref _priority, value, CanEditCaseFields); }
    }

    public string Description { get => _description; set => Edit(ref _description, value ?? "", CanEditCaseFields); }
    public string Tags { get => _tags; set => Edit(ref _tags, value ?? "", CanEditCaseFields); }
    public string DueTime { get => _dueTime; set => Edit(ref _dueTime, value ?? "", CanEditCaseFields); }
    public IReadOnlyList<string> History { get; private set; } = [];
    public bool CanReadOlder => CanReload && _olderBefore.HasValue;

    private void ClearHistory()
    {
        History = [];
        _olderBefore = null;
    }

    public Task LoadHistoryAsync(bool older = false)
    {
        lock (_gate)
        {
            if (!CanReload || _detail is not { Case: var current } || older && !CanReadOlder)
                return Task.CompletedTask;
            var cursor = older ? _olderBefore : null;
            return RunAsync(T("Reading ticket history…"), false,
                token => _client.GetTicketHistoryAsync(current.CaseId, cursor, token), result =>
                {
                    if (result is not { Outcome: ResponseCasesOutcome.Success, Value: { } page })
                    {
                        _statusText = ReadProblem(result.Outcome);
                        return;
                    }
                    if (page.CaseId != current.CaseId || page.Version != current.Version || page.Items.Count == 0)
                    {
                        ClearHistory();
                        _needsReload = true;
                        _statusText = T("The ticket changed. Reload it to view its history.");
                        return;
                    }
                    History = page.Items.Select(RevisionText).ToArray();
                    _olderBefore = page.More ? page.Items[^1].Version : null;
                });
        }
    }

    private string RevisionText(TicketRevision entry)
    {
        var change = entry.Change;
        var heading = F("Version {0} · {1} · {2}", entry.Version, Timestamp(entry.ChangedUtc), entry.Actor ?? T("Unknown"));
        var body = change.Action switch
        {
            "created" => T("Ticket created") + "\n" + Snapshot(change.Fields!),
            "autoCreated" => F("Created for an eligible alert · {0}", change.Text!) + "\n" + Snapshot(change.Fields!),
            "autoLinked" => F("Grouped another alert on this computer · {0}", change.Text!),
            "autoReopened" => F("Reopened after the alert returned · {0}", change.Text!) + "\n" + Snapshot(change.Fields!),
            "recurrence" => F("Linked alert returned · {0}", change.Text!),
            "responseBreached" => T("Escalated to P1 at the response deadline") + "\n" + Snapshot(change.Fields!),
            "resolutionBreached" => T("Escalated to P1 at the resolution deadline") + "\n" + Snapshot(change.Fields!),
            "baseline" => T("State before ticket history was enabled") + "\n" + Snapshot(change.Fields!),
            "edited" => T("Ticket edited") + "\n" + Snapshot(change.Fields!),
            "taskAdded" => T("Task added") + "\n" + TaskSnapshot(change.Task!),
            "taskEdited" => T("Task edited") + "\n" + TaskSnapshot(change.PreviousTask!) + " → " + TaskSnapshot(change.Task!),
            "comment" => T("Comment added") + "\n" + change.Text,
            "linked" or "unlinked" => (change.Action == "linked" ? T("Linked") : T("Unlinked")) +
                " · " + LinkKinds.First(option => option.Code == change.Text).Label,
            "verification" => T("Verification requested"),
            _ => T("Unknown")
        };
        return heading + "\n" + body + (change.TargetId is { } id ? "\n" + id.ToString("D") : "");
    }

    private string Snapshot(ResponseCaseInput input)
    {
        var ticket = input.Ticket ?? TicketFields.Default;
        return string.Join(" · ", input.Title, ticket.Priority, CaseStatusLabel(input.Status!), input.Owner ?? T("No owner"),
            Deadline(input.DueDate, ticket.DueTimeUtc)) +
            (ticket.Tags.Length == 0 ? "" : "\n" + F("Tags · {0}", ticket.Tags)) +
            (ticket.Description.Length == 0 ? "" : "\n" + ticket.Description);
    }

    private string TaskSnapshot(ResponseTaskInput input) => string.Join(" · ", input.Title,
        TaskStatusLabel(input.Status!), input.Owner ?? T("No owner"), Deadline(input.DueDate, null));

    private static string Deadline(DateOnly? day, string? time) => day is { } date
        ? F("Due {0} UTC", date.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) + (time is null ? "" : " " + time))
        : T("No due date");
}
