using System.Text.Json.Serialization;
using SentinelAI.Contracts.DefenderDetections;
using SentinelAI.Contracts.SecurityEvents;

namespace SentinelAI.Contracts.ResponseCases;

public static class ResponseCaseContract
{
    public const int DefaultLimit = 25;
    public const int MaximumLimit = 50;
    public const int MaximumCases = DefenderResponseContract.MaximumCases;
    public const int MaximumTasks = 50;
    public const int MaximumComments = 50;
    public const int MaximumLinks = 25;
    public const int MaximumTotalTasks = 50_000;
    public const int MaximumTotalComments = 50_000;
    public const int MaximumTotalLinks = 50_000;
    public const int MaximumTitleLength = 160;
    public const int MaximumOwnerLength = 100;
    public const int MaximumCommentLength = 600;
    public const int MaximumQueryLength = 128;
    public const int MaximumResponseBytes = 512 * 1024;
    public const int MaximumRequestBytes = 8192;

    public const int MaximumTagsLength = 160;
    public const int HistoryPageSize = 10;
    public const int MaximumHistory = 1000;
    public const int MaximumTotalHistory = 100_000;

    public static bool IsCaseStatus(string? value) => value is "open" or "inProgress" or "waiting" or "resolved" or "closed";
    public static string LegacyStatus(string value) => value is "waiting" or "resolved" ? "inProgress" : value;
    public static bool IsPriority(string? value) => value is "P1" or "P2" or "P3" or "P4";

    public static bool ValidTicket(TicketFields? ticket, DateOnly? date)
    {
        if (ticket is null) return true;
        if (!IsPriority(ticket.Priority) || ticket.Description != "" && !IsComment(ticket.Description) ||
            ticket.Tags is not { Length: <= MaximumTagsLength }) return false;
        if (ticket.DueTimeUtc is { } due && (date is null || !TimeOnly.TryParseExact(due, "HH:mm",
                System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.None, out _))) return false;
        if (ticket.Tags.Length == 0) return true;
        var tags = ticket.Tags.Split(',', StringSplitOptions.TrimEntries);
        return tags.Length <= 10 && tags.All(tag => SecurityEventContract.IsBoundedText(tag, 32)) &&
            tags.Distinct(StringComparer.OrdinalIgnoreCase).Count() == tags.Length;
    }
    public static bool IsTaskStatus(string? value) => value is "todo" or "inProgress" or "done";
    public static bool IsLinkKind(string? value) => value is "endpoint" or "alert" or "risk";

    public static bool IsQuery(string? value) => value is not null &&
        SecurityEventContract.IsBoundedText("[" + value + "]", MaximumQueryLength + 2);

    public static bool IsComment(string? value) => value is { Length: > 0 and <= MaximumCommentLength } &&
        SecurityEventContract.IsBoundedText(value.Replace('\r', ' ').Replace('\n', ' ').Replace('\t', ' ').Trim(), MaximumCommentLength);
}

public sealed record ResponseCaseSummary(Guid CaseId, long Version, string Title, string? Owner, DateOnly? DueDate,
    string Status, DateTimeOffset CreatedUtc, DateTimeOffset UpdatedUtc, bool Overdue, int OpenTaskCount, int TaskCount,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] TicketFields? Ticket = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] TicketSla? Sla = null);

public sealed record ResponseCasePage(DateOnly Today, int Offset, int Limit, int Total, IReadOnlyList<ResponseCaseSummary> Items,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] TicketNotices? Notices = null);

public sealed record ResponseCaseDetail(ResponseCaseSummary Case, string CreatedBy, DateOnly Today,
    DefenderCaseOrigin? Defender, IReadOnlyList<ResponseTask> Tasks, IReadOnlyList<ResponseCaseComment> Comments,
    IReadOnlyList<ResponseCaseLink> Links);

public sealed record DefenderCaseOrigin(Guid EndpointId, Guid DetectionId);

public sealed record ResponseTask(Guid TaskId, string Title, string? Owner, DateOnly? DueDate, string Status,
    DateTimeOffset CreatedUtc, DateTimeOffset UpdatedUtc, bool Overdue);

public sealed record ResponseCaseComment(Guid CommentId, string Text, string Author, DateTimeOffset CreatedUtc);

public sealed record ResponseCaseLink(string Kind, Guid TargetId, DateTimeOffset LinkedUtc);

public sealed record ResponseCaseInput(string? Title, string? Owner, DateOnly? DueDate, string? Status,
    TicketFields? Ticket = null);

public sealed record TicketFields(string Priority, string Description, string Tags, string? DueTimeUtc)
{
    public static TicketFields Default { get; } = new("P3", "", "", null);
}

public sealed record TicketChange(string Action, ResponseCaseInput? Fields = null, Guid? TargetId = null,
    string? Text = null, ResponseTaskInput? Task = null, ResponseTaskInput? PreviousTask = null);

public sealed record TicketRevision(long Version, DateTimeOffset ChangedUtc, string? Actor, TicketChange Change);

public sealed record TicketHistory(Guid CaseId, long Version, IReadOnlyList<TicketRevision> Items, bool More);

public sealed record ResponseCaseCreate(Guid CaseId, ResponseCaseInput? Case);

public sealed record ResponseCaseUpdate(long ExpectedVersion, ResponseCaseInput? Case);

public sealed record ResponseTaskInput(string? Title, string? Owner, DateOnly? DueDate, string? Status);

public sealed record ResponseTaskWrite(long ExpectedVersion, ResponseTaskInput? Task);

public sealed record ResponseCommentWrite(long ExpectedVersion, string? Text);

public sealed record ResponseLinkWrite(long ExpectedVersion, string? Kind, Guid TargetId, bool? Linked);

public sealed record ResponseCaseVerificationRequest(long ExpectedVersion, Guid AlertId);

public sealed record ResponseCaseVerificationWorkspace(ResponseCaseDetail Detail, DateTimeOffset EvaluatedUtc,
    IReadOnlyList<ResponseCaseRemediationCheck> Checks);

// Request and observation timestamps are independent of case and alert workflow status.
public sealed record ResponseCaseRemediationCheck(Guid AlertId, Guid? EndpointId, string? RuleId, string? Title, string Status,
    DateTimeOffset? RequestedUtc, string? RequestedBy, DateTimeOffset? CollectedUtc, DateTimeOffset? ReceivedUtc);
