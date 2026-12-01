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

    public static bool IsCaseStatus(string? value) => value is "open" or "inProgress" or "closed";
    public static bool IsTaskStatus(string? value) => value is "todo" or "inProgress" or "done";
    public static bool IsLinkKind(string? value) => value is "endpoint" or "alert" or "risk";

    public static bool IsQuery(string? value) => value is not null &&
        SecurityEventContract.IsBoundedText("[" + value + "]", MaximumQueryLength + 2);

    public static bool IsComment(string? value) => value is { Length: > 0 and <= MaximumCommentLength } &&
        SecurityEventContract.IsBoundedText(value.Replace('\r', ' ').Replace('\n', ' ').Replace('\t', ' ').Trim(), MaximumCommentLength);
}

public sealed record ResponseCaseSummary(Guid CaseId, long Version, string Title, string? Owner, DateOnly? DueDate,
    string Status, DateTimeOffset CreatedUtc, DateTimeOffset UpdatedUtc, bool Overdue, int OpenTaskCount, int TaskCount);

public sealed record ResponseCasePage(DateOnly Today, int Offset, int Limit, int Total, IReadOnlyList<ResponseCaseSummary> Items);

public sealed record ResponseCaseDetail(ResponseCaseSummary Case, string CreatedBy, DateOnly Today,
    DefenderCaseOrigin? Defender, IReadOnlyList<ResponseTask> Tasks, IReadOnlyList<ResponseCaseComment> Comments,
    IReadOnlyList<ResponseCaseLink> Links);

public sealed record DefenderCaseOrigin(Guid EndpointId, Guid DetectionId);

public sealed record ResponseTask(Guid TaskId, string Title, string? Owner, DateOnly? DueDate, string Status,
    DateTimeOffset CreatedUtc, DateTimeOffset UpdatedUtc, bool Overdue);

public sealed record ResponseCaseComment(Guid CommentId, string Text, string Author, DateTimeOffset CreatedUtc);

public sealed record ResponseCaseLink(string Kind, Guid TargetId, DateTimeOffset LinkedUtc);

public sealed record ResponseCaseInput(string? Title, string? Owner, DateOnly? DueDate, string? Status);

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
