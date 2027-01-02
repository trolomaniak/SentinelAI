using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using SentinelAI.Contracts.ResponseCases;
using SentinelAI.Contracts.SecurityEvents;

namespace SentinelAI.Desktop.Foundation;

public sealed record ResponseCasesQuery(string Query = "", string? Status = null, bool? OverdueOnly = null, int Offset = 0,
    int Limit = ResponseCaseContract.DefaultLimit, string? Priority = null, string? Queue = null);

public enum ResponseCasesOutcome { Success, Unauthenticated, Unavailable, UntrustedConnection, InvalidResponse, NotFound, Conflict, Rejected }

public sealed record ResponseCasesResult<T>(ResponseCasesOutcome Outcome, T? Value = null) where T : class;

public interface IResponseCasesClient
{
    Task<ResponseCasesResult<TicketHistory>> GetTicketHistoryAsync(Guid caseId, long? before, CancellationToken cancellationToken);
    Task<ResponseCasesResult<ResponseCasePage>> GetResponseCasesAsync(ResponseCasesQuery query, CancellationToken cancellationToken);
    Task<ResponseCasesResult<ResponseCaseDetail>> GetResponseCaseAsync(Guid caseId, CancellationToken cancellationToken);
    Task<ResponseCasesResult<ResponseCaseVerificationWorkspace>> GetResponseCaseVerificationAsync(Guid caseId, CancellationToken cancellationToken);
    Task<ResponseCasesResult<ResponseCaseVerificationWorkspace>> RequestResponseCaseVerificationAsync(Guid caseId,
        ResponseCaseVerificationRequest write, CancellationToken cancellationToken);
    Task<ResponseCasesResult<ResponseCaseDetail>> CreateResponseCaseAsync(ResponseCaseCreate write, CancellationToken cancellationToken);
    Task<ResponseCasesResult<ResponseCaseDetail>> UpdateResponseCaseAsync(Guid caseId, ResponseCaseUpdate write, CancellationToken cancellationToken);
    Task<ResponseCasesResult<ResponseCaseDetail>> CreateResponseTaskAsync(Guid caseId, ResponseTaskWrite write, CancellationToken cancellationToken);
    Task<ResponseCasesResult<ResponseCaseDetail>> UpdateResponseTaskAsync(Guid caseId, Guid taskId, ResponseTaskWrite write, CancellationToken cancellationToken);
    Task<ResponseCasesResult<ResponseCaseDetail>> AddResponseCommentAsync(Guid caseId, ResponseCommentWrite write, CancellationToken cancellationToken);
    Task<ResponseCasesResult<ResponseCaseDetail>> SetResponseLinkAsync(Guid caseId, ResponseLinkWrite write, CancellationToken cancellationToken);
}

public sealed partial class HttpAuthenticationClient : IResponseCasesClient
{
    private const string ResponseCasesPath = "api/admin/tickets";
    private static readonly JsonSerializerOptions ResponseCaseJson = new(JsonSerializerDefaults.Web);

    public Task<ResponseCasesResult<ResponseCasePage>> GetResponseCasesAsync(ResponseCasesQuery query, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(query);
        if (!ResponseCaseContract.IsQuery(query.Query) || query.Status is not null && !ResponseCaseContract.IsCaseStatus(query.Status) ||
            query.Queue is not null && !TicketAutomationPolicy.IsQueue(query.Queue) ||
            query.Priority is not null && !ResponseCaseContract.IsPriority(query.Priority) ||
            query.Offset is < 0 or > ResponseCaseContract.MaximumCases || query.Limit is < 1 or > ResponseCaseContract.MaximumLimit)
            return Task.FromResult(new ResponseCasesResult<ResponseCasePage>(ResponseCasesOutcome.Rejected));

        var path = ResponseCasesPath + FormattableString.Invariant($"?offset={query.Offset}&limit={query.Limit}");
        if (query.Query.Length > 0) path += "&q=" + Uri.EscapeDataString(query.Query);
        if (query.Status is { } status) path += "&status=" + status;
        if (query.Priority is { } priority) path += "&priority=" + priority;
        if (query.Queue is { } queue) path += "&queue=" + queue;
        if (query.OverdueOnly is { } overdue) path += overdue ? "&overdue=true" : "&overdue=false";
        return SendResponseCaseAsync(HttpMethod.Get, path, null, root => ParseResponseCasePage(root, query), cancellationToken);
    }

    public Task<ResponseCasesResult<ResponseCaseDetail>> GetResponseCaseAsync(Guid caseId, CancellationToken cancellationToken) => caseId == Guid.Empty
        ? RejectedResponseCase()
        : SendResponseCaseAsync(HttpMethod.Get, $"{ResponseCasesPath}/{caseId:D}", null, root => ParseResponseCase(root, caseId), cancellationToken);

    public Task<ResponseCasesResult<ResponseCaseDetail>> CreateResponseCaseAsync(ResponseCaseCreate write, CancellationToken cancellationToken) =>
        write.CaseId == Guid.Empty || !ValidResponseCaseInput(write.Case) ? RejectedResponseCase() :
        WriteResponseCaseAsync(HttpMethod.Post, ResponseCasesPath, write.CaseId, null, write, cancellationToken);

    public Task<ResponseCasesResult<ResponseCaseDetail>> UpdateResponseCaseAsync(Guid caseId, ResponseCaseUpdate write, CancellationToken cancellationToken) =>
        !ValidResponseCaseInput(write.Case) ? RejectedResponseCase() :
        WriteResponseCaseAsync(HttpMethod.Put, $"{ResponseCasesPath}/{caseId:D}", caseId, write.ExpectedVersion, write, cancellationToken);

    public Task<ResponseCasesResult<ResponseCaseDetail>> CreateResponseTaskAsync(Guid caseId, ResponseTaskWrite write, CancellationToken cancellationToken) =>
        !ValidResponseTaskInput(write.Task) ? RejectedResponseCase() :
        WriteResponseCaseAsync(HttpMethod.Post, $"{ResponseCasesPath}/{caseId:D}/tasks", caseId, write.ExpectedVersion, write, cancellationToken);

    public Task<ResponseCasesResult<ResponseCaseDetail>> UpdateResponseTaskAsync(Guid caseId, Guid taskId, ResponseTaskWrite write,
        CancellationToken cancellationToken) => taskId == Guid.Empty || !ValidResponseTaskInput(write.Task) ? RejectedResponseCase() :
        WriteResponseCaseAsync(HttpMethod.Put, $"{ResponseCasesPath}/{caseId:D}/tasks/{taskId:D}", caseId, write.ExpectedVersion, write, cancellationToken);

    public Task<ResponseCasesResult<ResponseCaseDetail>> AddResponseCommentAsync(Guid caseId, ResponseCommentWrite write, CancellationToken cancellationToken) =>
        !ResponseCaseContract.IsComment(write.Text) ? RejectedResponseCase() :
        WriteResponseCaseAsync(HttpMethod.Post, $"{ResponseCasesPath}/{caseId:D}/comments", caseId, write.ExpectedVersion, write, cancellationToken);

    public Task<ResponseCasesResult<ResponseCaseDetail>> SetResponseLinkAsync(Guid caseId, ResponseLinkWrite write, CancellationToken cancellationToken) =>
        ResponseCaseContract.IsLinkKind(write.Kind) && write.TargetId != Guid.Empty && write.Linked.HasValue
            ? WriteResponseCaseAsync(HttpMethod.Put, $"{ResponseCasesPath}/{caseId:D}/links", caseId, write.ExpectedVersion, write, cancellationToken)
            : RejectedResponseCase();

    private static bool ValidResponseCaseInput(ResponseCaseInput? input) => input is not null && ResponseCaseContract.IsCaseStatus(input.Status) &&
        ResponseCaseContract.ValidTicket(input.Ticket, input.DueDate) &&
        ValidResponseTitleAndOwner(input.Title, input.Owner);

    private static bool ValidResponseTaskInput(ResponseTaskInput? input) => input is not null && ResponseCaseContract.IsTaskStatus(input.Status) &&
        ValidResponseTitleAndOwner(input.Title, input.Owner);

    private static bool ValidResponseTitleAndOwner(string? title, string? owner) =>
        SecurityEventContract.IsBoundedText(title, ResponseCaseContract.MaximumTitleLength) &&
        (owner is null || SecurityEventContract.IsBoundedText(owner, ResponseCaseContract.MaximumOwnerLength));

    private static Task<ResponseCasesResult<ResponseCaseDetail>> RejectedResponseCase() =>
        Task.FromResult(new ResponseCasesResult<ResponseCaseDetail>(ResponseCasesOutcome.Rejected));

    private Task<ResponseCasesResult<ResponseCaseDetail>> WriteResponseCaseAsync<T>(HttpMethod method, string path, Guid caseId, long? expectedVersion,
        T write, CancellationToken cancellationToken)
    {
        if (caseId == Guid.Empty || expectedVersion is <= 0) return RejectedResponseCase();
        return SendResponseCaseAsync(method, path, JsonSerializer.SerializeToUtf8Bytes(write, ResponseCaseJson), root =>
        {
            var detail = ParseResponseCase(root, caseId);
            if (expectedVersion is { } version && (detail.Case.Version < version || detail.Case.Version - version > 1))
                throw new InvalidResponseException();
            return detail;
        }, cancellationToken);
    }

    private async Task<ResponseCasesResult<T>> SendResponseCaseAsync<T>(HttpMethod method, string path, byte[]? body,
        Func<JsonElement, T> parse, CancellationToken cancellationToken, int maximumDepth = 4) where T : class
    {
        try
        {
            if (body?.Length > ResponseCaseContract.MaximumRequestBytes) return new(ResponseCasesOutcome.Rejected);
            var result = await SendEnrollmentAsync(method, path, body, ResponseCaseContract.MaximumResponseBytes, parse, cancellationToken, maximumDepth)
                .ConfigureAwait(false);
            return new(result.Outcome switch
            {
                ComputerEnrollmentOutcome.Success => ResponseCasesOutcome.Success,
                ComputerEnrollmentOutcome.Unauthenticated => ResponseCasesOutcome.Unauthenticated,
                ComputerEnrollmentOutcome.UntrustedConnection => ResponseCasesOutcome.UntrustedConnection,
                ComputerEnrollmentOutcome.InvalidResponse or ComputerEnrollmentOutcome.TooLarge => ResponseCasesOutcome.InvalidResponse,
                ComputerEnrollmentOutcome.NotFound => ResponseCasesOutcome.NotFound,
                ComputerEnrollmentOutcome.Conflict => ResponseCasesOutcome.Conflict,
                ComputerEnrollmentOutcome.Rejected => ResponseCasesOutcome.Rejected,
                _ => ResponseCasesOutcome.Unavailable
            }, result.Value);
        }
        finally
        {
            if (body is not null) CryptographicOperations.ZeroMemory(body);
        }
    }

    private static ResponseCasePage ParseResponseCasePage(JsonElement root, ResponseCasesQuery query)
    {
        string[] names = ["today", "offset", "limit", "total", "items"];
        var fields = CoverageFields(root, query.Queue is null ? names : [.. names, "notices"]);
        var notices = query.Queue is null ? null : ReadTicketJson<TicketNotices>(fields["notices"]);
        if (notices is { NewlyAssigned: < 0 or > ResponseCaseContract.MaximumCases } or
            { HighPriority: < 0 or > ResponseCaseContract.MaximumCases }) throw new InvalidResponseException();
        var today = ResponseCaseDay(fields["today"]) ?? throw new InvalidResponseException();
        var total = CoverageNumber(fields, "total", 0, ResponseCaseContract.MaximumCases);
        if (CoverageNumber(fields, "offset", 0, ResponseCaseContract.MaximumCases) != query.Offset ||
            CoverageNumber(fields, "limit", 1, ResponseCaseContract.MaximumLimit) != query.Limit) throw new InvalidResponseException();
        var cases = CoverageArray(fields["items"], Math.Min(query.Limit, Math.Max(0, total - query.Offset))).Select(item => ParseResponseCaseSummary(item, today, query.Queue is not null)).ToArray();
        if (cases.Select(item => item.CaseId).Distinct().Count() != cases.Length ||
            cases.Any(item => query.Status is not null && query.Status != item.Status ||
                query.Priority is not null && query.Priority != (item.Ticket ?? TicketFields.Default).Priority || query.OverdueOnly == true && !item.Overdue))
            throw new InvalidResponseException();
        return new(today, query.Offset, query.Limit, total, Array.AsReadOnly(cases), notices);
    }

    private static ResponseCaseDetail ParseResponseCase(JsonElement root, Guid caseId)
    {
        var fields = CoverageFields(root, "case", "createdBy", "today", "defender", "tasks", "comments", "links");
        var today = ResponseCaseDay(fields["today"]) ?? throw new InvalidResponseException();
        var summary = ParseResponseCaseSummary(fields["case"], today);
        if (summary.CaseId != caseId) throw new InvalidResponseException();
        DefenderCaseOrigin? origin = null;
        if (fields["defender"].ValueKind != JsonValueKind.Null)
        {
            var defender = CoverageFields(fields["defender"], "endpointId", "detectionId");
            origin = new(RiskId(defender["endpointId"]), RiskId(defender["detectionId"]));
        }
        var tasks = CoverageArray(fields["tasks"], summary.TaskCount).Select(item => ParseResponseTask(item, today)).ToArray();
        var comments = ResponseCaseItems(fields["comments"], ResponseCaseContract.MaximumComments).Select(ParseResponseComment).ToArray();
        var links = ResponseCaseItems(fields["links"], ResponseCaseContract.MaximumLinks).Select(ParseResponseLink).ToArray();
        var timedToday = summary.DueDate == today && summary.Ticket?.DueTimeUtc is not null;
        // The server supplies the current day. With an explicit time today, only Core knows if the minute has elapsed.
        var overdueByDay = summary.Status != "closed" && (summary.DueDate < today || tasks.Any(task => task.Overdue));
        if ((overdueByDay ? !summary.Overdue : summary.Overdue && !timedToday) ||
            tasks.Count(task => task.Status != "done") != summary.OpenTaskCount ||
            tasks.Select(task => task.TaskId).Distinct().Count() != tasks.Length ||
            comments.Select(comment => comment.CommentId).Distinct().Count() != comments.Length ||
            links.Select(link => (link.Kind, link.TargetId)).Distinct().Count() != links.Length)
            throw new InvalidResponseException();
        return new(summary, RiskText(fields["createdBy"], MaximumUsernameCharacters, false), today, origin,
            Array.AsReadOnly(tasks), Array.AsReadOnly(comments), Array.AsReadOnly(links));
    }

    private static ResponseCaseSummary ParseResponseCaseSummary(JsonElement root, DateOnly today, bool allowSla = false)
    {
        string[] names = ["caseId", "version", "title", "owner", "dueDate", "status", "createdUtc", "updatedUtc", "overdue", "openTaskCount", "taskCount"];
        if (allowSla && root.ValueKind == JsonValueKind.Object && root.TryGetProperty("sla", out _))
            names = [.. names, "sla"];
        var fields = CoverageFields(root, root.ValueKind == JsonValueKind.Object && root.TryGetProperty("ticket", out _) ? [.. names, "ticket"] : names);
        var status = CoverageChoice(fields, "status", "open", "inProgress", "waiting", "resolved", "closed");
        var dueDate = ResponseCaseDay(fields["dueDate"]);
        var overdue = CoverageBoolean(fields, "overdue");
        var tasks = CoverageNumber(fields, "taskCount", 0, ResponseCaseContract.MaximumTasks);
        var openTasks = CoverageNumber(fields, "openTaskCount", 0, tasks);
        TicketFields? ticket = null;
        if (fields.TryGetValue("ticket", out var extra))
        {
            ticket = ReadTicketJson<TicketFields>(extra);
            if (!ResponseCaseContract.ValidTicket(ticket, dueDate)) throw new InvalidResponseException();
        }
        var timedToday = dueDate == today && ticket?.DueTimeUtc is not null;
        if (status == "closed" ? overdue : dueDate < today ? !overdue : overdue && openTasks == 0 && !timedToday)
            throw new InvalidResponseException();
        return new(RiskId(fields["caseId"]), OptionalDeviceInteger(fields, "version", 1, long.MaxValue) ?? throw new InvalidResponseException(),
            ResponseCaseText(fields["title"], ResponseCaseContract.MaximumTitleLength), ResponseCaseOwner(fields["owner"]), dueDate, status,
            ResponseUtcDate(fields["createdUtc"]), ResponseUtcDate(fields["updatedUtc"]), overdue, openTasks, tasks, ticket,
            fields.TryGetValue("sla", out var sla) ? ParseSla(sla, status) : null);
    }

    private static ResponseTask ParseResponseTask(JsonElement root, DateOnly today)
    {
        var fields = CoverageFields(root, "taskId", "title", "owner", "dueDate", "status", "createdUtc", "updatedUtc", "overdue");
        var status = CoverageChoice(fields, "status", "todo", "inProgress", "done");
        var dueDate = ResponseCaseDay(fields["dueDate"]);
        var overdue = CoverageBoolean(fields, "overdue");
        if (overdue != (status != "done" && dueDate < today)) throw new InvalidResponseException();
        return new(RiskId(fields["taskId"]), ResponseCaseText(fields["title"], ResponseCaseContract.MaximumTitleLength), ResponseCaseOwner(fields["owner"]),
            dueDate, status, ResponseUtcDate(fields["createdUtc"]), ResponseUtcDate(fields["updatedUtc"]), overdue);
    }

    private static ResponseCaseComment ParseResponseComment(JsonElement root)
    {
        var fields = CoverageFields(root, "commentId", "text", "author", "createdUtc");
        var text = RiskText(fields["text"], ResponseCaseContract.MaximumCommentLength, true);
        if (!ResponseCaseContract.IsComment(text)) throw new InvalidResponseException();
        return new(RiskId(fields["commentId"]), text, RiskText(fields["author"], MaximumUsernameCharacters, false), ResponseUtcDate(fields["createdUtc"]));
    }

    private static ResponseCaseLink ParseResponseLink(JsonElement root)
    {
        var fields = CoverageFields(root, "kind", "targetId", "linkedUtc");
        return new(CoverageChoice(fields, "kind", "endpoint", "alert", "risk"), RiskId(fields["targetId"]), ResponseUtcDate(fields["linkedUtc"]));
    }

    private static JsonElement.ArrayEnumerator ResponseCaseItems(JsonElement element, int maximum) =>
        element.ValueKind == JsonValueKind.Array && element.GetArrayLength() <= maximum ? element.EnumerateArray() : throw new InvalidResponseException();

    private static DateOnly? ResponseCaseDay(JsonElement value) => RiskDay(value) is { } text
        ? DateOnly.ParseExact(text, "yyyy-MM-dd", CultureInfo.InvariantCulture) : null;

    private static string? ResponseCaseOwner(JsonElement value) => value.ValueKind == JsonValueKind.Null
        ? null : ResponseCaseText(value, ResponseCaseContract.MaximumOwnerLength);

    private static string ResponseCaseText(JsonElement value, int maximum) => value.ValueKind == JsonValueKind.String &&
        SecurityEventContract.IsBoundedText(value.GetString(), maximum) ? value.GetString()! : throw new InvalidResponseException();
}
