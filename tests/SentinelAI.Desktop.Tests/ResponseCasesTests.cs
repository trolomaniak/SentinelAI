using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using SentinelAI.Contracts.ResponseCases;
using SentinelAI.Desktop.Foundation;

internal static class ResponseCasesTests
{
    private const string Token = "synthetic-response-cases-token";
    private const string Route = "/api/admin/tickets";
    private static readonly Guid CaseId = Guid.Parse("e4e141e8-0ee1-40c0-83c5-80462dddfe1a");
    private static readonly Guid TaskId = Guid.Parse("b0b0aed6-1542-443c-ad5a-08af471568d8");
    private static readonly Guid EndpointId = Guid.Parse("af6e8fe4-a305-44fb-aa5c-f9d2a7f8955d");
    private static readonly Guid VerificationAlertId = Guid.Parse("769d4a90-df80-426c-ad87-ae6e683ada36");
    private static readonly DateOnly Today = new(2099, 2, 15);
    private static readonly DateTimeOffset Now = new(2099, 2, 15, 13, 30, 0, TimeSpan.Zero);
    private static readonly JsonSerializerOptions Wire = new(JsonSerializerDefaults.Web);
    private static int _assertions;

    internal static async Task<int> RunAsync()
    {
        _assertions = 0;
        await TransportAsync();
        await WorkspaceAsync();
        await VerificationTransportAsync();
        await VerificationWorkspaceAsync();
        await ScopeIsolationAsync();
        Console.WriteLine($"Desktop response cases: {_assertions} assertions passed.");
        return _assertions;
    }

    private static ResponseCaseDetail Detail(Guid caseId, long version = 2) => new(
        new(caseId, version, "Review Defender evidence", "Local IT", Today.AddDays(1), "open", Now, Now, true, 1, 1), "admin", Today,
        new(EndpointId, TaskId), [new(TaskId, "Review the alert", null, Today.AddDays(-1), "todo", Now, Now, true)],
        [new(TaskId, "Checked the timeline.\nFollow up tomorrow.", "admin", Now)], [new("endpoint", EndpointId, Now)]);

    private static ResponseCaseVerificationWorkspace Verification(Guid caseId, long version, string status)
    {
        var detail = Detail(caseId, version);
        var check = new ResponseCaseRemediationCheck(VerificationAlertId, EndpointId, "SA-FW-001", "Synthetic firewall finding", status,
            status != "notRequested" ? Now : null, status != "notRequested" ? "admin" : null,
            status == "verified" ? Now.AddSeconds(1) : null, status == "verified" ? Now.AddSeconds(2) : null);
        return new(detail with { Links = [.. detail.Links, new("alert", VerificationAlertId, Now)] }, Now.AddSeconds(3), [check]);
    }

    private static async Task TransportAsync()
    {
        var trust = new LocalTrust();
        using var handler = new CaseHandler(trust);
        using var client = new HttpAuthenticationClient(trust, handler);
        Ensure((await client.GetResponseCaseAsync(CaseId, default)).Outcome == ResponseCasesOutcome.Unauthenticated && handler.Requests.Count == 0,
            "A response case request escaped without administrator authentication.");
        Ensure((await client.SignInAsync("admin", "synthetic-case-password".AsMemory(), default)).Outcome == AuthenticationOutcome.Authenticated,
            "The test administrator failed to sign in.");

        var detail = Detail(CaseId);
        handler.Reply = JsonSerializer.Serialize(new ResponseCasePage(Today, 0, 25, 1, [detail.Case]), Wire);
        var page = await client.GetResponseCasesAsync(new("Dowód & %", "open", true), default);
        Ensure(page is { Outcome: ResponseCasesOutcome.Success, Value: { Today: var day, Items.Count: 1 } } && day == Today && page.Value.Items[0] == detail.Case,
            "The client lost case data or refused a case with an overdue task and a future case due date.");
        var list = handler.Requests.Single();
        Ensure(list.Path == Route + "?offset=0&limit=25&q=Dow%C3%B3d%20%26%20%25&status=open&overdue=true" && list.Trusted && list.Bearer == Token,
            "The case list query was not encoded, trusted and authenticated.");

        var fields = new TicketFields("P1", "Hardware review", "network, urgent", "11:30");
        var waiting = detail.Case with { Status = "waiting", Ticket = fields };
        handler.Reply = JsonSerializer.Serialize(new ResponseCasePage(Today, 0, 25, 1, [waiting]), Wire);
        var tickets = await client.GetResponseCasesAsync(new(Status: "waiting", Priority: "P1"), default);
        Ensure(tickets.Value?.Items.Single() == waiting && handler.Requests.Last().Path.EndsWith("&status=waiting&priority=P1", StringComparison.Ordinal),
            "The Desktop ticket list lost a priority filter or ticket fields.");
        await AutomationAsync(handler, client, waiting);
        var revision = new TicketRevision(1, Now, "admin", new("created",
            new("Hardware review", "Analyst", Today, "waiting", fields)));
        var history = new TicketHistory(CaseId, 2, [revision], false);
        handler.Reply = JsonSerializer.Serialize(history, Wire);
        var past = await client.GetTicketHistoryAsync(CaseId, 2, default);
        Ensure(past.Value?.Items.Single() == revision && handler.Requests.Last().Path == $"{Route}/{CaseId:D}/history?before=2",
            "The authenticated history request lost its cursor or ticket snapshot.");
        handler.Reply = JsonSerializer.Serialize(history with { CaseId = TaskId }, Wire);
        Ensure((await client.GetTicketHistoryAsync(CaseId, 2, default)).Outcome == ResponseCasesOutcome.InvalidResponse,
            "Desktop accepted history from another ticket.");
        handler.Reply = JsonSerializer.Serialize(history, Wire);
        Ensure((await client.GetTicketHistoryAsync(CaseId, null, default)).Outcome == ResponseCasesOutcome.InvalidResponse,
            "Desktop accepted a missing latest revision.");

        handler.Reply = JsonSerializer.Serialize(detail, Wire);
        var response = await client.GetResponseCaseAsync(CaseId, default);
        Ensure(response is { Outcome: ResponseCasesOutcome.Success, Value: { Tasks.Count: 1, Comments.Count: 1, Links.Count: 1 } read } &&
               read.Defender == detail.Defender && read.Comments[0] == detail.Comments[0], "The detail lost its origin, follow-up task, comment or link.");

        handler.Status = HttpStatusCode.Created;
        var input = new ResponseCaseInput("Review Defender evidence", null, Today, "inProgress");
        Ensure((await client.CreateResponseCaseAsync(new(CaseId, input), default)).Outcome == ResponseCasesOutcome.Success, "A create response was refused.");
        var created = handler.Requests.Last();
        using (var body = JsonDocument.Parse(created.Body!))
            Ensure(created.Method == HttpMethod.Post && created.Path == Route && body.RootElement.EnumerateObject().Count() == 2 &&
                   body.RootElement.GetProperty("caseId").GetGuid() == CaseId && body.RootElement.GetProperty("case").GetProperty("owner").ValueKind == JsonValueKind.Null &&
                   body.RootElement.GetProperty("case").GetProperty("dueDate").GetString() == "2099-02-15", "The create request did not use Core's closed contract.");

        handler.Status = HttpStatusCode.OK;
        await client.UpdateResponseCaseAsync(CaseId, new(1, input), default);
        var caseUpdate = handler.Requests.Last();
        using (var body = JsonDocument.Parse(caseUpdate.Body!))
            Ensure(caseUpdate.Method == HttpMethod.Put && caseUpdate.Path == $"{Route}/{CaseId:D}" &&
                   body.RootElement.GetProperty("expectedVersion").GetInt64() == 1, "A case edit omitted its current version.");

        await client.CreateResponseTaskAsync(CaseId, new(1, new("Review it", null, null, "todo")), default);
        Ensure(handler.Requests.Last() is { Method: var method, Path: var taskPath } && method == HttpMethod.Post && taskPath == $"{Route}/{CaseId:D}/tasks",
            "A task was created outside its owning case.");
        await client.UpdateResponseTaskAsync(CaseId, TaskId, new(1, new("Review it", null, null, "done")), default);
        var taskUpdate = handler.Requests.Last();
        using (var body = JsonDocument.Parse(taskUpdate.Body!))
            Ensure(taskUpdate.Method == HttpMethod.Put && taskUpdate.Path == $"{Route}/{CaseId:D}/tasks/{TaskId:D}" &&
                   body.RootElement.GetProperty("task").GetProperty("status").GetString() == "done" && body.RootElement.GetProperty("expectedVersion").GetInt64() == 1,
                "A task edit did not identify the task and aggregate version.");

        await client.AddResponseCommentAsync(CaseId, new(1, "Test comment.\nSecond line."), default);
        var commented = handler.Requests.Last();
        using (var body = JsonDocument.Parse(commented.Body!))
            Ensure(commented.Method == HttpMethod.Post && commented.Path == $"{Route}/{CaseId:D}/comments" &&
                   body.RootElement.GetProperty("text").GetString() == "Test comment.\nSecond line." && body.RootElement.EnumerateObject().Count() == 2,
                "A comment changed text or supplied an author on behalf of Core.");

        await client.SetResponseLinkAsync(CaseId, new(2, "endpoint", EndpointId, false), default);
        var linked = handler.Requests.Last();
        using (var body = JsonDocument.Parse(linked.Body!))
            Ensure(linked.Method == HttpMethod.Put && linked.Path == $"{Route}/{CaseId:D}/links" && body.RootElement.GetProperty("targetId").GetGuid() == EndpointId &&
                   !body.RootElement.GetProperty("linked").GetBoolean(), "Unlinking did not affect the relationship through the case route.");

        foreach (var (status, outcome) in new[]
                 {
                     (HttpStatusCode.Conflict, ResponseCasesOutcome.Conflict), (HttpStatusCode.NotFound, ResponseCasesOutcome.NotFound),
                     (HttpStatusCode.UnprocessableEntity, ResponseCasesOutcome.Rejected)
                 })
        {
            handler.Status = status;
            Ensure((await client.UpdateResponseCaseAsync(CaseId, new(2, input), default)).Outcome == outcome, "A Core refusal was mapped to the wrong outcome.");
        }

        handler.Status = HttpStatusCode.OK;
        foreach (var change in new Action<JsonObject>[]
                 {
                     record => record["unexpected"] = true,
                     record => record.Remove("defender"),
                     record => record["case"]!["caseId"] = EndpointId,
                     record => record["tasks"]![0]!["overdue"] = false,
                     record => record["case"]!["openTaskCount"] = 0,
                     record => ((JsonArray)record["links"]!).Add(record["links"]![0]!.DeepClone())
                 })
        {
            var record = JsonSerializer.SerializeToNode(detail, Wire)!.AsObject();
            change(record);
            handler.Reply = record.ToJsonString();
            Ensure((await client.GetResponseCaseAsync(CaseId, default)).Outcome == ResponseCasesOutcome.InvalidResponse,
                "Desktop accepted a malformed response case.");
        }

        handler.Reply = JsonSerializer.Serialize(Detail(CaseId, 5), Wire);
        Ensure((await client.UpdateResponseCaseAsync(CaseId, new(2, input), default)).Outcome == ResponseCasesOutcome.InvalidResponse,
            "Desktop accepted an update response with an unrelated version.");
        handler.Reply = new string(' ', ResponseCaseContract.MaximumResponseBytes + 1);
        Ensure((await client.GetResponseCaseAsync(CaseId, default)).Outcome == ResponseCasesOutcome.InvalidResponse,
            "Desktop accepted data past the case response size limit.");
        var requests = handler.Requests.Count;
        trust.Allow = false;
        Ensure((await client.AddResponseCommentAsync(CaseId, new(2, "Trust failed."), default)).Outcome == ResponseCasesOutcome.UntrustedConnection &&
               handler.Requests.Count == requests, "A case write left Desktop after local Core trust failed.");
    }

    private static async Task AutomationAsync(CaseHandler handler, HttpAuthenticationClient client, ResponseCaseSummary item)
    {
        using var vm = new ResponseCasesViewModel(client);
        var sla = new TicketSla(Now, Now.AddHours(1), Now.AddDays(1), Now, null, "atRisk");
        var page = new ResponseCasePage(Today, 0, 25, 1, [item with { Sla = sla }], new(1, 2));
        handler.Reply = JsonSerializer.Serialize(page, Wire);
        await vm.RefreshAsync();
        vm.Queue = "atRisk";
        await vm.ApplyFiltersAsync();
        Ensure(vm.CanManageAutomation && vm.Cases.Single().SlaText.Contains("SLA at risk", StringComparison.Ordinal) &&
            vm.Notices.Contains("High priority · 2", StringComparison.Ordinal) &&
            handler.Requests.Last().Path.EndsWith("&queue=atRisk", StringComparison.Ordinal),
            "The authenticated queue lost SLA or notification details.");
        handler.Reply = JsonSerializer.Serialize(page with { Notices = new(-1, 1) }, Wire);
        Ensure((await client.GetResponseCasesAsync(new(Queue: "all"), default)).Outcome == ResponseCasesOutcome.InvalidResponse &&
            (await client.GetResponseCasesAsync(new(Queue: "mine&status=open"), default)).Outcome == ResponseCasesOutcome.Rejected,
            "Desktop accepted invalid counts or an unknown queue.");
        handler.Reply = JsonSerializer.Serialize(page with { Items = [item with { Sla = sla with { ResponseDueUtc = Now } }] }, Wire);
        Ensure((await client.GetResponseCasesAsync(new(Queue: "all"), default)).Outcome == ResponseCasesOutcome.InvalidResponse,
            "Desktop accepted an invalid SLA interval.");
        handler.Reply = JsonSerializer.Serialize(TicketAutomationPolicy.Default, Wire);
        await vm.LoadAutomationAsync();
        Ensure(vm.PolicyLoaded && !vm.AutomationEnabled, "An administrator could not load disabled automation.");
        vm.AutomationEnabled = true;
        vm.ResponseMinutes = "0";
        var before = handler.Requests.Count;
        await vm.SaveAutomationAsync();
        Ensure(handler.Requests.Count == before, "An invalid target reached Core.");
        vm.ResponseMinutes = "30";
        var saved = TicketAutomationPolicy.Default with { Enabled = true, ResponseMinutes = 30, Version = 2 };
        handler.Reply = JsonSerializer.Serialize(saved, Wire);
        await vm.SaveAutomationAsync();
        Ensure(vm.PolicyLoaded && handler.Requests.Last() is { Trusted: true, Bearer: Token, Method: var method, Path: var path }
            && method == HttpMethod.Put && path == Route + "/automation", "Policy update lost authentication or version.");
        handler.Status = HttpStatusCode.Conflict;
        await vm.SaveAutomationAsync();
        handler.Status = HttpStatusCode.OK;
        Ensure(!vm.PolicyLoaded, "Desktop kept stale policy settings editable after a conflict.");
        var change = new TicketChange("autoCreated", new(item.Title, item.Owner, item.DueDate, "open", item.Ticket),
            VerificationAlertId, "critical");
        handler.Reply = JsonSerializer.Serialize(new TicketHistory(CaseId, 1,
            [new(1, Now, "system:ticket-automation", change)], false), Wire);
        Ensure((await client.GetTicketHistoryAsync(CaseId, null, default)).Value?.Items.Single().Change == change,
            "An automatic ticket revision was lost.");
    }

    private static async Task WorkspaceAsync()
    {
        var fake = new CaseClient();
        using var vm = new ResponseCasesViewModel(fake);
        await vm.RefreshAsync();
        vm.Query = "  Dowód  ";
        vm.FilterStatus = "open";
        vm.FilterPriority = "P2";
        vm.OverdueOnly = true;
        await vm.ApplyFiltersAsync();
        Ensure(fake.Query is { Query: "Dowód", Status: "open", Priority: "P2", OverdueOnly: true, Offset: 0 } && vm.CanNext &&
               vm.Cases[0].DueText.Contains("overdue tasks", StringComparison.Ordinal), "Case filters or derived overdue details were lost.");
        await vm.NextAsync();
        Ensure(fake.Query?.Offset == 25 && vm.CanPrevious && !vm.CanNext, "List navigation did not advance one bounded page.");
        await vm.PreviousAsync();
        Ensure(fake.Query?.Offset == 0 && !vm.CanPrevious, "List navigation did not return to the first page.");

        vm.BeginCreate();
        vm.CaseTitle = "  Exercise evidence review  ";
        vm.CaseOwner = " Operations ";
        vm.Description = "Test ticket";
        vm.Priority = "P1";
        vm.Tags = "review, review";
        vm.CaseStatus = "waiting";
        await vm.SaveCaseAsync();
        Ensure(fake.Created.Count == 0, "A duplicate tag escaped validation.");
        vm.Tags = "review, patch";
        vm.DueTime = "10:00";
        vm.CaseDueDate = Today.ToDateTime(TimeOnly.MinValue);
        fake.WriteAnswer = ResponseCasesOutcome.Unavailable;
        await vm.SaveCaseAsync();
        var attempt = fake.Created.Single();
        Ensure(attempt is { CaseId: var id, Case: { Title: "Exercise evidence review", Owner: "Operations", DueDate: var due, Status: "waiting",
                   Ticket: { Priority: "P1", Tags: "review, patch", Description: "Test ticket", DueTimeUtc: "10:00" } } } &&
               id != Guid.Empty && due == Today && vm.IsCreating && vm.CanSaveCase && !vm.CanEditCaseFields, "The creation draft was not preserved for retry.");
        vm.CaseTitle = "Changed after the network error";
        fake.WriteAnswer = ResponseCasesOutcome.Success;
        await vm.SaveCaseAsync();
        Ensure(fake.Created.SequenceEqual([attempt, attempt]) && vm.Detail?.Case.CaseId == attempt.CaseId && !vm.IsEditingCase,
            "Creation retried with a different case ID or payload.");

        await vm.OpenCaseAsync(CaseId);
        Ensure(vm.LinkKinds.Count == 3 && vm.Links.Single().Link.TargetId == EndpointId && vm.Detail?.Defender?.EndpointId == EndpointId,
            "Direct case navigation omitted its links or Defender evidence.");
        await vm.LoadHistoryAsync();
        Ensure(vm.History.Single().Contains("Ticket note", StringComparison.Ordinal), "Ticket history was not displayed.");
        vm.BeginEditCase();
        vm.CaseTitle = "My unsaved title";
        fake.WriteAnswer = ResponseCasesOutcome.Conflict;
        await vm.SaveCaseAsync();
        Ensure(fake.Updates.Single().ExpectedVersion == 2 && vm is { NeedsReload: true, CanWrite: false, CanSaveCase: false, CaseTitle: "My unsaved title" },
            "A version conflict failed to preserve the draft and block writes.");
        await vm.SaveCaseAsync();
        Ensure(fake.Updates.Count == 1, "A stale draft was resent automatically.");
        fake.ReadVersion = 3;
        await vm.ReloadCaseAsync();
        Ensure(vm is { NeedsReload: false, CanSaveCase: true, CaseTitle: "My unsaved title" }, "Reload lost the administrator's changes.");
        fake.WriteAnswer = ResponseCasesOutcome.Success;
        await vm.SaveCaseAsync();
        Ensure(vm.History.Count == 0 && fake.Updates.Last().ExpectedVersion == 3 && vm.Detail?.Case.Version == 4 && !vm.IsEditingCase,
            "A reviewed draft was not saved against the reloaded version.");

        vm.BeginTask();
        vm.TaskTitle = "Check a second endpoint";
        await vm.SaveTaskAsync();
        vm.OpenTask(TaskId);
        vm.TaskStatus = "done";
        await vm.SaveTaskAsync();
        Ensure(fake.Tasks.Count == 2 && fake.Tasks[0] is { TaskId: null, Write.ExpectedVersion: 4 } &&
               fake.Tasks[1] is { TaskId: var task, Write: { ExpectedVersion: 5, Task.Status: "done" } } && task == TaskId,
            "Task creation and completion did not advance the owning case version.");
        vm.CommentText = "  Reviewed the retained event.  ";
        await vm.AddCommentAsync();
        vm.LinkKind = "risk";
        vm.LinkTarget = EndpointId.ToString("D");
        await vm.SetLinkAsync();
        await vm.RemoveLinkAsync(vm.Links.Single().Link);
        Ensure(fake.Comments.Single() == new ResponseCommentWrite(6, "Reviewed the retained event.") && vm.CommentText.Length == 0 &&
               fake.Links.SequenceEqual([new(7, "risk", EndpointId, true), new(8, "endpoint", EndpointId, false)]),
            "Case comments and link changes used the wrong aggregate or left completed input visible.");
        var oldList = vm.Cases;
        vm.CloseDetail();
        await vm.RefreshAsync();
        Ensure(vm.ShowsList && vm.Detail is null && !ReferenceEquals(oldList, vm.Cases) &&
               fake.Query is { Query: "Dowód", Status: "open", Priority: "P2", OverdueOnly: true, Offset: 0 },
            "Returning from case detail failed to reload the first page with the applied filters.");
        vm.FilterStatus = vm.FilterStatuses[0].Code;
        await vm.ApplyFiltersAsync();
        Ensure(vm.FilterStatus == string.Empty && fake.Query?.Status is null, "The All statuses option did not remove the status filter.");
    }

    private static async Task VerificationTransportAsync()
    {
        var trust = new LocalTrust();
        using var handler = new CaseHandler(trust);
        using var client = new HttpAuthenticationClient(trust, handler);
        var request = new ResponseCaseVerificationRequest(2, VerificationAlertId);
        Ensure((await client.GetResponseCaseVerificationAsync(CaseId, default)).Outcome == ResponseCasesOutcome.Unauthenticated &&
               (await client.RequestResponseCaseVerificationAsync(CaseId, request, default)).Outcome == ResponseCasesOutcome.Unauthenticated &&
               handler.Requests.Count == 0, "A verification read or write escaped without an administrator session.");
        Ensure((await client.SignInAsync("admin", "synthetic-case-password".AsMemory(), default)).Outcome == AuthenticationOutcome.Authenticated,
            "The verification test administrator failed to sign in.");

        var workspace = Verification(CaseId, 3, "verified");
        handler.Reply = JsonSerializer.Serialize(workspace, Wire);
        var read = await client.GetResponseCaseVerificationAsync(CaseId, default);
        var path = $"{Route}/{CaseId:D}/verification";
        Ensure(read is { Outcome: ResponseCasesOutcome.Success, Value.Checks.Count: 1 } && read.Value.Checks[0] == workspace.Checks[0] &&
               handler.Requests.Last() is { Path: var readPath, Method: var readMethod, Trusted: true, Bearer: Token } &&
               readPath == path && readMethod == HttpMethod.Get, "The verification read lost evidence, routing or trust.");

        var written = await client.RequestResponseCaseVerificationAsync(CaseId, request, default);
        var post = handler.Requests.Last();
        using (var body = JsonDocument.Parse(post.Body!))
            Ensure(written is { Outcome: ResponseCasesOutcome.Success, Value.Detail.Case.Version: 3 } && post.Path == path &&
                   post.Method == HttpMethod.Post && post.Trusted && post.Bearer == Token && body.RootElement.EnumerateObject().Count() == 2 &&
                   body.RootElement.GetProperty("expectedVersion").GetInt64() == 2 &&
                   body.RootElement.GetProperty("alertId").GetGuid() == VerificationAlertId,
                "A verification write did not carry exactly the case version and linked alert.");

        foreach (var corrupt in new Action<JsonObject>[]
                 {
                     record => record["detail"]!["case"]!["caseId"] = EndpointId,
                     record => record["checks"]![0]!["alertId"] = EndpointId,
                     record => record["checks"]![0]!["endpointId"] = null,
                     record => record["checks"]![0]!["collectedUtc"] = Now,
                     record => record["checks"]![0]!["receivedUtc"] = Now.AddSeconds(4),
                     record => record["checks"]![0]!["requestedBy"] = null,
                     record => record["checks"]![0]!["status"] = "waiting",
                     record => record["checks"] = new JsonArray()
                 })
        {
            var record = JsonSerializer.SerializeToNode(workspace, Wire)!.AsObject();
            corrupt(record);
            handler.Reply = record.ToJsonString();
            Ensure((await client.GetResponseCaseVerificationAsync(CaseId, default)).Outcome == ResponseCasesOutcome.InvalidResponse,
                "Desktop accepted unrelated or inconsistent verification evidence.");
        }

        handler.Reply = JsonSerializer.Serialize(Verification(CaseId, 2, "waiting"), Wire);
        Ensure((await client.RequestResponseCaseVerificationAsync(CaseId, request, default)).Outcome == ResponseCasesOutcome.InvalidResponse,
            "Desktop accepted a verification write response with an unchanged version.");
        handler.Reply = JsonSerializer.Serialize(Verification(CaseId, 3, "notRequested"), Wire);
        Ensure((await client.RequestResponseCaseVerificationAsync(CaseId, request, default)).Outcome == ResponseCasesOutcome.InvalidResponse,
            "Desktop accepted a receipt that omitted the requested verification.");
    }

    private static async Task VerificationWorkspaceAsync()
    {
        var fake = new CaseClient();
        using var vm = new ResponseCasesViewModel(fake);
        await vm.OpenCaseAsync(CaseId);
        Ensure(vm.Detail?.Case.CaseId == CaseId && !vm.HasVerification && vm.VerificationChecks.Count == 0,
            "Desktop could not fall back to a case on Core without the verification route.");
        fake.VerificationRead = Verification(CaseId, 2, "notRequested");
        await vm.ReloadCaseAsync();
        var row = vm.VerificationChecks.Single();
        Ensure(vm.HasVerification && row is { Check.Status: "notRequested", CanRequest: true } && row.EvidenceText.Length == 0,
            "The unrequested result was not visibly distinct from observed evidence.");

        await vm.RequestVerificationAsync(EndpointId);
        Ensure(fake.VerificationWrites.Count == 0, "Desktop sent a request for an unrelated record.");
        fake.VerificationWrite = Verification(CaseId, 3, "waiting");
        await vm.RequestVerificationAsync(VerificationAlertId);
        Ensure(fake.VerificationWrites.Single() == (CaseId, new ResponseCaseVerificationRequest(2, VerificationAlertId)) &&
               vm.Detail?.Case is { Version: 3, Status: "open" } && vm.VerificationChecks.Single().Check.Status == "waiting",
            "The request lost the case version, changed completion status or failed to display the waiting result.");

        fake.VerificationRead = Verification(CaseId, 3, "verified");
        await vm.ReloadCaseAsync();
        row = vm.VerificationChecks.Single();
        Ensure(row.Check.Status == "verified" && row.EvidenceText.Contains("UTC", StringComparison.Ordinal) && row.RequestText.Length > 0,
            "The verified result did not expose both evidence and request information.");

        fake.VerificationRead = Verification(CaseId, 5, "verified");
        vm.CommentText = "Review the next observation.";
        await vm.AddCommentAsync();
        Ensure(vm.Detail?.Case.Version == 4 && !vm.HasVerification && vm.VerificationChecks.Count == 0,
            "An ordinary case edit ignored its receipt or attached a concurrent verification result to it.");

        fake.VerificationRead = Verification(CaseId, 4, "verified");
        await vm.ReloadCaseAsync();
        var delayed = new TaskCompletionSource<ResponseCasesResult<ResponseCaseVerificationWorkspace>>(TaskCreationOptions.RunContinuationsAsynchronously);
        fake.HeldVerificationWrite = delayed;
        var pending = vm.RequestVerificationAsync(VerificationAlertId);
        var token = fake.WriteToken;
        vm.Clear();
        fake.VerificationRead = null;
        await vm.OpenCaseAsync(EndpointId);
        delayed.SetResult(new(ResponseCasesOutcome.Success, Verification(CaseId, 5, "waiting")));
        await pending;
        Ensure(token.IsCancellationRequested && vm.Detail?.Case.CaseId == EndpointId && vm.VerificationChecks.Count == 0,
            "A cancelled verification request published results across a case or session change.");
    }

    private static async Task ScopeIsolationAsync()
    {
        var fake = new CaseClient();
        using var vm = new ResponseCasesViewModel(fake);
        var expired = 0;
        vm.SessionExpired += (_, _) => expired++;
        var waitingRead = new TaskCompletionSource<ResponseCasesResult<ResponseCaseDetail>>(TaskCreationOptions.RunContinuationsAsynchronously);
        fake.HeldRead = waitingRead;
        var oldRead = vm.OpenCaseAsync(CaseId);
        var oldToken = fake.ReadToken;
        vm.CloseDetail();
        fake.HeldRead = null;
        await vm.OpenCaseAsync(EndpointId);
        waitingRead.SetResult(new(ResponseCasesOutcome.Unauthenticated));
        await oldRead;
        Ensure(oldToken.IsCancellationRequested && expired == 0 && vm.Detail?.Case.CaseId == EndpointId,
            "A cancelled read expired or replaced a newer case scope.");

        var waitingWrite = new TaskCompletionSource<ResponseCasesResult<ResponseCaseDetail>>(TaskCreationOptions.RunContinuationsAsynchronously);
        fake.HeldWrite = waitingWrite;
        vm.CommentText = "A private in-flight draft.";
        var save = vm.AddCommentAsync();
        await vm.SetLinkAsync();
        Ensure(fake.Links.Count == 0, "Desktop allowed a parallel write against the same case version.");
        var writeToken = fake.WriteToken;
        vm.Clear();
        await vm.OpenCaseAsync(CaseId);
        waitingWrite.SetResult(new(ResponseCasesOutcome.Success, Detail(EndpointId, 3)));
        await save;
        Ensure(writeToken.IsCancellationRequested && vm.Detail?.Case.CaseId == CaseId && vm.CommentText.Length == 0,
            "A cancelled write restored values after the case workspace was cleared.");

        fake.HeldRead = new(TaskCreationOptions.RunContinuationsAsynchronously);
        var currentRead = vm.ReloadCaseAsync();
        fake.HeldRead.SetResult(new(ResponseCasesOutcome.Unauthenticated));
        await currentRead;
        Ensure(expired == 1 && vm.Detail is null && vm.Cases.Count == 0 && !vm.IsBusy && !vm.CanCreate,
            "Session expiration failed to clear the case workspace.");
    }

    private static void Ensure(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
        _assertions++;
    }

    private sealed class LocalTrust : ICoreEndpointTrust
    {
        internal bool Allow { get; set; } = true;
        internal Uri? LastOrigin { get; private set; }
        public Task<bool> IsTrustedAsync(Uri origin, CancellationToken cancellationToken)
        {
            LastOrigin = origin;
            return Task.FromResult(Allow);
        }
    }

    private sealed record CapturedRequest(HttpMethod Method, string Path, string? Bearer, bool Trusted, string? Body);

    private sealed class CaseHandler(LocalTrust trust) : HttpMessageHandler
    {
        internal List<CapturedRequest> Requests { get; } = [];
        internal string Reply { get; set; } = "{}";
        internal HttpStatusCode Status { get; set; } = HttpStatusCode.OK;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var uri = request.RequestUri!;
            if (uri.AbsolutePath == "/api/auth/login")
                return Json($$"""{"tokenType":"Bearer","accessToken":"{{Token}}","expiresIn":900}""");
            if (uri.AbsolutePath == "/api/admin/me") return Json("""{"username":"admin","role":"administrator"}""");
            var body = request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken);
            Requests.Add(new(request.Method, uri.PathAndQuery, request.Headers.Authorization?.Parameter,
                trust.Allow && uri.Host == trust.LastOrigin?.Host, body));
            return Json(Reply, Status);
        }

        private static HttpResponseMessage Json(string text, HttpStatusCode status = HttpStatusCode.OK) =>
            new(status) { Content = new StringContent(text, Encoding.UTF8, "application/json") };
    }

    private sealed class CaseClient : IResponseCasesClient
    {
        internal ResponseCasesQuery? Query { get; private set; }
        internal int ReadVersion { get; set; } = 2;
        internal CancellationToken ReadToken { get; private set; }
        internal CancellationToken WriteToken { get; private set; }
        internal TaskCompletionSource<ResponseCasesResult<ResponseCaseDetail>>? HeldRead { get; set; }
        internal TaskCompletionSource<ResponseCasesResult<ResponseCaseDetail>>? HeldWrite { get; set; }
        internal TaskCompletionSource<ResponseCasesResult<ResponseCaseVerificationWorkspace>>? HeldVerificationWrite { get; set; }
        internal ResponseCaseVerificationWorkspace? VerificationRead { get; set; }
        internal ResponseCaseVerificationWorkspace? VerificationWrite { get; set; }
        internal List<(Guid CaseId, ResponseCaseVerificationRequest Write)> VerificationWrites { get; } = [];
        internal ResponseCasesOutcome WriteAnswer { get; set; } = ResponseCasesOutcome.Success;
        internal List<ResponseCaseCreate> Created { get; } = [];
        internal List<ResponseCaseUpdate> Updates { get; } = [];
        internal List<(Guid? TaskId, ResponseTaskWrite Write)> Tasks { get; } = [];
        internal List<ResponseCommentWrite> Comments { get; } = [];
        internal List<ResponseLinkWrite> Links { get; } = [];

        public Task<ResponseCasesResult<TicketHistory>> GetTicketHistoryAsync(Guid caseId, long? before, CancellationToken token) =>
            Task.FromResult(new ResponseCasesResult<TicketHistory>(ResponseCasesOutcome.Success,
                new(caseId, ReadVersion, [new(ReadVersion, Now, "admin", new("comment", TargetId: TaskId, Text: "Ticket note"))], false)));

        public Task<ResponseCasesResult<ResponseCasePage>> GetResponseCasesAsync(ResponseCasesQuery query, CancellationToken cancellationToken)
        {
            Query = query;
            return Task.FromResult(new ResponseCasesResult<ResponseCasePage>(ResponseCasesOutcome.Success,
                new(Today, query.Offset, query.Limit, 26, [Detail(CaseId).Case])));
        }

        public Task<ResponseCasesResult<ResponseCaseDetail>> GetResponseCaseAsync(Guid caseId, CancellationToken cancellationToken)
        {
            ReadToken = cancellationToken;
            return HeldRead?.Task ?? Task.FromResult(new ResponseCasesResult<ResponseCaseDetail>(ResponseCasesOutcome.Success, Detail(caseId, ReadVersion)));
        }

        public Task<ResponseCasesResult<ResponseCaseVerificationWorkspace>> GetResponseCaseVerificationAsync(Guid caseId, CancellationToken cancellationToken) =>
            Task.FromResult(new ResponseCasesResult<ResponseCaseVerificationWorkspace>(
                VerificationRead is null ? ResponseCasesOutcome.NotFound : ResponseCasesOutcome.Success, VerificationRead));

        public Task<ResponseCasesResult<ResponseCaseVerificationWorkspace>> RequestResponseCaseVerificationAsync(Guid caseId,
            ResponseCaseVerificationRequest write, CancellationToken cancellationToken)
        {
            VerificationWrites.Add((caseId, write));
            WriteToken = cancellationToken;
            return HeldVerificationWrite?.Task ?? Task.FromResult(new ResponseCasesResult<ResponseCaseVerificationWorkspace>(
                VerificationWrite is null ? ResponseCasesOutcome.Rejected : ResponseCasesOutcome.Success, VerificationWrite));
        }

        public Task<ResponseCasesResult<ResponseCaseDetail>> CreateResponseCaseAsync(ResponseCaseCreate write, CancellationToken cancellationToken)
        {
            Created.Add(write);
            return Result(write.CaseId, 1, cancellationToken);
        }

        public Task<ResponseCasesResult<ResponseCaseDetail>> UpdateResponseCaseAsync(Guid caseId, ResponseCaseUpdate write, CancellationToken cancellationToken)
        {
            Updates.Add(write);
            return Result(caseId, write.ExpectedVersion + 1, cancellationToken);
        }

        public Task<ResponseCasesResult<ResponseCaseDetail>> CreateResponseTaskAsync(Guid caseId, ResponseTaskWrite write, CancellationToken cancellationToken)
        {
            Tasks.Add((null, write));
            return Result(caseId, write.ExpectedVersion + 1, cancellationToken);
        }

        public Task<ResponseCasesResult<ResponseCaseDetail>> UpdateResponseTaskAsync(Guid caseId, Guid taskId, ResponseTaskWrite write, CancellationToken cancellationToken)
        {
            Tasks.Add((taskId, write));
            return Result(caseId, write.ExpectedVersion + 1, cancellationToken);
        }

        public Task<ResponseCasesResult<ResponseCaseDetail>> AddResponseCommentAsync(Guid caseId, ResponseCommentWrite write, CancellationToken cancellationToken)
        {
            Comments.Add(write);
            return Result(caseId, write.ExpectedVersion + 1, cancellationToken);
        }

        public Task<ResponseCasesResult<ResponseCaseDetail>> SetResponseLinkAsync(Guid caseId, ResponseLinkWrite write, CancellationToken cancellationToken)
        {
            Links.Add(write);
            return Result(caseId, write.ExpectedVersion + 1, cancellationToken);
        }

        private Task<ResponseCasesResult<ResponseCaseDetail>> Result(Guid caseId, long version, CancellationToken cancellationToken)
        {
            WriteToken = cancellationToken;
            return HeldWrite?.Task ?? Task.FromResult(new ResponseCasesResult<ResponseCaseDetail>(WriteAnswer,
                WriteAnswer == ResponseCasesOutcome.Success ? Detail(caseId, version) : null));
        }
    }
}
