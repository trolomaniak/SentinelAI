using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using SentinelAI.Contracts.DefenderDetections;
using SentinelAI.Contracts.SecurityEvents;
using SentinelAI.Desktop.Foundation;
using SentinelAI.Localization;

internal static class DefenderDetectionTests
{
    private const string Token = "synthetic-defender-bearer";
    private static int _assertions;
    private static readonly Guid Endpoint = Guid.Parse("3e1eb7b6-e350-4418-9d46-790dff2cdd71");
    private static readonly Guid DetectionId = Guid.Parse("0da595b8-f02e-43e2-94a6-63bd2a545ce0");
    private static readonly Guid AlertId = Guid.Parse("7ffd15d5-d29d-4a8e-8ccc-121cbec8d39d");
    private static readonly DateTimeOffset Now = new(2099, 1, 12, 12, 0, 0, TimeSpan.Zero);
    private static readonly DefenderCaseReference ResponseCase = new(Guid.Parse("057e14f1-fde8-4168-b4fd-66489c588d7d"), Now);
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);
    internal static async Task<int> RunAsync()
    {
        _assertions = 0;
        await TransportAsync();
        await PresentationAsync();
        await CancellationAsync();
        await ResponseTransportAsync();
        await ResponsePresentationAsync();
        Console.WriteLine($"Desktop Defender history: {_assertions} assertions passed.");
        return _assertions;
    }

    private static DefenderDetection Detection(int eventId = 1116) => new(Now.AddMinutes(-2), Now.AddMinutes(-1), eventId,
        eventId == 1116 ? SecurityEventKinds.MalwareDetected : eventId == 1117 ? SecurityEventKinds.MalwareActionTaken : SecurityEventKinds.MalwareActionFailed,
        DetectionId, 12345, "Synthetic:<script>&{Binding}", 5, 8, eventId == 1116 ? null : 2, eventId == 1118 ? 5 : null);
    private static DefenderDetectionsView History(Guid? endpoint = null, int offset = 0, int total = 1, string state = "collecting", bool stale = false) =>
        new(endpoint ?? Endpoint, Now, state, state == "notReported" ? null : Now.AddHours(stale ? -3 : -1),
            state == "notReported" ? null : Now.AddHours(-1), 30, offset, 50, total,
            Enumerable.Range(0, Math.Min(50, Math.Max(0, total - offset))).Select(_ => Detection()).ToArray());
    private static JsonObject Body() => JsonSerializer.SerializeToNode(History(), JsonOptions)!.AsObject();
    private static DefenderDetectionTimeline Timeline(Guid endpoint, Guid detectionId, int offset = 0, int total = 2,
        DefenderCaseReference? responseCase = null) => new(endpoint, detectionId, Now, 30, offset, DefenderResponseContract.DefaultLimit, total,
        Enumerable.Range(offset, Math.Min(DefenderResponseContract.DefaultLimit, Math.Max(0, total - offset))).Select(index =>
            Detection(index == 0 ? 1116 : 1118) with { DetectionId = detectionId, TimeCreatedUtc = Now.AddHours(-2).AddMinutes(index) }).ToArray(),
        [new(AlertId, "SA-EVT-DEF-002", "investigating", Now.AddMinutes(-1))], responseCase);
    private static HttpResponseMessage Json(string body) => new(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
    private static void Ensure(bool value, string message) { _assertions++; if (!value) throw new InvalidOperationException(message); }

    private static async Task TransportAsync()
    {
        using var context = new Context((_, _) => Task.FromResult(Json(Body().ToJsonString())));
        Ensure((await context.Client.GetDefenderDetectionsAsync(Endpoint, 0, 50, default)).Outcome == DeviceReadOutcome.Unauthenticated && context.Handler.LastPath is null,
            "Defender history was requested before sign-in.");
        await context.SignInAsync();
        var result = await context.Client.GetDefenderDetectionsAsync(Endpoint, 0, 50, default);
        Ensure(result is { Outcome: DeviceReadOutcome.Success, Value.Detections.Count: 1 } && result.Value.Detections[0].ThreatName == Detection().ThreatName,
            "The bounded typed Defender history was not read literally.");
        Ensure(context.Handler.LastPath == $"/api/admin/devices/{Endpoint:D}/defender-detections?offset=0&limit=50" &&
               context.Handler.Bearer == "Bearer " + Token && context.Trust.Calls >= 3,
            "Defender history did not use the authenticated trusted Core endpoint and explicit page.");
        foreach (var change in new Action<JsonObject>[]
                 {
                     body => body["extra"] = "raw data", body => body.Remove("sourceState"),
                     body => body["endpointId"] = Guid.NewGuid().ToString(), body => body["sourceState"] = "healthy",
                     body => body["sourceReportedUtc"] = null, body => body["totalCount"] = 0,
                     body => body["offset"] = 50, body => body["limit"] = 100, body => body["retentionDays"] = 0,
                     body => ((JsonObject)((JsonArray)body["detections"]!)[0]!)["filePath"] = "private",
                     body => ((JsonObject)((JsonArray)body["detections"]!)[0]!)["kind"] = "clean",
                     body => ((JsonObject)((JsonArray)body["detections"]!)[0]!)["eventId"] = 1117,
                     body => ((JsonObject)((JsonArray)body["detections"]!)[0]!)["threatName"] = new string('x',257),
                     body => ((JsonObject)((JsonArray)body["detections"]!)[0]!)["threatName"] = "bad\nname",
                     body => ((JsonObject)((JsonArray)body["detections"]!)[0]!)["threatName"] = " spaced ",
                     body => ((JsonObject)((JsonArray)body["detections"]!)[0]!)["threatName"] = "invisible\u200bname",
                     body => ((JsonObject)((JsonArray)body["detections"]!)[0]!)["actionId"] = 2,
                     body => ((JsonObject)((JsonArray)body["detections"]!)[0]!)["errorCode"] = 5,
                     body => ((JsonObject)((JsonArray)body["detections"]!)[0]!)["threatId"] = -1,
                     body => ((JsonObject)((JsonArray)body["detections"]!)[0]!)["severityId"] = 256,
                     body => ((JsonObject)((JsonArray)body["detections"]!)[0]!)["receivedUtc"] = "2099-01-12T12:00:00+01:00"
                 })
        {
            var body = Body(); change(body);
            using var invalid = new Context((_, _) => Task.FromResult(Json(body.ToJsonString())));
            await invalid.SignInAsync();
            Ensure((await invalid.Client.GetDefenderDetectionsAsync(Endpoint, 0, 50, default)).Outcome == DeviceReadOutcome.InvalidResponse,
                "An inconsistent or non-allowlisted Defender history response was accepted.");
        }
        using var oversized = new Context((_, _) => Task.FromResult(Json(new string(' ', 256 * 1024 + 1))));
        await oversized.SignInAsync();
        Ensure((await oversized.Client.GetDefenderDetectionsAsync(Endpoint, 0, 50, default)).Outcome == DeviceReadOutcome.TooLarge, "Oversized Defender history was accepted.");
        using var absent = new Context((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound)));
        await absent.SignInAsync();
        Ensure((await absent.Client.GetDefenderDetectionsAsync(Endpoint, 0, 50, default)).Outcome == DeviceReadOutcome.NotFound, "A removed Defender endpoint was not reported.");
        context.Trust.Allowed = false;
        Ensure((await context.Client.GetDefenderDetectionsAsync(Endpoint, 0, 50, default)).Outcome == DeviceReadOutcome.UntrustedConnection, "Defender history ignored connection trust failure.");
    }

    private static async Task PresentationAsync()
    {
        var client = new FakeClient();
        using var model = new DefenderDetectionsViewModel(client);
        client.Next = (_, offset, _) => Task.FromResult(new DeviceReadResult<DefenderDetectionsView>(DeviceReadOutcome.Success, History(offset: offset, total: 51)));
        await model.LoadAsync(Endpoint);
        Ensure(model.State == DefenderHistoryState.Ready && model.Detections.Count == 50 && model.Detections[0].ThreatName == Detection().ThreatName &&
               model.Detections[0].EventText == "Threat detected" && !model.CanPreviousPage && model.CanNextPage,
            "Defender detections lost literal names or bounded first-page state.");
        Ensure(!model.SourceText.Contains("stale", StringComparison.Ordinal) && model.RetentionText.Contains("currently active or removed", StringComparison.Ordinal),
            "Normal hourly collection was stale or history implied a current infection verdict.");
        await model.NextPageAsync();
        Ensure(client.LastOffset == 50 && model.Detections.Count == 1 && model.CanPreviousPage && !model.CanNextPage && model.PageText == "Events 51–51 of 51",
            "Defender pagination did not load the next bounded page.");
        await model.PreviousPageAsync();
        Ensure(client.LastOffset == 0 && model.Detections.Count == 50, "Defender previous page did not return to the start.");
        client.Next = (_, _, _) => Task.FromResult(new DeviceReadResult<DefenderDetectionsView>(DeviceReadOutcome.Success, History(total: 0, state: "notReported")));
        await model.RefreshAsync();
        Ensure(model.SourceText.Contains("Unknown", StringComparison.Ordinal) && model.StatusText.Contains("does not establish", StringComparison.Ordinal) && model.Detections.Count == 0,
            "Missing Defender source or empty history was presented as safe.");
        client.Next = (_, _, _) => Task.FromResult(new DeviceReadResult<DefenderDetectionsView>(DeviceReadOutcome.Success, History(stale: true)));
        await model.RefreshAsync();
        Ensure(model.SourceText.Contains("stale", StringComparison.Ordinal), "Stale Defender collecting status looked current.");
        foreach (var (eventId, expected) in new[] { (1117, "Defender reported an action"), (1118, "Defender action failed") })
        {
            client.Next = (_, _, _) => Task.FromResult(new DeviceReadResult<DefenderDetectionsView>(DeviceReadOutcome.Success, History() with { Detections = [Detection(eventId)] }));
            await model.RefreshAsync();
            Ensure(model.Detections[0].EventText == expected && !model.Detections[0].EventText.Contains("removed", StringComparison.Ordinal),
                "A Defender event was relabeled as successful remediation.");
        }
        Localizer.Use(UiLanguage.Polish);
        try
        {
            Ensure(model.Detections[0].EventText == "Działanie Defendera nie powiodło się" && model.RetentionText.Contains("dni", StringComparison.Ordinal),
                "Defender history was not translated into Polish.");
        }
        finally { Localizer.Use(UiLanguage.English); }
        client.Next = (_, _, _) => Task.FromResult(new DeviceReadResult<DefenderDetectionsView>(DeviceReadOutcome.Unavailable));
        await model.RefreshAsync();
        Ensure(model.State == DefenderHistoryState.Unavailable && model.Detections.Count == 0 && model.CanRefresh, "A failed Defender read retained old detections or blocked retry.");
    }

    private static async Task CancellationAsync()
    {
        var client = new FakeClient();
        using var model = new DefenderDetectionsViewModel(client);
        var pending = new TaskCompletionSource<DeviceReadResult<DefenderDetectionsView>>(TaskCreationOptions.RunContinuationsAsynchronously);
        CancellationToken firstToken = default;
        client.Next = (_, _, token) => { firstToken = token; return pending.Task; };
        var first = model.LoadAsync(Endpoint);
        var secondId = Guid.NewGuid();
        client.Next = (id, _, _) => Task.FromResult(new DeviceReadResult<DefenderDetectionsView>(DeviceReadOutcome.Success, History(endpoint:id, total:0)));
        await model.LoadAsync(secondId);
        pending.SetResult(new(DeviceReadOutcome.Unauthenticated));
        var expired = 0;
        model.SessionExpired += (_, _) => expired++;
        await first;
        Ensure(firstToken.IsCancellationRequested && model.EndpointId == secondId && model.State == DefenderHistoryState.Ready && expired == 0,
            "A stale Defender response replaced or expired the newly selected endpoint/session.");
        var held = new TaskCompletionSource<DeviceReadResult<DefenderDetectionsView>>(TaskCreationOptions.RunContinuationsAsynchronously);
        client.Next = (_, _, _) => held.Task;
        var loading = model.RefreshAsync();
        model.Clear();
        held.SetResult(new(DeviceReadOutcome.Success, History(endpoint:secondId)));
        await loading;
        Ensure(model.State == DefenderHistoryState.None && model.EndpointId is null && model.Detections.Count == 0, "Navigation/sign-out clearing was undone by a late Defender response.");
        client.Next = (_, _, _) => Task.FromResult(new DeviceReadResult<DefenderDetectionsView>(DeviceReadOutcome.Unauthenticated));
        await model.LoadAsync(Endpoint);
        Ensure(expired == 1 && model.EndpointId is null && model.State == DefenderHistoryState.None, "Current Defender authentication failure did not clear and expire the session.");
    }

    private static async Task ResponseTransportAsync()
    {
        var path = $"/api/admin/defender-response/{Endpoint:D}/{DetectionId:D}";
        using var context = new Context((request, _) => Task.FromResult(Json(request.Method == HttpMethod.Post
            ? JsonSerializer.Serialize(ResponseCase, JsonOptions)
            : JsonSerializer.Serialize(Timeline(Endpoint, DetectionId), JsonOptions))));
        Ensure((await context.Client.GetDefenderTimelineAsync(Endpoint, DetectionId, 0, 50, default)).Outcome == DeviceReadOutcome.Unauthenticated &&
               (await context.Client.CreateDefenderCaseAsync(Endpoint, DetectionId, default)).Outcome == DeviceReadOutcome.Unauthenticated &&
               context.Handler.LastPath is null, "A Defender response route was contacted before sign-in.");
        await context.SignInAsync();
        var read = await context.Client.GetDefenderTimelineAsync(Endpoint, DetectionId, 0, 50, default);
        Ensure(read is { Outcome: DeviceReadOutcome.Success, Value.Events.Count: 2 } && read.Value.Alerts.Single().AlertId == AlertId &&
               read.Value.Events[0].TimeCreatedUtc < read.Value.Events[1].TimeCreatedUtc &&
               context.Handler.LastPath == path + "?offset=0&limit=50" && context.Handler.LastMethod == HttpMethod.Get,
            "Defender detail did not use the scoped chronological read and explicit page.");
        var created = await context.Client.CreateDefenderCaseAsync(Endpoint, DetectionId, default);
        Ensure(created == new DeviceReadResult<DefenderCaseReference>(DeviceReadOutcome.Success, ResponseCase) &&
               context.Handler.LastPath == path + "/case" && context.Handler.LastMethod == HttpMethod.Post &&
               !context.Handler.HasContent && context.Handler.Bearer == "Bearer " + Token,
            "A case was not opened by the exact authenticated bodyless route.");

        foreach (var change in new Action<JsonObject>[]
                 {
                     body => body["endpointId"] = Guid.NewGuid().ToString(), body => body["detectionId"] = Guid.NewGuid().ToString(),
                     body => body["offset"] = 50, body => body["totalCount"] = 1, body => body.Remove("case"),
                     body => body["case"] = new JsonObject { ["caseId"] = Guid.Empty.ToString(), ["createdUtc"] = Now.ToString("O") },
                     body => body["events"] = new JsonArray(((JsonArray)body["events"]!)[1]!.DeepClone(), ((JsonArray)body["events"]!)[0]!.DeepClone()),
                     body => body["events"]![0]!["detectionId"] = Guid.NewGuid().ToString(),
                     body => body["events"]![0]!["path"] = "excluded synthetic field",
                     body => body["alerts"]![0]!["ruleId"] = "SA-EVT-DEF-999",
                     body => body["alerts"]![0]!["status"] = "clean",
                     body => ((JsonArray)body["alerts"]!).Add(body["alerts"]![0]!.DeepClone())
                 })
        {
            var body = JsonSerializer.SerializeToNode(Timeline(Endpoint, DetectionId), JsonOptions)!.AsObject();
            change(body);
            using var invalid = new Context((_, _) => Task.FromResult(Json(body.ToJsonString())));
            await invalid.SignInAsync();
            Ensure((await invalid.Client.GetDefenderTimelineAsync(Endpoint, DetectionId, 0, 50, default)).Outcome == DeviceReadOutcome.InvalidResponse,
                "Defender response accepted an unrelated detection, ambiguous alert, excluded field or unordered event.");
        }
        using var retained = new Context((_, _) => Task.FromResult(Json(JsonSerializer.Serialize(
            Timeline(Endpoint, DetectionId, total: 0, responseCase: ResponseCase), JsonOptions))));
        await retained.SignInAsync();
        Ensure((await retained.Client.GetDefenderTimelineAsync(Endpoint, DetectionId, 0, 50, default)).Value?.Case == ResponseCase,
            "The timeline discarded a saved case after its events expired.");
        using var limited = new Context((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.UnprocessableEntity)));
        await limited.SignInAsync();
        Ensure((await limited.Client.CreateDefenderCaseAsync(Endpoint, DetectionId, default)).Outcome == DeviceReadOutcome.TooLarge,
            "Case capacity was not reported as a refusal.");
    }

    private static async Task ResponsePresentationAsync()
    {
        var history = new FakeClient
        {
            Next = (id, _, _) => Task.FromResult(new DeviceReadResult<DefenderDetectionsView>(DeviceReadOutcome.Success,
                History(endpoint: id, total: 2) with { Detections = [Detection(), Detection() with { DetectionId = null }] }))
        };
        var response = new FakeResponseClient();
        using var model = new DefenderDetectionsViewModel(history, response);
        await model.OpenTimelineAsync(DetectionId);
        await model.LoadAsync(Endpoint);
        Ensure(model.Detections[0].CanOpenTimeline && !model.Detections[1].CanOpenTimeline, "An unidentifiable Defender event offered a timeline.");
        await model.OpenTimelineAsync(Guid.NewGuid());
        Ensure(response.Reads == 0, "An identifier outside the visible history started a timeline read.");
        await model.OpenTimelineAsync(DetectionId);
        Ensure(model.HasTimelineSelection && model.TimelineDetectionId == DetectionId && model.TimelineEvents.Count == 50 &&
               model.TimelineEvents[0].EventText == "Threat detected" && model.RelatedAlerts.Single().AlertId == AlertId && model.CanCreateCase,
            "The selected timeline lost chronology, alert identity or case eligibility.");
        await model.NextTimelinePageAsync();
        Ensure(response.LastRead == (Endpoint, DetectionId, 50) && model.TimelineEvents.Count == 1 && model.CanPreviousTimelinePage && !model.CanNextTimelinePage,
            "Timeline paging did not keep the selected endpoint and detection.");

        var heldWrite = new TaskCompletionSource<DeviceReadResult<DefenderCaseReference>>(TaskCreationOptions.RunContinuationsAsynchronously);
        response.Write = _ => heldWrite.Task;
        var creating = model.CreateResponseCaseAsync();
        await model.CreateResponseCaseAsync();
        Ensure(response.Writes == 1 && !model.CanCreateCase, "The view submitted duplicate concurrent case creation requests.");
        var second = Guid.NewGuid();
        await model.LoadAsync(second);
        await model.OpenTimelineAsync(DetectionId);
        heldWrite.SetResult(new(DeviceReadOutcome.Success, ResponseCase));
        await creating;
        Ensure(response.WriteToken.IsCancellationRequested && model.EndpointId == second && model.CaseText.Length == 0 && model.CanCreateCase,
            "A case response from another endpoint repopulated the current selection.");

        response.Write = _ => Task.FromResult(new DeviceReadResult<DefenderCaseReference>(DeviceReadOutcome.Success, ResponseCase));
        await model.CreateResponseCaseAsync();
        Ensure(model.CaseText.Contains(ResponseCase.CaseId.ToString("D"), StringComparison.Ordinal) && !model.CanCreateCase,
            "A confirmed case was not shown or its creation button remained enabled.");
        model.CloseTimeline();
        response.Read = (id, detection, offset, _) => Task.FromResult(new DeviceReadResult<DefenderDetectionTimeline>(DeviceReadOutcome.Success,
            Timeline(id, detection, offset, total: 0, responseCase: ResponseCase)));
        await model.OpenTimelineAsync(DetectionId);
        Ensure(model.TimelineEvents.Count == 0 && model.CaseText.Contains(ResponseCase.CaseId.ToString("D"), StringComparison.Ordinal) && !model.CanCreateCase,
            "Reopening a retained case attempted another case creation or fabricated expired observations.");

        var heldRead = new TaskCompletionSource<DeviceReadResult<DefenderDetectionTimeline>>(TaskCreationOptions.RunContinuationsAsynchronously);
        response.Read = (_, _, _, _) => heldRead.Task;
        var delayed = model.OpenTimelineAsync(DetectionId);
        var expired = 0;
        model.SessionExpired += (_, _) => expired++;
        model.Clear();
        heldRead.SetResult(new(DeviceReadOutcome.Unauthenticated));
        await delayed;
        Ensure(response.ReadToken.IsCancellationRequested && expired == 0 && !model.HasTimelineSelection &&
               model.RelatedAlerts.Count == 0 && model.CaseText.Length == 0, "A late Defender timeline changed the cleared workspace or session.");
    }

    private sealed class FakeResponseClient : IDefenderResponseClient
    {
        internal Func<Guid, Guid, int, CancellationToken, Task<DeviceReadResult<DefenderDetectionTimeline>>> Read = (endpoint, detection, offset, _) =>
            Task.FromResult(new DeviceReadResult<DefenderDetectionTimeline>(DeviceReadOutcome.Success, Timeline(endpoint, detection, offset, total: 51)));
        internal Func<CancellationToken, Task<DeviceReadResult<DefenderCaseReference>>> Write = _ =>
            Task.FromResult(new DeviceReadResult<DefenderCaseReference>(DeviceReadOutcome.Unavailable));
        internal (Guid Endpoint, Guid Detection, int Offset) LastRead;
        internal CancellationToken ReadToken;
        internal CancellationToken WriteToken;
        internal int Reads;
        internal int Writes;

        public Task<DeviceReadResult<DefenderDetectionTimeline>> GetDefenderTimelineAsync(Guid endpointId, Guid detectionId, int offset, int limit,
            CancellationToken cancellationToken)
        {
            Reads++;
            LastRead = (endpointId, detectionId, offset);
            ReadToken = cancellationToken;
            return Read(endpointId, detectionId, offset, cancellationToken);
        }

        public Task<DeviceReadResult<DefenderCaseReference>> CreateDefenderCaseAsync(Guid endpointId, Guid detectionId, CancellationToken cancellationToken)
        {
            Writes++;
            WriteToken = cancellationToken;
            return Write(cancellationToken);
        }
    }

    private sealed class FakeClient : IDefenderDetectionsClient
    {
        internal Func<Guid,int,CancellationToken,Task<DeviceReadResult<DefenderDetectionsView>>> Next = (_,_,_) => Task.FromResult(new DeviceReadResult<DefenderDetectionsView>(DeviceReadOutcome.Unavailable));
        internal int LastOffset;
        public Task<DeviceReadResult<DefenderDetectionsView>> GetDefenderDetectionsAsync(Guid endpointId, int offset, int limit, CancellationToken cancellationToken)
        { LastOffset = offset; return Next(endpointId, offset, cancellationToken); }
    }
    private sealed class Context : IDisposable
    {
        internal Context(Func<HttpRequestMessage,CancellationToken,Task<HttpResponseMessage>> answer) { Handler = new(answer); Client = new(Trust, Handler); }
        internal Trust Trust { get; } = new();
        internal Handler Handler { get; }
        internal HttpAuthenticationClient Client { get; }
        internal async Task SignInAsync() => Ensure((await Client.SignInAsync("admin", "synthetic-defender-password".AsMemory(), default)).Outcome == AuthenticationOutcome.Authenticated, "Synthetic Defender login failed.");
        public void Dispose() => Client.Dispose();
    }
    private sealed class Handler(Func<HttpRequestMessage,CancellationToken,Task<HttpResponseMessage>> answer) : HttpMessageHandler
    {
        internal string? LastPath;
        internal string? Bearer;
        internal HttpMethod? LastMethod;
        internal bool HasContent;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.RequestUri!.AbsolutePath == "/api/auth/login") return Task.FromResult(Json("{\"tokenType\":\"Bearer\",\"accessToken\":\""+Token+"\",\"expiresIn\":900}"));
            if (request.RequestUri.AbsolutePath == "/api/admin/me") return Task.FromResult(Json("{\"username\":\"admin\",\"role\":\"administrator\"}"));
            LastPath = request.RequestUri.PathAndQuery;
            Bearer = request.Headers.Authorization?.ToString();
            LastMethod = request.Method;
            HasContent = request.Content is not null;
            return answer(request, cancellationToken);
        }
    }
    private sealed class Trust : ICoreEndpointTrust
    {
        internal bool Allowed = true;
        internal int Calls;
        public Task<bool> IsTrustedAsync(Uri origin, CancellationToken cancellationToken) { Calls++; return Task.FromResult(Allowed); }
    }
}
