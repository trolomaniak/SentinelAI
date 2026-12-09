using System.ComponentModel;
using System.Net;
using System.Text;
using System.Text.Json;
using SentinelAI.Contracts.EndpointTelemetry;
using SentinelAI.Contracts.WindowsControls;
using SentinelAI.Desktop.Foundation;
using static SentinelAI.Localization.Localizer;

internal static class WindowsControlsTests
{
    private static readonly JsonSerializerOptions Wire = new(JsonSerializerDefaults.Web);
    private static readonly DateTimeOffset Anchor = new(2026, 12, 8, 12, 0, 0, TimeSpan.Zero);
    private static readonly Guid First = Guid.Parse("36ff2296-64a8-4525-8989-8a5d08522480");
    private static readonly Guid Second = Guid.Parse("eb2516bf-575f-4efb-89b1-763ace95eaa5");
    private const int PageSize = WindowsControlContract.DefaultPageSize;
    private const string Sid = "S-1-5-21-1000-1100-1200-1500";
    private const string Token = "synthetic_windows-controls-admin";
    private static int _assertions;

    public static async Task<int> RunAsync()
    {
        _assertions = 0;
        await TransportAsync();
        await DevicesAsync();
        Console.WriteLine($"Windows controls Desktop: {_assertions} assertions passed.");
        return _assertions;
    }

    private static async Task TransportAsync()
    {
        var view = Observation(First);
        var body = JsonSerializer.Serialize(view, Wire);
        using var handler = new Handler { Answer = () => Json(body) };
        var trust = new Trust();
        using var client = new HttpAuthenticationClient(trust, handler, timeProvider: new FixedClock());
        Check((await client.GetWindowsControlsAsync(First, 0, PageSize, default)).Outcome == DeviceReadOutcome.Unauthenticated &&
            handler.Requests.Count == 0, "Signed-out Windows control reads sent a request.");
        Check((await client.SignInAsync("admin", "Synthetic-Desktop-Controls!".AsMemory(), default)).Outcome ==
            AuthenticationOutcome.Authenticated, "The synthetic Windows controls session did not authenticate.");

        var result = await client.GetWindowsControlsAsync(First, 0, PageSize, default);
        Check(result is { Outcome: DeviceReadOutcome.Success, Value: { } observed } && observed.EndpointId == First &&
            observed.Controls?.DefenderDefinitions is { Version: "1.401.100.0", OutOfDate: true } &&
            observed.Controls.SecureBoot is { Availability: "accessDenied", Enabled: null } &&
            observed.Changes.Count == PageSize && observed.Changes[0].AddedSids.Single() == Sid,
            "The Windows controls read lost typed observations or member SIDs.");
        Check(handler.Requests.Single() == new CapturedRequest(HttpMethod.Get,
            $"http://127.0.0.1:5000/api/windows-controls/{First:D}?offset=0&limit=25", "Bearer " + Token, false),
            "The Windows controls read used the wrong method, origin, query or authorization.");
        foreach (var (offset, limit) in new[] { (-1, PageSize), (10_001, PageSize), (0, 0), (0, 51) })
        {
            var refused = false;
            try { await client.GetWindowsControlsAsync(First, offset, limit, default); }
            catch (ArgumentOutOfRangeException) { refused = true; }
            Check(refused && handler.Requests.Count == 1, "Invalid Windows controls paging reached Core.");
        }

        foreach (var invalid in new[]
                 {
                     JsonSerializer.Serialize(view with { EndpointId = Second }, Wire),
                     JsonSerializer.Serialize(view with { Offset = 1 }, Wire),
                     JsonSerializer.Serialize(view with { Limit = PageSize + 1, Total = PageSize }, Wire),
                     JsonSerializer.Serialize(view with { Changes = [] }, Wire),
                     JsonSerializer.Serialize(view with { Freshness = "stale" }, Wire),
                     body.Insert(1, "\"total\":26,"),
                     body.Replace("\"ageDays\":2", "\"ageDays\":\"2\"", StringComparison.Ordinal),
                     body.Replace("\"specification\":\"2.0\"", "\"specification\":\"2.0\",\"rawTpm\":\"synthetic\"", StringComparison.Ordinal)
                 })
        {
            handler.Answer = () => Json(invalid);
            Check((await client.GetWindowsControlsAsync(First, 0, PageSize, default)).Outcome == DeviceReadOutcome.InvalidResponse,
                "The Windows controls client accepted a mismatched, malformed or unexpected response.");
        }

        handler.Answer = () =>
        {
            var response = Json("{}");
            response.Content.Headers.ContentLength = 2 * 1024 * 1024 + 1;
            return response;
        };
        Check((await client.GetWindowsControlsAsync(First, 0, PageSize, default)).Outcome == DeviceReadOutcome.TooLarge,
            "An oversized Windows controls response became a successful or truncated view.");

        // A 404 on an old Core's absent route does not sign out or confuse the existing device detail.
        handler.Answer = () => new(HttpStatusCode.NotFound);
        Check((await client.GetWindowsControlsAsync(First, 0, PageSize, default)).Outcome == DeviceReadOutcome.NotFound,
            "A Core without Windows controls did not yield an explicit optional feature state.");
        handler.Answer = () => Json($"{{\"device\":{{\"endpointId\":\"{First:D}\"}}}}");
        Check((await client.GetDeviceDetailAsync(First, default)) is { Outcome: DeviceReadOutcome.Success, Value: { } detail } &&
            detail.Device.EndpointId == First, "A Core without Windows controls broke the original device detail.");

        var requestCount = handler.Requests.Count;
        trust.Allowed = false;
        Check((await client.GetWindowsControlsAsync(First, 0, PageSize, default)).Outcome == DeviceReadOutcome.UntrustedConnection &&
            handler.Requests.Count == requestCount, "Windows controls sent session material to an untrusted Core.");
    }

    private static async Task DevicesAsync()
    {
        var client = new DeviceClient();
        using var model = new DevicesViewModel(client);
        await model.RefreshAsync();
        await model.OpenDetailAsync(First);
        Check(model is { HasWindowsControlsClient: true, DetailState: DeviceDetailState.Ready, WindowsControls: null } &&
            !model.CanRefreshWindowsControls && client.Requests.Single().Page == (First, 0, PageSize),
            "Loading Windows controls blocked the existing detail or targeted a different endpoint.");

        var firstLoaded = WaitForAsync(model, () => model.WindowsControls?.EndpointId == First);
        client.Requests[0].Completion.SetResult(new(DeviceReadOutcome.Success, Observation(First)));
        await firstLoaded;
        var facts = model.WindowsControls!.Facts.ToDictionary(fact => fact.Label, fact => fact.Value);
        Check(facts[T("ASR — Office child processes")] == T("Block mode") &&
            facts[T("ASR — Office executable content")] == T("Audit mode") &&
            facts[T("Secure Boot source")] == T("Access denied") && facts[T("Secure Boot")] == T("Unknown") &&
            facts[T("TPM specification")] == "2.0" && facts[T("Credential Guard runtime state")] == T("Not running") &&
            facts[T("Defender definition version")] == "1.401.100.0" && facts[T("Defender definition status")] == T("Reported out of date"),
            "Windows controls flattened source availability, their exact values or a Defender status flag.");
        Check(model.WindowsControlsStatusText == T("Windows controls observation is current.") && model.CanNextWindowsControlsPage &&
            !model.CanPreviousWindowsControlsPage && model.WindowsControls.Changes[0].AddedText == Sid &&
            model.WindowsControls.Changes[0].ObservationText.Contains("UTC", StringComparison.Ordinal),
            "History omitted the first observation interval, SID, freshness or page.");

        var next = model.NextWindowsControlsPageAsync();
        Check(client.Requests[^1].Page == (First, PageSize, PageSize), "History requested the wrong next page.");
        client.Requests[^1].Completion.SetResult(new(DeviceReadOutcome.Success, Observation(First, PageSize)));
        await next;
        Check(model.WindowsControls?.Changes.Count == 1 && model.CanPreviousWindowsControlsPage && !model.CanNextWindowsControlsPage,
            "History lost its final page or pagination boundary.");

        var previous = model.PreviousWindowsControlsPageAsync();
        Check(client.Requests[^1].Page == (First, 0, PageSize), "History did not return to the first page.");
        client.Requests[^1].Completion.SetResult(new(DeviceReadOutcome.Success, Observation(First)));
        await previous;
        var pending = model.RefreshWindowsControlsAsync();
        var obsolete = client.Requests[^1];
        await model.OpenDetailAsync(Second);
        Check(obsolete.Cancellation.IsCancellationRequested && model.WindowsControls is null &&
            client.Requests[^1].Page == (Second, 0, PageSize), "Selection did not cancel and clear the previous endpoint's evidence.");
        var missingLoaded = WaitForAsync(model, () => model.WindowsControls?.EndpointId == Second);
        client.Requests[^1].Completion.SetResult(new(DeviceReadOutcome.Success,
            new(Second, Anchor, "missing", null, null, null, "partial", [], 0, 0, PageSize)));
        await missingLoaded;
        obsolete.Completion.SetResult(new(DeviceReadOutcome.Success, Observation(First)));
        await pending;
        Check(model.WindowsControls is { EndpointId: var id, Changes.Count: 0 } missing && id == Second &&
            missing.Facts.Single(fact => fact.Label == T("Secure Boot")).Value == T("Unknown") &&
            missing.HistoryStatusText == T("Local Administrators history has gaps or is waiting for comparable snapshots.") &&
            model.WindowsControlsStatusText == T("Waiting for a Windows controls report from the Agent."),
            "An obsolete read replaced the selected endpoint or missing observations concealed partial history.");

        var unavailable = model.RefreshWindowsControlsAsync();
        client.Requests[^1].Completion.SetResult(new(DeviceReadOutcome.NotFound));
        await unavailable;
        Check(model.Detail?.EndpointId == Second && model.WindowsControls is null && model.CanRefreshWindowsControls &&
            model.WindowsControlsStatusText == T("Windows controls are unavailable for this endpoint or Core version."),
            "The optional route's 404 blocked existing device details or retries.");

        var expired = 0;
        model.SessionExpired += (_, _) => expired++;
        var active = model.RefreshWindowsControlsAsync();
        var outstanding = client.Requests[^1];
        model.Clear();
        outstanding.Completion.SetResult(new(DeviceReadOutcome.Unauthenticated));
        await active;
        Check(outstanding.Cancellation.IsCancellationRequested && expired == 0 &&
            model is { Detail: null, WindowsControls: null, WindowsControlsStatusText.Length: 0 },
            "Sign-out retained evidence or an obsolete response expired another session.");
        await model.RefreshAsync();
        await model.OpenDetailAsync(First);
        var expiredSession = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        model.SessionExpired += (_, _) => expiredSession.TrySetResult();
        client.Requests[^1].Completion.SetResult(new(DeviceReadOutcome.Unauthenticated));
        await expiredSession.Task.WaitAsync(TimeSpan.FromSeconds(4));
        Check(expired == 1 && model is { Detail: null, WindowsControls: null, ListState: DeviceListState.NotLoaded },
            "The active Windows controls request retained the previous session after authentication rejection.");
    }

    private static WindowsControlView Observation(Guid endpointId, int offset = 0)
    {
        const string collected = TelemetryAvailability.Collected;
        const int total = PageSize + 1;
        var at = Anchor.AddMinutes(-3);
        var controls = new WindowsControlTelemetry(
            new(collected, WindowsControlContract.SelectedAsrRuleIds.Select((ruleId, index) =>
                new AsrRuleObservation(ruleId, index switch { 0 => "block", 1 => "audit", _ => "warn" })).ToArray()),
            new(TelemetryAvailability.AccessDenied), new(collected, true, "2.0"), new(collected, true, false),
            new(collected, "1.401.100.0", at.AddDays(-2), 2, "passive", true));
        var changes = Enumerable.Range(offset, Math.Min(PageSize, total - offset)).Select(index =>
        {
            var time = at.AddHours(-index);
            return new LocalAdministratorChange(time.AddHours(-1), time, time.AddMinutes(1),
                [$"S-1-5-21-1000-1100-1200-{1500 + index}"], []);
        }).ToArray();
        return new(endpointId, Anchor, "current", at, at.AddMinutes(1), controls, "continuous", changes, total, offset, PageSize);
    }

    private static async Task WaitForAsync(DevicesViewModel model, Func<bool> ready)
    {
        var completion = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        void Changed(object? sender, PropertyChangedEventArgs args)
        {
            if (ready()) completion.TrySetResult();
        }
        model.PropertyChanged += Changed;
        try
        {
            if (ready()) completion.TrySetResult();
            await completion.Task.WaitAsync(TimeSpan.FromSeconds(4));
        }
        finally { model.PropertyChanged -= Changed; }
    }

    private static HttpResponseMessage Json(string body) => new(HttpStatusCode.OK)
        { Content = new StringContent(body, Encoding.UTF8, "application/json") };

    private static void Check(bool condition, string message)
    {
        _assertions++;
        if (!condition) throw new InvalidOperationException(message);
    }

    private sealed class Handler : HttpMessageHandler
    {
        public List<CapturedRequest> Requests { get; } = [];
        public required Func<HttpResponseMessage> Answer { private get; set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            switch (request.RequestUri!.AbsolutePath)
            {
                case "/api/auth/login":
                    return Task.FromResult(Json($"{{\"tokenType\":\"Bearer\",\"accessToken\":\"{Token}\",\"expiresIn\":900}}"));
                case "/api/admin/me":
                    return Task.FromResult(Json("{\"username\":\"admin\",\"role\":\"administrator\"}"));
                default:
                    Requests.Add(new(request.Method, request.RequestUri.AbsoluteUri, request.Headers.Authorization?.ToString(), request.Content is not null));
                    return Task.FromResult(Answer());
            }
        }
    }
    private sealed record CapturedRequest(HttpMethod Method, string Uri, string? Authorization, bool HasContent);
    private sealed class Trust : ICoreEndpointTrust
    {
        public bool Allowed { get; set; } = true;
        public Task<bool> IsTrustedAsync(Uri origin, CancellationToken token) => Task.FromResult(Allowed);
    }
    private sealed class FixedClock : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => Anchor;
    }

    private sealed class DeviceClient : IDevicesClient, IWindowsControlsClient
    {
        public List<ReadRequest> Requests { get; } = [];
        public Task<DeviceReadResult<IReadOnlyList<DeviceSummary>>> GetDevicesAsync(CancellationToken cancellationToken) =>
            Task.FromResult(new DeviceReadResult<IReadOnlyList<DeviceSummary>>(DeviceReadOutcome.Success, [Summary(First), Summary(Second)]));

        public Task<DeviceReadResult<EndpointDetail>> GetDeviceDetailAsync(Guid endpointId, CancellationToken cancellationToken) =>
            Task.FromResult(new DeviceReadResult<EndpointDetail>(DeviceReadOutcome.Success,
                new(Summary(endpointId), Anchor, "24H2", "X64", null, null, [], null)));

        public Task<DeviceReadResult<WindowsControlView>> GetWindowsControlsAsync(Guid endpointId, int offset, int limit,
            CancellationToken cancellationToken)
        {
            var request = new ReadRequest((endpointId, offset, limit), cancellationToken);
            Requests.Add(request);
            return request.Completion.Task;
        }

        private static DeviceSummary Summary(Guid endpointId) => new(endpointId, $"synthetic-{endpointId:D}",
            "Windows 11", "healthy", Anchor, "1.0", "Firewall enabled on all profiles");
    }
    private sealed record ReadRequest((Guid EndpointId, int Offset, int Limit) Page, CancellationToken Cancellation)
    {
        public TaskCompletionSource<DeviceReadResult<WindowsControlView>> Completion { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    }
}
