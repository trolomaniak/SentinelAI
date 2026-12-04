using System.Net;
using System.Text;
using System.Text.Json;
using SentinelAI.Contracts.EndpointTelemetry;
using SentinelAI.Contracts.WindowsMaintenance;
using SentinelAI.Desktop.Foundation;
using SentinelAI.Localization;

internal static class WindowsMaintenanceTests
{
    private const string Path = "/api/windows-maintenance";
    private const string Token = "synthetic-maintenance-token";
    private const string Search = "Łódź & pilot";
    private const string MissingTitle = "Synthetic Windows cumulative update";
    private const string FailedTitle = "Synthetic prior update";
    private const string FailureCode = "0x80240022";
    private const string CaseTitle = "Synthetic December maintenance";
    private static readonly Guid Endpoint = Guid.Parse("cb104ade-7b6e-43c0-ada5-853b460cc3b8");
    private static readonly Guid OtherEndpoint = Guid.Parse("83b901e7-1296-4f5c-b34a-3223b372d167");
    private static readonly DateTimeOffset Now = new(2026, 12, 2, 12, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset Observed = Now.AddHours(-20);
    private static readonly DateTimeOffset UpdatesObserved = Observed.AddHours(-2);
    private static readonly DateTimeOffset FailureOccurred = UpdatesObserved.AddDays(-30).AddMinutes(1);
    private static readonly DateTimeOffset LastSearch = Now.AddDays(-4);
    private static readonly DateTimeOffset LastBoot = Observed.AddHours(-50);
    private static readonly WindowsMaintenanceEndpointSummary Summary = new(Endpoint, "Synthetic workstation", "stale", Observed,
        Observed.AddMinutes(2), TelemetryAvailability.Collected, "stale", LastSearch, 2, TelemetryAvailability.Collected, 1, false,
        TelemetryAvailability.Collected, "pending", TelemetryAvailability.Collected, LastBoot, UpdatesObserved, "stale");
    private static readonly WindowsMaintenanceEndpointSummary Legacy = new(OtherEndpoint, "Synthetic legacy workstation", "missing", null,
        null, null, "missing", null, null, null, null, null, null, "unknown", null, null, null, "missing");
    private static readonly WindowsMaintenanceReport Report = new(WindowsMaintenanceContract.CurrentSchemaVersion, Endpoint, Observed,
        new(TelemetryAvailability.Collected, LastSearch, 2,
            [new(Guid.Parse("117b2a57-e8a9-4edd-b8dc-a990f5611c79"), 101, MissingTitle, ["KB5999999"])]),
        new(TelemetryAvailability.Collected, [new(FailureOccurred, FailedTitle, FailureCode)], false),
        new(TelemetryAvailability.Collected, TelemetryAvailability.Collected, LastBoot, false, true, null), UpdatesObserved);
    private static readonly WindowsMaintenancePlanCase PlanCase = new(Guid.Parse("f286172b-e41e-49fd-bbbc-92fb1f2c615b"),
        CaseTitle, "synthetic-owner", new DateOnly(2026, 12, 10), "inProgress", 1);
    private static readonly WindowsMaintenanceDetail Detail = new(Now, Summary, Report, ["checkTelemetry"], [PlanCase], false);
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);
    private static int _checks;

    internal static async Task<int> RunAsync()
    {
        _checks = 0;
        await TransportAsync();
        var language = Localizer.Current;
        try
        {
            Localizer.Use(UiLanguage.English);
            await WorkspaceAsync();
            await EmptyCatalogsAsync();
            await LocalizedStatesAsync();
        }
        finally { Localizer.Use(language); }
        Console.WriteLine($"Desktop updates and restarts: {_checks} assertions passed.");
        return _checks;
    }

    private static async Task TransportAsync()
    {
        var trust = new Trust();
        using var handler = new Handler();
        using var client = new HttpAuthenticationClient(trust, handler);
        Check((await client.GetWindowsMaintenancePageAsync(string.Empty, 0, 2, default)).Outcome == DeviceReadOutcome.Unauthenticated &&
            handler.Reads == 0, "Maintenance data was requested before sign-in.");
        Check((await client.SignInAsync("admin", "synthetic-maintenance-password".AsMemory(), default)).Outcome == AuthenticationOutcome.Authenticated,
            "The maintenance transport fixture did not sign in.");

        var page = new WindowsMaintenancePage(Now, 0, 2, 2, [Summary, Legacy]);
        handler.Answer = () => Json(page);
        var list = await client.GetWindowsMaintenancePageAsync(Search, 0, 2, default);
        var uri = handler.LastUri!;
        Check(list is { Outcome: DeviceReadOutcome.Success, Value.Items.Count: 2 } && list.Value.Items[0] == Summary &&
            list.Value.Items[1] == Legacy && handler.Authorization == "Bearer " + Token && uri.AbsolutePath == Path &&
            uri.Query.TrimStart('?').Split('&').ToHashSet(StringComparer.Ordinal).SetEquals(["offset=0", "limit=2", "q=" + Uri.EscapeDataString(Search)]),
            "The fleet request lost its escaped query, authorization, stale report or legacy device.");
        var reads = handler.Reads;
        Check((await client.GetWindowsMaintenancePageAsync("bad\u200bquery", 0, 2, default)).Outcome == DeviceReadOutcome.InvalidResponse &&
            (await client.GetWindowsMaintenancePageAsync(string.Empty, -1, 2, default)).Outcome == DeviceReadOutcome.InvalidResponse &&
            (await client.GetWindowsMaintenanceDetailAsync(Guid.Empty, default)).Outcome == DeviceReadOutcome.InvalidResponse && handler.Reads == reads,
            "An invalid query, offset or endpoint reached Core.");

        foreach (var malformed in new[]
                 {
                     page with { Offset = 1 }, page with { Total = 1 }, page with { Items = [Summary, Summary] },
                     page with { Items = [Summary, Legacy with { RestartStatus = "clear" }] },
                     page with { Items = [Summary with { UpdatesCollectedUtc = null }, Legacy] }
                 })
        {
            handler.Answer = () => Json(malformed);
            Check((await client.GetWindowsMaintenancePageAsync(string.Empty, 0, 2, default)).Outcome == DeviceReadOutcome.InvalidResponse,
                "Malformed maintenance page scope, counts or restart state reached the Desktop.");
        }

        handler.Answer = () => Json(Detail);
        var detail = await client.GetWindowsMaintenanceDetailAsync(Endpoint, default);
        Check(detail is { Outcome: DeviceReadOutcome.Success, Value.Report: { } report } &&
            report.MissingUpdates.Updates?.Single().KbIds.Single() == "KB5999999" && report.Failures.Items?.Single().ErrorCode == FailureCode &&
            report.UpdatesCollectedUtc == UpdatesObserved && report.Failures.Items?.Single().OccurredUtc == FailureOccurred &&
            detail.Value.Cases.Single() == PlanCase && handler.LastUri!.AbsolutePath == $"{Path}/{Endpoint:D}",
            "The selected endpoint lost its applicable KB, historical error, observation timestamp or linked work.");
        Check((await client.GetWindowsMaintenanceDetailAsync(OtherEndpoint, default)).Outcome == DeviceReadOutcome.InvalidResponse,
            "The Desktop accepted a valid detail body belonging to another computer.");
        handler.Answer = () => Json(Detail with { Report = Report with { EndpointId = OtherEndpoint } });
        Check((await client.GetWindowsMaintenanceDetailAsync(Endpoint, default)).Outcome == DeviceReadOutcome.InvalidResponse,
            "A report for another computer was attached to the selected endpoint.");
        handler.Answer = () => Json(Detail with { Endpoint = Summary with { UpdatesCollectedUtc = UpdatesObserved.AddMinutes(-1) } });
        Check((await client.GetWindowsMaintenanceDetailAsync(Endpoint, default)).Outcome == DeviceReadOutcome.InvalidResponse,
            "Detail accepted a Windows Update observation time that disagreed with the report.");

        handler.Answer = () => Json(Detail with
        {
            Endpoint = Summary with { UpdatesCollectedUtc = Observed },
            Report = Report with
            {
                UpdatesCollectedUtc = null,
                Failures = new(TelemetryAvailability.Collected, [new(Observed.AddDays(-2), FailedTitle, FailureCode)], false)
            }
        });
        Check((await client.GetWindowsMaintenanceDetailAsync(Endpoint, default)) is
            { Outcome: DeviceReadOutcome.Success, Value.Endpoint.UpdatesCollectedUtc: var legacyObserved } && legacyObserved == Observed,
            "A compatibility report with inline observations lost its effective Windows Update timestamp.");

        handler.Answer = () => Json(WithoutUpdates(Detail));
        Check((await client.GetWindowsMaintenanceDetailAsync(Endpoint, default)) is
            { Outcome: DeviceReadOutcome.Success, Value.Endpoint: { ReportFreshness: "fresh", UpdatesFreshness: "missing", UpdatesCollectedUtc: null } },
            "Unavailable update sources borrowed the timestamp of a fresh restart report.");
        handler.Answer = () => new(HttpStatusCode.NotFound);
        Check((await client.GetWindowsMaintenanceDetailAsync(Endpoint, default)).Outcome == DeviceReadOutcome.NotFound,
            "Retirement of the selected computer was not surfaced.");
        handler.Answer = () => Json(new string('x', WindowsMaintenanceReadContract.MaximumResponseBytes));
        Check((await client.GetWindowsMaintenancePageAsync(string.Empty, 0, 2, default)).Outcome == DeviceReadOutcome.TooLarge,
            "An oversized maintenance response reached parsing.");

        trust.Allowed = false;
        reads = handler.Reads;
        Check((await client.GetWindowsMaintenancePageAsync(string.Empty, 0, 2, default)).Outcome == DeviceReadOutcome.UntrustedConnection &&
            handler.Reads == reads, "A bearer was sent after trust validation failed.");
    }

    private static async Task WorkspaceAsync()
    {
        var client = new WorkspaceClient();
        using var model = new WindowsMaintenanceViewModel(client);
        var expired = 0;
        model.SessionExpired += (_, _) => expired++;
        await model.RefreshAsync();
        Check(model.Devices.Count == WindowsMaintenanceReadContract.DefaultPageSize && model.CanNext && !model.CanPrevious,
            "The workspace did not load the first page with forward navigation.");
        await model.NextAsync();
        Check(model.Devices.Count == 1 && model.CanPrevious && !model.CanNext && client.LastPage.Offset == WindowsMaintenanceReadContract.DefaultPageSize,
            "The workspace did not advance to the final page.");
        await model.PreviousAsync();
        Check(model.Devices.Count == WindowsMaintenanceReadContract.DefaultPageSize && client.LastPage.Offset == 0,
            "The workspace could not return to the first page.");
        model.SearchText = "  " + Search + "  ";
        await model.ApplySearchAsync();
        Check(client.LastPage == (Search, 0, WindowsMaintenanceReadContract.DefaultPageSize) && model.Devices.Count == 1,
            "Applying a search lost its trimmed text or first page.");

        var row = model.Devices.Single();
        var held = new TaskCompletionSource<DeviceReadResult<WindowsMaintenanceDetail>>(TaskCreationOptions.RunContinuationsAsynchronously);
        client.HeldDetail = held.Task;
        var pending = model.OpenAsync(row);
        var token = client.DetailToken;
        model.Back();
        held.SetResult(new(DeviceReadOutcome.Unauthenticated));
        await pending;
        Check(token.IsCancellationRequested && model.Devices.Count == 1 && !model.HasSelection && model.Detail is null && expired == 0,
            "An old response changed the fleet or expired the active session after returning to the list.");

        client.HeldDetail = null;
        await model.OpenAsync(model.Devices.Single());
        Check(client.LastDetail == Endpoint && model.HasSelection && model.Detail is not null &&
            model.Updates.Count == 1 && model.Failures.Count == 1 && model.Actions.Count == 1 && model.Cases.Count == 1,
            "The workspace lost the selected device, missing updates, failure history or plan.");
        Check(model.MissingStatus.Contains("2 (showing 1)", StringComparison.Ordinal) && model.Updates[0].Evidence == "KB5999999" &&
            model.Failures[0].Evidence.Contains(FailureCode, StringComparison.Ordinal),
            "The detail omitted the partial update count, KB identifier or installation error code.");
        model.Back();
        held = new(TaskCreationOptions.RunContinuationsAsynchronously);
        client.HeldDetail = held.Task;
        pending = model.OpenAsync(model.Devices.Single());
        token = client.DetailToken;
        model.Clear();
        held.SetResult(new(DeviceReadOutcome.Success, Detail));
        await pending;
        Check(token.IsCancellationRequested && model.Devices.Count == 0 && model.SearchText.Length == 0 && model.Detail is null &&
            model.Updates.Count == 0 && model.Cases.Count == 0 && !model.HasSelection,
            "Leaving the workspace retained data or allowed a cancelled detail to publish.");

        await model.RefreshAsync();
        client.HeldDetail = Task.FromResult(new DeviceReadResult<WindowsMaintenanceDetail>(DeviceReadOutcome.Unauthenticated));
        await model.OpenAsync(model.Devices[0]);
        Check(expired == 1 && model.Devices.Count == 0 && model.Detail is null && !model.HasSelection,
            "An active maintenance read did not clear data and signal sign-in after the session expired.");
    }

    private static async Task LocalizedStatesAsync()
    {
        using var english = new WindowsMaintenanceViewModel(new WorkspaceClient());
        await english.RefreshAsync();
        var pending = english.Devices[0];
        var unknown = english.Devices[1];
        Check(pending.Report.Contains(Localizer.T("Stale"), StringComparison.OrdinalIgnoreCase) && pending.Restart != unknown.Restart &&
            pending.Missing != unknown.Missing && pending.Failures != unknown.Failures && pending.Restart.Contains("2 d 2 h 0 min", StringComparison.Ordinal),
            "Stale observations, a pending restart and a missing report were conflated.");

        Localizer.Use(UiLanguage.Polish);
        using var polish = new WindowsMaintenanceViewModel(new WorkspaceClient());
        await polish.RefreshAsync();
        var translated = polish.Devices[0];
        Check(translated.Report != pending.Report && translated.Restart != pending.Restart && translated.Name == pending.Name &&
            translated.EndpointId == pending.EndpointId, "Polish had no localized stale/restart states or changed the endpoint identity.");
    }

    private static async Task EmptyCatalogsAsync()
    {
        var client = new WorkspaceClient();
        using var model = new WindowsMaintenanceViewModel(client);
        await model.RefreshAsync();
        var updatesCollected = Now.AddHours(-1).AddMinutes(-30);
        foreach (var (catalogFreshness, scan, updatesFreshness, observed) in new (string, DateTimeOffset?, string, DateTimeOffset)[]
                 {
                     ("stale", LastSearch, "fresh", updatesCollected), ("missing", null, "fresh", updatesCollected),
                     ("fresh", Now.AddHours(-2), "fresh", updatesCollected), ("fresh", Now.AddHours(-22), "stale", Now.AddHours(-20))
                 })
        {
            var collected = Now.AddHours(-1);
            var summary = Summary with
            {
                ReportFreshness = "fresh", CollectedUtc = collected, ReceivedUtc = Now, MissingTotalCount = 0,
                CatalogFreshness = catalogFreshness, CatalogLastSearchUtc = scan,
                UpdatesCollectedUtc = observed, UpdatesFreshness = updatesFreshness
            };
            var report = Report with
            {
                CollectedUtc = collected, UpdatesCollectedUtc = observed,
                MissingUpdates = new(TelemetryAvailability.Collected, scan, 0, []),
                Failures = new(TelemetryAvailability.Collected, [new(observed.AddDays(-2), FailedTitle, FailureCode)], false)
            };
            client.HeldDetail = Task.FromResult(new DeviceReadResult<WindowsMaintenanceDetail>(DeviceReadOutcome.Success,
                Detail with { Endpoint = summary, Report = report }));
            await model.OpenAsync(model.Devices[0]);
            var expected = catalogFreshness == "fresh" && updatesFreshness == "fresh"
                ? "No applicable missing updates found in the local catalog." : "Current missing-update status is unknown.";
            Check(model.Updates.Count == 0 && model.MissingStatus.StartsWith(expected, StringComparison.Ordinal),
                "An empty local catalog was presented as current evidence without both a fresh scan and a fresh observation.");
            Check(model.UpdatesStatus.Contains(Localizer.T(updatesFreshness == "fresh" ? "Current" : "Stale"), StringComparison.OrdinalIgnoreCase),
                "The UI did not reflect the separate Windows Update observation freshness.");
            model.Back();
        }

        client.HeldDetail = Task.FromResult(new DeviceReadResult<WindowsMaintenanceDetail>(DeviceReadOutcome.Success, WithoutUpdates(Detail)));
        await model.OpenAsync(model.Devices[0]);
        Check(model.Updates.Count == 0 && !model.MissingStatus.Contains("No applicable missing updates", StringComparison.Ordinal) &&
            model.ReportStatus.Contains(Localizer.T("Current"), StringComparison.OrdinalIgnoreCase) &&
            !model.UpdatesStatus.Contains("UTC", StringComparison.Ordinal),
            "An absent Windows Update snapshot was presented as an observed result.");
    }

    private static WindowsMaintenanceDetail WithoutUpdates(WindowsMaintenanceDetail detail)
    {
        var collected = Now.AddMinutes(-10);
        return detail with
        {
            Endpoint = detail.Endpoint with
            {
                ReportFreshness = "fresh", CollectedUtc = collected, ReceivedUtc = Now,
                MissingAvailability = TelemetryAvailability.Unavailable, CatalogFreshness = "missing", CatalogLastSearchUtc = null,
                MissingTotalCount = null, FailureAvailability = TelemetryAvailability.Unavailable, FailureCount = null,
                FailuresTruncated = null, UpdatesCollectedUtc = null, UpdatesFreshness = "missing"
            },
            Report = detail.Report! with
            {
                CollectedUtc = collected, UpdatesCollectedUtc = null,
                MissingUpdates = new(TelemetryAvailability.Unavailable), Failures = new(TelemetryAvailability.Unavailable)
            }
        };
    }

    private static HttpResponseMessage Json<T>(T value) => new(HttpStatusCode.OK)
    {
        Content = new StringContent(JsonSerializer.Serialize(value, JsonOptions), Encoding.UTF8, "application/json")
    };

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
        _checks++;
    }

    private sealed class Trust : ICoreEndpointTrust
    {
        public bool Allowed { get; set; } = true;
        public Task<bool> IsTrustedAsync(Uri origin, CancellationToken cancellationToken) => Task.FromResult(Allowed);
    }

    private sealed class Handler : HttpMessageHandler
    {
        public Func<HttpResponseMessage> Answer { get; set; } = () => throw new InvalidOperationException("Unexpected maintenance request.");
        public Uri? LastUri { get; private set; }
        public string? Authorization { get; private set; }
        public int Reads { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.RequestUri!.AbsolutePath == "/api/auth/login")
                return Task.FromResult(Json(new { tokenType = "Bearer", accessToken = Token, expiresIn = 900 }));
            if (request.RequestUri.AbsolutePath == "/api/admin/me")
                return Task.FromResult(Json(new { username = "admin", role = "administrator" }));
            LastUri = request.RequestUri;
            Authorization = request.Headers.Authorization?.ToString();
            Reads++;
            return Task.FromResult(Answer());
        }
    }

    private sealed class WorkspaceClient : IWindowsMaintenanceClient
    {
        public (string Query, int Offset, int Limit) LastPage { get; private set; }
        public Guid LastDetail { get; private set; }
        public CancellationToken DetailToken { get; private set; }
        public Task<DeviceReadResult<WindowsMaintenanceDetail>>? HeldDetail { get; set; }

        public Task<DeviceReadResult<WindowsMaintenancePage>> GetWindowsMaintenancePageAsync(string query, int offset, int limit,
            CancellationToken cancellationToken)
        {
            LastPage = (query, offset, limit);
            var total = query.Length == 0 ? WindowsMaintenanceReadContract.DefaultPageSize + 1 : 1;
            var items = Enumerable.Range(offset, Math.Min(limit, Math.Max(0, total - offset))).Select(index => index == 0 ? Summary :
                Legacy with { EndpointId = new Guid(index, 0, 0, new byte[8]), Name = $"Synthetic legacy workstation {index}" }).ToArray();
            return Task.FromResult(new DeviceReadResult<WindowsMaintenancePage>(DeviceReadOutcome.Success, new(Now, offset, limit, total, items)));
        }

        public Task<DeviceReadResult<WindowsMaintenanceDetail>> GetWindowsMaintenanceDetailAsync(Guid endpointId, CancellationToken cancellationToken)
        {
            LastDetail = endpointId;
            DetailToken = cancellationToken;
            return HeldDetail ?? Task.FromResult(new DeviceReadResult<WindowsMaintenanceDetail>(DeviceReadOutcome.Success, Detail));
        }
    }
}
