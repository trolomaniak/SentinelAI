using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using SentinelAI.Contracts.Fleet;
using SentinelAI.Contracts.Operations;
using SentinelAI.Contracts.ResponseCases;
using SentinelAI.Desktop.Foundation;

internal static class ControlledOperationsTests
{
    private const string Actions = "/api/admin/controlled-actions";
    private const string Integration = "/api/admin/ticket-integration";
    private const string Deliveries = Integration + "/deliveries";
    private const string Origin = "https://tickets.example.invalid";
    private const string Destination = Origin + "/synthetic-private-route";
    private const string Secret = "synthetic-ticket-secret-test-value";
    private const string Bearer = "synthetic-operations-admin";
    private const int PageSize = OperationsContract.DefaultPageSize;
    private static readonly JsonSerializerOptions Wire = new(JsonSerializerDefaults.Web);
    private static readonly DateTimeOffset Now = new(2026, 12, 8, 12, 0, 0, TimeSpan.Zero);
    private static readonly DateOnly Today = DateOnly.FromDateTime(Now.UtcDateTime);
    private static readonly Guid DeviceId = Guid.Parse("cabd1553-3ce3-4f34-929b-b5a74a2ed9f1");
    private static readonly Guid CaseId = Guid.Parse("6982cd60-ab78-47b6-b13c-41d1667233ec");
    private static readonly Guid ActionId = Guid.Parse("32a26702-4bdd-471b-b8e9-07f589140ede");
    private static readonly TicketIntegrationSettings Settings = new(5, true, Origin, true);
    private static int _assertions;

    internal static async Task<int> RunAsync()
    {
        _assertions = 0;
        await TransportAsync();
        await WorkspaceAsync();
        Console.WriteLine($"Controlled operations Desktop: {_assertions} assertions passed.");
        return _assertions;
    }

    private static async Task TransportAsync()
    {
        var trust = new Trust();
        using var handler = new Handler();
        using var client = new HttpAuthenticationClient(trust, handler, timeProvider: new FixedClock());
        var action = new ControlledActionRequest(DeviceId, OperationsContract.CheckReporting);
        var delivery = new TicketDeliveryRequest(CaseId, 17, Settings.Version);
        Check((await client.GetActionsAsync(0, PageSize, default)).Outcome == ComputerEnrollmentOutcome.Unauthenticated &&
            (await client.SendTicketAsync(ActionId, delivery, default)).Outcome == ComputerEnrollmentOutcome.Unauthenticated &&
            handler.Requests.IsEmpty, "A signed-out Desktop submitted an operations request.");
        await SignInAsync(client);

        Check((await client.RunActionAsync(ActionId, action with { Kind = "synthetic-unsupported" }, default)).Outcome ==
            ComputerEnrollmentOutcome.Rejected && (await client.GetActionsAsync(-1, PageSize, default)).Outcome ==
            ComputerEnrollmentOutcome.Rejected && handler.Requests.IsEmpty, "An unsupported operation or page reached Core.");

        handler.Reply = _ => Task.FromResult(Json(Action(ActionId, "started"), HttpStatusCode.Accepted));
        var started = await client.RunActionAsync(ActionId, action, default);
        var sent = handler.Requests.Last();
        Check(started is { Outcome: ComputerEnrollmentOutcome.Success, Value.Status: "started" } && sent.Method == HttpMethod.Post &&
            sent.Uri.AbsoluteUri == $"http://127.0.0.1:5000{Actions}/{ActionId:D}" && sent.Authorization == "Bearer " + Bearer &&
            sent.Body?.Deserialize<ControlledActionRequest>(Wire) == action &&
            sent.Body?.EnumerateObject().Select(property => property.Name).ToHashSet().SetEquals(["endpointId", "kind"]) == true,
            "The check did not use a fixed authenticated request with a distinct admission result.");

        handler.Reply = _ => Task.FromResult(Json(Action(Guid.NewGuid(), "started")));
        Check((await client.RunActionAsync(ActionId, action, default)).Outcome == ComputerEnrollmentOutcome.InvalidResponse,
            "A mismatched check receipt was attributed to this request.");
        handler.Reply = _ => Task.FromResult(new HttpResponseMessage(HttpStatusCode.Forbidden));
        Check((await client.GetActionsAsync(0, PageSize, default)).Outcome == ComputerEnrollmentOutcome.Forbidden,
            "An administrator-only refusal was reported as an authenticated success.");
        handler.Reply = _ => Task.FromResult(JsonText(
            "{\"version\":\"5\",\"enabled\":true,\"destinationOrigin\":\"https://tickets.example.invalid\",\"hasSecret\":true}"));
        Check((await client.GetTicketSettingsAsync(default)).Outcome == ComputerEnrollmentOutcome.InvalidResponse,
            "The operations reader accepted a version encoded as a string.");

        var update = new TicketIntegrationUpdate(Settings.Version, true);
        var beforeShortKey = handler.Requests.Count;
        Check((await client.SaveTicketSettingsAsync(update, Destination.AsMemory(), new string('a', 31).AsMemory(), default)).Outcome ==
            ComputerEnrollmentOutcome.Rejected && handler.Requests.Count == beforeShortKey,
            "A new ticket key shorter than 32 bytes reached Core.");
        handler.Reply = _ => Task.FromResult(Json(Settings));
        Check((await client.SaveTicketSettingsAsync(update, Destination.AsMemory(), Secret.AsMemory(), default)).Outcome ==
            ComputerEnrollmentOutcome.InvalidResponse, "An unchanged version was accepted as an updated policy.");
        var gated = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        trust.Pending = gated.Task;
        handler.Reply = _ => Task.FromResult(Json(Settings with { Version = Settings.Version + 1 }));
        var destination = Destination.ToCharArray();
        var secret = Secret.ToCharArray();
        var saving = client.SaveTicketSettingsAsync(update, destination, secret, default);
        Array.Clear(destination);
        Array.Clear(secret);
        gated.SetResult(true);
        var saved = await saving;
        trust.Pending = null;
        sent = handler.Requests.Last();
        Check(saved is { Outcome: ComputerEnrollmentOutcome.Success, Value.Version: 6 } && sent.Method == HttpMethod.Put &&
            sent.Uri.AbsoluteUri == $"http://127.0.0.1:5000{Integration}" && sent.Authorization == "Bearer " + Bearer &&
            sent.Body?.Deserialize<TicketIntegrationUpdate>(Wire) == update with { Destination = Destination, Secret = Secret },
            "Protected inputs were read late or escaped the narrowly scoped settings request.");

        handler.Reply = _ => Task.FromResult(Json(Receipt(ActionId, delivery, "unknown", 504)));
        var submitted = await client.SendTicketAsync(ActionId, delivery, default);
        sent = handler.Requests.Last();
        Check(submitted is { Outcome: ComputerEnrollmentOutcome.Success, Value.Status: "unknown", Value.HttpStatus: 504 } &&
            sent.Method == HttpMethod.Post && sent.Uri.PathAndQuery == $"{Deliveries}/{ActionId:D}" &&
            sent.Body?.Deserialize<TicketDeliveryRequest>(Wire) == delivery &&
            sent.Body?.EnumerateObject().Select(property => property.Name).ToHashSet().SetEquals(
                ["caseId", "expectedCaseVersion", "expectedPolicyVersion"]) == true,
            "The handoff sent extra case fields or mistook an ambiguous receipt for delivery.");

        var count = handler.Requests.Count;
        trust.Allowed = false;
        Check((await client.SaveTicketSettingsAsync(update, Destination.AsMemory(), Secret.AsMemory(), default)).Outcome ==
            ComputerEnrollmentOutcome.UntrustedConnection && handler.Requests.Count == count,
            "An untrusted connection received protected settings.");
    }

    private static async Task WorkspaceAsync()
    {
        var settings = Settings;
        TicketDeliveryView? retained = null;
        var pendingAction = new TaskCompletionSource<HttpResponseMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
        var actionStarted = new TaskCompletionSource<CancellationToken>(TaskCreationOptions.RunContinuationsAsynchronously);
        var sends = 0;
        using var handler = new Handler
        {
            Reply = item =>
            {
                return Task.FromResult(item.Uri.AbsolutePath switch
                {
                    "/api/admin/fleet" => Json(new FleetPage(new("notOffered", null), new(1, 0, 0, 1, 0, 0), [],
                        [new(DeviceId, "Synthetic PC", new(), null, 0, "reporting", "current", Now, Now, null, false)],
                        1, 0, PageSize, Now)),
                    "/api/admin/tickets" => Json(new ResponseCasePage(Today, 0, PageSize, 1,
                        [new(CaseId, 17, "Synthetic private title", "synthetic-private-owner", Today.AddDays(2), "waiting", Now, Now, false, 0, 0,
                            new("P1", "Synthetic private notes", "private-tag", "12:45"))])),
                    Actions => Json(new ControlledActionPage([], 0, 0, PageSize)),
                    Integration => Json(settings),
                    Deliveries => Json(new TicketDeliveryPage(retained is null ? [] : [retained], retained is null ? 0 : 1, 0, PageSize)),
                    _ => throw new InvalidOperationException("Unexpected workspace request.")
                });
            }
        };
        var read = handler.Reply;
        handler.Reply = request =>
        {
            if (request.Uri.AbsolutePath.StartsWith(Deliveries + "/", StringComparison.Ordinal))
            {
                if (++sends == 1) return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
                var wanted = request.Body!.Value.Deserialize<TicketDeliveryRequest>(Wire)!;
                retained = Receipt(Guid.Parse(request.Uri.Segments[^1]), wanted, "delivered", 202);
                return Task.FromResult(Json(retained));
            }
            if (request.Uri.AbsolutePath.StartsWith(Actions + "/", StringComparison.Ordinal))
            {
                actionStarted.TrySetResult(request.CancellationToken);
                return pendingAction.Task;
            }
            return read(request);
        };

        using var http = new HttpAuthenticationClient(new Trust(), handler, timeProvider: new FixedClock());
        await SignInAsync(http);
        using var model = new OperationsViewModel(http, http, http);
        await model.RunActionAsync();
        await model.SendTicketAsync();
        Check(handler.Requests.IsEmpty, "A closed workspace admitted an operation.");
        await model.RefreshAsync();
        Check(model is { Devices.Count: 1, Cases.Count: 1, ActionKinds.Count: 2, CanRunAction: false, CanSendTicket: false } &&
            handler.Requests.Count == 5 && handler.Requests.All(request => request.Method == HttpMethod.Get),
            "Opening the workspace performed a mutation or selected a target automatically.");
        model.SelectedDevice = new(Guid.NewGuid(), "Unlisted synthetic endpoint");
        Check(model.SelectedDevice is null, "The model accepted a target outside the selected directory page.");
        model.SelectedDevice = model.Devices.Single();
        model.SelectedAction = model.ActionKinds.Single(kind => kind.Kind == OperationsContract.CheckReporting);
        model.SelectedCase = model.Cases.Single();
        Check(model.CanSendTicket && model.CanRunAction && model.TicketPolicyVersion == Settings.Version &&
            model.TicketPreview.Contains(Origin, StringComparison.Ordinal) && model.TicketPreview.Contains(CaseId.ToString("D"), StringComparison.Ordinal) &&
            model.TicketPreview.Contains(Today.AddDays(2).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture), StringComparison.Ordinal) &&
            model.TicketPreview.Contains("Case status In progress", StringComparison.Ordinal) &&
            !model.TicketPreview.Contains("private-tag", StringComparison.Ordinal) &&
            !model.TicketPreview.Contains("Synthetic private", StringComparison.Ordinal) &&
            !model.TicketPreview.Contains("synthetic-private-owner", StringComparison.Ordinal) && handler.Requests.Count == 5,
            "Reviewing a selected case disclosed private details or sent it before an explicit request.");

        await model.SaveTicketSettingsAsync("https://replacement.example.invalid/route".AsMemory(), ReadOnlyMemory<char>.Empty);
        Check(handler.Requests.Count == 5 && model.TicketPolicyVersion == Settings.Version && model.ErrorText.Length > 0,
            "Replacing an enabled destination reused the previous recipient's secret.");

        model.ClearTicketSecret = true;
        await model.SendTicketAsync();
        Check(!model.CanSendTicket && model.TicketPreview.Length == 0 && sends == 0,
            "A pending secret removal still permitted sending a ticket.");
        model.ClearTicketSecret = false;
        await model.SendTicketAsync();
        var first = handler.Requests.Last();
        Check(sends == 1 && model.CanSendTicket && model.ErrorText.Length > 0,
            "Ambiguous delivery lost its recoverable request or reported success.");
        await model.SendTicketAsync();
        var sent = handler.Requests.Last(request => request.Method == HttpMethod.Post);
        Check(sends == 2 && sent.Uri == first.Uri && sent.Body?.Deserialize<TicketDeliveryRequest>(Wire) ==
            new TicketDeliveryRequest(CaseId, 17, Settings.Version) && model.DeliveryHistory.Count == 1 && !model.CanSendTicket,
            "Delivery retry changed its request ID, target version, or final admission state.");
        await model.SendTicketAsync();
        Check(sends == 2, "A terminal delivery was submitted again.");

        settings = Settings with { Version = 6, DestinationOrigin = "https://updated.example.invalid" };
        await model.RefreshAsync();
        Check(model.TicketPolicyVersion == 6 && model.TicketPreview.Contains(settings.DestinationOrigin, StringComparison.Ordinal) &&
            !model.TicketPreview.Contains(Origin, StringComparison.Ordinal),
            "The review retained an obsolete destination or policy version.");

        var running = model.RunActionAsync();
        var cancellation = await actionStarted.Task.WaitAsync(TimeSpan.FromSeconds(4));
        var postedAction = handler.Requests.Last();
        model.CloseWorkspace();
        Check(cancellation.IsCancellationRequested && model is
            { Devices.Count: 0, Cases.Count: 0, ActionHistory.Count: 0, DeliveryHistory.Count: 0, CanRunAction: false, CanSendTicket: false,
                TicketPreview.Length: 0, TicketPolicyVersion: null },
            "Leaving the workspace retained private data or a pending operation.");
        pendingAction.SetResult(Json(Action(Guid.Parse(postedAction.Uri.Segments[^1]), "completed")));
        await running;
        Check(model.ActionHistory.Count == 0 && model.StatusText.Length == 0 && model.ErrorText.Length == 0,
            "A late result changed a closed workspace.");
    }

    private static ControlledActionEntry Action(Guid id, string status) => new(id, DeviceId, OperationsContract.CheckReporting, status, Now,
        status == "started" ? null : Now.AddSeconds(1), status == "completed" ? new(Now, "current", Now, Now, null, null) : null);

    private static TicketDeliveryView Receipt(Guid id, TicketDeliveryRequest request, string status, int code) =>
        new(id, request.CaseId, request.ExpectedCaseVersion, request.ExpectedPolicyVersion, status, Now, Now.AddSeconds(1), code);

    private static async Task SignInAsync(HttpAuthenticationClient client) =>
        Check((await client.SignInAsync("admin", "Synthetic-Desktop-Operations!".AsMemory(), default)).Outcome ==
            AuthenticationOutcome.Authenticated, "The synthetic operations session did not authenticate.");

    private static HttpResponseMessage Json<T>(T value, HttpStatusCode status = HttpStatusCode.OK) =>
        new(status) { Content = JsonContent.Create(value, options: Wire) };
    private static HttpResponseMessage JsonText(string value) =>
        new(HttpStatusCode.OK) { Content = new StringContent(value, Encoding.UTF8, "application/json") };

    private static void Check(bool condition, string message)
    {
        _assertions++;
        if (!condition) throw new InvalidOperationException(message);
    }

    private sealed class Handler : HttpMessageHandler
    {
        public ConcurrentQueue<CapturedRequest> Requests { get; } = new();
        public Func<CapturedRequest, Task<HttpResponseMessage>> Reply { get; set; } =
            _ => throw new InvalidOperationException("Unexpected operations request.");

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.RequestUri!.AbsolutePath == "/api/auth/login") return Json(new { tokenType = "Bearer", accessToken = Bearer, expiresIn = 900 });
            if (request.RequestUri.AbsolutePath == "/api/admin/me") return Json(new { username = "admin", role = "administrator" });
            JsonElement? body = null;
            if (request.Content is not null)
            {
                using var document = JsonDocument.Parse(await request.Content.ReadAsByteArrayAsync(cancellationToken));
                body = document.RootElement.Clone();
            }
            var captured = new CapturedRequest(request.Method, request.RequestUri, request.Headers.Authorization?.ToString(), body, cancellationToken);
            Requests.Enqueue(captured);
            return await Reply(captured);
        }
    }

    private sealed record CapturedRequest(HttpMethod Method, Uri Uri, string? Authorization, JsonElement? Body, CancellationToken CancellationToken);

    private sealed class Trust : ICoreEndpointTrust
    {
        public bool Allowed { get; set; } = true;
        public Task<bool>? Pending { get; set; }
        public Task<bool> IsTrustedAsync(Uri origin, CancellationToken token) => Pending ?? Task.FromResult(Allowed);
    }

    private sealed class FixedClock : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => Now;
    }
}
