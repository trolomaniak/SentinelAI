using System.Net;
using System.Text;
using System.Text.Json;
using SentinelAI.Contracts.Fleet;
using SentinelAI.Contracts.OperatorAccess;
using SentinelAI.Desktop.Foundation;
using SentinelAI.Enrollment;

internal static class FleetTests
{
    private const string RootPath = "/api/admin/fleet";
    private const string Bearer = "synthetic-fleet-session";
    private const string Name = "synthetic-fleet-01";
    private const string Address = "synthetic-central";
    private const string Search = "Łódź & lab";
    private const string CertificatePin = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";
    private const string EnrollmentToken = "FEDCBA9876543210FEDCBA9876543210FEDCBA9876543210FEDCBA9876543210";
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);
    private static readonly Guid GroupId = Guid.Parse("564757c2-710c-4914-82e8-17955e5baf39");
    private static readonly Guid SpareGroupId = Guid.Parse("c63fb9e6-997e-4e16-a786-aeaba0cabd96");
    private static readonly Guid EmptyGroupId = Guid.Parse("279b04ca-d43f-409f-9f8d-ee2ca5185176");
    private static readonly Guid EndpointId = Guid.Parse("a815f106-d2cd-4ec9-abc2-ec9afaad9551");
    private static readonly Guid CodeId = Guid.Parse("e872a6e2-311b-43f0-a4e8-a3a6e80fe3be");
    private static readonly DateTimeOffset Now = new(2026, 12, 7, 12, 0, 0, TimeSpan.Zero);
    private static readonly FleetGroup Group = new(GroupId, "Synthetic workstations", 4, 1, 0);
    private static readonly FleetGroup Spare = new(SpareGroupId, "Synthetic spare", 2);
    private static readonly FleetGroup Empty = new(EmptyGroupId, "Synthetic unused", 1);
    private static readonly FleetPlacement Placement = new(GroupId, "Synthetic IT", "high");
    private static readonly FleetDeviceRow Device = new(EndpointId, Name, Placement, Group.Name, 3,
        "reporting", "behind", Now.AddMinutes(-2), Now.AddMinutes(-3), "1.1.0", true);
    private static int _assertions;

    internal static async Task<int> RunAsync()
    {
        _assertions = 0;
        await ReadTransportAsync();
        await WriteTransportAsync();
        await WorkspaceAsync();
        Console.WriteLine($"Desktop fleet: {_assertions} assertions passed.");
        return _assertions;
    }

    private static async Task ReadTransportAsync()
    {
        var trust = new Trust();
        using var handler = new Handler();
        using var client = new HttpAuthenticationClient(trust, handler);
        var query = new FleetReadQuery(Search, GroupId, false, "high", "reporting", 2, 1);
        Check((await client.GetFleetAsync(query, default)).Outcome == DeviceReadOutcome.Unauthenticated && handler.Requests == 0,
            "Desktop read the fleet before authentication.");
        await SignInAsync(client);

        var page = Page([Device], query.Offset, query.Limit, 3);
        // The global count also includes outstanding codes from the original issuer.
        page = page with { DeploymentSummary = page.DeploymentSummary with { UnusedCodes = FleetContract.MaximumPendingCodes + 1 } };
        handler.Respond = _ => Json(page);
        var reply = await client.GetFleetAsync(query, default);
        Check(reply is { Outcome: DeviceReadOutcome.Success, Value: { } fleet } && fleet.Devices.Single() == Device &&
            fleet.AgentOffer.Version == "1.2.0" && fleet.Groups.SequenceEqual(page.Groups) && fleet.DeploymentSummary == page.DeploymentSummary,
            "Desktop lost device placement, source observations, rollout totals or the offered version.");
        Check(handler.Method == HttpMethod.Get && handler.Uri?.AbsolutePath == RootPath && handler.Authorization == "Bearer " + Bearer &&
            handler.Uri.Query.TrimStart('?').Split('&').ToHashSet(StringComparer.Ordinal).SetEquals(
                ["q=" + Uri.EscapeDataString(Search), $"group={GroupId:D}", "criticality=high", "deployment=reporting", "offset=2", "limit=1"]),
            "The authenticated request did not send the exact fleet filters and window.");

        var ungrouped = Device with { Placement = new(), GroupName = null, Version = 0 };
        handler.Respond = _ => Json(Page([ungrouped], 0, 1, 1));
        var emptyPlacement = await client.GetFleetAsync(new("", null, true, null, null, 0, 1), default);
        Check(emptyPlacement.Value?.Devices.Single().Placement == new FleetPlacement() &&
            handler.Uri?.Query.Contains("group=unassigned", StringComparison.Ordinal) == true,
            "The fleet read confused unassigned placement with the all-groups filter.");

        var reads = handler.Requests;
        foreach (var invalid in new[]
                 {
                     query with { Offset = -1 }, query with { Limit = FleetContract.MaximumPageSize + 1 },
                     query with { GroupId = Guid.Empty }, query with { Ungrouped = true },
                     query with { DeploymentState = "invented" }, query with { Criticality = "optional" }
                 })
        {
            Check((await client.GetFleetAsync(invalid, default)).Outcome != DeviceReadOutcome.Success && handler.Requests == reads,
                "Invalid fleet pagination or a filter reached Core.");
        }

        foreach (var malformed in new[]
                 {
                     page with { Offset = 1 }, page with { Limit = 2 },
                     page with { Devices = [Device, Device] },
                     page with { Devices = [Device with { DeploymentState = "invented" }] },
                     page with { Devices = [Device with { UpdateState = "invented" }] },
                     page with { Devices = [Device with { Placement = new(GroupId, null, "invented") }] },
                     page with { AgentOffer = new("offered", null) }
                 })
        {
            handler.Respond = _ => Json(malformed);
            Check((await client.GetFleetAsync(query, default)).Outcome == DeviceReadOutcome.InvalidResponse,
                "Desktop accepted a malformed fleet response or one for a different page.");
        }

        trust.Allowed = false;
        reads = handler.Requests;
        Check((await client.GetFleetAsync(query, default)).Outcome == DeviceReadOutcome.UntrustedConnection && handler.Requests == reads,
            "An untrusted destination received the fleet bearer.");
    }

    private static async Task WriteTransportAsync()
    {
        using var handler = new Handler();
        using var client = new HttpAuthenticationClient(new Trust(), handler);
        await SignInAsync(client);

        var group = Group with { Version = 1 };
        handler.Respond = _ => Json(group, HttpStatusCode.Created);
        var create = new FleetGroupCreate(group.Name);
        Check((await client.CreateGroupAsync(create, default)).Value == group && handler.Method == HttpMethod.Post &&
            handler.Uri?.AbsolutePath == RootPath + "/groups" && Body<FleetGroupCreate>(handler) == create,
            "Group creation did not use the bounded authenticated route and exact name.");

        var rename = new FleetGroupUpdate("Synthetic renamed group", Group.Version);
        var renamed = Group with { Name = rename.Name!, Version = Group.Version + 1 };
        handler.Respond = _ => Json(renamed);
        Check((await client.UpdateGroupAsync(GroupId, rename, default)).Value == renamed && handler.Method == HttpMethod.Put &&
            handler.Uri?.AbsolutePath == $"{RootPath}/groups/{GroupId:D}" && Body<FleetGroupUpdate>(handler) == rename,
            "Renaming a group dropped its identity or expected version.");

        handler.Respond = _ => new(HttpStatusCode.Conflict);
        Check((await client.UpdateGroupAsync(GroupId, rename, default)).Outcome == ComputerEnrollmentOutcome.Conflict,
            "A group version conflict lost its specific result.");

        handler.Respond = _ => new(HttpStatusCode.NoContent);
        Check(await client.DeleteGroupAsync(SpareGroupId, Spare.Version, default) == ComputerEnrollmentOutcome.Success &&
            handler.Method == HttpMethod.Delete && handler.Uri?.AbsolutePath == $"{RootPath}/groups/{SpareGroupId:D}" &&
            handler.Uri.Query == "?expectedVersion=2" && handler.Body is null,
            "Group deletion failed to carry its exact version and target without a body.");

        var update = new FleetPlacementUpdate(Device.Version, new FleetPlacement(SpareGroupId, "Synthetic operations", "critical"));
        var metadata = new FleetDeviceMetadata(EndpointId, Device.Version + 1, update.Placement!);
        handler.Respond = _ => Json(metadata);
        Check((await client.UpdateDeviceAsync(EndpointId, update, default)).Value == metadata && handler.Method == HttpMethod.Put &&
            handler.Uri?.AbsolutePath == $"{RootPath}/devices/{EndpointId:D}" && Body<FleetPlacementUpdate>(handler) == update,
            "Editing a device dropped its group, owner, criticality or optimistic version.");

        handler.Respond = _ => Json(metadata with { EndpointId = SpareGroupId });
        Check((await client.UpdateDeviceAsync(EndpointId, update, default)).Outcome == ComputerEnrollmentOutcome.InvalidResponse,
            "The client accepted saved placement belonging to a different device.");

        var codes = new FleetEnrollmentRequest(1, 24, Address, update.Placement);
        var syntheticCode = Code(Address);
        handler.Respond = _ => Json(new { codes = new[] { syntheticCode } });
        var issued = await client.IssueFleetCodesAsync(codes, default);
        Check(issued.Outcome == ComputerEnrollmentOutcome.Success && issued.Value?.Single() == syntheticCode &&
            handler.Method == HttpMethod.Post && handler.Uri?.AbsolutePath == RootPath + "/enrollment-codes" &&
            handler.Authorization == "Bearer " + Bearer && Body<FleetEnrollmentRequest>(handler) == codes,
            "Planned enrollment did not reuse the existing code format or submit its chosen placement.");
        Check(!syntheticCode.ToString().Contains(syntheticCode.Code, StringComparison.Ordinal), "A code can appear in diagnostic text.");

        handler.Respond = _ => Json(new { codes = new[] { Code("wrong-computer") } });
        Check((await client.IssueFleetCodesAsync(codes, default)).Outcome == ComputerEnrollmentOutcome.InvalidResponse,
            "Planned enrollment accepted a code for a different Core address.");

        var requests = handler.Requests;
        Check((await client.IssueFleetCodesAsync(codes with { Count = 51 }, default)).Outcome == ComputerEnrollmentOutcome.Rejected &&
            (await client.IssueFleetCodesAsync(codes with { Placement = new(Guid.Empty) }, default)).Outcome == ComputerEnrollmentOutcome.Rejected &&
            handler.Requests == requests, "An invalid placement or too many codes reached Core.");
    }

    private static async Task WorkspaceAsync()
    {
        var client = new Workspace();
        using var model = new FleetViewModel(client, client);
        var sessionExpirations = 0;
        model.SessionExpired += (_, _) => sessionExpirations++;

        await model.RefreshAsync(canAdminister: false);
        Check(!model.CanAdminister && model.Rows.Count == FleetContract.DefaultPageSize && model.CanNext && !model.CanPrevious,
            "A reader could not see the bounded first page.");
        model.BeginNewGroup();
        model.EditDevice(model.Rows[0]);
        await model.SaveGroupAsync();
        await model.SaveDeviceAsync();
        await model.OpenDeploymentAsync();
        await model.IssueDeploymentCodesAsync();
        Check(!model.IsEditingDevice && !model.IsEditingGroup && !model.IsDeploymentOpen && client.Writes == 0 && client.EnrollmentOptionsReads == 0,
            "A reader could open fleet editors or request deployment credentials.");

        await model.NextAsync();
        Check(client.LastRead?.Offset == FleetContract.DefaultPageSize && model.Rows.Count == 1 && model.CanPrevious && !model.CanNext,
            "Fleet pagination did not advance to the final page or preserve back navigation.");
        await model.PreviousAsync();
        Check(client.LastRead?.Offset == 0 && model.Rows.Count == FleetContract.DefaultPageSize,
            "The fleet could not return to the first page.");

        model.SearchText = "  " + Search + "  ";
        model.GroupFilter = model.GroupFilterChoices.Single(choice => choice.Id == GroupId);
        model.CriticalityFilter = model.CriticalityFilterChoices.Single(choice => choice.Code == "high");
        model.DeploymentFilter = model.DeploymentFilterChoices.Single(choice => choice.Code == "reporting");
        await model.ApplySearchAsync();
        Check(client.LastRead is { Search: Search, GroupId: var selectedGroup, Criticality: "high", DeploymentState: "reporting", Offset: 0 } &&
            selectedGroup == GroupId && model.Rows.Count == 1 && !model.CanNext,
            "Applying fleet filters failed to send the selection on the first page.");

        model.CloseWorkspace();
        await model.RefreshAsync(canAdminister: true);
        model.GroupFilter = model.GroupFilterChoices.Single(choice => choice.Id == GroupId);
        await model.ApplySearchAsync();
        await model.DeleteGroupAsync(model.Groups.Single(group => group.Group.GroupId == GroupId));
        Check(client.LastDeleted is null, "The fleet retained a delete action for a group with assigned devices.");
        model.EditDevice(model.Rows[0]);
        model.DeviceGroup = model.GroupChoices.Single(choice => choice.Id == SpareGroupId);
        model.DeviceOwner = "Synthetic support";
        model.DeviceCriticality = model.CriticalityChoices.Single(choice => choice.Code == "critical");
        Check(model.IsEditingDevice && model.CanSaveDevice, "A fleet administrator could not edit placement.");
        client.ReadOutcome = DeviceReadOutcome.Unavailable;
        await model.SaveDeviceAsync();
        Check(client.LastDevice == (EndpointId, new FleetPlacementUpdate(Device.Version, new(SpareGroupId, "Synthetic support", "critical"))),
            "Saving placement lost the selected device, version or fields.");
        Check(model.GroupFilter.Id == GroupId && client.LastRead?.GroupId == GroupId && model.Rows.Count == 0,
            "A failed refresh after saving placement cleared the filter or retained obsolete rows.");
        client.ReadOutcome = DeviceReadOutcome.Success;
        await model.RefreshAsync();
        Check(model.GroupFilter.Id == GroupId && client.LastRead?.GroupId == GroupId && model.Rows.Count == 0,
            "Retrying a refresh after saving placement did not keep the group filter applied.");

        model.EditGroup(model.Groups.Single(group => group.Group.GroupId == GroupId));
        model.GroupName = "Synthetic new name";
        Check(model.IsEditingGroup && model.CanSaveGroup, "A fleet administrator could not edit a registered group.");
        await model.SaveGroupAsync();
        Check(client.LastRenamed == (GroupId, new FleetGroupUpdate("Synthetic new name", Group.Version)),
            "Saving a group lost its existing identity or version.");
        Check(model.GroupFilter is { Label: "Synthetic new name" } && model.GroupFilter.Id == GroupId && client.LastRead?.GroupId == GroupId,
            "Renaming the selected group did not refresh its label and retain the filter.");

        model.BeginNewGroup();
        model.GroupName = "Synthetic created group";
        await model.SaveGroupAsync();
        Check(client.LastCreated == new FleetGroupCreate("Synthetic created group") && model.GroupFilter.Id == GroupId &&
            client.LastRead?.GroupId == GroupId, "Creating a different group lost the applied filter.");

        model.SearchText = Name;
        model.GroupFilter = model.GroupFilterChoices.Single(choice => choice.Id == EmptyGroupId);
        await model.ApplySearchAsync();
        await model.DeleteGroupAsync(model.Groups.Single(group => group.Group.GroupId == EmptyGroupId));
        Check(client.LastDeleted == (EmptyGroupId, Empty.Version) && model.GroupFilter is { Id: null, Ungrouped: false } &&
            client.LastRead is { GroupId: null, Ungrouped: false, Offset: 0, Search: Name } && model.Rows.Count == 1,
            "Deleting the filtered group did not reset the group query and preserve other filters.");

        var externallyDeletedGroup = model.Groups.Single(group => group.Name == "Synthetic created group").Group.GroupId;
        model.GroupFilter = model.GroupFilterChoices.Single(choice => choice.Id == externallyDeletedGroup);
        await model.ApplySearchAsync();
        client.RemoveGroup(externallyDeletedGroup);
        var reads = client.Reads;
        await model.RefreshAsync();
        Check(model.GroupFilter is { Id: null, Ungrouped: false } && client.Reads == reads + 2 &&
            client.LastRead is { GroupId: null, Ungrouped: false, Offset: 0, Search: Name } && model.Rows.Count == 1,
            "Refreshing after another operator deleted the filtered group did not recover its first page.");

        await model.OpenDeploymentAsync();
        Check(model.IsDeploymentOpen && model.Enrollment.CanIssue && client.EnrollmentOptionsReads == 1,
            "The fleet did not reuse the trusted deployment address workflow.");
        model.DeploymentGroup = model.GroupChoices.Single(choice => choice.Id == GroupId);
        model.DeploymentOwner = "Synthetic rollout team";
        model.DeploymentCriticality = model.CriticalityChoices.Single(choice => choice.Code == "high");
        model.Enrollment.Count = 2;
        await model.IssueDeploymentCodesAsync();
        Check(client.LastIssue == new FleetEnrollmentRequest(2, 24, Address, new(GroupId, "Synthetic rollout team", "high")) &&
            client.LegacyIssues == 0 && model.Enrollment.IssuedCodes.Count == 2,
            "Fleet generated unplanned codes or lost the selected deployment attributes.");

        var pending = new TaskCompletionSource<ComputerEnrollmentResult<IReadOnlyList<IssuedComputerCode>>>(TaskCreationOptions.RunContinuationsAsynchronously);
        client.PendingIssue = pending.Task;
        var issuing = model.IssueDeploymentCodesAsync();
        Check(client.IssueToken.CanBeCanceled && !issuing.IsCompleted, "The fleet code request was not cancelable.");
        model.CloseWorkspace();
        pending.SetResult(new(ComputerEnrollmentOutcome.Success, [Code(Address)]));
        await issuing;
        Check(client.IssueToken.IsCancellationRequested && model.Enrollment.IssuedCodes.Count == 0 && !model.IsDeploymentOpen &&
            model.Rows.Count == 0 && model.Groups.Count == 0 && !model.CanAdminister,
            "An obsolete code request published credentials or fleet records after leaving.");

        client.ReadOutcome = DeviceReadOutcome.Unauthenticated;
        await model.RefreshAsync(canAdminister: true);
        Check(sessionExpirations == 1 && model.Rows.Count == 0 && !model.CanAdminister,
            "An expired fleet read did not clear the workspace and report sign-in.");
    }

    private static FleetPage Page(IReadOnlyList<FleetDeviceRow> devices, int offset, int limit, long total,
        IReadOnlyList<FleetGroup>? groups = null) =>
        new(new("offered", "1.2.0"), new(total, 0, 0, total, 0, 0), groups ?? [Group, Spare, Empty],
            devices, total, offset, limit, Now);

    private static IssuedComputerCode Code(string address, int index = 0) =>
        new(index == 0 ? CodeId : new Guid(index, 0, 0, new byte[8]),
            new EnrollmentCode(address, 5443, CertificatePin, EnrollmentToken[..60] + index.ToString("X4")).Encode(), Now.AddHours(24));

    private static T? Body<T>(Handler handler) => JsonSerializer.Deserialize<T>(handler.Body!, JsonOptions);

    private static async Task SignInAsync(HttpAuthenticationClient client) =>
        Check((await client.SignInAsync("admin", "Synthetic-fleet-test".AsMemory(), default)).Outcome == AuthenticationOutcome.Authenticated,
            "The fleet transport fixture could not sign in.");

    private static HttpResponseMessage Json<T>(T value, HttpStatusCode status = HttpStatusCode.OK) => new(status)
    {
        Content = new StringContent(JsonSerializer.Serialize(value, JsonOptions), Encoding.UTF8, "application/json")
    };

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
        _assertions++;
    }

    private sealed class Trust : ICoreEndpointTrust
    {
        public bool Allowed { get; set; } = true;
        public Task<bool> IsTrustedAsync(Uri origin, CancellationToken cancellationToken) => Task.FromResult(Allowed);
    }

    private sealed class Handler : HttpMessageHandler
    {
        public Func<CancellationToken, HttpResponseMessage> Respond { get; set; } =
            _ => throw new InvalidOperationException("Unexpected fleet request.");
        public Uri? Uri { get; private set; }
        public string? Authorization { get; private set; }
        public HttpMethod? Method { get; private set; }
        public string? Body { get; private set; }
        public int Requests { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.RequestUri!.AbsolutePath == "/api/auth/login")
                return Json(new { tokenType = "Bearer", accessToken = Bearer, expiresIn = 900 });
            if (request.RequestUri.AbsolutePath == "/api/admin/me")
                return Json(new { username = "admin", role = OperatorAccessContract.Administrator });
            Uri = request.RequestUri;
            Authorization = request.Headers.Authorization?.ToString();
            Method = request.Method;
            Body = request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken);
            Requests++;
            return Respond(cancellationToken);
        }
    }

    private sealed class Workspace : IFleetClient, IComputerEnrollmentClient
    {
        private readonly List<FleetGroup> _groups = [Group, Spare, Empty];
        private FleetDeviceRow _device = Device;

        public FleetReadQuery? LastRead { get; private set; }
        public int Reads { get; private set; }
        public DeviceReadOutcome ReadOutcome { get; set; } = DeviceReadOutcome.Success;
        public int Writes { get; private set; }
        public int EnrollmentOptionsReads { get; private set; }
        public int LegacyIssues { get; private set; }
        public FleetGroupCreate? LastCreated { get; private set; }
        public (Guid Id, FleetGroupUpdate Request)? LastRenamed { get; private set; }
        public (Guid Id, long Version)? LastDeleted { get; private set; }
        public (Guid Id, FleetPlacementUpdate Request)? LastDevice { get; private set; }
        public FleetEnrollmentRequest? LastIssue { get; private set; }
        public CancellationToken IssueToken { get; private set; }
        public Task<ComputerEnrollmentResult<IReadOnlyList<IssuedComputerCode>>>? PendingIssue { get; set; }

        public Task<DeviceReadResult<FleetPage>> GetFleetAsync(FleetReadQuery query, CancellationToken cancellationToken)
        {
            Reads++;
            LastRead = query;
            var total = query.GroupId is { } groupId ? (_device.Placement.GroupId == groupId ? 1 : 0)
                : query.Search.Length > 0 ? 1 : FleetContract.DefaultPageSize + 1;
            var rows = Enumerable.Range(query.Offset, Math.Min(query.Limit, Math.Max(total - query.Offset, 0)))
                .Select(index => index == 0 ? _device : Device with
                {
                    EndpointId = new Guid(index, 0, 0, new byte[8]), Name = $"Synthetic fleet {index}",
                    Placement = new(), GroupName = null, Version = 0
                }).ToArray();
            return Task.FromResult(new DeviceReadResult<FleetPage>(ReadOutcome,
                ReadOutcome == DeviceReadOutcome.Success ? Page(rows, query.Offset, query.Limit, total, _groups.ToArray()) : null));
        }

        public Task<ComputerEnrollmentResult<FleetGroup>> CreateGroupAsync(FleetGroupCreate request, CancellationToken cancellationToken)
        {
            Writes++;
            LastCreated = request;
            var group = new FleetGroup(Guid.NewGuid(), request.Name!, 1);
            _groups.Add(group);
            return Success(group);
        }

        public Task<ComputerEnrollmentResult<FleetGroup>> UpdateGroupAsync(Guid id, FleetGroupUpdate request, CancellationToken cancellationToken)
        {
            Writes++;
            LastRenamed = (id, request);
            var index = _groups.FindIndex(group => group.GroupId == id);
            var updated = _groups[index] with { Name = request.Name!, Version = request.ExpectedVersion + 1 };
            _groups[index] = updated;
            if (_device.Placement.GroupId == id) _device = _device with { GroupName = updated.Name };
            return Success(updated);
        }

        public Task<ComputerEnrollmentOutcome> DeleteGroupAsync(Guid id, long expectedVersion, CancellationToken cancellationToken)
        {
            Writes++;
            LastDeleted = (id, expectedVersion);
            RemoveGroup(id);
            return Task.FromResult(ComputerEnrollmentOutcome.Success);
        }

        public void RemoveGroup(Guid id) => _groups.RemoveAll(group => group.GroupId == id);

        public Task<ComputerEnrollmentResult<FleetDeviceMetadata>> UpdateDeviceAsync(Guid id, FleetPlacementUpdate request, CancellationToken cancellationToken)
        {
            Writes++;
            LastDevice = (id, request);
            var placement = request.Placement!;
            var previous = _groups.FindIndex(group => group.GroupId == _device.Placement.GroupId);
            var next = _groups.FindIndex(group => group.GroupId == placement.GroupId);
            if (previous >= 0) _groups[previous] = _groups[previous] with { ActiveDevices = _groups[previous].ActiveDevices - 1 };
            if (next >= 0) _groups[next] = _groups[next] with { ActiveDevices = _groups[next].ActiveDevices + 1 };
            _device = _device with { Placement = placement, GroupName = next >= 0 ? _groups[next].Name : null, Version = request.ExpectedVersion + 1 };
            return Success(new FleetDeviceMetadata(id, _device.Version, placement));
        }

        public Task<ComputerEnrollmentResult<IReadOnlyList<IssuedComputerCode>>> IssueFleetCodesAsync(FleetEnrollmentRequest request, CancellationToken cancellationToken)
        {
            Writes++;
            LastIssue = request;
            IssueToken = cancellationToken;
            return PendingIssue ?? Success<IReadOnlyList<IssuedComputerCode>>(
                Enumerable.Range(1, request.Count).Select(index => Code(request.Address!, index)).ToArray());
        }

        public Task<ComputerEnrollmentResult<ComputerEnrollmentOptions>> GetEnrollmentOptionsAsync(CancellationToken cancellationToken)
        {
            EnrollmentOptionsReads++;
            return Success(new ComputerEnrollmentOptions(true, true, 5443, Address, [new(Address, true, true)]));
        }

        public Task<ComputerEnrollmentResult<IReadOnlyList<IssuedComputerCode>>> IssueCodesAsync(int count, int validityHours,
            string address, CancellationToken cancellationToken)
        {
            LegacyIssues++;
            return Task.FromResult(new ComputerEnrollmentResult<IReadOnlyList<IssuedComputerCode>>(ComputerEnrollmentOutcome.Rejected));
        }

        public Task<ComputerEnrollmentResult<IReadOnlyList<UnusedComputerCode>>> GetUnusedCodesAsync(CancellationToken cancellationToken) =>
            Success<IReadOnlyList<UnusedComputerCode>>([]);

        public Task<ComputerEnrollmentOutcome> RevokeCodeAsync(Guid id, CancellationToken cancellationToken) =>
            Task.FromResult(ComputerEnrollmentOutcome.Rejected);

        public Task<ComputerEnrollmentOutcome> RemoveComputerAsync(Guid endpointId, CancellationToken cancellationToken) =>
            Task.FromResult(ComputerEnrollmentOutcome.Rejected);

        private static Task<ComputerEnrollmentResult<T>> Success<T>(T value) where T : class =>
            Task.FromResult(new ComputerEnrollmentResult<T>(ComputerEnrollmentOutcome.Success, value));
    }
}
