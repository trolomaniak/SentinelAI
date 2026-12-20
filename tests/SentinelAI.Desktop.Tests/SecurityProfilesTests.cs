using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using SentinelAI.Contracts.SecurityProfiles;
using SentinelAI.Desktop.Foundation;

internal static class SecurityProfilesTests
{
    private const string Route = "/api/admin/security-profiles";
    private const string Token = "synthetic-security-profile-token";
    private const string RuleId = "SA-FW-002";
    private static readonly Guid ProfileId = Guid.Parse("2daf8e8d-4c3a-470e-a57f-780afea649c0");
    private static readonly Guid OtherId = Guid.Parse("7746e250-9530-4844-b940-dea6befea187");
    private static readonly Guid EndpointId = Guid.Parse("b0b18044-b872-4cf1-af95-a7538fc61670");
    private static readonly Guid CandidateId = Guid.Parse("da382051-fdc5-4efb-8eb9-a397ae6184aa");
    private static readonly DateTimeOffset Now = new(2099, 2, 15, 13, 30, 0, TimeSpan.Zero);
    private static readonly DateOnly Tomorrow = DateOnly.FromDateTime(Now.UtcDateTime).AddDays(1);
    private static readonly JsonSerializerOptions Wire = new(JsonSerializerDefaults.Web);
    private static readonly IReadOnlyList<SecurityProfileControl> Controls = SecurityProfileContract.RuleIds.Select(rule => new SecurityProfileControl(rule,
        "Synthetic requirement " + rule, rule is "SA-AV-001" or "SA-DISK-001" or "SA-SVC-001" or "SA-SVC-002" ? "telemetry" : "inventory")).ToArray();

    private static int _assertions;

    internal static async Task<int> RunAsync()
    {
        _assertions = 0;
        await TransportAsync();
        await WorkspaceAsync();
        await SessionChangesAsync();
        Console.WriteLine($"Desktop security profiles: {_assertions} assertions passed.");
        return _assertions;
    }

    private static SecurityProfileSummary Summary(int total = 1, long version = 2, Guid? id = null) =>
        new(id ?? ProfileId, version, "Office Windows", null, false, total, Now.AddDays(-1), Now);

    private static SecurityProfileDetail Detail(Guid? id = null) => new(Summary(id: id), Now, [RuleId], 0, 10, 1,
        [new(EndpointId, "Polish workbench", true, [new(RuleId, "unmet", Now.AddMinutes(-2), Now.AddMinutes(-1),
            new("Exception for a test device", Tomorrow, Now.AddHours(-1), "operator", null, null, "active"))])]);

    private static async Task TransportAsync()
    {
        var trust = new LocalTrust();
        using var handler = new ProfileHandler();
        using var http = new HttpAuthenticationClient(trust, handler);
        Ensure((await http.GetSecurityProfilesAsync(default)).Outcome == SecurityProfilesOutcome.Unauthenticated && handler.LastUri is null,
            "An unauthenticated profile read reached Core.");
        Ensure((await http.SignInAsync("admin", "synthetic-profile-password".AsMemory(), default)).Outcome == AuthenticationOutcome.Authenticated,
            "The test administrator failed to sign in.");
        handler.Set(new SecurityProfilesIndex(Controls, [Summary()]));
        var index = await http.GetSecurityProfilesAsync(default);
        Ensure(index.Value?.Controls.Count == 17 && index.Value.Profiles.Single() == Summary() &&
               handler.LastUri?.AbsolutePath == Route && handler.Bearer == Token,
            "The profile index lost its authenticated local scope or fixed control catalogue.");

        using (var vm = new SecurityProfilesViewModel(http))
        {
            await vm.RefreshAsync();
            var policy = new RiskPolicyView(0, new string('a', 64), [new("confidence.SA-FW-002", 1, 1, false)], []);
            handler.Set(policy);
            await vm.LoadPolicyAsync();
            Ensure(vm.CanEditPolicy && !vm.CanResetPolicy && handler.LastUri?.AbsolutePath == Route + "/policy",
                "Policy editor did not bind the authenticated policy.");
            var reads = handler.Count;
            vm.PolicyValue = "0,75";
            await vm.SavePolicyAsync(false);
            Ensure(handler.Count == reads, "An unexplained change reached Core.");
            vm.PolicyReason = "Synthetic policy test";
            var saved = new RiskPolicyView(1, new string('b', 64), [new("confidence.SA-FW-002", 0.75m, 1, true)],
                [new(1, Now, "admin", "confidence.SA-FW-002", 1m, 0.75m, false, vm.PolicyReason)]);
            handler.Set(saved);
            await vm.SavePolicyAsync(false);
            Ensure(vm.CanResetPolicy && vm.PolicyHistory.Count == 1 && handler.LastMethod == HttpMethod.Put &&
                JsonSerializer.Deserialize<RiskPolicyEdit>(handler.Body!, Wire) is { ExpectedRevision: 0, Value: 0.75m },
                "The policy edit lost its decimal value, revision or change history.");
            handler.Status = HttpStatusCode.Conflict;
            vm.PolicyReason = "Reset synthetic rule";
            await vm.SavePolicyAsync(true);
            Ensure(!vm.CanEditPolicy && vm.PolicyFields.Count == 0, "A stale policy remained writable.");
            handler.Status = HttpStatusCode.OK;
            handler.Set(saved with { Fingerprint = "invalid" });
            await vm.LoadPolicyAsync();
            Ensure(!vm.CanEditPolicy, "Malformed policy response remained editable.");
            handler.Set(saved);
            await vm.LoadPolicyAsync();
            vm.Clear();
            Ensure(vm.PolicyHistory.Count == 0 && !vm.CanLoadPolicy && vm.PolicyReason.Length == 0, "Session retained policy data.");
        }

        handler.Set(new SecurityProfileCandidates([new(CandidateId, "Żółć & %")], false));
        var candidates = await http.GetSecurityProfileCandidatesAsync("Żółć & %", default);
        Ensure(candidates.Value?.Items.Single().EndpointId == CandidateId && handler.LastUri?.PathAndQuery == Route + "/candidates?q=%C5%BB%C3%B3%C5%82%C4%87%20%26%20%25",
            "Candidate lookup changed literal search or targeted another route.");

        handler.Set(Detail());
        var detail = await http.GetSecurityProfileAsync(ProfileId, 0, 10, default);
        Ensure(detail.Value?.Devices[0].Requirements[0] is { Status: "unmet", Exception.State: "active" } &&
               handler.LastUri?.PathAndQuery == $"{Route}/{ProfileId:D}?offset=0&limit=10",
            "The client conflated the technical assessment and the exception or changed the page scope.");

        var retired = JsonSerializer.SerializeToNode(Detail(), Wire)!.AsObject();
        var device = retired["devices"]![0]!;
        var requirement = device["requirements"]![0]!;
        device["active"] = false;
        requirement["status"] = "unknown";
        requirement["collectedUtc"] = null;
        requirement["receivedUtc"] = null;
        requirement["exception"]!["state"] = "inactive";
        handler.Set(retired);
        Ensure((await http.GetSecurityProfileAsync(ProfileId, 0, 10, default)).Value?.Devices.Single() is
               { Active: false, Requirements: [{ Status: "unknown", Exception.State: "inactive" }] },
            "A retired device lost its inactive exception or got current evidence.");

        foreach (var corrupt in new Action<JsonObject>[]
                 {
                     page => page["profile"]!["profileId"] = OtherId,
                     page => page["offset"] = 1,
                     page => page["devices"]![0]!["requirements"]![0]!["ruleId"] = "SA-FW-001",
                     page => page["devices"]![0]!["requirements"]![0]!["receivedUtc"] = null,
                     page => page["devices"]![0]!["requirements"]![0]!["exception"]!["state"] = "expired",
                     page => page["devices"]![0]!["requirements"]![0]!["rawObservation"] = "forged"
                 })
        {
            var malformed = JsonSerializer.SerializeToNode(Detail(), Wire)!.AsObject();
            corrupt(malformed);
            handler.Set(malformed);
            Ensure((await http.GetSecurityProfileAsync(ProfileId, 0, 10, default)).Outcome == SecurityProfilesOutcome.InvalidResponse,
                "Malformed detail or evidence reached the security profile workspace.");
        }

        handler.Set(Summary(version: 3));
        Ensure((await http.SetSecurityProfileExceptionAsync(ProfileId, new(2, EndpointId, RuleId, new("Planned servicing", Tomorrow)), default)).Outcome ==
               SecurityProfilesOutcome.Success && handler.LastMethod == HttpMethod.Put && handler.LastUri?.AbsolutePath == $"{Route}/{ProfileId:D}/exception",
            "A valid exception write failed its exact profile route.");
        using (var body = JsonDocument.Parse(handler.Body!))
            Ensure(body.RootElement.EnumerateObject().Count() == 4 && body.RootElement.GetProperty("expectedVersion").GetInt64() == 2 &&
                   body.RootElement.GetProperty("endpointId").GetGuid() == EndpointId && body.RootElement.GetProperty("ruleId").GetString() == RuleId &&
                   body.RootElement.GetProperty("exception").GetProperty("expiresOn").GetString() == "2099-02-16",
                "The exception did not carry its scope, expiry and expected version using the closed contract.");
        await http.SetSecurityProfileExceptionAsync(ProfileId, new(2, EndpointId, RuleId, null), default);
        using (var body = JsonDocument.Parse(handler.Body!))
            Ensure(body.RootElement.GetProperty("exception").ValueKind == JsonValueKind.Null, "A revoke did not encode an explicit null exception.");
        handler.Status = HttpStatusCode.Conflict;
        Ensure((await http.SetSecurityProfileAssignmentAsync(ProfileId, new(2, EndpointId, true), default)).Outcome == SecurityProfilesOutcome.Conflict,
            "A rejected concurrent assignment did not report conflict.");
        handler.Status = HttpStatusCode.UnprocessableEntity;
        Ensure((await http.SetSecurityProfileAssignmentAsync(ProfileId, new(2, EndpointId, true), default)).Outcome == SecurityProfilesOutcome.Rejected,
            "Core's rejection was hidden as a transport failure.");
        trust.Allow = false;
        var callCount = handler.Count;
        Ensure((await http.GetSecurityProfilesAsync(default)).Outcome == SecurityProfilesOutcome.UntrustedConnection && handler.Count == callCount,
            "A profile request left the client after local trust failed.");
    }

    private static async Task WorkspaceAsync()
    {
        var client = new ProfileClient();
        using var vm = new SecurityProfilesViewModel(client);
        await vm.RefreshAsync();
        Ensure(vm.CanCreate && vm.ShowsList && vm.Profiles.Count == 1, "The profile index did not publish its workspace.");
        await vm.OpenProfileAsync(ProfileId);
        Ensure(vm.HasDetail && vm.Devices.Count == 10 && vm.CanPageNext && !vm.CanPagePrevious && !vm.CanSetArchived,
            "The first assignment page or archive guard was lost.");
        await vm.NextAsync();
        Ensure(vm.Detail?.Offset == 10 && vm.Devices.Count == 1 && vm.CanPagePrevious && !vm.CanPageNext, "The next page changed assignment scope.");
        await vm.UnassignAsync(vm.Devices.Single().Device.EndpointId);
        Ensure(client.Assignment is { ExpectedVersion: 2, Assigned: false } && vm.Detail is { Offset: 0, Total: 10 },
            "Removing the last row on a page did not return to a valid assignment page.");

        vm.CandidateQuery = "próba & %";
        await vm.SearchCandidatesAsync();
        Ensure(client.Search == vm.CandidateQuery && vm.Candidates.Single().EndpointId == CandidateId, "Candidate search lost the query or result.");
        await vm.AssignAsync(Guid.NewGuid());
        Ensure(client.Assignment is { Assigned: false }, "Assignment accepted an ID outside the visible candidate set.");
        await vm.AssignAsync(CandidateId);
        Ensure(client.Assignment == new SecurityProfileAssignmentWrite(3, CandidateId, true) && vm.Detail?.Total == 11,
            "Assignment did not use the refreshed version and exact displayed candidate.");

        vm.BeginException(EndpointId, RuleId);
        vm.ExceptionReason = "Approved during servicing";
        vm.ExceptionExpiresOn = DateOnly.FromDateTime(Now.UtcDateTime).ToDateTime(TimeOnly.MinValue);
        await vm.SaveExceptionAsync();
        Ensure(client.ExceptionWrite is null && vm.IsEditingException, "An exception expiring at the start of today was sent.");
        vm.ExceptionExpiresOn = Tomorrow.ToDateTime(TimeOnly.MinValue);
        await vm.SaveExceptionAsync();
        var assessed = vm.Devices.First().Requirements.Single();
        Ensure(client.ExceptionWrite == new SecurityProfileExceptionWrite(4, EndpointId, RuleId, new("Approved during servicing", Tomorrow)) &&
               !vm.IsEditingException && assessed.AssessmentText == SentinelAI.Localization.Localizer.T("Requirement unmet") &&
               assessed.ExceptionText.Contains("Approved during servicing", StringComparison.Ordinal) && assessed.CanRevokeException,
            "The exception replaced the technical result, targeted the wrong requirement, or lost its rationale.");
        await vm.RevokeExceptionAsync(EndpointId, RuleId);
        Ensure(client.ExceptionWrite == new SecurityProfileExceptionWrite(5, EndpointId, RuleId, null) &&
               !vm.Devices.First().Requirements.Single().CanRevokeException,
            "Revocation failed to retain the scoped grant while ending its eligibility.");

        vm.BeginEdit();
        Ensure(!vm.CanSetArchived && vm.RuleOptions.Count == 17 && vm.RuleOptions.Single(rule => rule.IsSelected).RuleId == RuleId,
            "An occupied profile could be archived or lost its existing requirement on edit.");
        vm.ProfileName = "Renamed workstations";
        client.WriteAnswer = SecurityProfilesOutcome.Conflict;
        await vm.SaveProfileAsync();
        Ensure(!vm.CanSaveProfile && vm.IsEditingProfile && vm.StatusText.Length > 0, "A stale profile edit permitted another conflicting write.");
        await vm.RefreshAsync();
        Ensure(vm.CanEditProfile && !vm.IsEditingProfile, "Reload did not restore editing from a fresh aggregate version.");

        await vm.BackAsync();
        vm.BeginCreate();
        vm.ProfileName = "Prepared pilot";
        vm.RuleOptions.First().IsSelected = true;
        client.WriteAnswer = SecurityProfilesOutcome.Unavailable;
        await vm.SaveProfileAsync();
        Ensure(client.Creations.Count == 1 && vm.CanSaveProfile && !vm.CanEditProfileFields, "An ambiguous create was replayable with edited input.");
        client.WriteAnswer = SecurityProfilesOutcome.Success;
        await vm.SaveProfileAsync();
        Ensure(client.Creations.Count == 2 && client.Creations[0] == client.Creations[1] && vm.Detail?.Profile.Name == "Prepared pilot",
            "A create retry did not reuse the exact action and profile ID.");
        vm.BeginEdit();
        Ensure(vm.CanSetArchived, "An empty profile could not be archived.");
        vm.ProfileArchived = true;
        await vm.SaveProfileAsync();
        Ensure(vm.Detail?.Profile.Archived == true && !vm.CanManageAssignments && vm.CanEditProfile,
            "An archived profile allowed assignment or could not be reopened.");
        vm.BeginEdit();
        vm.ProfileArchived = false;
        await vm.SaveProfileAsync();
        Ensure(vm.Detail?.Profile.Archived == false && vm.CanManageAssignments, "Reopening a profile did not restore assignment eligibility.");
    }

    private static async Task SessionChangesAsync()
    {
        var client = new ProfileClient();
        using var vm = new SecurityProfilesViewModel(client);
        await vm.RefreshAsync();
        client.HeldRead = new(TaskCreationOptions.RunContinuationsAsynchronously);
        var read = vm.OpenProfileAsync(ProfileId);
        vm.Clear();
        client.HeldRead.SetResult(new(SecurityProfilesOutcome.Success, Detail()));
        await read;
        Ensure(client.ReadToken.IsCancellationRequested && !vm.HasDetail && vm.Profiles.Count == 0 && vm.Devices.Count == 0,
            "A late profile read restored signed-out state.");

        client.HeldRead = null;
        await vm.RefreshAsync();
        await vm.OpenProfileAsync(ProfileId);
        await vm.SearchCandidatesAsync();
        client.HeldAssignment = new(TaskCreationOptions.RunContinuationsAsynchronously);
        var write = vm.AssignAsync(CandidateId);
        var readCount = client.ReadCount;
        vm.Clear();
        client.HeldAssignment.SetResult(new(SecurityProfilesOutcome.Success, Summary(version: 3)));
        await write;
        Ensure(client.WriteToken.IsCancellationRequested && client.ReadCount == readCount && vm.StatusText.Length == 0,
            "A late write restored state or started a new read after session clearing.");
        var expired = 0;
        vm.SessionExpired += (_, _) => expired++;
        client.IndexAnswer = SecurityProfilesOutcome.Unauthenticated;
        await vm.RefreshAsync();
        Ensure(expired == 1 && !vm.CanCreate && vm.Profiles.Count == 0, "An expired session did not fence protected profile state.");
    }

    private static void Ensure(bool condition, string message)
    {
        _assertions++;
        if (!condition) throw new InvalidOperationException(message);
    }

    private sealed class LocalTrust : ICoreEndpointTrust
    {
        public bool Allow { get; set; } = true;
        public Task<bool> IsTrustedAsync(Uri origin, CancellationToken cancellationToken) => Task.FromResult(Allow);
    }

    private sealed class ProfileHandler : HttpMessageHandler
    {
        private string _reply = "{}";
        public Uri? LastUri { get; private set; }
        public string? Bearer { get; private set; }
        public string? Body { get; private set; }
        public HttpMethod? LastMethod { get; private set; }
        public int Count { get; private set; }
        public HttpStatusCode Status { get; set; } = HttpStatusCode.OK;

        public void Set<T>(T reply) => _reply = JsonSerializer.Serialize(reply, Wire);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var uri = request.RequestUri!;
            if (uri.AbsolutePath == "/api/auth/login")
                return Json(HttpStatusCode.OK, $$"""{"tokenType":"Bearer","accessToken":"{{Token}}","expiresIn":900}""");
            if (uri.AbsolutePath == "/api/admin/me") return Json(HttpStatusCode.OK, """{"username":"admin","role":"administrator"}""");
            LastUri = uri;
            LastMethod = request.Method;
            Bearer = request.Headers.Authorization?.Parameter;
            Body = request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken);
            Count++;
            return Json(Status, _reply);
        }

        private static HttpResponseMessage Json(HttpStatusCode status, string body) =>
            new(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
    }

    private sealed class ProfileClient : ISecurityProfilesClient
    {
        private readonly List<Guid> _devices = [EndpointId, .. Enumerable.Range(0, 10).Select(_ => Guid.NewGuid())];
        private SecurityProfileSummary _profile = Summary(total: 11);
        private string[] _ruleIds = [RuleId];
        private SecurityProfileException? _exception;
        public string? Search { get; private set; }
        public SecurityProfileAssignmentWrite? Assignment { get; private set; }
        public SecurityProfileExceptionWrite? ExceptionWrite { get; private set; }
        public SecurityProfilesOutcome WriteAnswer { get; set; } = SecurityProfilesOutcome.Success;
        public SecurityProfilesOutcome IndexAnswer { get; set; } = SecurityProfilesOutcome.Success;
        public List<SecurityProfileCreate> Creations { get; } = [];
        public TaskCompletionSource<SecurityProfilesResult<SecurityProfileDetail>>? HeldRead { get; set; }
        public TaskCompletionSource<SecurityProfilesResult<SecurityProfileSummary>>? HeldAssignment { get; set; }
        public CancellationToken ReadToken { get; private set; }
        public CancellationToken WriteToken { get; private set; }
        public int ReadCount { get; private set; }

        public Task<SecurityProfilesResult<SecurityProfilesIndex>> GetSecurityProfilesAsync(CancellationToken cancellationToken) =>
            IndexAnswer == SecurityProfilesOutcome.Success ? Result(new SecurityProfilesIndex(Controls, [_profile])) :
                Task.FromResult(new SecurityProfilesResult<SecurityProfilesIndex>(IndexAnswer));

        public Task<SecurityProfilesResult<SecurityProfileDetail>> GetSecurityProfileAsync(Guid profileId, int offset, int limit, CancellationToken cancellationToken)
        {
            ReadToken = cancellationToken;
            ReadCount++;
            return HeldRead?.Task ?? Result(new SecurityProfileDetail(_profile, Now, _ruleIds, offset, limit, _devices.Count,
                _devices.Skip(offset).Take(limit).Select(id => new SecurityProfileDevice(id, id.ToString("D"), true,
                    _ruleIds.Select(rule => new SecurityProfileRequirementResult(rule, "unmet", Now, Now, id == EndpointId ? _exception : null)).ToArray())).ToArray()));
        }

        public Task<SecurityProfilesResult<SecurityProfileCandidates>> GetSecurityProfileCandidatesAsync(string search, CancellationToken cancellationToken)
        {
            Search = search;
            return Result(new SecurityProfileCandidates([new(CandidateId, "New computer")], false));
        }

        public Task<SecurityProfilesResult<SecurityProfileSummary>> CreateSecurityProfileAsync(SecurityProfileCreate request, CancellationToken cancellationToken)
        {
            Creations.Add(request);
            if (WriteAnswer != SecurityProfilesOutcome.Success) return Task.FromResult(new SecurityProfilesResult<SecurityProfileSummary>(WriteAnswer));
            _devices.Clear();
            _ruleIds = request.Profile!.RuleIds!.ToArray();
            _profile = Summary(0, version: 1, id: request.ProfileId) with { Name = request.Profile.Name! };
            return Result(_profile);
        }

        public Task<SecurityProfilesResult<SecurityProfileSummary>> UpdateSecurityProfileAsync(Guid profileId, SecurityProfileUpdate request, CancellationToken cancellationToken)
        {
            if (WriteAnswer != SecurityProfilesOutcome.Success) return Task.FromResult(new SecurityProfilesResult<SecurityProfileSummary>(WriteAnswer));
            var input = request.Profile!;
            _ruleIds = input.RuleIds!.ToArray();
            _profile = _profile with { Name = input.Name!, Description = input.Description, Archived = input.Archived, Version = _profile.Version + 1 };
            return Result(_profile);
        }

        public Task<SecurityProfilesResult<SecurityProfileSummary>> SetSecurityProfileAssignmentAsync(Guid profileId, SecurityProfileAssignmentWrite request,
            CancellationToken cancellationToken)
        {
            Assignment = request;
            WriteToken = cancellationToken;
            if (HeldAssignment is not null) return HeldAssignment.Task;
            if (request.Assigned) _devices.Add(request.EndpointId);
            else _devices.Remove(request.EndpointId);
            _profile = _profile with { DeviceCount = _devices.Count, Version = _profile.Version + 1 };
            return Result(_profile);
        }

        public Task<SecurityProfilesResult<SecurityProfileSummary>> SetSecurityProfileExceptionAsync(Guid profileId, SecurityProfileExceptionWrite request,
            CancellationToken cancellationToken)
        {
            ExceptionWrite = request;
            _exception = request.Exception is { } grant ? new(grant.Reason!, grant.ExpiresOn, Now, "admin", null, null, "active") :
                _exception! with { RevokedUtc = Now, RevokedBy = "admin", State = "revoked" };
            _profile = _profile with { Version = _profile.Version + 1 };
            return Result(_profile);
        }

        private static Task<SecurityProfilesResult<T>> Result<T>(T value) where T : class =>
            Task.FromResult(new SecurityProfilesResult<T>(SecurityProfilesOutcome.Success, value));
    }
}
