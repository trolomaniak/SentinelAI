using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography.X509Certificates;
using SentinelAI.Contracts.Auditing;
using SentinelAI.Contracts.Enrollment;
using SentinelAI.Contracts.Fleet;
using SentinelAI.Core;
using SentinelAI.Enrollment;
using SentinelAI.Hosting;

internal static partial class LocalNetworkTests
{
    private const string FleetRoute = "/api/admin/fleet";

    private static async Task VerifyFleetAsync(string directory, X509Certificate2 certificate, string username, string password)
    {
        var pin = LocalNetworkCertificate.Sha256(certificate);
        var port = FreePort();
        await using var core = BuildCore(directory, port, pin, new FixedSource(certificate));
        await core.StartAsync();
        using var local = new HttpClient(new HttpClientHandler { UseProxy = false })
        {
            BaseAddress = new Uri(core.Urls.Single(url => url.StartsWith("http://", StringComparison.Ordinal))),
            Timeout = TimeSpan.FromSeconds(15)
        };
        using var network = PinnedClient(new Uri($"https://127.0.0.1:{port}/"), pin);
        var admin = await LoginAsync(local, username, password);
        using (var anonymous = await local.GetAsync(FleetRoute))
            Check(anonymous.StatusCode == HttpStatusCode.Unauthorized, "A session was not required for Fleet.");
        using (var outside = await GetAsync(network, FleetRoute, admin))
            Check(outside.StatusCode == HttpStatusCode.NotFound, "The Agent-only listener exposed Fleet.");
        using (var invalid = await GetAsync(local, FleetRoute + "?group=unset&limit=0", admin))
            Check(invalid.StatusCode == HttpStatusCode.BadRequest, "Fleet accepted invalid filters.");

        using var optionsResponse = await GetAsync(local, "/api/admin/enrollment-options", admin);
        var options = (await optionsResponse.Content.ReadFromJsonAsync<EnrollmentCodeOptions>())!;
        Check(options is { Available: true, RecommendedAddress: not null }, "Fleet has no existing enrollment address to reuse.");
        var group = await FleetWriteAsync<FleetGroup>(local, HttpMethod.Post, FleetRoute + "/groups", admin, new FleetGroupCreate("Zespół pilota"));
        var groupPath = $"{FleetRoute}/groups/{group.GroupId:D}";
        group = await FleetWriteAsync<FleetGroup>(local, HttpMethod.Put, groupPath, admin, new FleetGroupUpdate("Komputery pilota", group.Version));
        var groupDeletePath = $"{groupPath}?expectedVersion={group.Version}";
        const string owner = "Zespół syntetyczny";
        var placement = new FleetPlacement(group.GroupId, owner, "critical");
        var issue = new FleetEnrollmentRequest(1, 24, options.RecommendedAddress, placement);
        using (var invalidGroup = await SendFleetAsync(local, HttpMethod.Post, FleetRoute + "/enrollment-codes", admin,
                   issue with { Placement = placement with { GroupId = Guid.NewGuid() } }))
            Check(invalidGroup.StatusCode == HttpStatusCode.Conflict, "A plan was issued for a missing group.");

        var issued = await FleetWriteAsync<EnrollmentCodeBatch>(local, HttpMethod.Post, FleetRoute + "/enrollment-codes", admin, issue);
        var pending = await ReadFleetAsync(local, admin);
        Check(pending.DeploymentSummary.UnusedCodes == 1 && pending.Groups.Single().UnusedCodes == 1 && pending.Devices.Count == 0,
            "An unused planned code was counted as an enrolled Agent or lost its group.");
        using (var reserved = await SendFleetAsync(local, HttpMethod.Delete, groupDeletePath, admin))
            Check(reserved.StatusCode == HttpStatusCode.Conflict, "A group reserved by an unused code was deleted.");

        var decoded = EnrollmentCode.TryParse(issued.Codes.Single().Code, out var parsed) ? parsed : null;
        Check(decoded is not null && decoded.Port == port && decoded.CertificateSha256 == pin && decoded.Address == options.RecommendedAddress,
            "Planned codes changed the existing signed Agent Setup inputs.");
        var installationId = Guid.NewGuid();
        using var enroll = await network.PostAsJsonAsync("/api/agent/enroll", new EnrollmentRequest(installationId, decoded!.EnrollmentToken));
        Check(enroll.StatusCode == HttpStatusCode.OK, "An Agent could not enroll through the existing TLS interface.");
        var enrolled = (await enroll.Content.ReadFromJsonAsync<EnrollmentResponse>())!;
        using (var replay = await network.PostAsJsonAsync("/api/agent/enroll", new EnrollmentRequest(Guid.NewGuid(), decoded.EnrollmentToken)))
            Check(replay.StatusCode == HttpStatusCode.Unauthorized, "A consumed planned code could be reused.");

        var fleet = await ReadFleetAsync(local, admin, $"?group={group.GroupId:D}&criticality=critical&q={Uri.EscapeDataString(owner)}&limit=1");
        var device = fleet.Devices.Single();
        Check(fleet.Total == 1 && fleet.DeploymentSummary.UnusedCodes == 0 && fleet.Groups.Single().ActiveDevices == 1 &&
              device.EndpointId == enrolled.EndpointId && device.Placement == placement && device.Remote && device.DeploymentState == "neverReported",
            "Consuming the code failed to assign group, owner and criticality atomically.");
        var riskPath = $"/api/admin/devices/{device.EndpointId:D}/risk";
        using (var risk = await GetAsync(local, riskPath, admin))
        {
            var detail = (await risk.Content.ReadFromJsonAsync<EndpointRiskDetail>())!;
            Check(detail.Risk.Context is { AssetCriticality: "critical", AssetCriticalitySource: "userDeclared" },
                "Current risk ignored the explicit Fleet criticality.");
        }
        var devicePath = $"{FleetRoute}/devices/{device.EndpointId:D}";
        using (var controls = await GetAsync(network, $"/api/windows-controls/{device.EndpointId:D}", admin))
            Check(controls.StatusCode == HttpStatusCode.NotFound && controls.Headers.CacheControl?.NoStore == true,
                "The pinned Agent-only listener exposed Windows controls or their membership history.");
        var cleared = await FleetWriteAsync<FleetDeviceMetadata>(local, HttpMethod.Put, devicePath, admin,
            new FleetPlacementUpdate(device.Version, new FleetPlacement()));
        Check(cleared.Version > device.Version && cleared.Placement == new FleetPlacement(), "Fleet could not clear the placement.");
        using (var risk = await GetAsync(local, riskPath, admin))
        {
            var detail = (await risk.Content.ReadFromJsonAsync<EndpointRiskDetail>())!;
            Check(detail.Risk.Context is { AssetCriticality: "standard", AssetCriticalitySource: "policyDefault" },
                "Clearing Fleet criticality did not restore the existing fallback.");
        }
        using (var stale = await SendFleetAsync(local, HttpMethod.Put, devicePath, admin, new FleetPlacementUpdate(device.Version, placement)))
            Check(stale.StatusCode == HttpStatusCode.Conflict, "A stale placement replaced the current assignment.");
        using (var removed = await SendFleetAsync(local, HttpMethod.Delete, groupDeletePath, admin))
            Check(removed.StatusCode == HttpStatusCode.NoContent, "An empty group could not be retired.");

        using (var oldAudit = await GetAsync(local, "/api/admin/audit?limit=1", admin))
        {
            var previous = (await oldAudit.Content.ReadFromJsonAsync<AuditPage>())!;
            Check(previous.Items is [{ Action: "auth.login" }] && previous.NextBefore is null,
                "Older Desktop audit clients received a Fleet-only action or an incompatible pagination cursor.");
        }
        using var newAudit = await SendFleetAsync(local, HttpMethod.Get, "/api/admin/audit?action=fleet.device.assign", admin, extendedAudit: true);
        var history = (await newAudit.Content.ReadFromJsonAsync<AuditPage>())!;
        Check(history.Items.Count == 2 && history.Items.All(item => item.TargetId == device.EndpointId && item.Actor?.Username == username),
            "The extended audit did not attribute the Fleet changes and conflict to the administrator and device.");
        await core.StopAsync();
    }

    private static async Task<FleetPage> ReadFleetAsync(HttpClient client, string token, string query = "")
    {
        using var response = await GetAsync(client, FleetRoute + query, token);
        Check(response.StatusCode == HttpStatusCode.OK && response.Headers.CacheControl?.NoStore == true, "Fleet did not return a private page.");
        return (await response.Content.ReadFromJsonAsync<FleetPage>())!;
    }

    private static async Task<T> FleetWriteAsync<T>(HttpClient client, HttpMethod method, string path, string token, object body)
    {
        using var response = await SendFleetAsync(client, method, path, token, body);
        Check(response.StatusCode == HttpStatusCode.OK && response.Headers.CacheControl?.NoStore == true, "A Fleet mutation failed.");
        return (await response.Content.ReadFromJsonAsync<T>())!;
    }

    private static async Task<HttpResponseMessage> SendFleetAsync(HttpClient client, HttpMethod method, string path, string token,
        object? body = null, bool extendedAudit = false)
    {
        using var request = new HttpRequestMessage(method, path);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        if (body is not null) request.Content = JsonContent.Create(body);
        if (extendedAudit) request.Headers.Add(AuditContract.CatalogHeader, AuditContract.ExtendedCatalog);
        return await client.SendAsync(request);
    }
}
