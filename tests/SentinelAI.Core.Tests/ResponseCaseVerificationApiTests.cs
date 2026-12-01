using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using SentinelAI.Contracts.EndpointTelemetry;
using SentinelAI.Contracts.Inventory;
using SentinelAI.Contracts.Monitoring;
using SentinelAI.Contracts.ResponseCases;
using SentinelAI.Contracts.SecurityEvents;
using SentinelAI.Core;
using SentinelAI.Core.Persistence;

internal static partial class DefenderDetectionApiTests
{
    private const string FirewallVerificationRule = "SA-FW-001";
    private const string AntivirusVerificationRule = "SA-AV-001";

    public static async Task VerifyRemediationAsync(string username, string password)
    {
        var directory = Path.Combine(Path.GetTempPath(), $"sentinelai-remediation-{Guid.NewGuid():N}");
        // The inventory protocol allows some clock skew against actual UTC. Keep all fixture writes near real time.
        var clock = new ManualTime(DateTimeOffset.UtcNow.AddMinutes(-2));
        try
        {
            var fixture = await VerifyLiveRemediationAsync(directory, clock, username, password);
            await VerifyRestoredRemediationAsync(directory, clock, username, password, fixture);
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(directory)) Directory.Delete(directory, recursive: true);
        }

        Console.WriteLine("Remediation verification API tests passed (access, typed scope, conflicts, receipt and collection time, explicit evidence, ageing, restart and unlinking).");
    }

    private static async Task<RemediationFixture> VerifyLiveRemediationAsync(string directory, ManualTime clock,
        string username, string password)
    {
        await using var app = BuildResponseHost(directory, clock);
        using var client = await StartAsync(app);
        try
        {
            var token = await LoginAsync(client, username, password);
            var endpoint = await EnrollAsync(app, overLocalNetwork: true);
            var other = await EnrollAsync(app, overLocalNetwork: true);
            var initial = clock.GetUtcNow();
            await PostRemediationInventoryAsync(client, endpoint, initial.AddSeconds(-1), false);
            await PostRemediationInventoryAsync(client, other, initial.AddSeconds(-1), false);
            await PostRemediationAntivirusAsync(client, endpoint, initial.AddSeconds(-1), SecurityCenterHealthStates.Poor);
            var detection = Guid.NewGuid();
            await IngestAsync(client, endpoint, clock, [ResponseEvent(1116, 1, initial, detection)],
                [Status(clock, SecurityEventSourceStates.Collecting)]);
            var defender = (await ReadTimelineAsync(client, ResponsePath(endpoint.EndpointId, detection), token, username))
                .Alerts.Single().AlertId;
            var firewall = await FindRemediationAlertAsync(client, token, endpoint.EndpointId, FirewallVerificationRule);
            var antivirus = await FindRemediationAlertAsync(client, token, endpoint.EndpointId, AntivirusVerificationRule);
            var foreignFirewall = await FindRemediationAlertAsync(client, token, other.EndpointId, FirewallVerificationRule);

            var caseId = Guid.NewGuid();
            var path = CasePath(caseId);
            var route = VerificationPath(caseId);
            await VerifyRemediationAccessAsync(client, token, endpoint, route);
            var input = new ResponseCaseInput("Synthetic repair", null, null, "open");
            var detail = await ReadCaseWriteAsync(client, token, HttpMethod.Post, CasesPath, new ResponseCaseCreate(caseId, input));
            Check((await ReadRemediationAsync(client, token, caseId)).Checks.Count == 0,
                "A case without linked alerts returned verification for unrelated findings.");
            foreach (var (kind, id) in new[]
                     {
                         ("endpoint", other.EndpointId), ("alert", firewall.AlertId),
                         ("alert", antivirus.AlertId), ("alert", defender)
                     })
            {
                detail = await ReadCaseWriteAsync(client, token, HttpMethod.Put, path + "/links",
                    new ResponseLinkWrite(detail.Case.Version, kind, id, true));
            }

            // These are human decisions. They must not be used as evidence of a repaired setting.
            detail = await ReadCaseWriteAsync(client, token, HttpMethod.Post, path + "/tasks",
                new ResponseTaskWrite(detail.Case.Version, new ResponseTaskInput("Operator records work", null, null, "done")));
            detail = await ReadCaseWriteAsync(client, token, HttpMethod.Put, path,
                new ResponseCaseUpdate(detail.Case.Version, input with { Status = "closed" }));
            using (var resolved = await SendCaseAsync(client, token, HttpMethod.Put, $"/api/admin/alerts/{firewall.AlertId:D}/status",
                       new UpdateAlertStatusRequest("resolved", firewall.Version)))
                Check(resolved.StatusCode == HttpStatusCode.OK, "The operator could not resolve the synthetic firewall alert.");

            var initialView = await ReadRemediationAsync(client, token, caseId);
            Check(initialView.Detail.Case == detail.Case && initialView.Detail.Tasks.Single().Status == "done" &&
                initialView.Checks.Select(check => check.AlertId).ToHashSet().SetEquals([firewall.AlertId, antivirus.AlertId, defender]) &&
                initialView.Checks.Count == 3 && initialView.Checks.All(check => check.EndpointId == endpoint.EndpointId),
                "Verification did not stay in the exact case and linked alert scope.");
            Check(CheckFor(initialView, firewall.AlertId) is { Status: "notRequested", RequestedUtc: null, RuleId: FirewallVerificationRule } &&
                CheckFor(initialView, antivirus.AlertId) is { Status: "notRequested", RequestedUtc: null, RuleId: AntivirusVerificationRule } &&
                CheckFor(initialView, defender) is { Status: "unsupported", RequestedUtc: null },
                "Administrative status or unsupported event evidence was presented as a verified repair.");
            foreach (var target in new[] { foreignFirewall.AlertId, endpoint.EndpointId, defender, Guid.NewGuid() })
                await ExpectCaseAsync(client, token, HttpMethod.Post, route, HttpStatusCode.UnprocessableEntity,
                    new ResponseCaseVerificationRequest(detail.Case.Version, target));

            // This healthy value is collected after the forthcoming request according to the Agent clock,
            // but Core already accepted it before the request. Waiting remains even after that time passes.
            var beforeRequest = initial.AddSeconds(2);
            await PostRemediationInventoryAsync(client, endpoint, beforeRequest, true);
            clock.Advance(TimeSpan.FromSeconds(1));
            var requestedAt = clock.GetUtcNow();
            var request = new ResponseCaseVerificationRequest(detail.Case.Version, firewall.AlertId);
            var outcomes = await Task.WhenAll(Enumerable.Range(0, 2).Select(async _ =>
            {
                using var result = await SendCaseAsync(client, token, HttpMethod.Post, route, request);
                return result.StatusCode;
            }));
            Check(outcomes.Count(status => status == HttpStatusCode.OK) == 1 &&
                outcomes.Count(status => status == HttpStatusCode.Conflict) == 1,
                "Concurrent verification requests using one expected case version did not produce exactly one write.");
            var requested = await ReadRemediationAsync(client, token, caseId);
            Check(requested.Detail.Case.Version == detail.Case.Version + 1 && requested.Detail.Case.Status == "closed" &&
                CheckFor(requested, firewall.AlertId) is { Status: "waiting", CollectedUtc: null, ReceivedUtc: null } firewallRequest &&
                firewallRequest.RequestedUtc == requestedAt && firewallRequest.RequestedBy == username,
                "A verification request lost its trusted time, authenticated requester, or expected case version.");
            requested = await RequestRemediationAsync(client, token, requested, antivirus.AlertId);
            Check(requested.Detail.Case.Version == detail.Case.Version + 2 &&
                CheckFor(requested, antivirus.AlertId) is { Status: "waiting", CollectedUtc: null, ReceivedUtc: null },
                "A second linked alert could not obtain its own verification request.");

            clock.Advance(TimeSpan.FromSeconds(2));
            await PostRemediationInventoryAsync(client, other, clock.GetUtcNow(), true);
            await PostRemediationInventoryAsync(client, endpoint, beforeRequest, true);
            await PostRemediationAntivirusAsync(client, endpoint, initial, SecurityCenterHealthStates.Good);
            var waiting = await ReadRemediationAsync(client, token, caseId);
            Check(waiting.Detail.Case.Version == requested.Detail.Case.Version &&
                CheckFor(waiting, firewall.AlertId) is { Status: "waiting", CollectedUtc: null, ReceivedUtc: null } &&
                CheckFor(waiting, antivirus.AlertId) is { Status: "waiting", CollectedUtc: null, ReceivedUtc: null },
                "Another endpoint, an equal-time replay, pre-request receipt, or late old collection confirmed a repair.");

            var detectedAt = clock.GetUtcNow();
            await PostRemediationInventoryAsync(client, endpoint, detectedAt, false);
            await PostRemediationAntivirusAsync(client, endpoint, detectedAt.AddSeconds(1), SecurityCenterHealthStates.Good);
            clock.Advance(TimeSpan.FromSeconds(2));
            var detected = await ReadRemediationAsync(client, token, caseId);
            Check(detected.EvaluatedUtc == clock.GetUtcNow() &&
                CheckFor(detected, firewall.AlertId) is { Status: "detected" } firewallReading &&
                firewallReading.CollectedUtc == detectedAt && firewallReading.ReceivedUtc == detectedAt &&
                CheckFor(detected, antivirus.AlertId) is { Status: "waiting", CollectedUtc: null, ReceivedUtc: null },
                "A fresh adverse check or a future-at-receipt observation was assessed incorrectly.");

            var unknownAt = clock.GetUtcNow();
            await PostRemediationInventoryAsync(client, endpoint, unknownAt, null);
            await PostRemediationAntivirusAsync(client, endpoint, unknownAt, SecurityCenterHealthStates.NotMonitored);
            var unknown = await ReadRemediationAsync(client, token, caseId);
            Check(CheckFor(unknown, firewall.AlertId) is { Status: "unknown" } unknownFirewall &&
                unknownFirewall.CollectedUtc == unknownAt && unknownFirewall.ReceivedUtc == unknownAt &&
                CheckFor(unknown, antivirus.AlertId) is { Status: "unknown" } unknownAntivirus &&
                unknownAntivirus.CollectedUtc == unknownAt && unknownAntivirus.ReceivedUtc == unknownAt,
                "A null firewall setting or unmonitored antivirus implied a confirmed repair.");

            clock.Advance(TimeSpan.FromSeconds(1));
            var observedAt = clock.GetUtcNow();
            await PostRemediationInventoryAsync(client, endpoint, observedAt, true);
            await PostRemediationAntivirusAsync(client, endpoint, observedAt, SecurityCenterHealthStates.Good);
            var verified = await ReadRemediationAsync(client, token, caseId, credentials: [endpoint.Credential, other.Credential]);
            Check(verified.Detail.Case == requested.Detail.Case && verified.Detail.Case.Status == "closed" &&
                verified.Detail.Tasks.Single().Status == "done" &&
                new[] { firewall, antivirus }.All(alert => CheckFor(verified, alert.AlertId) is { Status: "verified" } result &&
                    result.RequestedUtc == requestedAt && result.CollectedUtc == observedAt && result.ReceivedUtc == observedAt),
                "Fresh explicit healthy values failed to verify, or verification changed the administrative workflow.");
            Check((await FindRemediationAlertAsync(client, token, endpoint.EndpointId, FirewallVerificationRule)).Status == "open" &&
                (await FindRemediationAlertAsync(client, token, endpoint.EndpointId, AntivirusVerificationRule)).Status == "open",
                "Verification silently resolved tracked alerts.");

            // Both timestamps of the existing healthy report now appear to follow the request after a server clock rollback.
            var rollbackId = Guid.NewGuid();
            var rollbackCase = await ReadCaseWriteAsync(client, token, HttpMethod.Post, CasesPath,
                new ResponseCaseCreate(rollbackId, input));
            var rollbackLink = await ReadCaseWriteAsync(client, token, HttpMethod.Put, CasePath(rollbackId) + "/links",
                new ResponseLinkWrite(rollbackCase.Case.Version, "alert", firewall.AlertId, true));
            clock.Advance(TimeSpan.FromSeconds(-1));
            await ExpectCaseAsync(client, token, HttpMethod.Post, VerificationPath(rollbackId), HttpStatusCode.OK,
                new ResponseCaseVerificationRequest(rollbackLink.Case.Version, firewall.AlertId));
            clock.Advance(TimeSpan.FromSeconds(1));
            var rollbackCheck = CheckFor(await ReadRemediationAsync(client, token, rollbackId), firewall.AlertId);
            Check(rollbackCheck is { Status: "waiting", CollectedUtc: null, ReceivedUtc: null } && rollbackCheck.RequestedUtc < observedAt,
                "A server clock rollback made an already accepted observation eligible for a new request.");
            return new RemediationFixture(verified, endpoint.EndpointId, firewall.AlertId, antivirus.AlertId);
        }
        finally
        {
            await app.StopAsync();
        }
    }

    private static async Task VerifyRestoredRemediationAsync(string directory, ManualTime clock,
        string username, string password, RemediationFixture fixture)
    {
        await using var app = BuildResponseHost(directory, clock);
        using var client = await StartAsync(app);
        try
        {
            var token = await LoginAsync(client, username, password);
            var caseId = fixture.Workspace.Detail.Case.CaseId;
            var path = CasePath(caseId);
            var restored = await ReadRemediationAsync(client, token, caseId);
            Check(restored.Detail.Case == fixture.Workspace.Detail.Case && restored.Checks.SequenceEqual(fixture.Workspace.Checks),
                "Restart lost verification requests or reassessed the same observations differently.");

            clock.Advance(TimeSpan.FromHours(MonitoringCoverageContract.TelemetryFreshHours));
            token = await LoginAsync(client, username, password);
            var boundary = await ReadRemediationAsync(client, token, caseId);
            Check(CheckFor(boundary, fixture.AntivirusId).Status == "verified", "An observation expired on its inclusive freshness boundary.");
            clock.Advance(TimeSpan.FromSeconds(1));
            var stale = await ReadRemediationAsync(client, token, caseId);
            Check(CheckFor(stale, fixture.FirewallId).Status == "verified" &&
                CheckFor(stale, fixture.AntivirusId) == (CheckFor(restored, fixture.AntivirusId) with { Status = "stale" }) &&
                stale.Detail.Case.Version == restored.Detail.Case.Version,
                "Evidence age was ignored, applied to the wrong collection source, or mutated the case.");

            var redone = await RequestRemediationAsync(client, token, stale, fixture.FirewallId);
            Check(redone.Detail.Case.Version == stale.Detail.Case.Version + 1 &&
                CheckFor(redone, fixture.FirewallId) is { Status: "waiting", CollectedUtc: null, ReceivedUtc: null } started &&
                started.RequestedUtc == clock.GetUtcNow() && started.RequestedBy == username &&
                CheckFor(redone, fixture.AntivirusId) == CheckFor(stale, fixture.AntivirusId),
                "A repeat verification did not reset exactly its own evidence window.");
            var unlinked = await ReadCaseWriteAsync(client, token, HttpMethod.Put, path + "/links",
                new ResponseLinkWrite(redone.Detail.Case.Version, "alert", fixture.FirewallId, false));
            Check((await ReadRemediationAsync(client, token, caseId)).Checks.All(check => check.AlertId != fixture.FirewallId),
                "Verification still exposed an alert after it was unlinked.");
            var relinked = await ReadCaseWriteAsync(client, token, HttpMethod.Put, path + "/links",
                new ResponseLinkWrite(unlinked.Case.Version, "alert", fixture.FirewallId, true));
            var relinkedView = await ReadRemediationAsync(client, token, caseId);
            Check(CheckFor(relinkedView, fixture.FirewallId) is { Status: "notRequested", RequestedUtc: null },
                "Relinking resurrected an earlier verification request.");
            Check(await app.Services.GetRequiredService<EnrollmentStore>().RemoveEndpointAsync(fixture.EndpointId) == EndpointRemoval.Removed,
                "The fixture could not remove its synthetic remote endpoint.");
            await ExpectCaseAsync(client, token, HttpMethod.Post, VerificationPath(caseId), HttpStatusCode.UnprocessableEntity,
                new ResponseCaseVerificationRequest(relinked.Case.Version, fixture.AntivirusId));
            var retired = await ReadRemediationAsync(client, token, caseId);
            Check(CheckFor(retired, fixture.AntivirusId) is { Status: "unavailable", CollectedUtc: null, ReceivedUtc: null } unavailable &&
                unavailable.RequestedUtc == CheckFor(restored, fixture.AntivirusId).RequestedUtc &&
                retired.Detail.Case.Version == relinked.Case.Version,
                "Retirement still asserted a repair, discarded the request, or changed the case.");
        }
        finally
        {
            await app.StopAsync();
        }
    }

    private static async Task VerifyRemediationAccessAsync(HttpClient client, string token, Agent agent, string route)
    {
        var admin = new AuthenticationHeaderValue("Bearer", token);
        foreach (var method in new[] { HttpMethod.Get, HttpMethod.Post })
        {
            await ExpectResponseAsync(client, method, route, HttpStatusCode.Unauthorized);
            await ExpectResponseAsync(client, method, route, HttpStatusCode.Unauthorized, new("SentinelAgent", agent.Authorization));
            await ExpectResponseAsync(client, method, route, HttpStatusCode.Forbidden, admin, remote: true);
        }

        await ExpectResponseAsync(client, HttpMethod.Get, route, HttpStatusCode.NotFound, admin);
        await ExpectResponseAsync(client, HttpMethod.Get, route + "?offset=0", HttpStatusCode.BadRequest, admin);
        await ExpectResponseAsync(client, HttpMethod.Get, VerificationPath(Guid.Empty), HttpStatusCode.BadRequest, admin);
        var request = new ResponseCaseVerificationRequest(1, Guid.NewGuid());
        await ExpectCaseAsync(client, token, HttpMethod.Post, route, HttpStatusCode.NotFound, request);
        await ExpectCaseAsync(client, token, HttpMethod.Post, route + "?offset=0", HttpStatusCode.BadRequest, request);
        await ExpectCaseAsync(client, token, HttpMethod.Post, route, HttpStatusCode.BadRequest, request with { ExpectedVersion = 0 });
        await ExpectCaseAsync(client, token, HttpMethod.Post, route, HttpStatusCode.BadRequest, request with { AlertId = Guid.Empty });
        await ExpectCaseAsync(client, token, HttpMethod.Post, route, HttpStatusCode.BadRequest, """{"expectedVersion":1}""");
        await ExpectCaseAsync(client, token, HttpMethod.Post, route, HttpStatusCode.BadRequest,
            $$"""{"expectedVersion":1,"expectedVersion":2,"alertId":"{{request.AlertId:D}}"}""");
        await ExpectCaseAsync(client, token, HttpMethod.Post, route, HttpStatusCode.BadRequest,
            $$"""{"expectedVersion":1,"alertId":"{{request.AlertId:D}}","requestedBy":"forged","status":"verified"}""");
    }

    private static string VerificationPath(Guid caseId) => CasePath(caseId) + "/verification";

    private static ResponseCaseRemediationCheck CheckFor(ResponseCaseVerificationWorkspace workspace, Guid alertId) =>
        workspace.Checks.Single(check => check.AlertId == alertId);

    private static async Task<ResponseCaseVerificationWorkspace> ReadRemediationAsync(HttpClient client, string token,
        Guid caseId, string[]? credentials = null)
    {
        using var response = await SendCaseAsync(client, token, HttpMethod.Get, VerificationPath(caseId));
        var view = await ReadCaseJsonAsync<ResponseCaseVerificationWorkspace>(response);
        if (credentials is null) return view;

        var wire = await response.Content.ReadAsStringAsync();
        using var json = JsonDocument.Parse(wire);
        var root = json.RootElement;
        Check(SameFields(root, ["detail", "evaluatedUtc", "checks"]) &&
            SameFields(root.GetProperty("detail"), ["case", "createdBy", "today", "defender", "tasks", "comments", "links"]) &&
            root.GetProperty("checks").EnumerateArray().All(check => SameFields(check,
                ["alertId", "endpointId", "ruleId", "title", "status", "requestedUtc", "requestedBy", "collectedUtc", "receivedUtc"])) &&
            credentials.All(credential => !wire.Contains(credential, StringComparison.Ordinal)),
            "Verification exposed raw evidence, credentials, or fields outside the typed projection.");

        using var legacy = await SendCaseAsync(client, token, HttpMethod.Get, CasePath(caseId));
        using var legacyJson = JsonDocument.Parse(await legacy.Content.ReadAsByteArrayAsync());
        Check(legacy.StatusCode == HttpStatusCode.OK &&
            SameFields(legacyJson.RootElement, ["case", "createdBy", "today", "defender", "tasks", "comments", "links"]),
            "Adding verification broke the closed wire shape that older Desktop clients require.");
        return view;
    }

    private static async Task<ResponseCaseVerificationWorkspace> RequestRemediationAsync(HttpClient client, string token,
        ResponseCaseVerificationWorkspace view, Guid alertId)
    {
        var @case = view.Detail.Case;
        using var response = await SendCaseAsync(client, token, HttpMethod.Post, VerificationPath(@case.CaseId),
            new ResponseCaseVerificationRequest(@case.Version, alertId));
        return await ReadCaseJsonAsync<ResponseCaseVerificationWorkspace>(response);
    }

    private static async Task<AlertListItem> FindRemediationAlertAsync(HttpClient client, string token, Guid endpointId, string ruleId)
    {
        using var response = await SendCaseAsync(client, token, HttpMethod.Get, $"/api/admin/alerts?endpointId={endpointId:D}");
        var page = await ReadCaseJsonAsync<AlertPage>(response);
        return page.Alerts.Single(alert => alert.EndpointId == endpointId && alert.RuleId == ruleId);
    }

    private static async Task PostRemediationInventoryAsync(HttpClient client, Agent agent, DateTimeOffset collected, bool? firewall)
    {
        var report = new InventoryReport(agent.EndpointId, collected, "0.1.0-synthetic", "test-remediation-host", "Windows 11 Pro",
            "10.0.26100", "X64", new CpuInventory(null, 4), null, [], new SecurityPostureInventory(firewall, true, true));
        await PostRemediationObservationAsync(client, agent, "/api/agent/inventory", JsonContent.Create(report));
    }

    private static async Task PostRemediationAntivirusAsync(HttpClient client, Agent agent, DateTimeOffset collected, string health)
    {
        var report = EndpointTelemetryApiTests.Benign(agent.EndpointId, collected) with
        {
            Antivirus = new AntivirusTelemetry(TelemetryAvailability.Collected, health)
        };
        await PostRemediationObservationAsync(client, agent, "/api/agent/security-telemetry",
            JsonContent.Create(report, options: EndpointTelemetryContract.Json));
    }

    private static async Task PostRemediationObservationAsync(HttpClient client, Agent agent, string path, HttpContent content)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, path) { Content = content };
        request.Headers.Authorization = new AuthenticationHeaderValue("SentinelAgent", agent.Authorization);
        using var response = await client.SendAsync(request);
        Check(response.StatusCode == HttpStatusCode.NoContent,
            $"Synthetic observation at {path} returned {(int)response.StatusCode} rather than 204.");
    }

    private sealed record RemediationFixture(ResponseCaseVerificationWorkspace Workspace, Guid EndpointId, Guid FirewallId, Guid AntivirusId);
}
