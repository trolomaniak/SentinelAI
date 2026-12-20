using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using SentinelAI.Contracts.Auditing;
using SentinelAI.Contracts.EndpointTelemetry;
using SentinelAI.Contracts.Inventory;
using SentinelAI.Contracts.Monitoring;
using SentinelAI.Contracts.SecurityProfiles;
using SentinelAI.Core;
using SentinelAI.Core.Persistence;
using SentinelAI.Core.Reports;

internal static partial class DefenderDetectionApiTests
{
    private const string ProfilesPath = "/api/admin/security-profiles";
    private const string ProfileFirewallRule = "SA-FW-001";
    private const string ProfileAntivirusRule = "SA-AV-001";

    public static async Task VerifySecurityProfilesAsync(string username, string password)
    {
        var directory = Path.Combine(Path.GetTempPath(), $"sentinelai-security-profiles-{Guid.NewGuid():N}");
        var today = DateOnly.FromDateTime(DateTime.UtcNow).AddDays(-1);
        var zone = TimeZoneInfo.CreateCustomTimeZone("Synthetic UTC+02", TimeSpan.FromHours(2), "Synthetic UTC+02", "Synthetic UTC+02");
        var clock = new ManualTime(new DateTimeOffset(today.ToDateTime(new TimeOnly(23, 59, 50), DateTimeKind.Utc)), zone);
        try
        {
            var fixture = await VerifyLiveSecurityProfilesAsync(directory, clock, today, username, password);
            await VerifyRestoredSecurityProfilesAsync(directory, clock, username, password, fixture);
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(directory)) Directory.Delete(directory, recursive: true);
        }

        Console.WriteLine("Security profile API tests passed (access, typed requirements, candidate bounds, assignment conflicts, observation quality, exception expiry and persistence).");
    }

    private static async Task<ProfileApiFixture> VerifyLiveSecurityProfilesAsync(string directory, ManualTime clock,
        DateOnly today, string username, string password)
    {
        await using var app = BuildResponseHost(directory, clock);
        using var client = await StartAsync(app);
        try
        {
            var token = await LoginAsync(client, username, password);
            var firstDevice = await EnrollAsync(app, overLocalNetwork: true);
            var secondDevice = await EnrollAsync(app, overLocalNetwork: true);
            var futureDevice = await EnrollAsync(app, overLocalNetwork: true);
            await VerifySecurityProfileAccessAsync(client, token, firstDevice);
            var index = await ReadProfileApiAsync<SecurityProfilesIndex>(client, token, HttpMethod.Get, ProfilesPath);
            Check(index.Profiles.Count == 0 && index.Controls.Select(control => control.RuleId).SequenceEqual(SecurityProfileContract.RuleIds) &&
                index.Controls.All(control => !string.IsNullOrWhiteSpace(control.Title) && control.Source is "inventory" or "telemetry") &&
                index.Controls.Single(control => control.RuleId == ProfileFirewallRule) is
                    { Source: "inventory", Title: "Domain firewall profile enabled" } &&
                index.Controls.Single(control => control.RuleId == ProfileAntivirusRule).Source == "telemetry",
                "Security profiles did not expose their exact supported control catalog.");

            var received = clock.GetUtcNow();
            var collected = received.AddSeconds(-1);
            await PostProfileInventoryAsync(client, firstDevice, collected, "Synthetic 100%_ north", false);
            await PostProfileInventoryAsync(client, secondDevice, collected, "Synthetic 100x north", true);
            await PostProfileInventoryAsync(client, futureDevice, received.AddSeconds(1), "Synthetic future endpoint", true);
            await PostRemediationAntivirusAsync(client, firstDevice, collected, SecurityCenterHealthStates.Good);
            await using (var connection = await OpenCaseFixtureDatabaseAsync(app))
            {
                await using var legacy = connection.CreateCommand();
                legacy.CommandText = "UPDATE EndpointInventories SET ReceivedUtcTicks = NULL WHERE EndpointId = $endpoint;";
                legacy.Parameters.AddWithValue("$endpoint", secondDevice.EndpointId.ToString("D"));
                Check(await legacy.ExecuteNonQueryAsync() == 1, "Could not seed a legacy inventory row without a receipt.");
            }

            var literal = await ReadProfileCandidatesAsync(client, token, "100%_");
            Check(literal.Items.Single().EndpointId == firstDevice.EndpointId && !literal.HasMore &&
                (await ReadProfileCandidatesAsync(client, token, secondDevice.EndpointId.ToString("D").ToUpperInvariant()))
                    .Items.Single().EndpointId == secondDevice.EndpointId,
                "Candidate search expanded punctuation or lost case-insensitive endpoint identity.");

            var profileId = Guid.NewGuid();
            var profilePath = ProfilePath(profileId);
            var input = new SecurityProfileInput("  First workstation profile  ", "  Team requirements  ",
                [ProfileAntivirusRule, ProfileFirewallRule], false);
            var create = new SecurityProfileCreate(profileId, input);
            var profiles = await Task.WhenAll(Enumerable.Range(0, 3).Select(_ => PutProfileAsync(client, token, HttpMethod.Post, ProfilesPath, create)));
            var profile = profiles[0];
            Check(profile is { Version: 1, Name: "First workstation profile", Description: "Team requirements", Archived: false, DeviceCount: 0 } &&
                profile.ProfileId == profileId && profiles.All(result => result == profile),
                "Creation did not normalize profile metadata or preserve identity across concurrent retries.");
            var other = await PutProfileAsync(client, token, HttpMethod.Post, ProfilesPath, new SecurityProfileCreate(Guid.NewGuid(),
                new SecurityProfileInput("Other workstation profile", null, [ProfileFirewallRule], false)));
            var otherPath = ProfilePath(other.ProfileId);
            other = await AssignProfileDeviceAsync(client, token, other, futureDevice.EndpointId, true);

            input = input with { Description = "Reviewed team requirements" };
            var update = new SecurityProfileUpdate(profile.Version, input);
            var updates = await Task.WhenAll(Enumerable.Range(0, 2).Select(async _ =>
            {
                using var response = await SendCaseAsync(client, token, HttpMethod.Put, profilePath, update);
                return response.StatusCode;
            }));
            Check(updates.Count(status => status == HttpStatusCode.OK) == 1 && updates.Count(status => status == HttpStatusCode.Conflict) == 1,
                "Concurrent profile updates with the same version did not produce exactly one write.");
            profile = (await ReadSecurityProfileAsync(client, token, profileId)).Profile;
            Check(profile.Version == 2 && profile.Description == "Reviewed team requirements" &&
                await PutProfileAsync(client, token, HttpMethod.Put, profilePath, new SecurityProfileUpdate(profile.Version, input)) == profile,
                "A profile update did not version its change or an identical update advanced the version.");
            profile = await AssignProfileDeviceAsync(client, token, profile, firstDevice.EndpointId, true);
            Check(profile.DeviceCount == 1 && profile.Version == 3 &&
                await AssignProfileDeviceAsync(client, token, profile, firstDevice.EndpointId, true) == profile,
                "Assignment lost its version, device count, or no-op semantics.");
            await ExpectCaseAsync(client, token, HttpMethod.Put, otherPath + "/assignment", HttpStatusCode.Conflict,
                new SecurityProfileAssignmentWrite(other.Version, firstDevice.EndpointId, true));
            await ExpectCaseAsync(client, token, HttpMethod.Put, profilePath, HttpStatusCode.UnprocessableEntity,
                new SecurityProfileUpdate(profile.Version, input with { Archived = true }));
            await ExpectCaseAsync(client, token, HttpMethod.Put, profilePath + "/assignment", HttpStatusCode.UnprocessableEntity,
                new SecurityProfileAssignmentWrite(profile.Version, Guid.NewGuid(), true));
            Check((await ReadProfileCandidatesAsync(client, token, "100%_")).Items.Count == 0,
                "An assigned endpoint remained in the unassigned candidate search.");
            profile = await AssignProfileDeviceAsync(client, token, profile, secondDevice.EndpointId, true);

            var view = await ReadSecurityProfileAsync(client, token, profileId);
            await VerifySecurityProfilePagesAsync(client, token, view, [firstDevice.Credential, secondDevice.Credential]);
            Check(view.Profile == profile && view.EvaluatedUtc == received && view.RuleIds.SequenceEqual([ProfileFirewallRule, ProfileAntivirusRule]) &&
                ProfileRequirement(view, firstDevice.EndpointId, ProfileFirewallRule) is { Status: "unmet", Exception: null } firewall &&
                ProfileRequirement(view, firstDevice.EndpointId, ProfileAntivirusRule) is { Status: "met", Exception: null } antivirus &&
                firewall.CollectedUtc == collected && firewall.ReceivedUtc == received &&
                antivirus.CollectedUtc == collected && antivirus.ReceivedUtc == received &&
                ProfileRequirement(view, secondDevice.EndpointId, ProfileFirewallRule) is { Status: "unknown", CollectedUtc: null, ReceivedUtc: null } &&
                ProfileRequirement(view, secondDevice.EndpointId, ProfileAntivirusRule) is { Status: "unknown", CollectedUtc: null, ReceivedUtc: null },
                "A profile mixed endpoints, ignored receipt times, or treated legacy or missing data as evidence.");

            clock.Advance(TimeSpan.FromSeconds(2));
            await PostProfileInventoryAsync(client, secondDevice, clock.GetUtcNow(), "Synthetic 100x north", true);
            Check(ProfileRequirement(await ReadSecurityProfileAsync(client, token, profileId), secondDevice.EndpointId, ProfileFirewallRule).Status == "met" &&
                ProfileRequirement(await ReadSecurityProfileAsync(client, token, other.ProfileId), futureDevice.EndpointId, ProfileFirewallRule)
                    is { Status: "unknown", CollectedUtc: null, ReceivedUtc: null },
                "A fresh explicit value failed to meet a requirement or a receipt preceding collection became usable later.");

            var alert = await FindRemediationAlertAsync(client, token, firstDevice.EndpointId, ProfileFirewallRule);
            var risk = await ReadProfileRiskAsync(client, token, firstDevice.EndpointId);
            Check(alert.Status == "open" && risk.Score > 0, "The synthetic unmet control did not produce an open alert and contributing risk.");
            var expiry = today.AddDays(1);
            var grant = new SecurityProfileExceptionWrite(profile.Version, firstDevice.EndpointId, ProfileFirewallRule,
                new SecurityProfileExceptionInput("  Planned maintenance with approval.  ", expiry));
            await ExpectCaseAsync(client, token, HttpMethod.Put, profilePath + "/exception", HttpStatusCode.UnprocessableEntity,
                grant with { Exception = grant.Exception! with { ExpiresOn = today } });
            await ExpectCaseAsync(client, token, HttpMethod.Put, profilePath + "/exception", HttpStatusCode.UnprocessableEntity,
                grant with { Exception = grant.Exception! with { ExpiresOn = today.AddDays(SecurityProfileContract.MaximumExceptionDays + 1) } });
            await ExpectCaseAsync(client, token, HttpMethod.Put, otherPath + "/exception", HttpStatusCode.UnprocessableEntity,
                grant with { ExpectedVersion = other.Version });
            await ExpectCaseAsync(client, token, HttpMethod.Put, profilePath + "/exception", HttpStatusCode.UnprocessableEntity,
                grant with { RuleId = "SA-UAC-001" });

            profile = await PutProfileAsync(client, token, HttpMethod.Put, profilePath + "/exception", grant);
            view = await ReadSecurityProfileAsync(client, token, profileId);
            var active = ProfileRequirement(view, firstDevice.EndpointId, ProfileFirewallRule);
            Check(profile.Version == grant.ExpectedVersion + 1 && active.Status == "unmet" &&
                active.Exception is { State: "active", Reason: "Planned maintenance with approval.", RevokedUtc: null, RevokedBy: null } &&
                active.Exception.ExpiresOn == expiry && active.Exception.GrantedBy == username && active.Exception.GrantedUtc == clock.GetUtcNow() &&
                ProfileRequirement(view, secondDevice.EndpointId, ProfileFirewallRule).Exception is null &&
                await FindRemediationAlertAsync(client, token, firstDevice.EndpointId, ProfileFirewallRule) == alert &&
                await ReadProfileRiskAsync(client, token, firstDevice.EndpointId) == risk,
                "The exception crossed its scope, changed technical evidence or altered the alert or score.");
            Check(await PutProfileAsync(client, token, HttpMethod.Put, profilePath + "/exception", grant with { ExpectedVersion = profile.Version }) == profile,
                "Repeating the same active exception changed its version or attribution.");

            var antivirusGrant = new SecurityProfileExceptionWrite(profile.Version, firstDevice.EndpointId, ProfileAntivirusRule,
                new SecurityProfileExceptionInput("Technician approved the validation window.", today.AddDays(SecurityProfileContract.MaximumExceptionDays)));
            profile = await PutProfileAsync(client, token, HttpMethod.Put, profilePath + "/exception", antivirusGrant);
            profile = await PutProfileAsync(client, token, HttpMethod.Put, profilePath + "/exception",
                antivirusGrant with { ExpectedVersion = profile.Version, Exception = null });
            var revoked = ProfileRequirement(await ReadSecurityProfileAsync(client, token, profileId), firstDevice.EndpointId, ProfileAntivirusRule);
            Check(revoked is { Status: "met", Exception.State: "revoked" } && revoked.Exception.RevokedBy == username &&
                revoked.Exception.RevokedUtc == clock.GetUtcNow(), "Revocation discarded attribution or changed an explicit measurement.");

            profile = await PutProfileAsync(client, token, HttpMethod.Put, profilePath,
                new SecurityProfileUpdate(profile.Version, input with { RuleIds = [ProfileFirewallRule] }));
            profile = await PutProfileAsync(client, token, HttpMethod.Put, profilePath, new SecurityProfileUpdate(profile.Version, input));
            view = await ReadSecurityProfileAsync(client, token, profileId);
            Check(ProfileRequirement(view, firstDevice.EndpointId, ProfileAntivirusRule).Exception is null &&
                ProfileRequirement(view, firstDevice.EndpointId, ProfileFirewallRule).Exception == active.Exception,
                "Removing a requirement retained its old exception or discarded an unaffected grant.");

            clock.Advance(TimeSpan.FromTicks(-1));
            Check(ProfileRequirement(await ReadSecurityProfileAsync(client, token, profileId), firstDevice.EndpointId, ProfileFirewallRule)
                    .Exception?.State == "inactive", "A server clock rollback made a future-issued exception effective.");
            clock.Advance(TimeSpan.FromTicks(1));
            await VerifyPolicyAsync(app, client, token, username, firstDevice.EndpointId, today);
            return new ProfileApiFixture(profile, other, firstDevice.EndpointId, secondDevice.EndpointId, active.Exception!, collected);
        }
        finally
        {
            await app.StopAsync();
        }
    }

    private static async Task VerifyPolicyAsync(WebApplication app, HttpClient client, string token, string username,
        Guid endpoint, DateOnly today)
    {
        const string path = ProfilesPath + "/policy";
        var policy = await ReadProfileApiAsync<RiskPolicyView>(client, token, HttpMethod.Get, path);
        var edit = new RiskPolicyEdit(0, policy.Fingerprint, "severity.high", 35m, "Synthetic approval for tighter review.");
        await ExpectCaseAsync(client, token, HttpMethod.Put, path, HttpStatusCode.BadRequest, edit with { Rationale = " " });
        foreach (var bad in new[] { edit with { Value = 51 }, edit with { Key = "exposure.unknown", Value = 0.001m },
            edit with { Key = "confidence.SA-FW-001", Value = 2m }, edit with { Key = "unknown" } })
            await ExpectCaseAsync(client, token, HttpMethod.Put, path, HttpStatusCode.UnprocessableEntity, bad);

        var before = await ReadProfileRiskAsync(client, token, endpoint);
        var saved = await ReadProfileApiAsync<RiskPolicyView>(client, token, HttpMethod.Put, path, edit);
        Check(saved.Revision == 1 && saved.Fingerprint != policy.Fingerprint && saved.RecentChanges.Single() is
            { Previous: 25m, Current: 35m, Reset: false } change && change.Actor == username && change.Rationale == edit.Rationale,
            "The policy change lacked an attributed before/after record.");
        await ExpectCaseAsync(client, token, HttpMethod.Put, path, HttpStatusCode.Conflict, edit);
        var legacyAudit = await ReadProfileApiAsync<AuditPage>(client, token, HttpMethod.Get, "/api/admin/audit");
        Check(legacyAudit.Items.All(entry => entry.Action != "risk.policy"), "A legacy audit client received a new action.");
        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/admin/audit?action=risk.policy");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        request.Headers.Add(AuditContract.PolicyCatalogHeader, "1");
        using var response = await client.SendAsync(request);
        var audit = await response.Content.ReadFromJsonAsync<AuditPage>();
        Check(audit?.Items.Any(entry => entry.Action == "risk.policy" && entry.Actor?.Username == username &&
            entry.Outcome == "succeeded") == true, "The policy edit was missing from operator audit.");
        var after = await ReadProfileRiskAsync(client, token, endpoint);
        var capture = await app.Services.GetRequiredService<RiskReadStore>().EvaluateFleetAsync(default);
        var report = await app.Services.GetRequiredService<SecurityReportReadStore>().GenerateAsync(new(today, today));
        var html = SecurityReportRenderer.Render(report);
        Check(after.RawScore == before.RawScore + 10m && capture.Policy.SeverityPoints["high"] == 35m &&
            capture.Endpoints.Single(x => x.EndpointId == endpoint).RawScore == after.RawScore &&
            report.Endpoints.Single(x => x.EndpointId == endpoint).CurrentRisk.Risk.RawScore == after.RawScore,
            "Live risk, history evaluation and report did not use the same policy.");
        Check(report.ActiveExceptions.Single() is { RuleId: ProfileFirewallRule } active && active.EndpointId == endpoint &&
            html.Contains("Active security profile exceptions") && !html.Contains("Planned maintenance with approval.") &&
            !html.Contains(edit.Rationale), "The report lost exception scope or leaked a private rationale.");
        await using var connection = await OpenCaseFixtureDatabaseAsync(app);
        await using var query = connection.CreateCommand();
        query.CommandText = """
            SELECT COUNT(*) FROM ProfileExceptionChanges WHERE Actor=$actor AND
                ((Operation='grant' AND Previous IS NULL AND Current IS NOT NULL) OR
                 (Operation='revoke' AND Previous IS NOT NULL AND Current IS NOT NULL) OR
                 (Operation='remove-rule' AND Previous IS NOT NULL AND Current IS NULL));
            """;
        query.Parameters.AddWithValue("$actor", username);
        Check((long)(await query.ExecuteScalarAsync())! == 4, "Exception history lost a change or recorded a duplicate.");
    }

    private static async Task VerifyRestoredSecurityProfilesAsync(string directory, ManualTime clock, string username, string password,
        ProfileApiFixture fixture)
    {
        await using var app = BuildResponseHost(directory, clock);
        using var client = await StartAsync(app);
        try
        {
            var token = await LoginAsync(client, username, password);
            var policy = await ReadProfileApiAsync<RiskPolicyView>(client, token, HttpMethod.Get, ProfilesPath + "/policy");
            Check(policy.Revision == 1 && policy.Fields.Single(f => f.Key == "severity.high").Value == 35m,
                "Restart lost a policy override.");
            var reset = await ReadProfileApiAsync<RiskPolicyView>(client, token, HttpMethod.Put, ProfilesPath + "/policy",
                new RiskPolicyEdit(policy.Revision, policy.Fingerprint, "severity.high", null, "Restore the site baseline."));
            Check(reset.Revision == 2 && reset.Fields.Single(f => f.Key == "severity.high") is { Value: 25m, Overridden: false } &&
                reset.RecentChanges[0] is { Reset: true, Previous: 35m, Current: 25m }, "Reset lost its audit record.");
            var profile = fixture.Profile;
            var path = ProfilePath(profile.ProfileId);
            var restored = await ReadSecurityProfileAsync(client, token, profile.ProfileId);
            Check(restored.Profile == profile && restored.Devices.Select(device => device.EndpointId).ToHashSet()
                    .SetEquals([fixture.FirstDeviceId, fixture.SecondDeviceId]) &&
                ProfileRequirement(restored, fixture.FirstDeviceId, ProfileFirewallRule).Exception == fixture.FirewallException,
                "Restart lost profile metadata, assignments or the exact grant.");

            var midnight = new DateTimeOffset(fixture.FirewallException.ExpiresOn.ToDateTime(TimeOnly.MinValue, DateTimeKind.Utc));
            clock.Advance(midnight.AddTicks(-1) - clock.GetUtcNow());
            Check(ProfileRequirement(await ReadSecurityProfileAsync(client, token, profile.ProfileId), fixture.FirstDeviceId, ProfileFirewallRule)
                    .Exception?.State == "active", "An exception was inactive immediately before its UTC expiry boundary.");
            clock.Advance(TimeSpan.FromTicks(1));
            var expired = await ReadSecurityProfileAsync(client, token, profile.ProfileId);
            Check(expired.Profile == profile && ProfileRequirement(expired, fixture.FirstDeviceId, ProfileFirewallRule) is
                    { Status: "unmet", Exception.State: "expired" }, "Reaching UTC expiry changed a stored version or masked the unmet requirement.");
            var expiryDay = fixture.FirewallException.ExpiresOn;
            var report = await app.Services.GetRequiredService<SecurityReportReadStore>().GenerateAsync(new(expiryDay, expiryDay));
            Check(report.ActiveExceptions.Count == 0, "The report still listed an exception at its UTC expiry boundary.");

            var freshnessBoundary = fixture.CollectedUtc.AddHours(MonitoringCoverageContract.TelemetryFreshHours);
            clock.Advance(freshnessBoundary - clock.GetUtcNow());
            token = await LoginAsync(client, username, password);
            Check(ProfileRequirement(await ReadSecurityProfileAsync(client, token, profile.ProfileId), fixture.FirstDeviceId, ProfileAntivirusRule)
                    .Status == "met", "Telemetry expired before the inclusive freshness boundary.");
            clock.Advance(TimeSpan.FromTicks(1));
            var stale = await ReadSecurityProfileAsync(client, token, profile.ProfileId);
            Check(stale.Profile == profile && ProfileRequirement(stale, fixture.FirstDeviceId, ProfileFirewallRule).Status == "unmet" &&
                ProfileRequirement(stale, fixture.FirstDeviceId, ProfileAntivirusRule) is { Status: "stale" } staleAntivirus &&
                staleAntivirus.CollectedUtc == fixture.CollectedUtc && staleAntivirus.ReceivedUtc == fixture.CollectedUtc.AddSeconds(1),
                "Profile observations ignored telemetry age or applied it to the inventory source.");

            Check(await app.Services.GetRequiredService<EnrollmentStore>().RemoveEndpointAsync(fixture.FirstDeviceId) == EndpointRemoval.Removed,
                "The synthetic device could not be retired.");
            var retired = await ReadSecurityProfileAsync(client, token, profile.ProfileId);
            Check(retired.Profile == profile && retired.Devices.Single(device => device.EndpointId == fixture.FirstDeviceId) is { Active: false } former &&
                former.Requirements.All(requirement => requirement.Status == "unknown" && requirement.CollectedUtc is null && requirement.ReceivedUtc is null),
                "Retirement hid an administrative assignment or exposed an active device measurement.");
            await ExpectCaseAsync(client, token, HttpMethod.Put, path + "/exception", HttpStatusCode.UnprocessableEntity,
                new SecurityProfileExceptionWrite(profile.Version, fixture.FirstDeviceId, ProfileFirewallRule,
                    new SecurityProfileExceptionInput("Retired device grant attempt.", fixture.FirewallException.ExpiresOn.AddDays(1))));
            profile = await AssignProfileDeviceAsync(client, token, profile, fixture.FirstDeviceId, false);
            await ExpectCaseAsync(client, token, HttpMethod.Put, path + "/assignment", HttpStatusCode.UnprocessableEntity,
                new SecurityProfileAssignmentWrite(profile.Version, fixture.FirstDeviceId, true));

            profile = await PutProfileAsync(client, token, HttpMethod.Put, path + "/exception",
                new SecurityProfileExceptionWrite(profile.Version, fixture.SecondDeviceId, ProfileFirewallRule,
                    new SecurityProfileExceptionInput("Temporary workstation exception.", fixture.FirewallException.ExpiresOn.AddDays(1))));
            profile = await AssignProfileDeviceAsync(client, token, profile, fixture.SecondDeviceId, false);
            profile = await AssignProfileDeviceAsync(client, token, profile, fixture.SecondDeviceId, true);
            Check(ProfileRequirement(await ReadSecurityProfileAsync(client, token, profile.ProfileId), fixture.SecondDeviceId, ProfileFirewallRule)
                    .Exception is null, "Reassignment restored an exception removed by unassignment.");
            profile = await AssignProfileDeviceAsync(client, token, profile, fixture.SecondDeviceId, false);
            var moved = await AssignProfileDeviceAsync(client, token, fixture.Other, fixture.SecondDeviceId, true);
            Check(moved.DeviceCount == fixture.Other.DeviceCount + 1 &&
                ProfileRequirement(await ReadSecurityProfileAsync(client, token, moved.ProfileId), fixture.SecondDeviceId, ProfileFirewallRule).Exception is null,
                "Explicit reassignment carried an exception from another profile.");
            var archived = await PutProfileAsync(client, token, HttpMethod.Put, path, new SecurityProfileUpdate(profile.Version,
                new SecurityProfileInput(profile.Name, profile.Description, [ProfileFirewallRule, ProfileAntivirusRule], true)));
            Check(archived is { Archived: true, DeviceCount: 0 } && archived.Version == profile.Version + 1,
                "An empty profile was not archived.");

            await VerifySecurityProfileCapacityAsync(app, client, token, archived);
        }
        finally
        {
            await app.StopAsync();
        }
    }

    private static async Task VerifySecurityProfileAccessAsync(HttpClient client, string token, Agent endpoint)
    {
        var path = ProfilePath(Guid.NewGuid());
        var admin = new AuthenticationHeaderValue("Bearer", token);
        var agent = new AuthenticationHeaderValue("SentinelAgent", endpoint.Authorization);
        foreach (var (method, route) in new[]
                 {
                     (HttpMethod.Get, ProfilesPath), (HttpMethod.Get, ProfilesPath + "/candidates"), (HttpMethod.Get, path),
                     (HttpMethod.Get, ProfilesPath + "/policy"), (HttpMethod.Put, ProfilesPath + "/policy"),
                     (HttpMethod.Post, ProfilesPath), (HttpMethod.Put, path), (HttpMethod.Put, path + "/assignment"),
                     (HttpMethod.Put, path + "/exception")
                 })
        {
            await ExpectResponseAsync(client, method, route, HttpStatusCode.Unauthorized);
            await ExpectResponseAsync(client, method, route, HttpStatusCode.Unauthorized, agent);
            await ExpectResponseAsync(client, method, route, HttpStatusCode.Forbidden, admin, remote: true);
        }

        await ExpectResponseAsync(client, HttpMethod.Get, path, HttpStatusCode.NotFound, admin);
        foreach (var route in new[]
                 {
                     ProfilesPath + "?q=unexpected", ProfilePath(Guid.Empty), path + "?offset=-1", path + "?limit=0",
                     path + $"?limit={SecurityProfileContract.MaximumLimit + 1}", path + "?limit=1&limit=2",
                     ProfilesPath + "/candidates?q=a&q=b", ProfilesPath + "/candidates?limit=4",
                     ProfilesPath + "/candidates?q=" + new string('a', SecurityProfileContract.MaximumSearchLength + 1)
                 })
            await ExpectResponseAsync(client, HttpMethod.Get, route, HttpStatusCode.BadRequest, admin);

        var profile = new SecurityProfileInput("Synthetic candidate", null, [ProfileFirewallRule], false);
        await ExpectCaseAsync(client, token, HttpMethod.Put, path, HttpStatusCode.NotFound, new SecurityProfileUpdate(1, profile));
        await ExpectCaseAsync(client, token, HttpMethod.Put, path + "/assignment", HttpStatusCode.NotFound,
            new SecurityProfileAssignmentWrite(1, endpoint.EndpointId, true));
        foreach (var malformed in new[]
                 {
                     profile with { RuleIds = [ProfileFirewallRule, ProfileFirewallRule] }, profile with { RuleIds = ["SA-EVT-DEF-001"] },
                     profile with { RuleIds = [] }, profile with { Name = new string('n', SecurityProfileContract.MaximumNameLength + 1) }
                 })
            await ExpectCaseAsync(client, token, HttpMethod.Post, ProfilesPath, HttpStatusCode.BadRequest,
                new SecurityProfileCreate(Guid.NewGuid(), malformed));
        await ExpectCaseAsync(client, token, HttpMethod.Put, path + "/assignment", HttpStatusCode.BadRequest,
            $$"""{"expectedVersion":1,"expectedVersion":2,"endpointId":"{{endpoint.EndpointId:D}}","assigned":true}""");
        await ExpectCaseAsync(client, token, HttpMethod.Put, path + "/exception", HttpStatusCode.BadRequest,
            $$"""{"expectedVersion":1,"endpointId":"{{endpoint.EndpointId:D}}","ruleId":"{{ProfileFirewallRule}}","exception":null,"grantedBy":"forged"}""");
        await ExpectCaseAsync(client, token, HttpMethod.Put, path + "/exception", HttpStatusCode.BadRequest,
            new SecurityProfileExceptionWrite(1, endpoint.EndpointId, ProfileFirewallRule, new SecurityProfileExceptionInput(" ", DateOnly.MaxValue)));
        await ExpectCaseAsync(client, token, HttpMethod.Post, ProfilesPath, HttpStatusCode.RequestEntityTooLarge,
            new string('x', SecurityProfileContract.MaximumRequestBytes + 1));
    }

    private static async Task VerifySecurityProfilePagesAsync(HttpClient client, string token, SecurityProfileDetail complete,
        string[] credentials)
    {
        var path = ProfilePath(complete.Profile.ProfileId);
        var first = await ReadProfileApiAsync<SecurityProfileDetail>(client, token, HttpMethod.Get, path + "?limit=1");
        var second = await ReadProfileApiAsync<SecurityProfileDetail>(client, token, HttpMethod.Get, path + "?offset=1&limit=1");
        var past = await ReadProfileApiAsync<SecurityProfileDetail>(client, token, HttpMethod.Get, path + "?offset=2&limit=1");
        Check(complete is { Offset: 0, Total: 2, Devices.Count: 2 } && complete.Limit == SecurityProfileContract.DefaultLimit &&
            first is { Offset: 0, Limit: 1, Total: 2 } && second is { Offset: 1, Limit: 1, Total: 2 } &&
            first.Devices.Single().EndpointId == complete.Devices[0].EndpointId && second.Devices.Single().EndpointId == complete.Devices[1].EndpointId &&
            past is { Offset: 2, Limit: 1, Total: 2, Devices.Count: 0 }, "Profile pagination changed the stable device order or lost its total.");
        using var response = await SendCaseAsync(client, token, HttpMethod.Get, path);
        var wire = await response.Content.ReadAsStringAsync();
        using var json = JsonDocument.Parse(wire);
        var root = json.RootElement;
        Check(SameFields(root, ["profile", "evaluatedUtc", "ruleIds", "offset", "limit", "total", "devices"]) &&
            root.GetProperty("devices").EnumerateArray().All(device => SameFields(device, ["endpointId", "name", "active", "requirements"]) &&
                device.GetProperty("requirements").EnumerateArray().All(requirement =>
                    SameFields(requirement, ["ruleId", "status", "collectedUtc", "receivedUtc", "exception"]))) &&
            credentials.All(credential => !wire.Contains(credential, StringComparison.Ordinal)),
            "Profile assessment exposed a credential or data outside the bounded typed projection.");
    }

    private static async Task VerifySecurityProfileCapacityAsync(WebApplication app, HttpClient client, string token,
        SecurityProfileSummary archived)
    {
        var first = await EnrollAsync(app, overLocalNetwork: true);
        for (var index = 0; index < SecurityProfileContract.MaximumCandidates; index++)
            await EnrollAsync(app, overLocalNetwork: true);
        var candidates = await ReadProfileCandidatesAsync(client, token, "");
        var repeated = await ReadProfileCandidatesAsync(client, token, "");
        Check(candidates.HasMore && candidates.Items.Count == SecurityProfileContract.MaximumCandidates &&
            candidates.Items.Select(candidate => candidate.EndpointId).Distinct().Count() == candidates.Items.Count &&
            candidates.Items.SequenceEqual(repeated.Items), "Candidate results exceeded their cap or lost consistent ordering.");
        await ExpectCaseAsync(client, token, HttpMethod.Put, ProfilePath(archived.ProfileId) + "/assignment", HttpStatusCode.UnprocessableEntity,
            new SecurityProfileAssignmentWrite(archived.Version, first.EndpointId, true));

        var indexView = await ReadProfileApiAsync<SecurityProfilesIndex>(client, token, HttpMethod.Get, ProfilesPath);
        var input = new SecurityProfileInput("Temporary fixture capacity profile", null, [ProfileFirewallRule], false);
        SecurityProfileCreate? last = null;
        for (var index = indexView.Profiles.Count; index < SecurityProfileContract.MaximumProfiles; index++)
        {
            last = new SecurityProfileCreate(Guid.NewGuid(), input with { Name = $"Temporary fixture capacity profile {index}" });
            await PutProfileAsync(client, token, HttpMethod.Post, ProfilesPath, last);
        }
        await ExpectCaseAsync(client, token, HttpMethod.Post, ProfilesPath, HttpStatusCode.UnprocessableEntity,
            new SecurityProfileCreate(Guid.NewGuid(), input));
        Check(last is not null && (await PutProfileAsync(client, token, HttpMethod.Post, ProfilesPath, last)).ProfileId == last.ProfileId,
            "The profile cap prevented a retry for an existing profile.");
    }

    private static string ProfilePath(Guid profileId) => $"{ProfilesPath}/{profileId:D}";

    private static Task<SecurityProfileDetail> ReadSecurityProfileAsync(HttpClient client, string token, Guid profileId) =>
        ReadProfileApiAsync<SecurityProfileDetail>(client, token, HttpMethod.Get, ProfilePath(profileId));

    private static Task<SecurityProfileCandidates> ReadProfileCandidatesAsync(HttpClient client, string token, string search) =>
        ReadProfileApiAsync<SecurityProfileCandidates>(client, token, HttpMethod.Get, ProfilesPath + "/candidates?q=" + Uri.EscapeDataString(search));

    private static Task<SecurityProfileSummary> PutProfileAsync(HttpClient client, string token, HttpMethod method, string path, object body) =>
        ReadProfileApiAsync<SecurityProfileSummary>(client, token, method, path, body);

    private static Task<SecurityProfileSummary> AssignProfileDeviceAsync(HttpClient client, string token, SecurityProfileSummary profile,
        Guid endpointId, bool assigned) => PutProfileAsync(client, token, HttpMethod.Put, ProfilePath(profile.ProfileId) + "/assignment",
        new SecurityProfileAssignmentWrite(profile.Version, endpointId, assigned));

    private static async Task<T> ReadProfileApiAsync<T>(HttpClient client, string token, HttpMethod method, string path, object? body = null)
        where T : class
    {
        using var response = await SendCaseAsync(client, token, method, path, body);
        Check(response.StatusCode == HttpStatusCode.OK && response.Content.Headers.ContentType?.MediaType == "application/json",
            $"Security profile {method} returned {(int)response.StatusCode}, expected 200 JSON.");
        var bytes = await response.Content.ReadAsByteArrayAsync();
        Check(bytes.Length <= SecurityProfileContract.MaximumResponseBytes, "Security profile response exceeded its byte limit.");
        return JsonSerializer.Deserialize<T>(bytes, JsonSerializerOptions.Web) ?? throw new InvalidDataException("Security profile API returned empty JSON.");
    }

    private static SecurityProfileRequirementResult ProfileRequirement(SecurityProfileDetail detail, Guid endpointId, string ruleId) =>
        detail.Devices.Single(device => device.EndpointId == endpointId).Requirements.Single(requirement => requirement.RuleId == ruleId);

    private static async Task<(int Score, decimal RawScore)> ReadProfileRiskAsync(HttpClient client, string token, Guid endpointId)
    {
        var detail = await ReadProfileApiAsync<EndpointRiskDetail>(client, token, HttpMethod.Get, $"/api/admin/devices/{endpointId:D}/risk");
        return (detail.Risk.Score, detail.Risk.RawScore);
    }

    private static async Task PostProfileInventoryAsync(HttpClient client, Agent endpoint, DateTimeOffset collected, string name, bool enabled)
    {
        var report = new InventoryReport(endpoint.EndpointId, collected, "0.1.0-synthetic", name, "Windows 11 Pro", "10.0.26100",
            "X64", new CpuInventory(null, 4), null, [], new SecurityPostureInventory(enabled, true, true));
        await PostRemediationObservationAsync(client, endpoint, "/api/agent/inventory", JsonContent.Create(report));
    }

    private sealed record ProfileApiFixture(SecurityProfileSummary Profile, SecurityProfileSummary Other, Guid FirstDeviceId,
        Guid SecondDeviceId, SecurityProfileException FirewallException, DateTimeOffset CollectedUtc);
}
