using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Reflection;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using SentinelAI.Contracts.Ai;
using SentinelAI.Contracts.Enrollment;
using SentinelAI.Contracts.Inventory;
using SentinelAI.Contracts.RiskHistory;
using SentinelAI.Core;
using SentinelAI.Core.Persistence;
using SentinelAI.Core.Reports;
using SentinelAI.Localization;
using SentinelAI.Rules;
using SentinelAI.Rules.Vulnerabilities;

internal static class ReportApiTests
{
    private const string PathRoot = "/api/admin/reports/security";
    private const string PeriodPath = PathRoot + "?from=2026-09-01&to=2026-09-30";
    private const string PilotPath = "/api/admin/reports/pilot?baselineFrom=2026-09-01&baselineTo=2026-09-07&from=2026-09-24&to=2026-09-30&variant=";
    private const string SyntheticRemoteSchemeHeader = "Synthetic-Report-Remote-Scheme";
    private const string HostileName = "synthetic-report-<img src=x onerror=alert(1)>";
    private const string PrivateText = "synthetic-report-private-evidence";
    private const string PrivateActor = "synthetic-report-private-actor";
    private const string PrivateLease = "synthetic-report-private-lease";
    private const string HistoryOnlyRule = "SA-TST-999";
    private const string HistoryOnlyEndpoint = "dc8559b3-879c-4439-9104-ac43c66a1a0f";
    private const string OutsidePeriodPolicy = "risk-outside-report-period";
    private const string EarlierPolicy = "risk-v10";
    private const string LaterPolicy = "risk-v11-<img src=x onerror=alert(1)>";
    private static readonly string EarlierFingerprint = new('1', 64);
    private static readonly string LaterFingerprint = new('2', 64);
    private static readonly string OutsidePeriodFingerprint = new('3', 64);
    private static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-10-02T12:00:00Z", CultureInfo.InvariantCulture);
    private static readonly ReportPeriod September = new(new DateOnly(2026, 9, 1), new DateOnly(2026, 9, 30));
    private static int assertions;

    public static async Task VerifyAsync(string username, string password)
    {
        VerifyPeriods();
        VerifyPilotEvidenceHtml();
        var directory = System.IO.Path.Combine(System.IO.Path.GetTempPath(), $"sentinelai-report-tests-{Guid.NewGuid():N}");
        string persistedHtml;
        var offline = new OfflineGateway();
        try
        {
            await using (var app = Build(directory, offline))
            {
                using var client = await StartAsync(app);
                var token = await LoginAsync(client, username, password);
                await VerifyEmptyAsync(app, client, token);
                await VerifyQueryValidationAsync(client, token);
                var risky = await EnrollAsync(app);
                await VerifyAccessAsync(client, token, risky);
                var missing = await EnrollAsync(app);
                var warning = await EnrollAsync(app);
                var offlineEndpoint = await EnrollAsync(app);
                await UploadAsync(client, risky, Inventory(risky.EndpointId) with
                {
                    Hostname = HostileName,
                    SecurityPosture = new(false, false, false, new WindowsSecurityConfiguration(
                        UacEnabled: true, AdminConsentPromptBehavior: 5, RdpEnabled: false,
                        Smb1ServerEnabled: false, SmbInsecureGuestLogonsAllowed: false,
                        AutomaticAdminLogonEnabled: true, LsaProtectionEnabled: false, AutomaticUpdatesDisabled: true))
                });
                await UploadAsync(client, warning, Inventory(warning.EndpointId) with
                {
                    Hostname = "synthetic-partial-posture", SecurityPosture = new(true, null, null)
                });
                // A newer normal snapshot retains the tracked incidents, while startup backfill
                // cannot replace their older evidence/history with a fresh positive observation.
                await UploadAsync(client, risky, Inventory(risky.EndpointId) with
                {
                    Hostname = HostileName, CollectedUtc = Now.AddHours(-1).AddTicks(1)
                });
                var admins = app.Services.GetRequiredService<AdminStore>();
                await SeedChronologyAsync(admins.DatabasePath, risky.EndpointId);
                await SeedHeartbeatAsync(admins.DatabasePath, risky.EndpointId, Now.AddMinutes(-1));
                await SeedHeartbeatAsync(admins.DatabasePath, warning.EndpointId, Now.AddMinutes(-3));
                await SeedHeartbeatAsync(admins.DatabasePath, offlineEndpoint.EndpointId, Now.AddMinutes(-6));
                await SeedLeaseAsync(admins.DatabasePath);
                await SeedRiskHistoryAsync(admins.DatabasePath);

                // The deliberately invalid synthetic lease leaves Core in Safe Mode.
                using (var license = await ReadAsync(client, "/api/admin/license", token))
                    Check(license.RootElement.GetProperty("mode").GetString() == "SAFE_MODE",
                        "The local report fixture did not exercise Safe Mode.");

                var store = app.Services.GetRequiredService<SecurityReportReadStore>();
                var report = await store.GenerateAsync(September);
                VerifyStoredActivity(report);
                await VerifyRiskHistoryAsync(store, report);
                Check(report.Endpoints.Count == 4 && report.Health == new ReportHealthSummary(1, 1, 1, 1),
                    "Report health did not evaluate enrolled endpoint heartbeats at the single injected UTC time.");
                Check(report.Endpoints.Single(endpoint => endpoint.EndpointId == missing.EndpointId)
                        .CurrentRisk.Coverage.InventoryState == "missing" &&
                      report.Endpoints.Single(endpoint => endpoint.EndpointId == warning.EndpointId)
                        .CurrentRisk.Coverage.SignalCoverage == "partial",
                    "Report hid absent or partially observed inventory behind a zero score.");
                await VerifyRiskConsistencyAsync(client, token, report);
                VerifyEvidence(report);
                persistedHtml = await DownloadAsync(client, token);
                VerifyContent(persistedHtml);
                VerifyHistoryHtml(persistedHtml);
                await VerifyRemoteReportsAsync(client, token, report);
                await VerifyPilotReportsAsync(client, token);
                var passwordHash = await ScalarAsync(admins.DatabasePath,
                    "SELECT PasswordHash FROM Administrators LIMIT 1;");
                foreach (var secret in new[] { username, password, token, risky.AgentCredential, passwordHash,
                             PrivateLease, PrivateActor, PrivateText, "SentinelAI:Ai", "CredentialHash", "PasswordHash" })
                    Check(!persistedHtml.Contains(secret, StringComparison.Ordinal), "Report included a private field or credential.");
                Check(!persistedHtml.Contains("<img", StringComparison.OrdinalIgnoreCase) &&
                      persistedHtml.Contains("&lt;img", StringComparison.Ordinal),
                    "An endpoint name was emitted as executable HTML instead of escaped text.");

                var culture = CultureInfo.CurrentCulture;
                var uiCulture = CultureInfo.CurrentUICulture;
                try
                {
                    foreach (var name in new[] { "pl-PL", "ar-SA" })
                    {
                        CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo(name);
                        CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo(name);
                        var repeated = await app.Services.GetRequiredService<SecurityReportReadStore>().GenerateAsync(September);
                        Check(SecurityReportRenderer.Render(repeated) == persistedHtml,
                            "Report output depended on culture or introduced nondeterministic content.");
                    }
                }
                finally
                {
                    CultureInfo.CurrentCulture = culture;
                    CultureInfo.CurrentUICulture = uiCulture;
                }
                Check(await DownloadAsync(client, token) == persistedHtml, "Repeated report generation changed fixed-state output.");
                await VerifyPolishAsync(client, token, report, persistedHtml);
                Check(offline.Requests == 0, "Local reporting called cloud AI.");
                await app.StopAsync();
            }

            await using (var restarted = Build(directory, offline))
            {
                using var client = await StartAsync(restarted);
                var token = await LoginAsync(client, username, password);
                Check(await DownloadAsync(client, token) == persistedHtml,
                    "Restart changed report bytes derived from the same persisted SentinelAI state and UTC time.");
                await VerifyVulnerabilityReportsAsync(restarted, client, token);
                await VerifyCapacityAsync(restarted, client, token);
                await restarted.StopAsync();
            }
            Check(offline.Requests == 0, "Report generation used an AI request during offline verification.");
            Console.WriteLine($"Report API tests passed ({assertions} assertions, stored chronology, offline Safe Mode, HTML safety, deterministic restart and access boundaries).");
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(directory)) Directory.Delete(directory, recursive: true);
        }
    }

    private static void VerifyPeriods()
    {
        Check(ReportPeriod.TryParse("2024-02-29", "2024-02-29", out var leap) &&
              leap!.EndExclusiveUtc - leap.StartUtc == TimeSpan.FromDays(1), "A one-day leap-date report was rejected.");
        Check(ReportPeriod.TryParse("2024-01-01", "2024-12-31", out _), "The permitted 366-day range was rejected.");
        foreach (var (from, to) in new (string?, string?)[]
        {
            (null, "2026-09-30"), ("", "2026-09-30"), ("2026-9-01", "2026-09-30"),
            (" 2026-09-01", "2026-09-30"), ("2026-09-01", "2026-09-31"),
            ("2026-09-01T00:00:00Z", "2026-09-30"), ("2026-10-01", "2026-09-30"),
            ("2024-01-01", "2025-01-01"), ("9999-12-31", "9999-12-31")
        }) Check(!ReportPeriod.TryParse(from, to, out _), "Report accepted an ambiguous, invalid or unbounded date range.");
    }

    private static async Task VerifyEmptyAsync(WebApplication app, HttpClient client, string token)
    {
        var report = await app.Services.GetRequiredService<SecurityReportReadStore>().GenerateAsync(September);
        Check(report.Endpoints.Count == 0 && report.OrganizationRisk.Score == 0 && report.Activity.AssociatedAlertCount == 0 &&
              report.Activity.ResolvedAlertCount == 0 && report.PriorityActions.Count == 0 && report.OrganizationRiskHistory is { Count: 0 },
            "An empty installation fabricated security observations, incidents or priority actions.");
        var html = await DownloadAsync(client, token);
        Check(html.Contains("2026-09-01", StringComparison.Ordinal) && html.Contains("2026-09-30", StringComparison.Ordinal) &&
              html.Contains("No retained organization risk measurements for the selected UTC period.", StringComparison.Ordinal) &&
              !html.Contains("Recorded at (UTC)", StringComparison.Ordinal),
            "An empty report concealed its period or rendered an empty measurements table.");
        Check(SecurityReportRenderer.Render(report, UiLanguage.Polish)
                .Contains("Brak zachowanych pomiarów ryzyka organizacji w wybranym okresie UTC.", StringComparison.Ordinal),
            "An empty Polish report omitted its risk history message.");
    }

    private static async Task VerifyQueryValidationAsync(HttpClient client, string token)
    {
        foreach (var query in new[]
        {
            "", "?from=2026-09-01", "?to=2026-09-30", "?from=2026-09-01&to=2026-09-31",
            "?from=2026-10-01&to=2026-09-30", "?from=2024-01-01&to=2025-01-01",
            "?from=2026-09-01&to=2026-09-30&from=2026-09-02",
            "?from=2026-09-01&to=2026-09-30&to=2026-09-29",
            "?from=2026-09-01&to=2026-09-30&format=html",
            "?From=2026-09-01&to=2026-09-30", "?from=2026-9-1&to=2026-09-30"
        })
        {
            using var response = await SendAsync(client, PathRoot + query, "Bearer", token);
            Check(response.StatusCode == HttpStatusCode.BadRequest, "Report endpoint accepted an invalid or duplicate range parameter.");
        }
    }

    private static async Task VerifyAccessAsync(HttpClient client, string token, EnrollmentResponse agent)
    {
        using (var anonymous = await client.GetAsync(PeriodPath))
            Check(anonymous.StatusCode == HttpStatusCode.Unauthorized, "Anonymous access generated a security report.");
        using (var unauthenticated = await SendAsync(client, PeriodPath, "Bearer", "synthetic-invalid-administrator-token"))
            Check(unauthenticated.StatusCode == HttpStatusCode.Unauthorized, "An invalid administrator token generated a report.");
        using (var credential = await SendAsync(client, PeriodPath, "SentinelAgent", $"{agent.EndpointId:D}.{agent.AgentCredential}"))
            Check(credential.StatusCode == HttpStatusCode.Unauthorized, "An Agent credential crossed the administrator report boundary.");
        using var allowed = await SendAsync(client, PeriodPath, "Bearer", token);
        Check(allowed.StatusCode == HttpStatusCode.OK, "An authenticated local administrator could not generate a report.");
    }

    private static void VerifyStoredActivity(SecurityReport report)
    {
        Check(report.GeneratedAtUtc == Now && report.Period == September,
            "The report did not use the requested period and single configured evaluation time.");
        Check(report.Activity.AssociatedAlertCount == 4 && report.Activity.NewAlertCount == 2 &&
              report.Activity.ResolvedAlertCount == 1,
            "Period counts lost boundary observations or confused current status with period resolution history.");
        Check(report.Activity.SeverityCounts.Single(item => item.Severity == "critical") is
                { AssociatedAlerts: 1, NewAlerts: 1 } &&
              report.Activity.SeverityCounts.Single(item => item.Severity == "high") is
                { AssociatedAlerts: 3, NewAlerts: 1 },
            "The report did not count stored severity consistently across associated and newly observed incidents.");
        var newIncident = report.PeriodIncidents.Single(item => item.RuleId == "SA-FW-001");
        Check(newIncident.FirstObservedInPeriod && !newIncident.LastObservedInPeriod && newIncident.LastObservedUtc > September.EndExclusiveUtc,
            "A newly observed incident disappeared when its latest observation was outside the reporting period.");
        var lastTick = report.PeriodIncidents.Single(item => item.RuleId == "SA-UPDATE-001");
        Check(lastTick.FirstObservedUtc == September.EndExclusiveUtc.AddTicks(-1) && lastTick.FirstObservedInPeriod,
            "The inclusive final UTC calendar day was not included.");
        var oldIncident = report.PeriodIncidents.Single(item => item.RuleId == "SA-FW-002");
        Check(!oldIncident.FirstObservedInPeriod && oldIncident.LastObservedInPeriod,
            "An old incident with its latest observation in the period was counted as newly observed.");
        Check(report.PeriodIncidents.All(item => item.RuleId is not ("SA-FW-003" or "SA-LSA-001")),
            "Period association included an incident wholly outside the selected UTC dates.");
        var resolved = report.PeriodIncidents.Single(item => item.RuleId == "SA-LOGON-001");
        Check(resolved.ResolutionsInPeriod == 2 && resolved.ReopenedAfterPeriodResolution &&
              resolved.CurrentStatus == "open" && resolved.StatusChangesInPeriod == 3,
            "The report truncated old history or treated a reopened incident as currently resolved.");
        Check(report.MajorPostureFindings.Any(item => item.RuleId == "SA-FW-003") && report.PriorityActions.Count > 0,
            "Current posture and recommended actions incorrectly reused only period-associated findings.");
    }

    private static async Task VerifyRiskConsistencyAsync(HttpClient client, string token, SecurityReport report)
    {
        using var organization = await ReadAsync(client, "/api/admin/risk", token);
        Check(organization.RootElement.GetProperty("organization").GetProperty("score").GetInt32() == report.OrganizationRisk.Score,
            "Report organization risk diverged from the existing deterministic current-risk API.");
        foreach (var endpoint in report.Endpoints)
        {
            using var detail = await ReadAsync(client, $"/api/admin/devices/{endpoint.EndpointId:D}/risk", token);
            var risk = detail.RootElement.GetProperty("risk");
            Check(risk.GetProperty("score").GetInt32() == endpoint.CurrentRisk.Risk.Score &&
                  risk.GetProperty("rawScore").GetDecimal() == endpoint.CurrentRisk.Risk.RawScore,
                "Report endpoint risk changed the scoring policy or used the period end as a historical evaluation time.");
        }
    }

    private static async Task VerifyRiskHistoryAsync(SecurityReportReadStore store, SecurityReport report)
    {
        Check(report.OrganizationRiskHistory is { } points && points.SequenceEqual([
            new(September.StartUtc, 5, 4.625m, EarlierPolicy, EarlierFingerprint),
            new(September.EndExclusiveUtc.AddTicks(-1), 100, 109.625m, LaterPolicy, LaterFingerprint)
        ]), "The report changed recorded scores or policies, or selected the wrong UTC date bounds.");

        var broad = await store.GenerateAsync(new ReportPeriod(
            DateOnly.FromDateTime(Now.AddDays(-92).UtcDateTime), DateOnly.FromDateTime(Now.AddDays(1).UtcDateTime)));
        Check(broad.OrganizationRiskHistory is { } broadPoints &&
              broadPoints.Any(point => point.CapturedUtc == September.StartUtc.AddTicks(-1)) &&
              broadPoints.Any(point => point.CapturedUtc == September.EndExclusiveUtc) &&
              broadPoints.All(point => point.CapturedUtc >= Now.AddDays(-RiskHistoryContract.RetentionDays) &&
                  point.CapturedUtc <= Now),
            "The report exposed an expired or future capture or omitted points from the broader selected period.");
    }

    private static void VerifyEvidence(SecurityReport report)
    {
        var domain = report.PeriodIncidents.Single(item => item.RuleId == "SA-FW-001");
        Check(domain.Evidence.Count == 1 && domain.Evidence[0].Field == "securityPosture.domainFirewallEnabled" &&
              domain.Evidence[0].Value.ValueKind == JsonValueKind.False,
            "The report lost supported technical evidence or exported arbitrary raw evidence fields.");
        Check(report.PeriodIncidents.Single(item => item.RuleId == "SA-FW-002").Evidence.Count == 0 &&
              report.MajorPostureFindings.Single(item => item.RuleId == "SA-FW-003").Evidence.Count == 0,
            "Malformed or ambiguous duplicate evidence was exported as a supported configuration value.");
        foreach (var finding in report.PeriodIncidents.Concat(report.MajorPostureFindings))
            Check(!finding.Title.Contains(PrivateText, StringComparison.Ordinal) &&
                  !finding.Reason.Contains(PrivateText, StringComparison.Ordinal) &&
                  !finding.RecommendedAction.Contains(PrivateText, StringComparison.Ordinal) &&
                  finding.Evidence.All(item => item.Value.ValueKind is JsonValueKind.True or JsonValueKind.False ||
                      item.Value.ValueKind == JsonValueKind.Number && item.Value.TryGetInt32(out var number) && number is >= 0 and <= 5),
                "Report projection copied arbitrary stored text or unbounded evidence into a shareable artifact.");
    }

    private static void VerifyContent(string html)
    {
        foreach (var text in new[]
        {
            "Management summary", "Retained activity in the selected UTC period", "Current endpoint health and risk",
            "Critical/high incidents associated with the period", "Incidents resolved during the period",
            "Current major security posture findings", "Recommended priority actions", "SA-FW-001", "SA-LOGON-001",
            "Current organization risk score (security prioritization)", "Retained organization risk measurements",
            "Recorded at (UTC)", "Recorded score", "Raw score", "Policy version", "Policy fingerprint (SHA-256)",
            "evaluated at report generation", "Missing intervals have no retained measurement."
        }) Check(html.Contains(text, StringComparison.Ordinal), "Report omitted required content or a material current/historical limitation: " + text);
        Check(!html.Contains("<script", StringComparison.OrdinalIgnoreCase) &&
              !html.Contains("https://", StringComparison.OrdinalIgnoreCase) && !html.Contains("http://", StringComparison.OrdinalIgnoreCase),
            "The offline report included executable code or an external resource dependency.");
    }

    private static void VerifyHistoryHtml(string html)
    {
        var first = html.IndexOf($"<tr><td>2026-09-01T00:00:00.0000000Z</td><td>5 / 100</td><td>4.625</td><td>{EarlierPolicy}</td><td>{EarlierFingerprint}</td></tr>",
            StringComparison.Ordinal);
        var last = html.IndexOf($"<tr><td>2026-09-30T23:59:59.9999999Z</td><td>100 / 100</td><td>109.625</td><td>risk-v11-&lt;img src=x onerror=alert(1)&gt;</td><td>{LaterFingerprint}</td></tr>",
            StringComparison.Ordinal);
        Check(first >= 0 && last > first, "The report lost ordered UTC measurements, raw precision, a recorded policy or safe HTML encoding.");
        Check(!html.Contains(OutsidePeriodPolicy, StringComparison.Ordinal) && !html.Contains(HistoryOnlyRule, StringComparison.Ordinal) &&
              !html.Contains(HistoryOnlyEndpoint, StringComparison.Ordinal) && !html.Contains(OutsidePeriodFingerprint, StringComparison.Ordinal),
            "The report exported an out-of-period measurement or unrelated capture details.");
    }

    /// <summary>The report in Polish: the same data and safety, every fixed text translated, and English unchanged afterwards.</summary>
    private static async Task VerifyPolishAsync(HttpClient client, string token, SecurityReport report, string english)
    {
        var polish = SecurityReportRenderer.Render(report, UiLanguage.Polish);
        foreach (var text in new[] { "<html lang=\"pl\">", "<title>Lokalny raport bezpieczeństwa SentinelAI</title>", "Podsumowanie dla kierownictwa",
                     "Zalecane działania priorytetowe", "Bieżące deterministyczne zasady oceny", "najwyższy wynik komputera", "&lt;img",
                     "Bieżący wynik ryzyka organizacji", "Zachowane pomiary ryzyka organizacji", "Czas pomiaru (UTC)", "Zapisany wynik",
                     "Wynik surowy", "Wersja zasad", "Odcisk zasad (SHA-256)", "Luki oznaczają okresy bez zachowanego pomiaru." })
            Check(polish.Contains(text, StringComparison.Ordinal), "The Polish report omitted: " + text);
        foreach (var text in new[] { "<html lang=\"en\">", "Management summary", "Recommended priority actions", "Recommended action:", "<img",
                     SecurityReport.ChronologyCaution, "Retained organization risk measurements", report.OrganizationRisk.Explanation })
            Check(!polish.Contains(text, StringComparison.Ordinal), "The Polish report kept English or unsafe text: " + text);
        VerifyHistoryHtml(polish);
        // Every fixed text a report can carry, from Core and from the rules, has a Polish translation.
        var texts = typeof(SecurityReport).GetFields(BindingFlags.Public | BindingFlags.Static)
            .Where(field => field.IsLiteral && field.FieldType == typeof(string)).Select(field => (string)field.GetRawConstantValue()!)
            .Concat(report.PeriodIncidents.Concat(report.MajorPostureFindings).SelectMany(incident => new[] { incident.Title, incident.Reason, incident.RecommendedAction }))
            .Concat(report.PriorityActions.SelectMany(action => new[] { action.Action, action.Reason }))
            .Append(report.OrganizationRisk.Method).Append(report.OrganizationRisk.Explanation).Distinct(StringComparer.Ordinal).ToArray();
        var untranslated = texts.Where(text => !TextCatalog.Polish.Entries.ContainsKey(text)).ToArray();
        Check(texts.Length > 15 && untranslated.Length == 0, "Report texts without a Polish translation: " + string.Join(" | ", untranslated));
        // The route writes the report in the installation language, and English returns byte for byte.
        Check(await SetLanguageAsync(client, token, "pl") && await DownloadAsync(client, token) == polish, "The report did not follow the installation language.");
        Check(await SetLanguageAsync(client, token, "en") && await DownloadAsync(client, token) == english, "The English report changed after the Polish one.");
    }

    private static async Task<bool> SetLanguageAsync(HttpClient client, string token, string language)
    {
        using var request = new HttpRequestMessage(HttpMethod.Put, "/api/admin/settings/language")
        {
            Content = new StringContent("{\"language\":\"" + language + "\"}", System.Text.Encoding.UTF8, "application/json")
        };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var response = await client.SendAsync(request);
        return response.StatusCode == HttpStatusCode.OK;
    }

    private static async Task VerifyVulnerabilityReportsAsync(WebApplication app, HttpClient client, string token)
    {
        var database = app.Services.GetRequiredService<AdminStore>().DatabasePath;
        var endpoint = (await app.Services.GetRequiredService<SecurityReportReadStore>().GenerateAsync(September))
            .Endpoints.Single(item => item.EndpointName == HostileName).EndpointId;
        var finding = new VulnerabilityFinding("CVE-2026-1234", "synthetic", PrivateText + " <img src=x>",
            PrivateText, "1.2.3", VulnerabilitySeverities.Critical, 9.8m, null, true, "2026-09-01", "2.0", PrivateText);
        var assessment = new VulnerabilityAssessment("2026.1001.1200", [], null,
            [finding, finding with { Cve = "CVE-2026-2345", KnownExploited = false },
                finding with { Cve = "CVE-2026-3456", KnownExploited = false, Severity = VulnerabilitySeverities.High }]);
        var alerts = VulnerabilityRules.Evaluate(assessment, endpoint, September.StartUtc.AddDays(4), Now.AddDays(-1));
        foreach (var alert in alerts)
            await SeedReportAlertAsync(database, alert with
            {
                Evidence = alert.Evidence.Concat(new[]
                {
                    RuleEvidence.Text("credentials.password", PrivateText),
                    RuleEvidence.Text("raw.log", PrivateText),
                    RuleEvidence.Text("vulnerability.11", "CVE-2026-7777 " + PrivateText + " 1.0"),
                    RuleEvidence.Text("vulnerability.2", "CVE-2026-8888 Synthetic 1.0 " + PrivateText),
                    RuleEvidence.Text("feed.source.url", "https://" + PrivateText)
                }).ToArray()
            });

        // Supported runtime/telemetry metadata and the existing exclusion of their raw evidence remain intact.
        var runtime = EventRuleEngine.CreateDefault().Rules.OfType<EventRule>().Single(rule => rule.Id == "SA-EVT-DEF-001");
        var telemetry = TelemetryRuleEngine.CreateDefault().Rules.Single(rule => rule.Id == "SA-AV-001");
        foreach (var alert in new[]
        {
            new SecurityAlert(runtime.Id, runtime.Title, runtime.Severity, runtime.Reason,
                [RuleEvidence.Text("threat.name", PrivateText)], endpoint, September.StartUtc, runtime.RecommendedAction),
            new SecurityAlert(telemetry.Id, telemetry.Title, telemetry.Severity, telemetry.Reason,
                [RuleEvidence.Text("antivirus.name", PrivateText)], endpoint, September.StartUtc, telemetry.RecommendedAction)
        }) await SeedReportAlertAsync(database, alert);

        var report = await app.Services.GetRequiredService<SecurityReportReadStore>().GenerateAsync(September);
        foreach (var expected in alerts)
        {
            var incident = report.PeriodIncidents.Single(item => item.RuleId == expected.RuleId);
            Check(incident.Title == expected.Title && incident.Reason == expected.Reason &&
                  incident.RecommendedAction == expected.RecommendedAction && incident.Severity == expected.Severity &&
                  report.MajorPostureFindings.Count(item => item.RuleId == expected.RuleId) == 1,
                "A supported vulnerability family lost its rule ID, canonical metadata or current finding.");
            var evidence = incident.Evidence.ToDictionary(item => item.Field, item => item.Value);
            Check(evidence.Count == 6 && evidence["vulnerabilities.count"].GetInt32() == 1 &&
                  evidence["feed.version"].GetString() == assessment.FeedVersion &&
                  evidence["feed.generatedUtc"].GetString() == "2026-10-01T12:00:00Z" &&
                  evidence["vulnerability.1.cve"].GetString() == expected.Evidence.Single(item => item.Field == "vulnerability.1")
                      .Value.GetString()!.Split(' ')[0] &&
                  evidence["vulnerability.1.installedVersion"].GetString() == "1.2.3" &&
                  evidence["vulnerability.1.fixedVersion"].GetString() == "2.0",
                "The report omitted bounded CVE/version/feed evidence or copied unrelated raw evidence.");
            var action = report.PriorityActions.Single(item => item.RuleId == expected.RuleId);
            Check(action.Action == expected.RecommendedAction && action.Reason == SecurityReport.VulnerabilityFindingsReason &&
                  action.AffectedEndpointCount == 1,
                "Vulnerability recommendations collapsed families or incorrectly described configuration findings.");
            Check(AiContract.GetEvidenceFields(expected.RuleId) is null,
                "Adding report evidence expanded the cloud AI allowlist.");
        }
        foreach (var (id, title, reason) in new[]
        {
            (runtime.Id, runtime.Title, SecurityReport.EventFindingsReason),
            (telemetry.Id, telemetry.Title, SecurityReport.TelemetryFindingsReason)
        })
            Check(report.PeriodIncidents.Single(item => item.RuleId == id) is { Evidence.Count: 0 } incident &&
                  incident.Title == title && report.PriorityActions.Single(item => item.RuleId == id).Reason == reason,
                "Vulnerability reporting changed runtime-event or telemetry metadata/evidence behavior.");

        var html = await DownloadAsync(client, token);
        foreach (var text in new[] { "SA-VULN-001", "SA-VULN-002", "SA-VULN-003", "CVE-2026-1234", "CVE-2026-2345",
                     "CVE-2026-3456", "vulnerability.1.installedVersion", "vulnerability.1.fixedVersion", "2026.1001.1200", "&lt;img" })
            Check(html.Contains(text, StringComparison.Ordinal), "The actual HTML download omitted vulnerability context: " + text);
        foreach (var text in new[] { "unsupported", PrivateText, "CVE-2026-7777", "CVE-2026-8888", "<img", "<script", "https://" })
            Check(!html.Contains(text, StringComparison.OrdinalIgnoreCase), "The vulnerability export included private or unsafe content: " + text);
        await VerifyPolishAsync(client, token, report, html);

        var forged = report with
        {
            MajorPostureFindings = [report.MajorPostureFindings.Single(item => item.RuleId == VulnerabilityRules.KnownExploitedRuleId) with
            {
                Evidence = [RuleEvidence.Text("vulnerability.1.cve", PrivateText + "<img>"),
                    RuleEvidence.Text("vulnerability.11.installedVersion", "1.0"),
                    RuleEvidence.Text("feed.version", PrivateText), RuleEvidence.Text("raw.log", PrivateText)]
            }],
            PeriodIncidents = []
        };
        Check(!SecurityReportRenderer.Render(forged).Contains(PrivateText, StringComparison.Ordinal),
            "The renderer trusted unvalidated evidence supplied outside the SQLite read store.");

        foreach (var evidence in new object[][]
        {
            [new { Field = "vulnerability.1", Value = "CVE-2026-1234 Synthetic 1.0 (fixed in 2.0)" },
                new { Field = "vulnerability.1", Value = "CVE-2026-2345 Synthetic 1.0 (fixed in 2.0)" }],
            [new { Field = "vulnerabilities.count", Value = (object)100001 },
                new { Field = "feed.version", Value = (object)PrivateText },
                new { Field = "feed.generatedUtc", Value = (object)"2026-10-01T12:00:00Z<script>" },
                new { Field = "vulnerability.1", Value = (object)("CVE-2026-1234 Synthetic 1.0 " + PrivateText) },
                new { Field = "vulnerability.2", Value = (object)"CVE-2026-1234 Synthetic 1234567890.0" }]
        })
        {
            await using var connection = Connection(database);
            await connection.OpenAsync();
            await using var command = connection.CreateCommand();
            command.CommandText = "UPDATE TrackedAlerts SET EvidenceJson=$json WHERE EndpointId=$endpoint AND RuleId=$rule;";
            command.Parameters.AddWithValue("$json", JsonSerializer.Serialize(evidence));
            command.Parameters.AddWithValue("$endpoint", endpoint.ToString("D"));
            command.Parameters.AddWithValue("$rule", VulnerabilityRules.KnownExploitedRuleId);
            await command.ExecuteNonQueryAsync();
            var malformed = await app.Services.GetRequiredService<SecurityReportReadStore>().GenerateAsync(September);
            Check(malformed.PeriodIncidents.Single(item => item.RuleId == VulnerabilityRules.KnownExploitedRuleId).Evidence.Count == 0,
                "Malformed, unbounded or ambiguous vulnerability evidence entered the report.");
        }
    }

    private static async Task SeedReportAlertAsync(string database, SecurityAlert alert)
    {
        await using var connection = Connection(database);
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO TrackedAlerts (AlertId,EndpointId,EndpointName,RuleId,Title,Severity,Status,
                FirstObservedUtcTicks,LastObservedUtcTicks,CreatedUtcTicks,UpdatedUtcTicks,StatusChangedUtcTicks,
                Version,Reason,EvidenceJson,RecommendedAction)
            VALUES ($id,$endpoint,$private,$rule,$private,$severity,'open',$observed,$observed,$observed,$observed,$observed,
                1,$private,$evidence,$private);
            """;
        command.Parameters.AddWithValue("$id", Guid.NewGuid().ToString("D"));
        command.Parameters.AddWithValue("$endpoint", alert.EndpointId.ToString("D"));
        command.Parameters.AddWithValue("$private", PrivateText);
        command.Parameters.AddWithValue("$rule", alert.RuleId);
        command.Parameters.AddWithValue("$severity", alert.Severity);
        command.Parameters.AddWithValue("$observed", alert.Timestamp.UtcTicks);
        command.Parameters.AddWithValue("$evidence", JsonSerializer.Serialize(alert.Evidence));
        await command.ExecuteNonQueryAsync();
    }

    private static async Task<string> DownloadAsync(HttpClient client, string token)
    {
        using var response = await SendAsync(client, PeriodPath, "Bearer", token);
        Check(response.StatusCode == HttpStatusCode.OK, "Report download failed: " + response.StatusCode);
        Check(response.Content.Headers.ContentType?.MediaType == "text/html" &&
              response.Content.Headers.ContentDisposition?.DispositionType == "attachment" &&
              (response.Content.Headers.ContentDisposition.FileNameStar ?? response.Content.Headers.ContentDisposition.FileName?.Trim('"')) ==
                "SentinelAI-security-report-2026-09-01-2026-09-30.html",
            "Report did not return a bounded-date HTML download attachment.");
        Check(response.Headers.CacheControl?.NoStore == true && response.Headers.GetValues("X-Content-Type-Options").Single() == "nosniff" &&
              response.Headers.GetValues("Content-Security-Policy").Single().Contains("script-src 'none'", StringComparison.Ordinal),
            "Report download lost no-store, nosniff or static-content execution restrictions.");
        return await response.Content.ReadAsStringAsync();
    }

    private static async Task SeedChronologyAsync(string database, Guid endpointId)
    {
        await using var connection = Connection(database);
        await connection.OpenAsync();
        using var transaction = connection.BeginTransaction();
        var timelines = new[]
        {
            ("SA-FW-001", September.StartUtc, Now.AddHours(-1)),
            ("SA-FW-002", September.StartUtc.AddTicks(-1), September.EndExclusiveUtc.AddTicks(-1)),
            ("SA-FW-003", September.EndExclusiveUtc, Now.AddHours(-1)),
            ("SA-LOGON-001", September.StartUtc.AddDays(-27), September.StartUtc.AddDays(-26)),
            ("SA-LSA-001", September.StartUtc.AddDays(-2), September.StartUtc.AddTicks(-1)),
            ("SA-UPDATE-001", September.EndExclusiveUtc.AddTicks(-1), Now.AddHours(-1))
        };
        foreach (var (rule, first, last) in timelines)
        {
            await using var update = connection.CreateCommand();
            update.Transaction = transaction;
            update.CommandText = """
                UPDATE TrackedAlerts SET FirstObservedUtcTicks=$first, LastObservedUtcTicks=$last,
                    CreatedUtcTicks=$first, UpdatedUtcTicks=$last, StatusChangedUtcTicks=$last,
                    Severity=CASE WHEN RuleId='SA-FW-001' THEN 'critical' ELSE Severity END,
                    Title=$private, Reason=$private, RecommendedAction=$private WHERE EndpointId=$endpoint AND RuleId=$rule;
                DELETE FROM AlertStatusHistory WHERE AlertId IN
                    (SELECT AlertId FROM TrackedAlerts WHERE EndpointId=$endpoint AND RuleId=$rule);
                """;
            update.Parameters.AddWithValue("$first", first.UtcTicks);
            update.Parameters.AddWithValue("$last", last.UtcTicks);
            update.Parameters.AddWithValue("$private", PrivateText);
            update.Parameters.AddWithValue("$endpoint", endpointId.ToString("D"));
            update.Parameters.AddWithValue("$rule", rule);
            await update.ExecuteNonQueryAsync();
            await AddHistoryAsync(connection, transaction, endpointId, rule, null, "open", first);
        }
        await AddHistoryAsync(connection, transaction, endpointId, "SA-LOGON-001", "open", "resolved", September.StartUtc.AddDays(9));
        await AddHistoryAsync(connection, transaction, endpointId, "SA-LOGON-001", "resolved", "open", September.StartUtc.AddDays(10));
        await AddHistoryAsync(connection, transaction, endpointId, "SA-LOGON-001", "open", "resolved", September.StartUtc.AddDays(19));
        await AddHistoryAsync(connection, transaction, endpointId, "SA-LOGON-001", "resolved", "open", September.EndExclusiveUtc);
        for (var index = 0; index < 102; index++)
            await AddHistoryAsync(connection, transaction, endpointId, "SA-LOGON-001",
                index % 2 == 0 ? "open" : "investigating", index % 2 == 0 ? "investigating" : "open",
                September.EndExclusiveUtc.AddMinutes(index + 1));
        await using (var chronology = connection.CreateCommand())
        {
            chronology.Transaction = transaction;
            chronology.CommandText = """
                UPDATE TrackedAlerts SET StatusChangedUtcTicks=$changed, UpdatedUtcTicks=$changed, Version=107
                WHERE EndpointId=$endpoint AND RuleId='SA-LOGON-001';
                """;
            chronology.Parameters.AddWithValue("$changed", September.EndExclusiveUtc.AddMinutes(102).UtcTicks);
            chronology.Parameters.AddWithValue("$endpoint", endpointId.ToString("D"));
            await chronology.ExecuteNonQueryAsync();
        }
        await using var evidence = connection.CreateCommand();
        evidence.Transaction = transaction;
        evidence.CommandText = "UPDATE TrackedAlerts SET EvidenceJson=$evidence WHERE EndpointId=$endpoint AND RuleId='SA-FW-001';";
        evidence.Parameters.AddWithValue("$endpoint", endpointId.ToString("D"));
        evidence.Parameters.AddWithValue("$evidence", JsonSerializer.Serialize(new object[]
        {
            new { Field = "securityPosture.domainFirewallEnabled", Value = (object)false },
            new { Field = "credentials.password", Value = (object)PrivateText },
            new { Field = "raw.log", Value = (object)PrivateText }
        }));
        await evidence.ExecuteNonQueryAsync();
        await using var malformed = connection.CreateCommand();
        malformed.Transaction = transaction;
        malformed.CommandText = """
            UPDATE TrackedAlerts SET EvidenceJson=$malformed WHERE EndpointId=$endpoint AND RuleId='SA-FW-002';
            UPDATE TrackedAlerts SET EvidenceJson=$duplicates WHERE EndpointId=$endpoint AND RuleId='SA-FW-003';
            """;
        malformed.Parameters.AddWithValue("$endpoint", endpointId.ToString("D"));
        malformed.Parameters.AddWithValue("$malformed", JsonSerializer.Serialize(new[]
        {
            new { Field = "securityPosture.privateFirewallEnabled", Value = PrivateText }
        }));
        malformed.Parameters.AddWithValue("$duplicates", JsonSerializer.Serialize(new[]
        {
            new { Field = "securityPosture.publicFirewallEnabled", Value = false },
            new { Field = "securityPosture.publicFirewallEnabled", Value = true }
        }));
        await malformed.ExecuteNonQueryAsync();
        transaction.Commit();
    }

    private static async Task AddHistoryAsync(SqliteConnection connection, SqliteTransaction transaction, Guid endpoint,
        string rule, string? previous, string status, DateTimeOffset changed)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            INSERT INTO AlertStatusHistory (AlertId, PreviousStatus, Status, ChangedUtcTicks, ChangedBy)
            SELECT AlertId, $previous, $status, $ticks, $actor FROM TrackedAlerts WHERE EndpointId=$endpoint AND RuleId=$rule;
            """;
        command.Parameters.AddWithValue("$endpoint", endpoint.ToString("D"));
        command.Parameters.AddWithValue("$rule", rule);
        command.Parameters.AddWithValue("$previous", (object?)previous ?? DBNull.Value);
        command.Parameters.AddWithValue("$status", status);
        command.Parameters.AddWithValue("$ticks", changed.UtcTicks);
        command.Parameters.AddWithValue("$actor", PrivateActor);
        await command.ExecuteNonQueryAsync();
    }

    private static async Task SeedHeartbeatAsync(string database, Guid endpoint, DateTimeOffset seen)
    {
        await using var connection = Connection(database);
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = """
            INSERT OR REPLACE INTO Devices (InstallationId, LastSeenUtcTicks, HealthStatus, EnrollmentStatus)
            SELECT InstallationId, $seen, 'reporting', 'enrolled' FROM EndpointEnrollments WHERE EndpointId=$endpoint;
            """;
        command.Parameters.AddWithValue("$seen", seen.UtcTicks);
        command.Parameters.AddWithValue("$endpoint", endpoint.ToString("D"));
        await command.ExecuteNonQueryAsync();
    }

    private static async Task SeedLeaseAsync(string database)
    {
        await using var connection = Connection(database);
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = """
            INSERT OR REPLACE INTO LicenseState (Singleton,Lease,LastSuccessfulValidationUtcTicks,HighWaterUtcTicks,
                LastAttemptSucceeded,ClockRollbackDetected) VALUES (1,$lease,NULL,$now,0,0);
            """;
        command.Parameters.AddWithValue("$lease", PrivateLease);
        command.Parameters.AddWithValue("$now", Now.UtcTicks);
        await command.ExecuteNonQueryAsync();
    }

    private static async Task SeedRiskHistoryAsync(string database)
    {
        await using var connection = Connection(database);
        await connection.OpenAsync();
        using var transaction = connection.BeginTransaction();
        var captures = new ReportRiskMeasurement[]
        {
            new(Now.AddDays(-91), 1, 1m, OutsidePeriodPolicy, OutsidePeriodFingerprint),
            new(September.StartUtc.AddTicks(-1), 1, 1m, OutsidePeriodPolicy, OutsidePeriodFingerprint),
            new(September.StartUtc, 5, 4.625m, EarlierPolicy, EarlierFingerprint),
            new(September.EndExclusiveUtc.AddTicks(-1), 100, 109.625m, LaterPolicy, LaterFingerprint),
            new(September.EndExclusiveUtc, 1, 1m, OutsidePeriodPolicy, OutsidePeriodFingerprint),
            new(Now.AddHours(RiskHistoryContract.CaptureIntervalHours), 1, 1m, OutsidePeriodPolicy, OutsidePeriodFingerprint)
        };
        foreach (var capture in captures)
        {
            await using var command = connection.CreateCommand();
            command.Transaction = transaction;
            command.CommandText = """
                INSERT OR IGNORE INTO RiskHistoryPolicies (Fingerprint, Version, CanonicalJson)
                VALUES ($fingerprint, $version, '{}');
                INSERT INTO RiskHistoryCaptures (Bucket, CapturedUtcTicks, Score, RawScore, PolicyFingerprint,
                    ComparedWithUtcTicks, CausesJson, PrincipalRuleIdsJson, EndpointCount, GoverningEndpointId, FleetFingerprint)
                VALUES ($bucket, $ticks, $score, $raw, $fingerprint, NULL, '["firstCapture"]', $rules, 1, $endpoint, $fleet);
                INSERT INTO RiskHistoryEndpointPoints (Bucket, EndpointId, Score, RawScore, ComparedWithUtcTicks,
                    CausesJson, PrincipalRuleIdsJson)
                VALUES ($bucket, $endpoint, $score, $raw, NULL, '["firstCapture"]', $rules);
                """;
            command.Parameters.AddWithValue("$bucket", capture.CapturedUtc.UtcTicks / TimeSpan.FromHours(RiskHistoryContract.CaptureIntervalHours).Ticks);
            command.Parameters.AddWithValue("$ticks", capture.CapturedUtc.UtcTicks);
            command.Parameters.AddWithValue("$score", capture.Score);
            command.Parameters.AddWithValue("$raw", capture.RawScore.ToString(CultureInfo.InvariantCulture));
            command.Parameters.AddWithValue("$fingerprint", capture.PolicyFingerprint);
            command.Parameters.AddWithValue("$version", capture.PolicyVersion);
            command.Parameters.AddWithValue("$rules", JsonSerializer.Serialize(new[] { HistoryOnlyRule }));
            command.Parameters.AddWithValue("$endpoint", HistoryOnlyEndpoint);
            command.Parameters.AddWithValue("$fleet", OutsidePeriodFingerprint);
            await command.ExecuteNonQueryAsync();
        }
        transaction.Commit();
    }

    private static async Task VerifyCapacityAsync(WebApplication app, HttpClient client, string token)
    {
        await using var connection = Connection(app.Services.GetRequiredService<AdminStore>().DatabasePath);
        await connection.OpenAsync();
        using var transaction = connection.BeginTransaction();
        // Synthetic enrolled rows exercise the actual work cap without changing enrollment or API limits.
        for (var index = 4; index < 1001; index++)
        {
            await using var command = connection.CreateCommand();
            command.Transaction = transaction;
            command.CommandText = """
                INSERT INTO EndpointEnrollments (InstallationId,EndpointId,CoreInstallationId,OrganizationId,CredentialHash)
                SELECT $installation,$endpoint,CoreInstallationId,OrganizationId,$hash FROM CoreIdentity;
                """;
            command.Parameters.AddWithValue("$installation", Guid.NewGuid().ToString("D"));
            command.Parameters.AddWithValue("$endpoint", Guid.NewGuid().ToString("D"));
            command.Parameters.AddWithValue("$hash", new byte[32]);
            await command.ExecuteNonQueryAsync();
        }
        transaction.Commit();
        using var response = await SendAsync(client, PeriodPath, "Bearer", token);
        Check(response.StatusCode == HttpStatusCode.UnprocessableEntity,
            "Report silently truncated or attempted unlimited work above the enrolled endpoint capacity.");

        // Restore the valid endpoint count so the independent tracked-alert cap is exercised.
        await using var alerts = connection.CreateCommand();
        alerts.CommandText = """
            DELETE FROM EndpointEnrollments WHERE CredentialHash=$hash;
            WITH RECURSIVE items(number) AS (SELECT 1 UNION ALL SELECT number+1 FROM items WHERE number<13001)
            INSERT INTO TrackedAlerts (AlertId,EndpointId,EndpointName,RuleId,Title,Severity,Status,
                FirstObservedUtcTicks,LastObservedUtcTicks,CreatedUtcTicks,UpdatedUtcTicks,StatusChangedUtcTicks,
                Version,Reason,EvidenceJson,RecommendedAction)
            SELECT printf('00000000-0000-0000-0001-%012d',number),
                (SELECT EndpointId FROM EndpointEnrollments ORDER BY EndpointId LIMIT 1),
                'synthetic-capacity-endpoint','synthetic-capacity-rule-'||number,'synthetic finding','low','open',
                $now,$now,$now,$now,$now,1,'synthetic evidence','[]','synthetic action' FROM items;
            """;
        alerts.Parameters.AddWithValue("$hash", new byte[32]);
        alerts.Parameters.AddWithValue("$now", Now.UtcTicks);
        await alerts.ExecuteNonQueryAsync();
        using var tooManyAlerts = await SendAsync(client, PeriodPath, "Bearer", token);
        Check(tooManyAlerts.StatusCode == HttpStatusCode.UnprocessableEntity,
            "Report silently truncated or attempted unlimited work above the tracked-alert capacity.");
    }

    private static async Task VerifyRemoteReportsAsync(HttpClient client, string token, SecurityReport report)
    {
        using var cleartext = await SendAsync(client, PeriodPath, "Bearer", token, remoteScheme: "http");
        Check(cleartext.StatusCode == HttpStatusCode.Forbidden, "Core exposed a security report over remote cleartext HTTP.");

        using var secure = await SendAsync(client, PeriodPath, "Bearer", token, remoteScheme: "https");
        Check(secure.StatusCode == HttpStatusCode.OK && secure.Headers.CacheControl?.NoStore == true &&
              secure.Content.Headers.ContentDisposition?.DispositionType == "attachment",
            "The administrator could not download a no-store report over remote HTTPS.");
        var html = await secure.Content.ReadAsStringAsync();
        Check(html == SecurityReportRenderer.Render(report with { OrganizationRiskHistory = null }) &&
              !html.Contains("Retained organization risk measurements", StringComparison.Ordinal) &&
              !html.Contains(EarlierFingerprint, StringComparison.Ordinal) && !html.Contains(LaterFingerprint, StringComparison.Ordinal),
            "A remote HTTPS report included loopback-only risk history or changed the current report.");
    }

    private static async Task VerifyPilotReportsAsync(HttpClient client, string token)
    {
        using (var anonymous = await client.GetAsync(PilotPath + "technical"))
            Check(anonymous.StatusCode == HttpStatusCode.Unauthorized && anonymous.Headers.CacheControl?.NoStore == true,
                "Pilot report access did not require a local administrator session.");
        using (var remote = await SendAsync(client, PilotPath + "technical", "Bearer", token, remoteScheme: "https"))
            Check(remote.StatusCode == HttpStatusCode.Forbidden, "Remote HTTPS exposed pilot outcome evidence.");

        foreach (var invalid in new[]
                 {
                     PilotPath + "unknown", PilotPath + "technical&variant=technical", PilotPath + "technical&limit=1",
                     (PilotPath + "technical").Replace("2026-09-07", "2026-09-24", StringComparison.Ordinal),
                     (PilotPath + "technical").Replace("2026-09-01", "2026-06-01", StringComparison.Ordinal),
                     (PilotPath + "technical").Replace("2026-09-24", "2026-9-24", StringComparison.Ordinal)
                 })
        {
            using var invalidResponse = await SendAsync(client, invalid, "Bearer", token);
            Check(invalidResponse.StatusCode == HttpStatusCode.BadRequest, "Pilot report accepted invalid query parameters.");
        }

        using var executive = await SendAsync(client, PilotPath + "executive", "Bearer", token);
        using var technical = await SendAsync(client, PilotPath + "technical", "Bearer", token);
        foreach (var (response, variant) in new[] { (executive, "executive"), (technical, "technical") })
            Check(response.StatusCode == HttpStatusCode.OK && response.Headers.CacheControl?.NoStore == true &&
                  response.Headers.TryGetValues("Content-Security-Policy", out var csp) && csp.Single().Contains("script-src 'none'", StringComparison.Ordinal) &&
                  response.Headers.GetValues("X-Content-Type-Options").Single() == "nosniff" &&
                  response.Content.Headers.ContentType is { MediaType: "text/html", CharSet: "utf-8" } &&
                  response.Content.Headers.ContentDisposition is { DispositionType: "attachment" } disposition &&
                  disposition.FileNameStar == $"sentinelai-pilot-{variant}-2026-09-01_2026-09-07-2026-09-24_2026-09-30.html",
                "Pilot report did not use the bounded local HTML attachment contract.");

        var management = await executive.Content.ReadAsStringAsync();
        var detail = await technical.Content.ReadAsStringAsync();
        Check(management.Contains("management report", StringComparison.Ordinal) &&
              management.Contains("The recorded scoring policy changed.", StringComparison.Ordinal) &&
              !management.Contains("Baseline verification details", StringComparison.Ordinal) &&
              !management.Contains(LaterFingerprint, StringComparison.Ordinal),
            "Management report lost the policy comparison context or included technical details.");
        Check(detail.Contains("technical report", StringComparison.Ordinal) &&
              detail.Contains("Baseline verification details", StringComparison.Ordinal) &&
              detail.Contains(LaterFingerprint, StringComparison.Ordinal) &&
              detail.Contains("&lt;img", StringComparison.Ordinal) && !detail.Contains("<img", StringComparison.Ordinal) &&
              !detail.Contains(HostileName, StringComparison.Ordinal) && !detail.Contains(PrivateActor, StringComparison.Ordinal) &&
              !detail.Contains("Highest raw score in shared cohort", StringComparison.Ordinal),
            "Technical report did not encode stored fields or suppress cross-policy score changes.");

        Check(await SetLanguageAsync(client, token, "pl"), "Could not set Polish for the pilot report fixture.");
        using (var localized = await SendAsync(client, PilotPath + "executive", "Bearer", token))
            Check((await localized.Content.ReadAsStringAsync()).Contains("Wyniki pilota SentinelAI", StringComparison.Ordinal),
                "Pilot report did not follow the installation language.");
        Check(await SetLanguageAsync(client, token, "en"), "Could not restore English after the pilot report fixture.");
    }

    private static void VerifyPilotEvidenceHtml()
    {
        var endpoint = Guid.Parse(HistoryOnlyEndpoint);
        var alert = Guid.Parse("2bec82d2-8e50-4050-bc19-adc4ba5279ba");
        var observed = Now.AddMinutes(-11);
        var verification = new PilotVerificationRow(alert, endpoint, "SA-LSA-001", "verified",
            observed.AddMinutes(-5), observed, observed.AddMinutes(1));
        var baseline = new PilotReportWindow(September, 2,
            new(September.EndExclusiveUtc.AddMinutes(-5), 1, 9, 9m, EarlierPolicy, EarlierFingerprint),
            new(0, 0, 0, 0, 0, 0, 0, []));
        var evaluationStart = September.To.AddDays(1);
        var evaluation = new PilotReportWindow(new(evaluationStart, evaluationStart.AddDays(1)), 4,
            new(observed, 1, 3, 3.125m, EarlierPolicy, EarlierFingerprint), new(1, 0, 0, 0, 0, 0, 0, [verification]));
        var report = new PilotOutcomeReport(Now, baseline, evaluation,
            new("comparable", null, 1, 0, 0, 9m, 3.125m, 1, 0, 0, [new(endpoint, 9m, 3.125m)]));

        var executive = SecurityReportRenderer.RenderPilot(report, technical: false);
        var technical = SecurityReportRenderer.RenderPilot(report, technical: true);
        Check(executive.Contains("<td>Confirmed by evidence</td><td>0</td><td>1</td>", StringComparison.Ordinal) &&
              !executive.Contains(endpoint.ToString("D"), StringComparison.Ordinal) && !executive.Contains(alert.ToString("D"), StringComparison.Ordinal),
            "Management report lost the verified aggregate or exposed a tracked identity.");
        Check(technical.Contains($"<td>{endpoint:D}</td><td>9</td><td>3.125</td><td>-5.875</td>", StringComparison.Ordinal) &&
              technical.Contains($"<td>{alert:D}</td><td>SA-LSA-001</td><td>Inventory</td><td>Confirmed by evidence</td>", StringComparison.Ordinal) &&
              technical.Contains("2026-10-02T11:49:00.0000000Z", StringComparison.Ordinal),
            "Technical report lost the paired score, evidence source, timestamp or tracked identifiers.");
    }

    private static WebApplication Build(string directory, OfflineGateway gateway) => CoreHost.Build(
        [$"--SentinelAI:DataDirectory={directory}"], false, builder =>
        {
            builder.Logging.ClearProviders();
            builder.Services.AddSingleton<TimeProvider>(new FixedTime());
            builder.Services.AddSingleton<IAiGatewayClient>(gateway);
            builder.Services.AddSingleton<ILicenseLeaseClient>(new OfflineLicenseClient());
        }, configureBeforeAuthentication: application => application.Use((context, next) =>
        {
            var scheme = context.Request.Headers[SyntheticRemoteSchemeHeader].ToString();
            if (scheme is "http" or "https")
            {
                context.Connection.RemoteIpAddress = IPAddress.Parse("192.0.2.13");
                context.Request.Scheme = scheme;
            }
            return next(context);
        }));

    private static async Task<HttpClient> StartAsync(WebApplication app)
    {
        app.Urls.Clear();
        app.Urls.Add("http://127.0.0.1:0");
        await app.StartAsync();
        return new HttpClient(new HttpClientHandler { UseProxy = false })
            { BaseAddress = new Uri(app.Urls.Single()), Timeout = TimeSpan.FromSeconds(30) };
    }

    private static async Task<string> LoginAsync(HttpClient client, string username, string password)
    {
        using var response = await client.PostAsJsonAsync("/api/auth/login", new { username, password });
        Check(response.StatusCode == HttpStatusCode.OK, "The synthetic report administrator could not sign in.");
        using var data = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        return data.RootElement.GetProperty("accessToken").GetString()!;
    }

    private static async Task<EnrollmentResponse> EnrollAsync(WebApplication app)
    {
        var store = app.Services.GetRequiredService<EnrollmentStore>();
        var token = await store.IssueTokenAsync();
        var result = await store.TryEnrollAsync(new EnrollmentRequest(Guid.NewGuid(), token.Token));
        return result.Response ?? throw new InvalidOperationException("Could not enroll a synthetic report endpoint.");
    }

    private static InventoryReport Inventory(Guid endpoint) => new(endpoint, Now.AddHours(-1), "synthetic-report-test",
        "synthetic-report-endpoint", "Windows 11", "10.0.26100.1000", "X64", new("Synthetic CPU", 4), null, [],
        new(true, true, true, new WindowsSecurityConfiguration(UacEnabled: true, AdminConsentPromptBehavior: 5,
            RdpEnabled: false, Smb1ServerEnabled: false, SmbInsecureGuestLogonsAllowed: false,
            AutomaticAdminLogonEnabled: false, LsaProtectionEnabled: true, AutomaticUpdatesDisabled: false)));

    private static async Task UploadAsync(HttpClient client, EnrollmentResponse agent, InventoryReport inventory)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/agent/inventory") { Content = JsonContent.Create(inventory) };
        request.Headers.Authorization = new AuthenticationHeaderValue("SentinelAgent", $"{agent.EndpointId:D}.{agent.AgentCredential}");
        using var response = await client.SendAsync(request);
        Check(response.StatusCode == HttpStatusCode.NoContent, "The synthetic report inventory was rejected.");
    }

    private static async Task<HttpResponseMessage> SendAsync(HttpClient client, string path, string scheme, string token,
        string? remoteScheme = null)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, path);
        request.Headers.Authorization = new AuthenticationHeaderValue(scheme, token);
        if (remoteScheme is not null) request.Headers.Add(SyntheticRemoteSchemeHeader, remoteScheme);
        return await client.SendAsync(request);
    }

    private static async Task<JsonDocument> ReadAsync(HttpClient client, string path, string token)
    {
        using var response = await SendAsync(client, path, "Bearer", token);
        Check(response.StatusCode == HttpStatusCode.OK, "The report fixture could not read local state: " + path);
        return JsonDocument.Parse(await response.Content.ReadAsStringAsync());
    }

    private static SqliteConnection Connection(string path) => new(new SqliteConnectionStringBuilder
        { DataSource = path, Mode = SqliteOpenMode.ReadWrite, DefaultTimeout = 30 }.ToString());

    private static async Task<string> ScalarAsync(string database, string query)
    {
        await using var connection = Connection(database);
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = query;
        return (string)(await command.ExecuteScalarAsync())!;
    }

    private static void Check(bool condition, string message)
    {
        assertions++;
        if (!condition) throw new InvalidOperationException(message);
    }

    private sealed class FixedTime : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed class OfflineGateway : IAiGatewayClient
    {
        public bool Configured => true;
        public int Requests { get; private set; }
        public Task<AiExplanationResponse?> ExplainAsync(AiAlertContext context, CancellationToken cancellationToken = default)
        {
            Requests++;
            throw new InvalidOperationException("Offline reports must never call the AI Gateway.");
        }
    }

    private sealed class OfflineLicenseClient : ILicenseLeaseClient
    {
        public bool Configured => false;
        public Task<string?> FetchAsync(CoreIdentity identity, CancellationToken cancellationToken = default) =>
            throw new InvalidOperationException("Offline reports must never contact a license issuer.");
    }
}
