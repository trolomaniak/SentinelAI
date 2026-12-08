using System.Globalization;
using SentinelAI.Core.Persistence;
using SentinelAI.Localization;

namespace SentinelAI.Core.Reports;

public static partial class SecurityReportRenderer
{
    internal static string RenderPilot(PilotOutcomeReport report, bool technical, UiLanguage language = UiLanguage.English) =>
        new Page(language).RenderPilot(report, technical);

    private sealed partial class Page
    {
        internal string RenderPilot(PilotOutcomeReport report, bool technical)
        {
            BeginReport(technical ? T("SentinelAI pilot outcomes — technical report") : T("SentinelAI pilot outcomes — management report"));
            var baseline = report.Baseline;
            var comparison = report.Comparison;
            var risk = report.Risk;
            _html.Append("<dl>");
            Definition(T("Baseline period"), PilotPeriod(baseline.Period));
            Definition(T("Evaluation period"), PilotPeriod(comparison.Period));
            Definition(T("Generated / current state evaluated at (UTC)"), Utc(report.GeneratedUtc));
            _html.Append("</dl>");

            Heading(T("Confirmed remediation checks"));
            Paragraph(T("A check counts as confirmed when a fresh endpoint observation collected and received after the request explicitly meets the required control."));
            Paragraph(T("Each period groups retained requests by computer and control. The latest request for each control in that period is assessed at generation. The same control can appear in both periods."));
            var firstCheck = baseline.Verification;
            var lastCheck = comparison.Verification;
            StartPilotTable(T("Verification status"));
            PilotRow(T("Retained requested checks"), firstCheck.Total, lastCheck.Total);
            PilotRow(T("Confirmed by evidence"), firstCheck.Verified, lastCheck.Verified);
            PilotRow(PilotVerificationStatus("detected"), firstCheck.Detected, lastCheck.Detected);
            PilotRow(PilotVerificationStatus("waiting"), firstCheck.Waiting, lastCheck.Waiting);
            PilotRow(PilotVerificationStatus("stale"), firstCheck.Stale, lastCheck.Stale);
            PilotRow(PilotVerificationStatus("unknown"), firstCheck.Unknown, lastCheck.Unknown);
            PilotRow(PilotVerificationStatus("unavailable"), firstCheck.Unavailable, lastCheck.Unavailable);
            PilotRow(PilotVerificationStatus("unsupported"), firstCheck.Unsupported, lastCheck.Unsupported);
            EndTable();
            if (firstCheck.Verified == 0 && lastCheck.Verified == 0)
                Paragraph(T("There are no retained requests with current evidence confirming a repair for the selected periods."));
            Paragraph(T("Only the latest source observations are retained. Earlier confirmations can become unavailable if observations expire, the control changes again, a case link is removed or a backup is restored."));
            if (report.LatestRestoreUtc is { } latestRestore)
                Paragraph(F("Verification requires evidence collected after the restore recorded at {0}.", Utc(latestRestore)));

            Heading(T("Recorded risk comparison"));
            Paragraph(T("The comparison uses the latest actual measurement retained in each period. Missing measurements can reflect downtime or retention limits."));
            StartPilotTable(T("Risk measurement"));
            Row(T("Latest recorded measurement (UTC)"), Utc(baseline.LatestCapture?.CapturedUtc), Utc(comparison.LatestCapture?.CapturedUtc));
            PilotRow(T("Retained measurements"), baseline.CaptureCount, comparison.CaptureCount);
            PilotRow(T("Computers in the measurement"), baseline.LatestCapture?.EndpointCount, comparison.LatestCapture?.EndpointCount);
            PilotRow(T("Recorded organization score (0–100)"), DisplayedRisk(baseline.LatestCapture), DisplayedRisk(comparison.LatestCapture));
            Row(T("Policy version"), baseline.LatestCapture?.PolicyVersion ?? T("Not reported"),
                comparison.LatestCapture?.PolicyVersion ?? T("Not reported"));
            if (technical)
                Row(T("Policy fingerprint (SHA-256)"), baseline.LatestCapture?.PolicyFingerprint ?? T("Not reported"),
                    comparison.LatestCapture?.PolicyFingerprint ?? T("Not reported"));
            EndTable();

            if (risk.RestoreUtc is { } restore)
                Paragraph(F("A restore was recorded at {0} at or after the baseline measurement.", Utc(restore)));
            if (risk.SharedEndpointCount is { } shared)
                Paragraph(F("The two measurements share {0} computer identities. {1} occur only in the baseline and {2} only in the evaluation.",
                    Number(shared), PilotValue(risk.BaselineOnlyCount), PilotValue(risk.ComparisonOnlyCount)));
            Paragraph(PilotRiskStatus(risk.Status));
            if (risk.Status == "comparable")
            {
                StartPilotTable(T("Computers present in both measurements"));
                PilotRow(T("Highest raw score in shared cohort"), risk.BaselineMaximumRawScore, risk.ComparisonMaximumRawScore);
                EndTable();
                Paragraph(F("Among those computers, {0} had a lower raw score, {1} stayed at the same score and {2} had a higher score.",
                    PilotValue(risk.LowerCount), PilotValue(risk.EqualCount), PilotValue(risk.HigherCount)));
            }
            Paragraph(T("Risk score changes can reflect coverage, the age of observations, declared criticality and operator decisions. Confirmed remediation above requires explicit endpoint evidence."));

            if (technical)
            {
                RenderPilotPairs(risk);
                RenderPilotChecks(T("Baseline verification details"), firstCheck);
                RenderPilotChecks(T("Evaluation verification details"), lastCheck);
            }

            Paragraph(technical
                ? T("Technical details contain computer and tracked alert identifiers, rule identifiers and evidence timestamps.")
                : T("The management report contains aggregate counts and measurement times."));
            return FinishReport();
        }

        private void RenderPilotPairs(PilotRiskComparison risk)
        {
            if (risk.Status != "comparable") return;
            Heading(T("Matched computer measurements"));
            Paragraph(F("Showing {0} of {1} matched computers.", Number(risk.Pairs.Count), PilotValue(risk.SharedEndpointCount)));
            StartTable(T("Computer ID"), T("Baseline raw score"), T("Evaluation raw score"), T("Raw score change"));
            foreach (var pair in risk.Pairs)
                Row(pair.EndpointId.ToString("D"), Number(pair.BaselineRawScore), Number(pair.ComparisonRawScore),
                    (pair.ComparisonRawScore - pair.BaselineRawScore).ToString("+0.############################;-0.############################;0", CultureInfo.InvariantCulture));
            EndTable();
        }

        private void RenderPilotChecks(string title, PilotVerificationSummary checks)
        {
            Heading(title);
            if (checks.Total == 0)
            {
                Paragraph(T("No retained requests for this period."));
                return;
            }
            Paragraph(F("Showing {0} of {1} retained requested checks.", Number(checks.Details.Count), Number(checks.Total)));
            StartTable(T("Computer ID"), T("Alert ID"), T("Rule ID"), T("Evidence source"), T("Verification status"), T("Requested (UTC)"),
                T("Evidence collected (UTC)"), T("Evidence received (UTC)"));
            foreach (var row in checks.Details)
                Row(row.EndpointId?.ToString("D") ?? T("Not reported"), row.AlertId.ToString("D"),
                    row.RuleId ?? T("Not reported"), PilotEvidenceSource(row.RuleId), PilotVerificationStatus(row.Status),
                    Utc(row.RequestedUtc), Utc(row.CollectedUtc), Utc(row.ReceivedUtc));
            EndTable();
        }

        private string PilotRiskStatus(string status) => status switch
        {
            "comparable" => T("The shared computers have measurements under the same recorded scoring policy."),
            "policyChanged" => T("The recorded scoring policy changed. Each period shows its own measurements."),
            "restored" => T("The restore marks a break in the measurement record. Each period shows its own measurements."),
            "noSharedEndpoints" => T("The selected measurements have no computer identities in common."),
            _ => T("A retained risk measurement is missing from one or both periods.")
        };

        private string PilotVerificationStatus(string status) => status switch
        {
            "verified" => T("Confirmed by evidence"),
            "detected" => T("Control still unmet"),
            "waiting" => T("Waiting for newer evidence"),
            "stale" => T("Evidence too old"),
            "unknown" => T("Control state unknown"),
            "unavailable" => T("Device or target unavailable"),
            _ => T("Unsupported verification")
        };

        private string PilotEvidenceSource(string? ruleId)
        {
            if (ruleId is not null && WindowsControlObservations.IsInventoryRule(ruleId)) return T("Inventory");
            if (ruleId is not null && WindowsControlObservations.IsTelemetryRule(ruleId)) return T("Endpoint telemetry");
            return T("Not reported");
        }

        private void StartPilotTable(string metric) => StartTable(metric, T("Baseline period"), T("Evaluation period"));
        private void PilotRow(string metric, IFormattable? first, IFormattable? last) => Row(metric, PilotValue(first), PilotValue(last));
        private string PilotValue(IFormattable? value) => value is null ? T("Not reported") : Number(value);
        private static int? DisplayedRisk(PilotRiskCapture? capture) => capture is { EndpointCount: > 0 } ? capture.Score : null;
        private string PilotPeriod(ReportPeriod period) => F("{0} through {1} (inclusive UTC dates)", Date(period.From), Date(period.To));
    }
}
