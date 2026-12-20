# Deterministic risk scoring v1

`RiskScorer` has no clock, database, telemetry collection, network or AI dependency. Core supplies the evaluation time, one tracked alert per endpoint/rule, the latest inventory timestamp, and the declared endpoint context. The calculation is a prioritization policy over tracked findings. A zero score does not establish effective protection or telemetry completeness.

## Formula

For each alert:

```text
beforeMitigation = severityPoints × confidence × assetMultiplier × exposureMultiplier × ageMultiplier
contribution = beforeMitigation × remainingRisk
mitigationReduction = beforeMitigation − contribution

baseCorrelationBonus = min(max(distinctEligibleGroups − 1, 0) × pointsPerExtraGroup, maximumBaseBonus)
correlationBonus = baseCorrelationBonus × assetMultiplier × exposureMultiplier
rawEndpointScore = sum(contribution) + correlationBonus
endpointScore = roundAwayFromZero(clamp(rawEndpointScore, 0, 100))
organizationScore = maximum(endpointScore); empty organization = 0
```

Arithmetic uses decimals and rounds only the final endpoint score. Raw points and saturation remain visible, including positive raw values below 0.5 that display as zero. Zero can also reflect resolved or deliberately discounted findings and missing observations; it is not proof of endpoint safety. Organization scoring uses the maximum so healthy or unobserved endpoints cannot dilute an endpoint with critical findings. The API returns one stable representative of the highest-score endpoints, their total count, and whether the IDs were truncated.

## Central policy defaults

These are explicit v1 policy choices, not fitted probabilities or guarantees. `ScoringPolicy` can be supplied at construction, and the scorer copies it into an immutable validated `Policy` snapshot. Core exposes that snapshot and can bind overrides from `SentinelAI:RiskScoring:Policy`.

| Factor | Default |
| --- | --- |
| Severity points | info 1; low 5; medium 15; high 25; critical 50 |
| Detection confidence weight | 1; per-rule overrides from 0 to 1 (defaults for four event rules) |
| Asset criticality | low 0.75; standard 1; high 1.5; critical 2 |
| Exposure | isolated 0.75; internal 1; internet 1.5; unknown 1 |
| Fresh observation age | at most 7 days: 1 |
| Aging observation age | more than 7, at most 30 days: 0.75 |
| Old observation age | more than 30 days: 0.5 |
| Remaining risk | open, investigating, accepted: 1; resolved: 0 |
| Correlation | 5 points per extra distinct eligible group; base bonus capped at 20 |
| Endpoint score scale | fixed 0–100 |

The default confidence of 1 means the configured weight for an explicit reported configuration finding. It is not statistical confidence that runtime protection is ineffective. Per-rule confidence overrides are identified in each contribution; a deliberate zero override contributes no points and cannot earn correlation points.

The context defaults to asset `standard` and exposure `unknown`, each labeled `policyDefault`. Operator declarations are labeled `userDeclared` independently for asset and exposure. Registry settings, hostname, RDP enablement and firewall posture do not establish Internet exposure or asset importance. Configuration does not execute remediation.

Open, Investigating and Accepted are all risk-bearing. Acceptance is acknowledgement of a finding, not evidence of remediation. Resolved contributes zero, and a later positive observation can reopen the persisted alert through Core's existing lifecycle. This status mapping is fixed and validated; overrides contradicting it fail startup. Age never closes or erases a tracked finding. Time since the last positive observation, rather than first observation, determines age; future clock skew clamps age to zero and is flagged.

## Correlation

Correlation requires positive weighted contribution, an unresolved alert, observation age within the fresh window, and, for configuration findings, exact equality between its last-positive timestamp and the latest inventory timestamp. Historical configuration positives that were not reconfirmed by that snapshot remain individually scored but cannot correlate. A missing snapshot disables correlation for configuration findings. The known rules map to seven groups: FW, UAC, RDP, SMB, LOGON, LSA and UPDATE. Multiple firewall profiles or RDP settings are one group each. Unknown rule IDs receive no group unless policy explicitly maps them.

Endpoint telemetry findings (`ScoringAlert.TelemetryDetection`) are confirmed only by the endpoint's latest telemetry report (`TelemetrySnapshotUtc`), never by the inventory snapshot. Their default groups are AV (SA-AV-001), DISK (SA-DISK-001), FW (SA-SVC-001, shared with the firewall profile rules) and LOGGING (SA-SVC-002), with default confidence. See [endpoint telemetry](../docs/ENDPOINT-TELEMETRY.md).

Runtime event detections (`ScoringAlert.EventDetection`) are evidenced by the event itself, so they correlate while fresh without the inventory snapshot condition, and their contributions report `latestSnapshotConfirmed: false`. Their default groups are EVT-AUTH, EVT-MALWARE, EVT-DEFENSE, EVT-EXECUTION and EVT-PERSISTENCE. Rules that commonly match benign activity have default confidence overrides: 0.5 for SA-EVT-LOGON-001, SA-EVT-PS-001 and SA-EVT-PERSIST-003, and 0.75 for SA-EVT-PROT-003. See [runtime event detections](../docs/EVENT-RULES.md).

The **base** cap applies before asset/exposure. With critical asset (2) and declared Internet exposure (1.5), a capped base bonus of 20 becomes 60 final points. Both values are exposed; the overall endpoint still caps at 100. This models correlated posture observations and detections, not evidence of an attack sequence.

## Examples

- One fresh High/Open finding with default context: `25 × 1 × 1 × 1 × 1 × 1 = 25`.
- Two fresh Medium/Open findings in distinct groups confirmed by the latest snapshot: `15 + 15 + 5 = 35`.
- The same two findings in one group: `15 + 15 = 30`.
- A High finding with confidence 0.5, critical asset, Internet exposure and age 10 days: `25 × 0.5 × 2 × 1.5 × 0.75 = 28.125`, displayed score 28.
- Resolving that finding reduces its contribution to 0. Accepting it preserves 28.125.
- A fresh Critical finding on a critical Internet-exposed asset: raw 150, score 100, `saturated=true`.

## Validation and limits

Severity weights are positive, nondecreasing by severity and at most 100. Asset and exposure multipliers are positive and at most 10, ordered by criticality and from isolated to internal to Internet. Unknown exposure remains its explicitly configured label, not an inferred trust category. Default confidence is positive and at most 1; per-rule confidence is 0–1. Age thresholds satisfy `1 <= freshDays < agingDays <= 3650`; age weights satisfy `1 >= aging >= old > 0`. Correlation rate and base cap are 0–100. All expected severity/context/status keys must exist; unexpected keys and unknown input labels are rejected. The score scale is always 100. These bounds limit invalid configuration and keep policy review explicit.

One endpoint cannot be scored twice in an organization input, and an endpoint cannot contain duplicate alert IDs or rule IDs. Contributions and representative endpoints have stable ordering. Each contribution exposes its factor values, age and clock-skew flag, points before mitigation, mitigation reduction, current-snapshot confirmation, group and correlation eligibility. Core separately explains inventory coverage and freshness; this library does not infer missing telemetry or unimplemented posture signals.

## Minimum visible risk

Core validates the combined policy at startup and when an administrator edits [organization risk policy](../docs/SECURITY-PROFILES.md#organization-risk-policy) in Desktop. At least one built-in configuration, event or telemetry rule must produce a displayed score of 1 or more as a single fresh open finding on a standard asset with unknown exposure. Exactly 0.5 raw points rounds to 1. This check uses the installed rule catalog so a positive default confidence cannot mask zero overrides for every local rule. Neither a correlation bonus nor an optional vulnerability feed counts toward this minimum.

Individual zero-confidence overrides and small contributions remain possible. A passing policy does not guarantee a nonzero score for each device or detection. If Core rejects a policy, review the rule overrides, severity weights and default context multipliers together.
