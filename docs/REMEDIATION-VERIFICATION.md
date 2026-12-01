# Remediation verification

Open **Cases and tasks** in Desktop, then open a case and link the tracked alert you want to check. Select **Request verification** beside that alert. The request records the local administrator, Core time and exact alert. Reload the case after the Agent sends new data. You can start a new check on the same alert to establish a later start time.

Case, task and alert statuses record operator decisions. The **Remediation verification** section shows the outcome for each linked alert. Requesting or reading a result leaves those workflow statuses unchanged. Core keeps one current request per linked alert. Removing the alert link removes its current request. Backups preserve requests and the retained observations they use.

## Interpreting the result

| Outcome | Meaning |
| --- | --- |
| Awaiting new data | Core is waiting for a qualifying observation of this device and rule. |
| Stale observation | A post-request observation exists and has passed its freshness window. |
| Inconclusive observation | A fresh report arrived with missing or insufficient values for the rule. |
| Finding still present | The latest qualifying report explicitly shows the condition that caused the alert. |
| Verified by observation | The latest qualifying report explicitly shows the corrected configuration or measured state for this rule. |
| Verification unavailable | The linked alert or its enrolled device is unavailable. |
| Unsupported alert | The rule does not provide direct evidence for automatic verification. |

Core verifies reported Windows configuration for firewall profiles, UAC, RDP, SMB, automatic logon, LSA protection and the automatic update policy. It also checks Windows Security Center antivirus health, operating-system volume BitLocker protection and the observed state of the Defender Firewall and Windows Event Log services. For configured settings, the result describes the reported setting. Alert rules for individual events and aggregate CVE findings remain available for investigation. Defender detection timelines continue to show reported actions.

An observation must advance the source snapshot that existed at request time. Both its collection and its accepted receipt must occur after the request, with collection no later than receipt. The observation must cover the exact enrolled device and rule and be at least as recent as the alert's latest positive observation. Core uses the configured inventory freshness window (12 hours by default) and a 3-hour telemetry window. Evidence times are UTC. A result can change when newer data arrives or the current evidence ages. Legacy inventory acquires a receipt timestamp when Core accepts a newer report.

## Local API

`GET /api/admin/response-cases/{caseId}/verification` returns one case and its current verification results from a consistent database view. `POST` to the same route takes `expectedVersion` and `alertId`. It records the request, advances the case version and returns the same workspace shape. Both routes require an authenticated loopback administrator and return `Cache-Control: no-store`. Stale edits return `409`. Unsupported, unavailable and unlinked alert targets return `422`. The existing case routes keep their response shapes.
