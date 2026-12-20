# Security profiles and exceptions

Open **Security profiles** in Desktop. Create a named profile with the Windows controls you need and assign enrolled computers to it. Each computer has one profile at a time. The computers assigned to a profile form its cohort. To move a computer, remove it from its current profile and assign the new one. An empty profile can be archived and reopened.

The profile displays each requirement and its latest measured state for the selected computer. **Met** and **Unmet** require an explicit observation. **Unknown** covers missing, incomplete or untrusted data. **Stale** means a timestamped observation has aged past its freshness window. The list identifies retired computers and keeps their assignments visible for cleanup.

The supported controls are firewall profiles, UAC, RDP, SMB, automatic logon, LSA protection, automatic Windows Update policy, Windows Security Center antivirus health, operating-system volume BitLocker and the observed Defender Firewall and Windows Event Log services. Core uses the configured inventory freshness window (12 hours by default) and a 3-hour telemetry window. Observations must have a trusted receipt time with collection no later than receipt.

## Organization risk policy

As an administrator, open **Security profiles** on the profile list, expand **Organization risk policy** and select **Load risk policy**. Choose a factor, check its current and baseline values, enter a weight and record the reason for the change in up to 300 characters. Select **Save weight** to apply it across the organization. **Restore baseline** removes the selected override and requires a reason. If another administrator has changed the policy, reload it and review their change before trying again.

| Factor | Meaning | Allowed values |
| --- | --- | --- |
| `severity.<level>` | Base points per finding | Above 0 through 100, ordered by severity |
| `asset.<criticality>` | Multiplier for computers with that criticality | Above 0 through 10, ordered by criticality |
| `exposure.<label>` | Multiplier for that exposure | Above 0 through 10, ordered from isolated through internet, with unknown set separately |
| `confidence.<rule ID>` | Evidence weight for a supported rule | 0 through 1 |
| `correlation.points`, `correlation.cap` | Points per extra group and maximum base bonus | 0 through 100 |

These settings change the weights for existing computer labels. A zero confidence weight can remove a rule's individual contribution. Core validates the [whole policy](../scoring/README.md#minimum-visible-risk) on each edit and at startup. Live scores, subsequent history captures and newly generated reports use the saved policy. Past measurements keep their original scores and policy fingerprints.

Overrides persist in the Core database on top of the installation's `SentinelAI:RiskScoring:Policy` baseline. Before changing that baseline, check for conflicting overrides. If startup reports a conflict, restore the previous baseline, restart Core and use Desktop to revise the overrides.

## Time-limited exceptions

Choose a requirement for an assigned computer and enter a reason and expiry date. Include any compensating controls in the reason, such as a temporary network restriction and how it was verified. Avoid secrets and personal data. An exception begins at the recorded grant time and expires at the start of the selected date in UTC. The latest allowed expiry is 365 UTC calendar days from today. Desktop shows the grant author, date and current state. Revoking preserves the latest record and records the revoking administrator and time.

An active exception applies to one computer, profile and requirement. The measured result remains visible alongside it. Alerts, monitoring and security risk use their own evidence. Removing a requirement from the profile or unassigning its computer removes the corresponding exception. Retirement makes an otherwise active exception inactive. Backup and restore preserve profile configuration, assignments and scoped exception records.

## Change history

Desktop shows the ten latest policy edits. Core keeps up to 20,000 policy changes and 50,000 exception changes locally, including actor, UTC time and previous and new values. The exception journal also records removals caused by unassignment or removal of a requirement. The journals retain the reasons for policy changes and grants. [HTML reports](REPORTING.md) show active exceptions without the private notes or operator names.

## Local API and limits

The workspace supports up to 50 profiles, 10,000 assignments and 50,000 current exception records. A profile detail page contains up to 20 assigned computers. The picker returns up to 25 unassigned active computers and indicates when a narrower search is needed.

- `GET /api/admin/security-profiles` returns profile summaries and the control catalog. `GET /api/admin/security-profiles/candidates?q=` searches for unassigned computers by name or ID. `GET /api/admin/security-profiles/{id}` supports `offset` and `limit`.
- `POST /api/admin/security-profiles` creates a profile using the supplied ID. `PUT /api/admin/security-profiles/{id}` updates it. `PUT` on `/assignment` assigns or unassigns a computer. `PUT` on `/exception` grants or revokes the exact requirement exception.
- Every edit supplies the profile version. A stale version or a computer already assigned elsewhere returns `409`. Invalid target, expiry or capacity returns `422`. All routes require the authenticated loopback administrator and return `Cache-Control: no-store`.
- `GET /api/admin/security-profiles/policy` returns the fields, recent edits, revision and fingerprint. `PUT` at the same path accepts `expectedRevision`, `expectedFingerprint`, `key`, decimal `value` (or explicit `null` to restore the baseline) and `rationale`. A stale edit returns `409` and an invalid combination returns `422`. Audit clients opt into the `risk.policy` action with `X-SentinelAI-Audit-Policy: 1`.
