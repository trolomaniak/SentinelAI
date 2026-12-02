# Security profiles and exceptions

Open **Security profiles** in Desktop. Create a named profile with the Windows controls you need and assign enrolled computers to it. Each computer has one profile at a time. The computers assigned to a profile form its cohort. To move a computer, remove it from its current profile and assign the new one. An empty profile can be archived and reopened.

The profile displays each requirement and its latest measured state for the selected computer. **Met** and **Unmet** require an explicit observation. **Unknown** covers missing, incomplete or untrusted data. **Stale** means a timestamped observation has aged past its freshness window. The list identifies retired computers and keeps their assignments visible for cleanup.

The supported controls are firewall profiles, UAC, RDP, SMB, automatic logon, LSA protection, automatic Windows Update policy, Windows Security Center antivirus health, operating-system volume BitLocker and the observed Defender Firewall and Windows Event Log services. Core uses the configured inventory freshness window (12 hours by default) and a 3-hour telemetry window. Observations must have a trusted receipt time with collection no later than receipt.

## Time-limited exceptions

Choose a requirement for an assigned computer and enter a reason and expiry date. An exception begins at the recorded grant time and expires at the start of the selected date in UTC. The latest allowed expiry is 365 UTC calendar days from today. Desktop shows the grant author, date and current state. Revoking preserves the latest record and records the revoking administrator and time.

An active exception applies to one computer, profile and requirement. The measured result remains visible alongside it. Alerts, monitoring and security risk use their own evidence. Removing a requirement from the profile or unassigning its computer removes the corresponding exception. Retirement makes an otherwise active exception inactive. Backup and restore preserve profile configuration, assignments and scoped exception records.

## Local API and limits

The workspace supports up to 50 profiles, 10,000 assignments and 50,000 current exception records. A profile detail page contains up to 20 assigned computers. The picker returns up to 25 unassigned active computers and indicates when a narrower search is needed.

- `GET /api/admin/security-profiles` returns profile summaries and the control catalog. `GET /api/admin/security-profiles/candidates?q=` searches for unassigned computers by name or ID. `GET /api/admin/security-profiles/{id}` supports `offset` and `limit`.
- `POST /api/admin/security-profiles` creates a profile using the supplied ID. `PUT /api/admin/security-profiles/{id}` updates it. `PUT` on `/assignment` assigns or unassigns a computer. `PUT` on `/exception` grants or revokes the exact requirement exception.
- Every edit supplies the profile version. A stale version or a computer already assigned elsewhere returns `409`. Invalid target, expiry or capacity returns `422`. All routes require the authenticated loopback administrator and return `Cache-Control: no-store`.
