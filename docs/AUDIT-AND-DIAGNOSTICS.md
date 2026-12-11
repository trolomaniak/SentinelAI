# Audit and diagnostics

Sign in to SentinelAI Desktop as an administrator on the central computer and open **Audit and diagnostics**. Select an action and choose **Apply filter**. Use **Load earlier entries** to page back through the same filter. An entry shows the operation's UTC time, action, outcome, the authenticated operator when known, and the target type and identifier when the route supplies them. The viewer shows the operator's name or account ID and role when available.

## Reading the history

Core records a start entry before executing an operation in the audit catalog, then finalizes the outcome when it can confirm the result. The catalog covers sign-in, MFA and sign-out, account and session administration, enrollment and retirement, fleet administration, alert and case work, risks, profiles and exceptions, backup requests, notifications, settings, licensing, updates, feed imports and exports. Sign-in attempts without a verified account are recorded as anonymous. Requests to other operations enter the audit after session verification, including attempts denied by role.

| Outcome | Meaning |
| --- | --- |
| Started | Core recorded the request and its final outcome is still pending. |
| Succeeded | Core completed the audited operation with a successful response. |
| Accepted | Core returned HTTP `202` for an accepted request or a sign-in step that requires completion. |
| Rejected | Request, authorization or state checks led to an HTTP `4xx` response. |
| Failed | Core observed a failure while handling the operation. |
| Interrupted | The request was disconnected, or Core restarted with an unfinished entry. Review the current state before retrying. |

Audit results describe the operation Core could observe. For example, an update check is an application request, and the Windows installer has its own lifecycle checks and receipts. Check the relevant workspaces for the subsequent outcome of queued work. If Core cannot write the required start record, the request returns `503`. Sign-out can still revoke the session. Core retains up to 90 days of history, with 1,000 places for sign-in and MFA attempts that have yet to open or did not open a session and 19,000 for other entries. It prunes records when writing new entries and every hour. [Setup](SETUP.md)

## Backup and recovery

Encrypted Core backups include retained audit history. On the same computer, recovery preserves readable current audit entries and uses the archive to supplement entries beyond the current sequence. This keeps rotated entries out of the restored history. If the current history is unavailable, or when moving to a new computer, the archive supplies the history still within retention. Older archives can be restored.

The local recovery worker records a successful restore after verifying a healthy Core and committing recovery. The entry identifies the archive. If the audit write was interrupted, opening recovery status again can retry it using the same operation identifier while the restored Core is healthy and the operation remains within retention. [Backup and recovery](BACKUP-RECOVERY.md)

## Saving a support package

Choose **Save support package** and select a local destination for the ZIP. Sharing a saved file is a separate operator action. The package is limited to 256 KiB and contains two files.

| Entry | Contents |
| --- | --- |
| `core.json` | Core version, .NET runtime and Windows version where available, architecture, hosting mode, Agent listener state and aggregate telemetry freshness. Aggregation covers up to 10,000 active devices. It records counts for heartbeat, inventory, endpoint telemetry, security event status and Windows maintenance. |
| `audit-summary.json` | The summary window, data availability and counts by action and outcome for the last seven days. |

Core builds the ZIP locally from these fixed projections. Freshness describes the age of the latest observation. The [Monitoring coverage](MONITORING-COVERAGE.md) workspace provides source status for individual computers. Administrators can examine individual actors, targets and times in the audit viewer.

## Local API

- `GET /api/admin/audit` returns the latest page. `limit` defaults to 50 and accepts up to 100. Use the `nextBefore` cursor as `before` for the preceding page. `action` optionally selects an action from the catalog.
- Send `X-SentinelAI-Audit-Catalog: 2` to include fleet operations in the paged history. Send `X-SentinelAI-Audit-Operations: 1` alongside it to include controlled checks, integration settings and ticket delivery requests. The current Desktop sends both headers. Core paginates within the selected catalog and the request IDs link to the corresponding result histories. [Actions and ticket delivery](CONTROLLED-OPERATIONS.md)
- `POST /api/admin/diagnostics` accepts an empty request body and generates the bounded ZIP. Both routes require an active administrator session on the loopback interface and send `Cache-Control: no-store`.

[Polish pilot guide](pilot/AUDYT-I-DIAGNOSTYKA.pl.md) · [Backup and recovery](BACKUP-RECOVERY.md)
