# Controlled actions and ticket delivery

Open **Actions and tickets** in the local Desktop as an administrator. The workspace records requested checks and ticket delivery attempts. The administrator chooses the target and confirms each operation. Results remain associated with the request ID shown in the operator audit.

## Device checks

| Check | Result recorded by Core |
| --- | --- |
| Check reporting | Freshness of the stored heartbeat and inventory, with their observation times. |
| Check Windows controls | Freshness of the stored controls report and number of its five sources reported as collected. |

These are read-only evaluations of the data stored on Core at execution. The result separates execution status from evidence marked current, partial, missing, stale or future-dated. A completed check shows when evidence was evaluated. Use the existing Agent reporting schedule to obtain later observations. Each run uses a fixed check and the identifier of an active enrolled device. The result stores bounded status codes and timestamps. Core retains up to 2,000 runs and up to 30 days of history.

Core admits an action before evaluating it. Replaying a request ID for the same operator, device and check returns the original record. Conflicting reuse is rejected. Recovery marks incomplete actions interrupted and preserves retained terminal results.

## Ticket delivery

Configure a dedicated public HTTPS webhook on port 443. New signing secrets require 32–512 UTF-8 bytes. Generate 32 random bytes with a cryptographic generator and use the same Base64 text in Core and at the receiver. Previously stored secrets still work until replaced. Enable the integration explicitly. Core protects the full destination and secret on Windows using the same machine-bound protection as notification credentials. Desktop sees the destination origin and whether a secret is configured. Changing the destination requires a secret for that recipient. Ticket delivery has its own setting and uses the existing checked HTTPS transport.

The current adapter has three statuses. The confirmation preview and delivery both show In progress for [internal tickets](RESPONSE-CASES.md) in Waiting or Resolved. Ticket descriptions, tags, priorities, due times, assignees and history stay local.

Select a response case, check its identifier, version, status and optional due date, then confirm the recipient shown in Desktop. The adapter receives UTF-8 JSON with `type` set to `ticket.create.v1`, `deliveryId`, `caseId`, `caseVersion`, `caseStatus` and `dueDate` (a calendar date or `null`). Use the case ID and status to create a ticket with a fixed title in Jira, ServiceNow, GLPI or another system. The adapter maps these fields to its ticket schema and applies its own access policy. Core sends a stable `Idempotency-Key` based on `caseId` and a `X-SentinelAI-Signature` with `sha256=` followed by the lowercase HMAC-SHA256 of the exact request bytes. Validate the signature and deduplicate by case at the adapter. Ticket titles can use an adapter-controlled template.

Each approved request is reserved before transport, against both the case version and the integration settings version. Core serializes delivery and configuration changes, records up to 2,000 delivery attempts, and takes at most one admission per case and destination. Repeating the same delivery ID returns its existing receipt. A `2xx` response means the adapter accepted the request. The adapter holds the authoritative ticket ID and creation status. Core records rejection, a timed-out or ambiguous result, or the returned HTTP code, without retaining response content. An ambiguous attempt is never resent automatically. After restoring a backup an administrator must configure and enable delivery again. A receipt that was in flight is marked unknown.

## API and audit

- `GET /api/admin/controlled-actions` lists retained checks. `POST /api/admin/controlled-actions/{actionId}` accepts `endpointId` and `kind`. The kinds are `check-reporting` and `check-windows-controls`.
- `GET` and `PUT /api/admin/ticket-integration` read and change the configuration. `GET /api/admin/ticket-integration/deliveries` lists receipts. `POST /api/admin/ticket-integration/deliveries/{deliveryId}` accepts `caseId`, `expectedCaseVersion` and `expectedPolicyVersion`.
- Reads and mutations require an administrator session over loopback. History pages accept `offset` and `limit`. The default limit is 25 and the maximum is 50. Mutations enter the operator audit before admission. Audit shows the request outcome. The action and delivery histories provide the execution result for the same ID.
- Older Desktop audit readers keep their existing catalog. Desktop opts in to new action codes with `X-SentinelAI-Audit-Operations: 1` alongside the existing `X-SentinelAI-Audit-Catalog: 2`.

Tests use a synthetic adapter with no external service. [Operator access](OPERATOR-ACCESS.md) · [Audit and diagnostics](AUDIT-AND-DIAGNOSTICS.md) · [Polish guide](pilot/DZIALANIA-I-ZGLOSZENIA.pl.md)
