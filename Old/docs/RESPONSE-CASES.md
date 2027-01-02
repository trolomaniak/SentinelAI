# Internal tickets and remediation tasks

Upgrade Desktop and Core together to use the ticket routes. Open **Cases and tasks** in Desktop and choose **New ticket**. An administrator or technician can create a ticket, assign work and review changes. Readers cannot access this workspace. Existing response cases, including those opened from [Defender detections](DEFENDER-RESPONSE.md), keep their IDs, creation records, tasks, comments and links.

## Triage and resolution

1. Give the ticket a title and describe the finding. Core records the signed-in operator as the reporter. Enter a person or team as the assignee. This label conveys responsibility and grants no permissions.
2. Choose a priority from P1 (highest) to P4 (lowest). Existing cases default to P3. Add up to ten comma-separated tags. For example, use `firewall, branch-office`.
3. Set an optional due date and, if needed, a time in UTC. A date without a time stays on time throughout that UTC day. A timed ticket becomes overdue after the specified minute. The list shows overdue work first, including tickets with overdue unfinished tasks. Closed tickets stay searchable and leave the overdue list.
4. Link computers, alerts and Risk Register records using the identifiers shown in the respective detail views. Repeating a link has no effect. New links require a current target. Existing identifiers and the original Defender reference remain available if a device retires or evidence expires.
5. Assign individual remediation tasks, add comments and [request verification](REMEDIATION-VERIFICATION.md) for supported alerts. Verification uses endpoint observations.

The recommended workflow is **Open → In progress → Waiting → Resolved → Closed**. Use Waiting when work depends on another person or system. Use Resolved when the fix is ready for review, then close after review. Resolved tickets stay available for review until closed. Operators can skip steps or reopen a ticket. Changing ticket status never changes the status of an alert, risk or remediation task.

Search by ID, title, description, reporter, assignee or tag. Combine the text search with priority, status and **Overdue only**. Select **Apply filters**.

## Ticket automation

Automation starts **off**. To try it, sign in as an administrator, open **Cases and tasks → Ticket automation** and select **Load automation settings**. Review the minimum severity and the default assignee, then select **Enable ticket automation** and **Save automation settings**. Leaving the assignee blank puts new automatic tickets in **Unassigned**.

Enabling the policy includes existing open and investigating alerts on enrolled computers. Start with **Critical** to limit the first batch. The default threshold is **High**. Core checks at startup and every 30 seconds, processing up to 20 alert occurrences and 20 escalations per pass. The worker runs locally. It never sends a ticket to an external service.

- A new ticket links the computer and the alert. Critical alerts start at P1, high at P2, medium at P3 and lower severities at P4. **Group alerts by computer** adds eligible alerts to an active automatic ticket with room for another link. The existing ticket keeps its priority, owner and deadlines.
- Repeated reports for the same computer and rule leave the ticket alone. If an alert already has a ticket, Core reuses that link. Closing a ticket while the alert remains active will not cause a replacement.
- When a previously handled alert returns after resolution, Core records the recurrence. **Reopen tickets for recurring alerts** starts a fresh work cycle on a resolved or closed ticket. With reopening off, the ticket keeps its status.
- To manage a ticket yourself, add the tag `manual` and save. This prevents automatic grouping, reopening and escalation. Timers remain visible. Removing a previously processed alert link also prevents Core from restoring it automatically.
- To stop automatic changes for all tickets, disable the policy and save. Existing deadlines remain visible. Re-enabling can process pending alerts and missed deadlines on active tickets.

### Response and resolution targets

Both periods start at creation or reopening while the policy is enabled. This includes tickets created with **New ticket**. The defaults are 60 minutes to respond and 1,440 minutes to resolve. Enter whole minutes from 1 through 43,200, with resolution at least as long as response. Deadlines use elapsed UTC time, including weekends. Policy changes, reassignments and restarts leave existing deadlines intact.

Moving a ticket out of **Open** records the first response. **Waiting** counts as a response and continues the resolution clock. **Resolved** and **Closed** stop SLA tracking. The active target enters **SLA at risk** at 80% of its period and becomes overdue at the deadline. If escalation is enabled, Core raises an active ticket to P1 once per work cycle and records the missed target in **Ticket history**. A late first response still counts as a miss if it arrives before the next check.

For example, a ticket opened at 09:00 UTC with a 60-minute response target enters **SLA at risk** at 09:48. At 10:00 it is overdue. A response at 09:50 switches tracking to the resolution target, still measured from 09:00.

### Finding tickets

Select a **Ticket queue** and choose **Apply filters**. **My tickets** compares the assignee with your sign-in name, ignoring case. A team label does not expand into individual members. **Newly assigned** includes active tickets assigned to you in the last 24 hours. **High priority** includes all active P1 and P2 tickets. The banner counts both groups across the workspace when you refresh the list.

**Overdue** includes missed SLA targets and overdue ticket or task deadlines. The separate **Overdue only** checkbox filters by ticket and task deadlines. Leave it clear to include tickets that have only missed an SLA target.

## History and recovery

Open a ticket and select **Latest changes** under **Ticket history**. **Older changes** shows the next ten revisions. Each revision records the operator, UTC time and change. Ticket edits show the saved fields. Task edits include both versions. Comments, links, removals and verification requests have their own entries. Earlier cases start with their last known state at upgrade. An unknown historical editor remains unknown.

Core saves each change and its revision in one SQLite transaction. Conflicting edits require a reload. Retrying creation with the same ID and reporter returns the existing record. No-op edits and repeated links leave the version unchanged. [Encrypted backups](BACKUP-RECOVERY.md) preserve the journal. Keep secrets and sensitive customer data out of descriptions and comments, since history retains earlier text after edits.

Core supports 10,000 tickets. Each can hold up to 50 tasks, 50 comments and 25 optional links, subject to a database limit of 50,000 per type. History supports 1,000 revisions per ticket and 100,000 overall. At capacity, writes requiring additional revisions fail atomically. Titles allow 160 characters, assignee labels 100, descriptions and comments 600 each, and tags 32 each with 160 characters total including separators.

## Local API

All routes require an authenticated loopback session. Administrators and technicians can manage tickets. Only administrators can read or change automation settings. The Agent listener denies access. Responses use `Cache-Control: no-store`. Stale versions return `409`. Missing targets and capacity limits return `422`.

- `GET /api/admin/tickets` accepts `q`, `status`, `priority`, `overdue`, `offset` and `limit` (maximum 50). Status codes are `open`, `inProgress`, `waiting`, `resolved` and `closed`.
- Add `queue=all`, `mine`, `unassigned`, `overdue`, `atRisk`, `assigned` or `high` to request workspace counts in `notices` and timing information in `items[].sla` for tickets with a clock. Omitting `queue` keeps the original response shape.
- `GET /api/admin/tickets/automation` returns the complete policy. To update it, send the same fields with the current `version` to `PUT /api/admin/tickets/automation`. A stale policy returns `409`. Core audits changes under `ticket.policy`. The current Desktop requests this action with `X-SentinelAI-Audit-Tickets: 1` alongside the existing audit and operations catalog headers.
- `GET /api/admin/tickets/{id}` returns the ticket and associated records. The existing `caseId`, `createdBy` and `owner` fields identify the ticket, reporter and assignee.
- `POST /api/admin/tickets` accepts a client-generated `caseId` and a `case` object. `PUT /api/admin/tickets/{id}` accepts `expectedVersion` and the edited `case`. The optional `case.ticket` object carries priority, description, tags and due time. For example, a case object can contain the following fields.

```json
{
  "title": "Review firewall settings",
  "owner": "IT team",
  "dueDate": "2030-01-15",
  "status": "inProgress",
  "ticket": {
    "priority": "P2",
    "description": "Confirm the Private profile setting.",
    "tags": "firewall, branch-office",
    "dueTimeUtc": "14:30"
  }
}
```

- `GET /api/admin/tickets/{id}/history` returns the newest ten revisions. When `more` is true, use `?before=<oldest-version-on-page>` to page backwards.
- Under `/api/admin/tickets/{id}`, use `POST /tasks`, `PUT /tasks/{taskId}`, `POST /comments`, `PUT /links` and `GET` or `POST /verification`. Link kinds are `endpoint`, `alert` and `risk`.

The original `/api/admin/response-cases` endpoints retain their day-level deadlines and three statuses. Waiting and Resolved appear as In progress there, in maintenance summaries and in the optional [external handoff](CONTROLLED-OPERATIONS.md). The handoff excludes the new internal fields and revision history. A legacy edit preserves the precise time when the date stays the same. Use the ticket routes to select a specific phase.
