# Response cases and remediation tasks

Open **Cases and tasks** in Desktop. You can create a case or select one linked from a [Defender detection](DEFENDER-RESPONSE.md). Existing cases keep their IDs, creation records and detection references. The case list also keeps those records after the incident events expire or the device is retired.

Set a title, optional owner and due date, and choose **Open**, **In progress** or **Closed**. Add individual tasks with their own owner, due date and state. An owner's label records responsibility in the case. Administrator identities come from the authenticated session and appear on case creation and comments. Case and task states describe the work recorded by an operator. For direct evidence from an enrolled device, request [remediation verification](REMEDIATION-VERIFICATION.md) for a linked alert.

Search by title, owner or case ID. The list sorts overdue work first, then most recently updated cases. An active case is overdue when its own due date or an unfinished task's due date is before today's UTC date. A due date of today remains on time. Closed cases remain in the list and can be reopened.

Comments are appended to the case with their author and UTC time. Links accept the identifiers shown in computer, alert and Risk Register details. New links require a current target. Existing links remain as identifiers if their targets later cease to be available. The Defender origin stays attached to the case independently of optional links.

## Concurrency and limits

Core updates the case and its tasks, comments or links in one transaction. Each edit supplies the case version it read. A conflict asks the administrator to reload before applying new changes. A client reuses its case ID when retrying creation. The original creation time and creator stay with the record. Backups preserve the case and its associated work.

Core supports up to 10,000 cases. A case holds up to 50 tasks, 50 comments and 25 optional links, subject to the 50,000-item limit for each of those types across the database. Case titles are up to 160 characters, owner labels 100 and comments 600. A page contains up to 50 cases.

## Local API

All routes require an authenticated loopback administrator and return `Cache-Control: no-store`. The Agent listener denies them. Supplying a stale version returns `409`. A capacity limit or an unavailable new link target returns `422`.

- `GET /api/admin/response-cases` accepts `q`, `status`, `overdue`, `offset` and `limit`. `GET /api/admin/response-cases/{caseId}` returns one case with its tasks, comments, links and optional Defender origin.
- `POST /api/admin/response-cases` creates a case with its supplied GUID. `PUT /api/admin/response-cases/{caseId}` edits the case.
- `POST /api/admin/response-cases/{caseId}/tasks` adds a task. `PUT /api/admin/response-cases/{caseId}/tasks/{taskId}` edits a task.
- `POST /api/admin/response-cases/{caseId}/comments` appends a comment. `PUT /api/admin/response-cases/{caseId}/links` attaches or removes an `endpoint`, `alert` or `risk` link.
