# Development status

SentinelAI monitors multiple Windows computers on one local network from a central Windows PC. This revision uses the [MIT License](../LICENSE). [PR #78](https://github.com/trolomaniak/SentinelAI/pull/78) removed activation and runtime entitlements.

## TASK-035 · Ticket automation and SLA

[Ticket automation and SLA](../Old/OldTasks/035-ticket-automation-sla.md) is implemented in [`6306282`](https://github.com/trolomaniak/SentinelAI/commit/6306282c1662dc1625e42440eba1480ff92e6742) on top of [PR #82](https://github.com/trolomaniak/SentinelAI/pull/82). See the [operator guide](../Old/docs/RESPONSE-CASES.md#ticket-automation) for configuration and examples.

- Automation starts disabled. Administrators can enable it for existing and future eligible alerts, set default assignment, group alerts by computer and choose whether a returning alert reopens work. Policy changes require the current version and appear in operator audit.
- Core persists handled alert occurrences and UTC deadlines. The first status change out of Open counts as a response. Resolved and Closed stop the timers. The worker records escalation to P1 at most once per cycle. Operators can add the `manual` tag to keep control of an individual ticket.
- The Desktop list shows assignment and high-priority counts on refresh. Queue filters include My tickets, Unassigned, Overdue and SLA at risk. Assignee labels grant no access.
- [TASK-036](tasks/036-multi-user-identity.md) is next after review. See the [backlog](tasks/README.md) for seven remaining tasks.

### Verification

The Linux Release solution build passed with zero warnings and errors. All 3,388 Desktop foundation assertions passed, including 77 for the ticket workspace. The Core automation tests cover repeated observations, policy conflicts, exact UTC boundaries, late responses between checks, manual overrides, recurrence and persistence after restart. The Windows UI suite compiles on Linux. Running the new queue and administrator settings checks in both languages requires Windows.

## TASK-034 · Internal tickets

[Ticket System v2](../Old/OldTasks/034-ticket-system-v2.md) extends response cases in `e491cc5` on top of [PR #81](https://github.com/trolomaniak/SentinelAI/pull/81). Administrators and technicians can manage tickets under **Cases and tasks**. The [ticket guide](../Old/docs/RESPONSE-CASES.md) covers priority, search, deadlines, status, history and compatibility.

- Core shares IDs, links and version checks with existing cases. It writes revisions and changes in one transaction. Earlier edits cannot be reconstructed. Legacy cases start from their last known state.
- Ticket resolution leaves linked alerts unchanged. The external adapter keeps its existing fields and three statuses. The new ticket routes use the same local operator policy and loopback restriction as cases.

### Verification

The Linux Release solution build passed with zero warnings and errors. The Core integration suite passed, including authorization, duplicate links, alert independence, history after restart and recovery of a seven-revision ticket. All 3,380 Desktop foundation assertions passed, including 69 for the ticket workspace. An additional synthetic check verified the baseline for a pre-upgrade version and transaction rollback at the history limit. The Windows WPF tests compile on Linux and require Windows to run.

[PR #82](https://github.com/trolomaniak/SentinelAI/pull/82) merged after [CI passed](https://github.com/trolomaniak/SentinelAI/actions/runs/53197561069). The Windows follow-up synchronizes the Agent posture assertions with the client receiving the inventory acknowledgement and moves keyboard focus to the ticket action before checking its bounds at 640×480. The exact upload counts, ten-second delivery target and window bounds still apply.

Expanded pilot acceptance still needs packaged Windows 10/11 testing on two computers. See the [pilot checklist](../Old/docs/pilot/PILOT-TEST-CHECKLIST.md) and [readiness review](../Old/docs/reviews/EXPANDED-PILOT-READINESS.pl.md).

## Repository organization

- [Documentation](../Old/docs/README.md) includes the manuals, business materials and component guides. The release script reads the four customer documents from `Old/docs/pilot/`. The Agent test checks `Old/docs/SECURITY-EVENTS.md`.
- [Completed tasks](../Old/OldTasks/README.md) records 37 numbered tasks, 7 MVP tasks and 18 expanded pilot tasks. [TASK-041](../Old/RetiredTasks/041-production-entitlements-hardening.md) is retired. Its general hardening checklist remains in the backlog.
- [Development history](../Old/docs/DEVELOPMENT-HISTORY.md) preserves earlier validation results, product decisions and release limitations. See also [design decisions](../Old/docs/DECISIONS.md).

## Archive verification

The Linux Release solution build completed with zero warnings and errors. The Agent suite passed, including the check for 16 event selections and 17 excluded fields in the relocated guide. All 164 pilot workflow assertions passed. A separate packaging check using synthetic installers verified both contact placeholders, the four bundled guides and all six checksums. Native Windows installer signing and execution remain outside this local check.
