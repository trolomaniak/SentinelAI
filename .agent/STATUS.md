# Development status

SentinelAI monitors multiple Windows computers on one local network from a central Windows PC. This revision uses the [MIT License](../LICENSE). [PR #78](https://github.com/trolomaniak/SentinelAI/pull/78) removed activation and runtime entitlements.

## Next work

[TASK-033](../Old/OldTasks/033-risk-policy-exceptions.md) merged in [PR #80](https://github.com/trolomaniak/SentinelAI/pull/80). Administrators can edit risk weights and review policy and exception changes. [TASK-034, Ticket System v2](tasks/034-ticket-system-v2.md), is next. Review the [backlog](tasks/README.md) for partially implemented and outstanding requirements.

Expanded pilot acceptance still needs packaged Windows 10/11 testing on two computers. See the [pilot checklist](../Old/docs/pilot/PILOT-TEST-CHECKLIST.md) and [readiness review](../Old/docs/reviews/EXPANDED-PILOT-READINESS.pl.md).

## Repository organization

- [Documentation](../Old/docs/README.md) includes the manuals, business materials and component guides. The release script reads the four customer documents from `Old/docs/pilot/`. The Agent test checks `Old/docs/SECURITY-EVENTS.md`.
- [Completed tasks](../Old/OldTasks/README.md) records 35 numbered tasks, 7 MVP tasks and 18 expanded pilot tasks through `c5b7fb8`. [TASK-041](../Old/RetiredTasks/041-production-entitlements-hardening.md) is retired. Its general hardening checklist remains in the backlog.
- [Development history](../Old/docs/DEVELOPMENT-HISTORY.md) preserves earlier validation results, product decisions and release limitations. See also [design decisions](../Old/docs/DECISIONS.md).

## Archive verification

The Linux Release solution build completed with zero warnings and errors. The Agent suite passed, including the check for 16 event selections and 17 excluded fields in the relocated guide. All 164 pilot workflow assertions passed. A separate packaging check using synthetic installers verified both contact placeholders, the four bundled guides and all six checksums. Native Windows installer signing and execution remain outside this local check.
