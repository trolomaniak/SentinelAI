# Active tasks

[TASK-035](035-ticket-automation-sla.md) follows the [internal ticket implementation](../../Old/docs/RESPONSE-CASES.md). Eight tasks remain open.

| Task | Remaining scope |
| --- | --- |
| [035 · Ticket automation](035-ticket-automation-sla.md) | Establish deduplication, automation and SLA handling. |
| [036 · Identity](036-multi-user-identity.md) | Verify display names, forced password changes and lockout edge cases against the existing [account workflow](../../Old/docs/OPERATOR-ACCESS.md). |
| [037 · MFA and sessions](037-mfa-session-security.md) | Verify recovery code rotation and recent authentication for sensitive actions beyond sign-in and session revocation. |
| [038 · Built-in roles](038-builtin-rbac.md) | Reconcile the current roles with the specified permissions and assigned-ticket visibility. |
| [039 · Custom roles](039-custom-rbac.md) | Provide configurable roles and permission checks. |
| [042 · Secure development](042-secure-sdlc-supply-chain.md) | Verify the release gates and software bill of materials. |
| [043 · Independent assessment](043-full-security-audit-pentest.md) | Obtain the full assessment and retest evidence. |
| [044 · Compliance](044-compliance-standards-legal-gate.md) | Complete the standards and legal release review. |

[PR #78](https://github.com/trolomaniak/SentinelAI/pull/78) removed runtime licensing. The commercial entitlement plan in [TASK-041](../../Old/RetiredTasks/041-production-entitlements-hardening.md) is retired. Keep its review of production configuration, logging, telemetry, privacy, release channels and error disclosure open alongside TASK-042.

See [completed tasks and merge evidence](../../Old/OldTasks/README.md) and the [original plan](../../Old/docs/ORIGINAL-TASK-PLAN.md).
