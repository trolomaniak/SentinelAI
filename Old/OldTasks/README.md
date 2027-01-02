# Completed tasks

This archive covers 64 task specifications. The first 60 were delivered through the pull requests in [main at c5b7fb8](https://github.com/trolomaniak/SentinelAI/commit/c5b7fb8ed85c25672b247feb18bcb42846c1fd44). TASK-034 through TASK-036 link to their pull requests. TASK-037 links to the implementation commit. Some specifications cover the same implementation. Each task file counts once.

- TASK-031 shares the [risk history implementation](../docs/RISK-HISTORY.md) with expanded pilot 05.
- TASK-040 combines [recovery](../docs/BACKUP-RECOVERY.md), [operator audit](../docs/AUDIT-AND-DIAGNOSTICS.md) and the [policy change journal](../docs/SECURITY-PROFILES.md).
- TASK-045 covers the [English and Polish interfaces](../docs/LOCALIZATION.md), installers, reports and customer guides.
- The early browser tasks predate the native Desktop. [PR #78](https://github.com/trolomaniak/SentinelAI/pull/78) removed the runtime licensing work in TASK-010, TASK-011, parts of TASK-022 and MVP-3. [TASK-041](../RetiredTasks/041-production-entitlements-hardening.md) was retired before completion.

The files preserve original requirements and historical paths. Use the [active backlog](../../.agent/tasks/README.md) for next steps and [development history](../docs/DEVELOPMENT-HISTORY.md) for validation details. Expanded pilot acceptance on two physical Windows computers remains open.

## Numbered tasks

| Specification | Implementation |
| --- | --- |
| [TASK-001 — Monorepo and CI](001-monorepo-ci.md) | [#1](https://github.com/trolomaniak/SentinelAI/pull/1) |
| [TASK-002 — Core API and Local Authentication](002-core-api-auth.md) | [#2](https://github.com/trolomaniak/SentinelAI/pull/2) |
| [TASK-003 — Endpoint Agent Heartbeat](003-agent-heartbeat.md) | [#4](https://github.com/trolomaniak/SentinelAI/pull/4) |
| [TASK-004 — Secure Endpoint Enrollment](004-enrollment.md) | [#5](https://github.com/trolomaniak/SentinelAI/pull/5) |
| [TASK-005 — Endpoint Inventory](005-inventory.md) | [#6](https://github.com/trolomaniak/SentinelAI/pull/6) |
| [TASK-006 — Dashboard Device List](006-dashboard-devices.md) | [#7](https://github.com/trolomaniak/SentinelAI/pull/7) |
| [TASK-007 — Security Rules v1](007-rules-v1.md) | [#8](https://github.com/trolomaniak/SentinelAI/pull/8) |
| [TASK-008 — Alerts and Incident View](008-incident-view.md) | [#9](https://github.com/trolomaniak/SentinelAI/pull/9) |
| [TASK-009 — Risk Scoring](009-risk-score.md) | [#10](https://github.com/trolomaniak/SentinelAI/pull/10) |
| [TASK-010 — License API and Signed Lease](010-license-api.md) | [#11](https://github.com/trolomaniak/SentinelAI/pull/11) |
| [TASK-011 — Grace Period and Safe Mode](011-grace-safe-mode.md) | [#12](https://github.com/trolomaniak/SentinelAI/pull/12) |
| [TASK-012 — Cloud AI v1](012-cloud-ai-v1.md) | [#13](https://github.com/trolomaniak/SentinelAI/pull/13) |
| [TASK-013 — Monthly Report v1](013-report-v1.md) | [#15](https://github.com/trolomaniak/SentinelAI/pull/15) |
| [TASK-014 — Signed Update Pipeline](014-signed-updater.md) | [#16](https://github.com/trolomaniak/SentinelAI/pull/16) |
| [TASK-015 — Pilot Installer](015-pilot-installer.md) | [#17](https://github.com/trolomaniak/SentinelAI/pull/17) |
| [TASK-016 — Native Desktop Foundation](016-native-desktop-foundation.md) | [#19](https://github.com/trolomaniak/SentinelAI/pull/19) |
| [TASK-017 — Core Windows Service](017-core-windows-service.md) | [#20](https://github.com/trolomaniak/SentinelAI/pull/20) |
| [TASK-018 — Desktop Bootstrap and Authentication](018-desktop-bootstrap-auth.md) | [#21](https://github.com/trolomaniak/SentinelAI/pull/21) |
| [TASK-019 — Desktop Devices and Endpoint Details](019-desktop-devices.md) | [#22](https://github.com/trolomaniak/SentinelAI/pull/22) |
| [TASK-020 — Desktop Alerts and Incident Workspace](020-desktop-alerts-incidents.md) | [#23](https://github.com/trolomaniak/SentinelAI/pull/23) |
| [TASK-021 — Desktop Risk and Reports](021-desktop-risk-reports.md) | [#24](https://github.com/trolomaniak/SentinelAI/pull/24) |
| [TASK-022 — Desktop AI, Licensing and Settings](022-desktop-ai-license-settings.md) | [#25](https://github.com/trolomaniak/SentinelAI/pull/25) |
| [TASK-023 — Browserless Production Mode](023-browserless-production-mode.md) | [#26](https://github.com/trolomaniak/SentinelAI/pull/26) |
| [TASK-024 — Single EXE Setup](024-single-exe-setup.md) | [#28](https://github.com/trolomaniak/SentinelAI/pull/28) |
| [TASK-025 — Setup Upgrade, Repair and Uninstall](025-setup-upgrade-repair-uninstall.md) | [#32](https://github.com/trolomaniak/SentinelAI/pull/32) |
| [TASK-026 — Continuous Posture Monitor](026-continuous-posture-monitor.md) | [#33](https://github.com/trolomaniak/SentinelAI/pull/33) |
| [TASK-027 — Continuous Windows Event Pipeline](027-windows-event-pipeline.md) | [#34](https://github.com/trolomaniak/SentinelAI/pull/34) |
| [TASK-028 — Real-Time Detection Engine v2](028-realtime-detection-engine-v2.md) | [#35](https://github.com/trolomaniak/SentinelAI/pull/35) |
| [TASK-029 — Endpoint Security Telemetry v2](029-endpoint-security-telemetry-v2.md) | [#36](https://github.com/trolomaniak/SentinelAI/pull/36) |
| [TASK-030 — Vulnerability and Patch Management](030-vulnerability-patch-management.md) | [#49](https://github.com/trolomaniak/SentinelAI/pull/49) |
| [TASK-031 — Risk History and Trends](031-risk-history-trends.md) | [#61](https://github.com/trolomaniak/SentinelAI/pull/61) |
| [TASK-032 — Risk Management v2](032-risk-management-v2.md) | [#50](https://github.com/trolomaniak/SentinelAI/pull/50) |
| [TASK-033 — Risk Policy and Exceptions](033-risk-policy-exceptions.md) | [#79](https://github.com/trolomaniak/SentinelAI/pull/79), [#80](https://github.com/trolomaniak/SentinelAI/pull/80) |
| [TASK-034 — Ticket System v2](034-ticket-system-v2.md) | [#82](https://github.com/trolomaniak/SentinelAI/pull/82) |
| [TASK-035 — Ticket Automation and SLA](035-ticket-automation-sla.md) | [#83](https://github.com/trolomaniak/SentinelAI/pull/83) |
| [TASK-036 — Multi-User Identity](036-multi-user-identity.md) | [#84](https://github.com/trolomaniak/SentinelAI/pull/84) |
| [TASK-037 — MFA and Session Security](037-mfa-session-security.md) | [`3d62eef`](https://github.com/trolomaniak/SentinelAI/commit/3d62eef147a308fcf462fe38ad7adbbcb96ddcc3) |
| [TASK-040 — Security Audit Trail and Recovery](040-audit-trail-recovery.md) | [#56](https://github.com/trolomaniak/SentinelAI/pull/56), [#70](https://github.com/trolomaniak/SentinelAI/pull/70), [#80](https://github.com/trolomaniak/SentinelAI/pull/80) |
| [TASK-045 — Full English and Polish Localization](045-localization-en-pl.md) | [#51](https://github.com/trolomaniak/SentinelAI/pull/51), [#52](https://github.com/trolomaniak/SentinelAI/pull/52), [#53](https://github.com/trolomaniak/SentinelAI/pull/53) |

## Pilot MVP

| Specification | Implementation |
| --- | --- |
| [MVP-1 — Central Core on the Local Network](MVP-1-central-core-lan.md) | [#39](https://github.com/trolomaniak/SentinelAI/pull/39) |
| [MVP-2 — Agent Installer, Enrollment Codes and Agent Uninstall](MVP-2-agent-installer-enrollment.md) | [#40](https://github.com/trolomaniak/SentinelAI/pull/40) |
| [MVP-3 — Pilot License Key](MVP-3-pilot-license-key.md) | [#41](https://github.com/trolomaniak/SentinelAI/pull/41) |
| [MVP-4 — Pilot Documentation and Release Checklist](MVP-4-pilot-docs-release.md) | [#42](https://github.com/trolomaniak/SentinelAI/pull/42) |
| [MVP-5 — Remove Leftovers After the Single Setup](MVP-5-cleanup.md) | [#44](https://github.com/trolomaniak/SentinelAI/pull/44) |
| [MVP-6 — Detection on Every Windows, With the Permissions It Needs](MVP-6-detection-every-windows.md) | [#45](https://github.com/trolomaniak/SentinelAI/pull/45) |
| [MVP-7 — Automatic Updates](MVP-7-automatic-updates.md) | [#46](https://github.com/trolomaniak/SentinelAI/pull/46), [#47](https://github.com/trolomaniak/SentinelAI/pull/47), [#48](https://github.com/trolomaniak/SentinelAI/pull/48) |

## Expanded pilot

| Specification | Implementation |
| --- | --- |
| [Expanded pilot 01 — Encrypted backup and recovery](EXPANDED-01-backup-recovery.md) | [#56](https://github.com/trolomaniak/SentinelAI/pull/56) |
| [Expanded pilot 02 — Security notifications](EXPANDED-02-security-notifications.md) | [#57](https://github.com/trolomaniak/SentinelAI/pull/57) |
| [Expanded pilot 03 — Monitoring coverage](EXPANDED-03-monitoring-coverage.md) | [#58](https://github.com/trolomaniak/SentinelAI/pull/58), [#59](https://github.com/trolomaniak/SentinelAI/pull/59) |
| [Expanded pilot 04 — Operations Overview](EXPANDED-04-operations-overview.md) | [#60](https://github.com/trolomaniak/SentinelAI/pull/60) |
| [Expanded pilot 05 — Risk history and trends](EXPANDED-05-risk-history.md) | [#61](https://github.com/trolomaniak/SentinelAI/pull/61) |
| [Expanded pilot 06 — Software catalog](EXPANDED-06-software-catalog.md) | [#62](https://github.com/trolomaniak/SentinelAI/pull/62) |
| [Expanded pilot 07 — Vulnerability Center](EXPANDED-07-vulnerability-center.md) | [#63](https://github.com/trolomaniak/SentinelAI/pull/63) |
| [Expanded pilot 08 — Defender detection response](EXPANDED-08-defender-response.md) | [#64](https://github.com/trolomaniak/SentinelAI/pull/64) |
| [Expanded pilot 09 — Response cases and remediation tasks](EXPANDED-09-response-cases.md) | [#65](https://github.com/trolomaniak/SentinelAI/pull/65) |
| [Expanded pilot 10 — Remediation verification](EXPANDED-10-remediation-verification.md) | [#66](https://github.com/trolomaniak/SentinelAI/pull/66) |
| [Expanded pilot 11 — Security profiles and exceptions](EXPANDED-11-security-profiles.md) | [#67](https://github.com/trolomaniak/SentinelAI/pull/67) |
| [Expanded pilot 12 — Windows updates and restarts](EXPANDED-12-windows-maintenance.md) | [#68](https://github.com/trolomaniak/SentinelAI/pull/68) |
| [Expanded pilot 13 — Operator accounts, roles and MFA](EXPANDED-13-operator-access.md) | [#69](https://github.com/trolomaniak/SentinelAI/pull/69) |
| [Expanded pilot 14 — Audit and diagnostics](EXPANDED-14-audit-support.md) | [#70](https://github.com/trolomaniak/SentinelAI/pull/70) |
| [Expanded pilot 15 — Fleet management](EXPANDED-15-fleet-management.md) | [#71](https://github.com/trolomaniak/SentinelAI/pull/71) |
| [Expanded pilot 16 — Pilot outcomes reports](EXPANDED-16-pilot-outcomes.md) | [#72](https://github.com/trolomaniak/SentinelAI/pull/72) |
| [Expanded pilot 17 — Additional Windows controls](EXPANDED-17-windows-controls.md) | [#73](https://github.com/trolomaniak/SentinelAI/pull/73) |
| [Expanded pilot 18 — Controlled actions and integrations](EXPANDED-18-controlled-actions.md) | [#74](https://github.com/trolomaniak/SentinelAI/pull/74) |
