# Fleet management

Open **Fleet** in SentinelAI Desktop. Every signed-in operator can search active enrolled computers by name, ID, group or business owner. Filters cover group, criticality and deployment state. Administrators can edit placement, manage groups and plan enrollment.

## Groups, owner and criticality

Use a group to bring together computers you manage as a unit. Each computer may belong to one group. An administrator can set the optional owner label to name the person or team responsible for the computer. Choose Low, Standard, High or Critical to declare its business importance. Leave the field empty to indicate that the fleet has no declaration for that computer.

An explicit Fleet criticality takes precedence in the current risk score, the current-risk portion of security reports and new risk history measurements. Clearing it restores the endpoint declaration in Core configuration or the existing policy default. The next measurement records the applicable value.

Groups and ownership describe how you organize the fleet. The operator's SentinelAI role governs access. To apply Windows configuration requirements, use Security profiles. Core supports up to 100 groups, group names of up to 64 characters and owner labels of up to 96 characters. Move active computers and revoke or let unused codes expire before removing their group. [Security profiles and exceptions](SECURITY-PROFILES.md)

## Deploy and maintain Agents

1. As an administrator, choose the group, owner and criticality for a planned enrollment. Select the Core address, validity and number of one-use codes. Issue 1–50 codes at a time with a lifetime of 1–168 hours. A planned batch uses the remaining places in the existing Desktop list of 2,000 active codes, including ordinary codes.
2. Provide the code and the trusted `SentinelAI-Agent-Setup.exe` to the person installing the Agent. The installer uses the code's Core address and certificate pin. Follow the existing installer workflow. [Adding computers](SETUP.md#adding-computers-enrollment-codes-and-agent-setup)
3. When Core accepts an Agent using a planned code, it applies the placement associated with that code. In the fleet view, check whether the Agent has reported a heartbeat and inventory. Issuing a code registers planned work. The device's own reports establish that it has started reporting.
4. Compare the reported Agent version with the target Core offers. The installed Agent and its signed updater perform the update on the device. Refresh the fleet to check subsequent reported evidence. [Automatic Agent updates](UPDATES.md#automatic-agent-updates-from-core-mvp-7)

## Read deployment evidence

Core shows the heartbeat and inventory timestamps with the deployment state. Heartbeat is fresh for five minutes. Inventory uses `SentinelAI:RiskScoring:InventoryFreshForHours`, which defaults to 12 hours. The summary counts the active fleet and unused codes independently of the device list filters.

| State | Evidence |
| --- | --- |
| Never reported | Core has received neither a usable heartbeat timestamp nor an inventory timestamp from the enrolled endpoint. |
| Waiting for inventory | The heartbeat is fresh and Core is waiting for its first inventory report. |
| Reporting | The heartbeat and inventory are both fresh. |
| Stale | A required observation is too old, in the future or missing following other reported evidence. |

The target version is what Core advertises in its installed Agent manifest. The Agent's updater verifies the signature and package before installation. With a fresh inventory and comparable versions, the fleet shows whether the reported version is current, behind or ahead. A stale inventory, missing version or unreadable offer leaves the comparison unknown. Core separately shows when it has no offer. Check the timestamps before treating the comparison as confirmation of an update.

## Backup and migration

Fleet groups and device placement are part of the encrypted database backup and restore to the selected point. Older archives can be restored, and Core initializes empty fleet metadata when the archive predates this feature. Recovery invalidates unused codes, including planned codes. When migrating, start with a fresh target before entering fleet data. The restored placement remains associated with the enrolled endpoint identity from the archive. Prepare new codes to assign placement when remote Agents re-enroll against the new certificate. [Backup and recovery](BACKUP-RECOVERY.md)

## Local API

- `GET /api/admin/fleet` supports `q`, `group` (a group identifier or `unassigned`), `criticality`, `deployment`, `offset` and `limit`. The default limit is 25 and the maximum is 100. An active session with any operator role can read it.
- `POST /api/admin/fleet/groups` creates a group. `PUT` and `DELETE` on `/api/admin/fleet/groups/{groupId}` rename and remove one. A group can be removed once it has no active devices or unexpired unused codes. Updates and deletion check the group version.
- `PUT /api/admin/fleet/devices/{endpointId}` checks the device's placement version before applying an edit. `POST /api/admin/fleet/enrollment-codes` issues one-use codes and binds the requested placement. All writes require a local administrator session. See the [operator access model](OPERATOR-ACCESS.md).

Core records fleet changes and planned code issuance in the audit catalog. [Audit and diagnostics](AUDIT-AND-DIAGNOSTICS.md)

See the [Polish pilot guide](pilot/ZARZADZANIE-FLOTA.pl.md).
