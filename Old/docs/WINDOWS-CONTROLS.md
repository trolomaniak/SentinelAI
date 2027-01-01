# Windows controls

Open the selected computer in Desktop **Devices → Windows controls**. Signed-in local readers, technicians and administrators can review the observation, its collection and receipt times, and retained changes to local Administrators membership. The Agent reports in its hourly endpoint telemetry cycle. The tab distinguishes a current observation, an observation older than three hours, a timestamp ahead of Core's clock, and a missing observation. Each source separately shows collected, access denied, unsupported or unavailable. A missing value is shown as unknown.

| Control | Source and interpretation |
| --- | --- |
| Attack surface reduction (ASR) | `MSFT_MpPreference` supplies configured actions for Office child processes, executable content created by Office, and executable content from email and webmail. A valid complete preference response distinguishes absent configuration from disabled, block, audit and warn modes. These values describe policy configuration. |
| Secure Boot | `GetFirmwareType` identifies UEFI and `UEFISecureBootEnabled` provides Windows' reported setting. Legacy BIOS is unsupported. |
| Trusted Platform Module (TPM) | `Tbsi_GetDeviceInfo` reports device presence and specification 1.2 or 2.0 when known. The query reads device metadata only. |
| Credential Guard | `Win32_DeviceGuard` reports configured and running separately. The two values can differ. |
| Microsoft Defender definitions | `MSFT_MpComputerStatus` supplies version, last update in UTC, age at collection, reported currency and Defender mode when available. The definition status describes the captured Windows observation. |

The installed Agent uses the existing LocalService account and read permissions. Provider access and availability vary with Windows edition, firmware, hardware and security configuration. The workspace is observational. [Existing telemetry](ENDPOINT-TELEMETRY.md)

## Administrators membership

Core compares distinct SID sets from consecutive complete observations of the built-in local Administrators group. A comparison requires fresh timestamps and the same active enrolled computer. A partial member list, missing data, a clock mismatch or a gap longer than three hours restarts comparison from a complete sample. Restoring a backup keeps retained differences and starts a fresh comparison baseline. The status describes the latest comparable interval. Multiple changes between samples can collapse to one difference, and a change undone before the next sample may be invisible.

Each row shows additions and removals, the observation interval and the receipt time. The history contains normalized SIDs and no account names. It retains up to 30 days, 200 changed intervals per computer and 10,000 intervals across Core. Desktop requests 25 rows at a time. Use the observation interval when correlating a difference with authoritative Windows auditing.

## Compatibility and access

The optional `windowsControls` section travels in the existing authenticated v1 telemetry upload and shares its size bound. Older Agents continue reporting existing telemetry and can contribute complete local Administrators snapshots. The scoped read `GET /api/windows-controls/{endpointId}` accepts optional `offset` and `limit` parameters and requires a loopback operator session. Existing device detail projections keep their contract. Older Core versions return an unavailable controls panel independently of device details. Backups without the history table are supported. [Backup and recovery](BACKUP-RECOVERY.md)
