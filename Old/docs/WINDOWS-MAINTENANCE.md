# Windows updates and restarts

Open **Updates and restarts** in SentinelAI Desktop and search for an enrolled computer by name or ID. Select the computer to see missing updates, installation failures, pending restart indicators, time since Windows booted and related cases. Refresh reloads the observations Core has received. Windows continues to manage its own scans and updates.

## Reading the evidence

| Observation | What it shows |
| --- | --- |
| Missing updates | The Windows Update Agent's local catalog returned applicable, visible software updates which Windows reports as uninstalled. Desktop shows up to 64 titles with their KB identifiers or the update identity and revision when no KB is linked. The total indicates whether the list is complete. |
| Installation failures | Up to 40 recent failure entries from the last 30 days of Windows Update history, with timestamp, title and HRESULT when available. A recorded failure can remain visible after a successful retry. |
| Restart required | The Agent checks Component-Based Servicing, Windows Update and pending file rename indicators. Any positive indicator establishes a pending restart. All three must be readable and clear to establish a clear result. The result is unknown if an indicator cannot be read and none is positive. |
| Time since boot | The difference between the last Windows boot and the collection time. Sleep, hibernation and Fast Startup affect what Windows considers a boot. Use the collection time to judge how much time has passed since the reading. |

Core applies separate 18-hour windows to the Agent report and the Windows Update observation. The last successful Windows Update search has its own 24-hour window. A current restart observation can accompany an older Windows Update observation or an undated catalog. The last successful automatic search is a freshness indicator for the catalog. It does not establish a scan time for individual entries. An empty complete result from a current observation and catalog means the local catalog did not report applicable missing updates. Check freshness, availability and any limit indication before planning work from the result.

The installed Updater reads the catalog offline without requesting a network scan. The visible coverage depends on the computer's Windows Update or WSUS policy, approvals and local cache. Windows Update service failures, privileges, a cold cache or a deadline can limit what is collected. The view reports availability for the catalog, history, restart indicators and boot time independently. A failed catalog reading can accompany a measured restart state. The catalog covers the updates Windows exposes through this interface. Consult the organization's update tools for coverage of other software, hidden updates or updates the configured service has yet to offer.

Central Setup and Agent Setup register a fixed SYSTEM task that runs at installation, after boot and hourly. The task runs the installed Updater from the signed bundle to read the catalog and history, with a 30-second collection deadline. The Updater writes a bounded snapshot atomically to the product's protected `WindowsMaintenance` directory in ProgramData. Administrators and SYSTEM control that directory. The specific Agent service SID has read access. The Agent reports the snapshot with its original observation time and independently measures the restart indicators and boot time as LocalService. Setup manages the task and cache through its supported installation and maintenance paths.

An Agent binary updated on its own can continue reporting restart and boot measurements. Deployment of the collector and its scheduled task requires the corresponding Setup package. The availability labels identify computers where the snapshot has yet to arrive.

## Planning work

Use the guidance on the selected computer to check missing telemetry, refresh the Windows Update catalog through your managed update process, review failures, plan updates or arrange a restart. Related active cases are shown on the same screen. Open **Cases and tasks** to create or update a case, link the computer and record tasks with owners, due dates and statuses. Use newer observations to review the result after carrying out the work. [Cases and tasks](RESPONSE-CASES.md)

## Local API and storage

- `POST /api/agent/windows-maintenance` accepts a versioned report from the authenticated Agent for its own endpoint, on loopback or the configured HTTPS Agent listener. The request limit is 256 KiB. Core keeps the newest accepted snapshot per computer and acknowledges retries of an already stored snapshot.
- `GET /api/windows-maintenance` supports `q`, `offset` and `limit`, with up to 50 computers per page. `GET /api/windows-maintenance/{endpointId}` returns the latest snapshot, current guidance and up to ten related active cases for that computer. The routes require the authenticated loopback administrator and send `Cache-Control: no-store`.
- The Agent normally reports restart evidence every six hours. It checks for a new Windows Update observation every 30 seconds. The schedule is independent of the existing security telemetry upload. Older Agents continue reporting through their existing routes. A Core restored from an older backup shows missing maintenance data until a capable Agent reports. Current backups preserve accepted observations and related response cases.

See the [Polish pilot guide](pilot/AKTUALIZACJE-I-RESTARTY.pl.md).
