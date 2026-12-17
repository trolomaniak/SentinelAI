# SentinelAI

**Monitor multiple Windows computers on one local network from a single desktop.**

**Po polsku** · SentinelAI to program open source do monitorowania wielu komputerów z Windows w jednej sieci lokalnej. Na jednym ekranie sprawdzisz, które komputery mają łączność, kiedy ostatnio przesłały dane i gdzie brakuje aktualizacji. [Jak działa SentinelAI](docs/pilot/SentinelAI-dla-firm.pl.md)

Install SentinelAI on one central computer and an Agent on each additional computer in the same subnet. The central computer also monitors itself. Check when each device last reported, review installed software and missing updates, and investigate security alerts. Monitoring and reports work without internet access. The interface and reports support English and Polish.

[Apache License 2.0](LICENSE) · [Contributing](CONTRIBUTING.md) · [Security reports](SECURITY.md) · [Windows setup](docs/SETUP.md) · [Przewodnik IT po polsku](docs/pilot/SentinelAI-przewodnik-IT.pl.md)

## Try a detection without installing an Agent

With Git and the [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0) on Linux or Windows, run

```sh
git clone https://github.com/trolomaniak/SentinelAI.git
cd SentinelAI
dotnet run --file examples/Firewall.cs
```

The [example](examples/Firewall.cs) passes three synthetic Windows snapshots to the [rule engine](rules/README.md). It never reads or changes your firewall. An explicitly disabled Domain profile triggers `SA-FW-001`. An enabled profile and an unobserved one both produce zero alerts. The latter still leaves a gap in coverage.

Run `dotnet run --project tests/SentinelAI.Rules.Tests --configuration Release` to check configuration, event and telemetry rules against synthetic data. Neither command needs administrator privileges, a pilot key or cloud credentials. [Share feedback in English or Polish](https://github.com/trolomaniak/SentinelAI/issues/new?template=feedback.yml) using synthetic data only.

## Current project state

**Development stage.** The full application runs on Windows x64. **SentinelAI.Desktop** is a native .NET 10 WPF application. Core and Agent continue running when the window closes. There is no published installer release yet. See [validation and limitations](#validation-and-limitations) before testing a deployment.

**Building from source.** The [default Windows build](docs/SETUP.md#build-the-development-artifact) uses your own development signing keys and requires no pilot key. The [pilot distribution](#run-the-windows-pilot) can include an offline key check. [Optional cloud AI](docs/AI.md) requires separate configuration and authorization. These runtime settings do not change the [source license](LICENSE).

## Implemented functionality

| Area | Current behavior |
| --- | --- |
| Devices and telemetry | Enrolled endpoint list/detail, heartbeat connectivity, inventory timestamps, OS/build, CPU, RAM, disks and selected Windows configuration, plus hourly endpoint security telemetry: BitLocker, antivirus and Defender health, local Administrators members (SIDs only), Windows Update policy and results, pending restarts, security service states and machine-wide installed application names, versions and publishers ([endpoint telemetry](docs/ENDPOINT-TELEMETRY.md)). Unavailable observations remain Unknown with their reason. |
| Security rules | 13 deterministic configuration rules covering firewall profiles, UAC, RDP, SMB, automatic logon, LSA protection and update policy, whose findings describe the observed configuration, 4 endpoint telemetry rules (antivirus reported at risk, system volume without BitLocker protection, firewall or event log service not running), and 12 deterministic runtime event rules (`SA-EVT-*`) over collected Windows security events, such as failed-logon bursts, Defender detections, disabled protection, cleared logs and new services, drivers or scheduled tasks ([runtime event detections](docs/EVENT-RULES.md)). |
| Microsoft Defender response | Device details show retained detections and actions, per-detection timelines, current alert links and one persistent local response case per detection. Source availability and event age are visible ([Defender response](docs/DEFENDER-RESPONSE.md), [Polish guide](docs/pilot/OBSLUGA-WYKRYC-DEFENDERA.pl.md)). |
| Response cases | Native case list with ownership, deadlines, status, remediation tasks, attributed comments, related devices, alerts and risks, and persistent Defender links ([Response cases](docs/RESPONSE-CASES.md), [Polish guide](docs/pilot/SPRAWY-I-ZADANIA.pl.md)). |
| Remediation verification | A case can check linked configuration and telemetry alerts against fresh observations from the exact device. The result shows request and evidence times and stays separate from operator decisions ([Remediation verification](docs/REMEDIATION-VERIFICATION.md), [Polish guide](docs/pilot/WERYFIKACJA-NAPRAW.pl.md)). |
| Security profiles | Assign a common set of Windows requirements to enrolled computers, assess each requirement from current observations and record reasoned, time-limited exceptions for individual devices ([Security profiles](docs/SECURITY-PROFILES.md), [Polish guide](docs/pilot/PROFILE-I-WYJATKI.pl.md)). |
| Windows updates and restarts | Review applicable missing updates reported by the Windows Update catalog, recent installation failures, pending restart indicators and time since boot. The fleet workspace includes data freshness and guidance for planning work in response cases ([Windows updates and restarts](docs/WINDOWS-MAINTENANCE.md), [Polish guide](docs/pilot/AKTUALIZACJE-I-RESTARTY.pl.md)). |
| Operator access | Named local accounts with Administrator, Technician and Reader roles, authenticator-app MFA, single-use recovery codes and revocable 15-minute sessions ([Operator access](docs/OPERATOR-ACCESS.md), [Polish guide](docs/pilot/KONTA-ROLE-I-MFA.pl.md)). |
| Audit and diagnostics | Administrator-only history of operator actions and outcomes, bounded retention, and a locally saved support ZIP with Core status and aggregate activity counts ([Audit and diagnostics](docs/AUDIT-AND-DIAGNOSTICS.md), [Polish guide](docs/pilot/AUDYT-I-DIAGNOSTYKA.pl.md)). |
| Fleet management | Device groups, business owners, criticality and placement applied through planned enrollment. Track Agent reporting and compare reported versions with the Core offer ([Fleet management](docs/FLEET-MANAGEMENT.md), [Polish guide](docs/pilot/ZARZADZANIE-FLOTA.pl.md)). |
| Pilot outcomes | Management and technical HTML reports compare two UTC periods and show remediation backed by fresh endpoint evidence ([Method and limits](docs/REPORTING.md#pilot-outcomes), [Polish guide](docs/pilot/RAPORT-EFEKTOW-PILOTA.pl.md)). |
| Windows controls | Observe selected ASR modes, Secure Boot, TPM, Credential Guard, Defender definition currency and changes in local Administrators membership ([Windows controls](docs/WINDOWS-CONTROLS.md), [Polish guide](docs/pilot/KONTROLE-WINDOWS.pl.md)). |
| Actions and tickets | Run and audit fixed local device checks, and explicitly hand off a response case to a signed HTTPS ticket adapter ([Contract and limits](docs/CONTROLLED-OPERATIONS.md), [Polish guide](docs/pilot/DZIALANIA-I-ZGLOSZENIA.pl.md)). |
| Vulnerabilities | Local matching of installed applications and the exact Windows release/build against signed provider data from NVD and CISA KEV. Findings show CVEs, fixes, coverage and data age; high/critical or known-exploited findings create tracked alerts. Data must be imported or downloaded with update checking enabled. Nothing is patched ([vulnerability data](docs/VULNERABILITIES.md)). |
| Vulnerability Center | Fleet triage by CVE and curated product, signed severity and KEV priority, distinct affected computers, observed versions and coverage ([Vulnerability Center](docs/VULNERABILITY-CENTER.md), [Polish guide](docs/pilot/CENTRUM-PODATNOSCI.pl.md)). |
| Alerts and incidents | Stored detections, typed evidence, observation/history details and versioned Open / Investigating / Resolved / Accepted decisions. Conflicting edits require review of the current version. |
| Risk | Local deterministic organization/endpoint scores with decimal contributions, correlation, policy, coverage and freshness explanations. |
| Risk Register | Managed business risks with owner, likelihood × impact before and after existing controls, treatment (Avoid, Mitigate, Transfer, Accept), target and review dates, links to computers, alerts and tickets, filters and an auditable versioned history. Accepting a risk needs an owner, a rationale and an expiry within a year; lapsed reviews and acceptances are flagged. It never changes alerts, detection or the technical score ([Risk Register](docs/RISK-REGISTER.md)). |
| Languages | English and Polish. One language per installation, chosen in Setup and changeable in Desktop Settings; Desktop and the texts Core writes follow it, and Setup and Agent Setup offer the choice in their own window ([languages](docs/LOCALIZATION.md)). |
| Reports | Local HTML generation for an inclusive UTC date range and explicit saving through a native Windows picker. Reports work offline and in Safe Mode. Local exports include retained organization risk measurements from the selected period. |
| Risk history and trends | Retained actual organization and endpoint measurements, raw and displayed scores, recorded policy and change evidence, native trend periods and historical report sections ([Risk history](docs/RISK-HISTORY.md), [Polish guide](docs/pilot/HISTORIA-RYZYKA.pl.md)). |
| Software catalog | Fleet search by application name and publisher, endpoint versions and architectures, coverage by source quality, and observed software changes ([Software catalog](docs/SOFTWARE-CATALOG.md), [Polish guide](docs/pilot/KATALOG-OPROGRAMOWANIA.pl.md)). |
| Operations Overview | Native view of priority alerts, endpoint coverage issues, unread notifications, risks needing attention, recent alert decisions and the last successful backup ([Overview](docs/OPERATIONS-OVERVIEW.md), [Polish guide](docs/pilot/PRZEGLAD-OPERACYJNY.pl.md)). |
| Monitoring coverage | Device heartbeat, inventory age, telemetry section availability, Windows event channel status and retained continuity gaps in one native administrator workspace ([monitoring coverage](docs/MONITORING-COVERAGE.md), [Polish guide](docs/pilot/POKRYCIE-MONITORINGU.pl.md)). |
| Security notifications | Durable grouped critical-alert and heartbeat-loss/recovery notifications, read state and delivery history, with optional explicitly enabled HTTPS webhook or authenticated STARTTLS e-mail ([notifications](docs/NOTIFICATIONS.md), [Polish guide](docs/pilot/POWIADOMIENIA.pl.md)). |
| Backup and recovery | Windows-protected scheduling key, separately password-encrypted recovery key, consistent encrypted Core snapshots, bounded retention, verification/export and elevated offline restore with a safety journal and rollback. Same-machine recovery and controlled fresh-machine migration are distinct workflows ([backup and recovery](docs/BACKUP-RECOVERY.md), [Polish runbook](docs/pilot/KOPIE-I-ODZYSKIWANIE.pl.md)). |
| Licensing | The free pilot uses a signed offline key for 1–365 days, without an endpoint limit or license server; monitoring continues after expiry. The separate optional lease system retains FULL / GRACE / SAFE_MODE / RECOVERING states and gates optional cloud features ([pilot licensing](docs/LICENSING.md#pilot-license-key-mvp-3)). |
| Assistive AI | Explicit explanations for supported selected alerts. Requests require session consent, Core permission and a signed `cloud_ai` entitlement. Suggestions perform no endpoint actions. |
| Desktop operation | One normal instance per Windows user/session, restoration on repeated launch, read-only service status, optional tray notifications and independent per-user Desktop auto-start. |
| Windows setup | One elevated EXE installs the local deployment and offers owned-installation repair, upgrade, recovery and uninstall. Uninstall keeps protected data unless its removal is explicitly confirmed with DELETE. |
| Updates | Explicit Setup maintenance uses signed whole-deployment verification and the existing transactional replacement/rollback API. Agents installed by Agent Setup update automatically from Core: the Agent downloads the signed Agent package Core carries and a SYSTEM task verifies and installs it with rollback ([automatic Agent updates](docs/UPDATES.md#automatic-agent-updates-from-core-mvp-7)). Optionally (off by default) Core downloads a newer signed Setup from the owner's built-in HTTPS server and a nightly SYSTEM task installs it ([central update](docs/UPDATES.md#optional-central-update-from-the-providers-server-mvp-7-part-2)). |

Desktop opens in **Devices**. **Overview** provides a localized guide with shortcuts to Devices, Alerts, Risk and Reports; current findings and scores remain in their dedicated views. Tray, notifications and Desktop auto-start default off. Cloud AI consent also defaults off and is cleared on sign-out or close.

## Architecture

- **Core** (`core/`) owns the local ASP.NET Core API, operator authentication and authorization, SQLite state, rule evaluation, risk scoring, incidents and reporting. It supports console development hosting and the `SentinelAICore` Windows Service.
- **Agent** (`agent/`) collects bounded Windows inventory/configuration and sends authenticated heartbeats and inventory. It watches the monitored security settings and re-sends inventory within seconds of a change; the six-hour inventory remains reconciliation. It also continuously collects a fixed allowlist of minimized Windows security events and reports overwritten, cleared or dropped records as explicit gaps; Core stores both and evaluates newly stored events with deterministic runtime rules. The pilot installs `SentinelAIAgent` under LocalService and protects its enrollment credential with Windows DPAPI.
- **Desktop** (`desktop/`) is the native operator workspace. Closing it clears its in-memory authentication session and exits the GUI; Core and Agent continue. Reopening requires a fresh sign-in. Desktop does not start, stop or configure either service.
- **Optional services** (`cloud/`) contain a separate development License API and AI Gateway. Core keeps their configured destinations and credentials; provider keys stay in the gateway. AI receives minimized evidence and does not determine detections or risk scores.

The pilot installs one central computer per company (Windows 10 22H2 or Windows 11 x64) with Core, Desktop, Updater and its own Agent; Agents on the other computers of the local network report to it over HTTPS on port 5443 and trust Core only by its certificate's SHA-256 fingerprint ([central computer](docs/SETUP.md#central-computer-and-the-local-network)). Desktop connects to the trusted local installation at `http://127.0.0.1:5000`. See [architecture](docs/ARCHITECTURE.md), [Setup](docs/SETUP.md) and [AI privacy/configuration](docs/AI.md).

## Run the Windows pilot

Use a fresh Windows 11 x64 development/test machine and follow the [single-EXE setup guide](docs/SETUP.md):

1. Build `SentinelAI-Setup.exe` using separate development signing/trust files, or obtain the artifact from a successful `setup-windows` CI job for the desired commit. Transfer it through a trusted channel.
2. Run Setup, approve elevation, choose English or Polish and create the initial local administrator. If the installer was built with pilot public keys, enter the pilot key provided by the distributor when prompted.
3. Wait for installation progress to complete. Setup starts Core and enrolls/starts Agent without manual ZIP extraction.
4. Open Desktop from Setup or **Start → SentinelAI**, sign in with the account you created, and verify the exact endpoint and fresh observation times in Devices.
5. Use **Devices → Add computers** to create one-use enrollment codes, then run `SentinelAI-Agent-Setup.exe` on the other computers in the same local network. Follow the [IT guide](docs/pilot/SentinelAI-IT-guide.en.md) for certificate trust, network requirements and verification.

Published applications include their .NET runtime. The target machine needs no SDK or browser; Setup uses the stock Windows PowerShell.

For an existing owned Setup installation, close Desktop and follow the [maintenance guide](docs/SETUP.md#repair-upgrade-and-uninstall). Repair/upgrade require the matching installed trust root/channel and preserve security history, configuration, identity, enrollment and licensing state. Setup never treats retained data as a fresh deployment.

Pilot keys are verified offline and need no license server. The separate optional AI and lease-renewal services require operator-provided configuration and credentials. Without a configured provider or entitlement, AI displays a safe unavailable/disabled state while local workflows remain available. Enable **Allow cloud AI requests for this session** in Settings before explicitly requesting an explanation. See [native AI/licensing](docs/DESKTOP-AI-LICENSING.md) and [licensing configuration](docs/LICENSING.md).

## Build and test from source

Build prerequisites are the **.NET 10 SDK** and **Bash**. Install **PowerShell 7 (`pwsh`)** to run the portable installer and service tests; `scripts/test.sh` skips those suites when it is absent.

```sh
./scripts/build.sh
./scripts/test.sh
```

The build script restores and builds the solution. The test script runs Core/Agent, rules, scoring, licensing, AI, update, Desktop and Setup regressions, plus the PowerShell suites when available. Building on Linux cross-compiles Windows projects; native WPF and Windows service acceptance execute on Windows. Publishing the final Setup EXE requires Windows and Visual Studio C++ build tools with the Windows SDK; see [Setup build instructions](docs/SETUP.md#build-the-development-artifact).

A pilot release (both installers, the four pilot documents and checksums) is built on Windows with `scripts/publish-pilot-release-windows.ps1`; see the [pilot test checklist](docs/pilot/PILOT-TEST-CHECKLIST.md). Native WPF/GUI test commands and manual DPI checks are in [desktop/README.md](desktop/README.md). The installed Desktop uses its fixed trusted local Core destination; it has no destination or credential editor.

## Validation and limitations

[GitHub Actions](https://github.com/trolomaniak/SentinelAI/actions/workflows/ci.yml) runs the portable suite and Windows checks for Agent, Core, Desktop, Setup and the installation lifecycle. These include signed updates, rollback after a failed health check, repair and uninstall. Check the run for the commit you plan to use. The [development log](.agent/STATUS.md) records earlier results and manual checks.

Current limits:

- Detection covers the documented configuration, endpoint telemetry, runtime event and vulnerability rules. Vulnerability coverage depends on installed signed data, its age and exact supported product/version matches; unassessed products are shown explicitly. Malware scanning, comprehensive patch compliance and automatic remediation are not implemented. An empty alert list or zero risk score does not prove security.
- On the Windows Server CI runner the installed LocalService Agent collects every endpoint telemetry source except Security Center antivirus health, which servers do not provide. Client editions are not yet measured; a source an endpoint refuses is reported as access denied and is never treated as safe.
- Monitored security settings are delivered within seconds of a reachable change, but other inventory can be stale, and posture is current state rather than an event history. Core retains [risk measurements](docs/RISK-HISTORY.md) and incident activity. It does not keep every inventory or heartbeat.
- Selected Windows security events are evaluated by twelve deterministic runtime rules whose alerts appear with the other alerts and in Risk; raw events are not shown in Desktop, reports or AI. Setup gives the installed Agent's own service SID read access to the Security channel and enables the auditing that scheduled task creation needs; detections work on Windows in any display language.
- Setup's fresh Agent enrollment/DPAPI/heartbeat/inventory/restart and complete maintenance lifecycle acceptance passed.
- Interactive UAC approval and physical multi-monitor DPI checks remain manual. Tray delivery and auto-start also depend on Windows shell/startup policy.
- Pilot packages use development manifest signatures. Authenticode signing, production trust provisioning and general state/account migrations remain outstanding. Signed Agent updates from Core and optional central updates are implemented as described above. Unverified ownership is refused; failed transaction recovery requires explicit action.
- Billing and enforcement of optional lease endpoint limits are not implemented. The free pilot key intentionally has no endpoint limit.
- Gateway/provider integration tests use synthetic responses and development credentials. Live model-provider operation requires separate operator configuration.

## Documentation

- **Pilot documents for companies** (Polish and English): [SentinelAI dla firm](docs/pilot/SentinelAI-dla-firm.pl.md) · [SentinelAI for business](docs/pilot/SentinelAI-for-business.en.md) · [Przewodnik IT](docs/pilot/SentinelAI-przewodnik-IT.pl.md) · [IT guide](docs/pilot/SentinelAI-IT-guide.en.md) · [Pilot scope](docs/MVP.md) · [Pilot test checklist](docs/pilot/PILOT-TEST-CHECKLIST.md)
- **Demo and customer pilot readiness** ([PL demo](docs/pilot/PILOT-DEMO.pl.md), [EN demo](docs/pilot/PILOT-DEMO.en.md), [readiness assessment](docs/reviews/EXPANDED-PILOT-READINESS.pl.md))

- [Development status and verification](.agent/STATUS.md) · [Architectural decisions](.agent/DECISIONS.md)
- [Single-EXE Windows setup](docs/SETUP.md) · [Desktop setup/sign-in](docs/DESKTOP-AUTH.md)
- [Desktop operation, tray and auto-start](docs/DESKTOP-OPERATION.md) · [Devices](docs/DESKTOP-DEVICES.md) · [Alerts](docs/DESKTOP-ALERTS.md)
- [Native Risk/Reports](docs/DESKTOP-RISK-REPORTS.md) · [Scoring policy](scoring/README.md) · [Rule catalog](rules/README.md) · [Posture monitoring](docs/POSTURE-MONITOR.md) · [Security event collection](docs/SECURITY-EVENTS.md) · [Endpoint telemetry](docs/ENDPOINT-TELEMETRY.md) · [Report semantics](docs/REPORTING.md)
- [Native AI/licensing](docs/DESKTOP-AI-LICENSING.md) · [AI Gateway/configuration](docs/AI.md) · [Licensing](docs/LICENSING.md) · [Development issuer](cloud/license-api/README.md)
- [Signed update verification and rollback](docs/UPDATES.md) · [Desktop structure and Windows validation](desktop/README.md)
