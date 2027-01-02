# SentinelAI

**Monitor multiple Windows PCs on one local network from a single computer.**

SentinelAI shows when each PC last checked in, which applications are installed, and whether it needs an update or a restart. You can investigate a security alert, assign someone to fix it, and check the next report from that PC to see whether the fix worked.

The central computer stores the data and runs the desktop app. Local monitoring, detection, and HTML reports work without an internet connection or a cloud account.

[Set up two PCs](#set-up-two-pcs) · [Try the rule engine](#try-the-rule-engine) · [Build and test](#build-and-test) · [Documentation](Old/docs/README.md) · [Contribute](CONTRIBUTING.md) · [MIT](LICENSE)

> **Development status**
>
> SentinelAI is available for evaluation from source. There is no public installer release yet. Start with a test network and review the [pilot checklist](Old/docs/pilot/PILOT-TEST-CHECKLIST.md) before deploying to other computers.

## What you can check

| Question | Where to look in SentinelAI Desktop |
| --- | --- |
| Which PCs have stopped reporting? | [Monitoring coverage](Old/docs/MONITORING-COVERAGE.md) shows the last heartbeat, the age of each inventory, and gaps in event collection. |
| Where is a particular app installed? | Search the [software catalog](Old/docs/SOFTWARE-CATALOG.md) by product or publisher to compare versions across PCs. The catalog covers machine-wide installations. |
| Which PCs need maintenance? | [Updates and restarts](Old/docs/WINDOWS-MAINTENANCE.md) lists missing Windows updates, recent installation failures, and pending restarts. |
| Is protection active? | Review [device observations](Old/docs/ENDPOINT-TELEMETRY.md) for BitLocker, antivirus health, and security services. Inspect [Defender detections](Old/docs/DEFENDER-RESPONSE.md) and their timelines. |
| Who is handling a finding? | Open an [internal ticket](Old/docs/RESPONSE-CASES.md), assign it to a person or team, set a priority and deadline, and review its history. |
| Which tickets need attention first? | Use [ticket queues](Old/docs/RESPONSE-CASES.md#finding-tickets) to find unassigned work, missed deadlines and tickets approaching a response or resolution target. |
| Did a fix work? | Link a supported alert to a ticket and [request verification](Old/docs/REMEDIATION-VERIFICATION.md). SentinelAI checks fresh data from that same PC. |
| What changed over time? | Review [risk history](Old/docs/RISK-HISTORY.md) or save a [standalone HTML report](Old/docs/REPORTING.md) for a date range. |

A PC can be online and still have missing data. For example, a laptop may have checked in a minute ago while its last successful software scan was yesterday. Check the timestamp for the specific item you care about.

## How it works

An **Agent** on each PC collects inventory, system settings, and selected Windows events. Each Agent sends its observations to **Core**, a Windows service on the central PC. Core stores the data in SQLite and evaluates detection rules. You review the results in **Desktop** on that same PC.

```text
Office PC   ── Agent ──┐                  Central PC
                       ├── HTTPS 5443 ──► Core ◄── Local Agent
Laptop      ── Agent ──┘                    ▲
                                            │
                                         Desktop
```

Closing Desktop leaves the services running. Desktop connects to Core on the central PC only. The network listener accepts Agent requests and keeps administrator functions local. See the [architecture](Old/docs/ARCHITECTURE.md) and [security model](Old/docs/SECURITY.md).

## Set up two PCs

Use two Windows 11 x64 test PCs on the same local subnet, with administrator access on both. The pilot also supports Windows 10 22H2 x64. Choose a central PC that stays on while the other computers report.

1. **Build both installers.** Follow the [Windows build guide](Old/docs/SETUP.md#build-the-development-artifact) to create `SentinelAI-Setup.exe` and `SentinelAI-Agent-Setup.exe`. The default build uses your own development signing keys. Keep private signing keys outside the repository and distribute only the installers.
2. **Set up the central PC.** Run `SentinelAI-Setup.exe`, keep local network access enabled, and create the first administrator account. Sign in to Desktop and confirm that the central PC appears in **Devices**.
3. **Create an enrollment code.** In **Devices → Add computers**, choose a computer name the second PC can resolve or a stable IPv4 address. Create one code and transfer it privately. It contains the address and certificate fingerprint that the Agent uses to identify Core.
4. **Connect the second PC.** Run `SentinelAI-Agent-Setup.exe` on that PC and enter the code. Each code works once.
5. **Verify the connection.** Back on the central PC, open **Monitoring coverage**. Check that both PCs have recent heartbeats and that inventory data arrives for each one.

If the second PC does not appear, check the address in the code and the central PC's Windows network profile. Setup allows inbound TCP port **5443** from the local subnet on **Private** and **Domain** networks only. See the [network setup guide](Old/docs/SETUP.md#central-computer-and-the-local-network) for troubleshooting.

## Try the rule engine

You can try a detection on Linux or Windows with Git and the [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0). The example uses synthetic data. It requires no administrator privileges and leaves your firewall untouched.

```sh
git clone --depth=1 https://github.com/trolomaniak/SentinelAI.git
cd SentinelAI
dotnet run --file examples/Firewall.cs
```

The [example](examples/Firewall.cs) evaluates the Windows Domain firewall profile in three states. Only an explicitly disabled profile triggers [rule SA-FW-001](Old/docs/rules/README.md).

```text
Disabled -> SA-FW-001 (high) Domain firewall profile configured disabled
            Review domain policy and enable the Domain firewall profile with appropriate application rules.
Enabled  -> no alert
Unknown  -> no alert, coverage unknown
```

## Build and test

From the repository root, run the rule tests with the .NET 10 SDK.

```sh
dotnet run --project tests/SentinelAI.Rules.Tests --configuration Release
```

Use Bash to build the full solution or run the portable test suites. The test script includes its own build step. Install PowerShell 7 (`pwsh`) to include the installer and service tests.

```sh
./scripts/build.sh
./scripts/test.sh
```

Linux can cross-compile the Windows projects. The [CI workflow](https://github.com/trolomaniak/SentinelAI/actions/workflows/ci.yml) runs native Desktop, service, installation, upgrade, and rollback checks on Windows. Publishing installers requires Windows, Visual Studio C++ Build Tools, and the Windows SDK.

## Data and limits

- **Security findings.** SentinelAI uses [configuration rules](Old/docs/rules/README.md), [Windows event rules](Old/docs/EVENT-RULES.md), and a [local scoring policy](Old/docs/scoring/README.md). It does not scan files for malware, install Windows patches, or automatically change security settings in response to an alert.
- **Vulnerability coverage.** Matching depends on a [signed catalog](Old/docs/VULNERABILITIES.md) and the product versions it covers. Check the age of the catalog and which applications were assessed.
- **External services.** [Cloud explanations](Old/docs/AI.md) require separate configuration, authorization, session consent, and an explicit request. Only selected evidence is sent for explanation. [Notifications](Old/docs/NOTIFICATIONS.md) and [ticket integrations](Old/docs/CONTROLLED-OPERATIONS.md) can also send data to configured destinations.
- **Operations.** Review [operator roles and MFA](Old/docs/OPERATOR-ACCESS.md), [backup and recovery](Old/docs/BACKUP-RECOVERY.md), and [signed updates](Old/docs/UPDATES.md) before expanding a deployment. Development package signatures do not provide Authenticode signing for the installer.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for a first test case and the pull request workflow. [Report a bug or share feedback](https://github.com/trolomaniak/SentinelAI/issues/new?template=feedback.yml) with synthetic examples. For suspected vulnerabilities, follow the [private reporting instructions](SECURITY.md).

## License

SentinelAI is open source under the [MIT License](LICENSE). No activation key or subscription is required. See the [upgrade notes](Old/docs/LICENSING.md) for existing installations. [Cloud AI](Old/docs/AI.md) uses separately configured service credentials.
