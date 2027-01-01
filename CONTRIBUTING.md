# Contributing to SentinelAI

We welcome bug reports, synthetic test cases, improvements to the English and Polish documentation, and code changes. Please use [private disclosure](SECURITY.md) for suspected security issues.

## Reproduce a rule locally

Install the .NET 10 SDK. From the repository root on Linux or Windows, run

```sh
dotnet run --file examples/Firewall.cs
dotnet run --project tests/SentinelAI.Rules.Tests --configuration Release
```

The example shows the Domain firewall profile in three states. To follow the observation from input to output, read [the example](examples/Firewall.cs), [the rule](rules/ConfigurationRules.cs) and [the test cases](tests/SentinelAI.Rules.Tests/Program.cs). Only the first snapshot should trigger `SA-FW-001`.

A useful first contribution is a small regression test. For instance, check that a disabled Private profile and an enabled Public profile with an unknown Domain profile only produce `SA-FW-002`. Confirm that the evidence identifies the Private profile. You can also compare the English and Polish text for a finding against the [rule catalog](Old/docs/rules/README.md).

## Report a problem

Search [existing issues](https://github.com/trolomaniak/SentinelAI/issues) first. Use the [feedback form](https://github.com/trolomaniak/SentinelAI/issues/new?template=feedback.yml) in English or Polish. Include the commit or version, OS, expected result and the smallest synthetic input that reproduces the problem. A rule ID or name of a Desktop view helps narrow the report.

Keep customer data, real event logs, support archives, screenshots of live systems, keys and credentials out of issues, tests and pull requests. Use invented device and organization data. Keep development signing keys outside the checkout.

## Submit a change

1. Fork the repository and create a branch from `main`. Keep the change focused on one problem.
2. Add a regression test for behavior changes. For detection work, check the triggering case, a normal case and missing evidence. Update the relevant documentation and both languages for user-facing changes.
3. Run the relevant tests. For the full portable suite use Bash, the .NET 10 SDK and PowerShell 7 (`pwsh`). The script restores and builds the solution before testing. Without PowerShell it skips the installer and service scripts.

   ```sh
   ./scripts/test.sh
   ```

4. Open a pull request describing the impact, commands run and anything left untested. Flag changes to permissions, collected data, network traffic, persistent formats or public contracts for review. Only submit material you have the right to contribute under the [MIT License](LICENSE).

The [CI workflow](.github/workflows/ci.yml) also runs Windows checks. Use an isolated Windows test machine for [Setup](Old/docs/SETUP.md) and [native Desktop tests](Old/docs/desktop/README.md). Some acceptance tests install services or change system settings.
