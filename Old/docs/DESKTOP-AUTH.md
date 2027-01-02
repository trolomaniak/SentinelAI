# Desktop setup and sign-in

The native Desktop creates the first local administrator during setup. In regular use each operator signs in through Core, which verifies credentials and authorizes operations according to the operator's role. Desktop uses the Core API and keeps session credentials in memory. Devices opens after sign-in, and Overview links to workspaces the operator can use. [Operator accounts, roles and MFA](OPERATOR-ACCESS.md)

## Fresh installation

[SentinelAI Setup](SETUP.md) installs all components, creates the administrator and starts/enrolls the services from one executable. Desktop uses the default installation: `%ProgramFiles%\SentinelAI\Core`, `%ProgramData%\SentinelAI\Core` and `http://127.0.0.1:5000`.

Initial setup needs the installing operator's existing filesystem authority. When required, **Open initial setup as administrator** opens a separate UAC-approved native setup window. On the central installation from Setup (recognized by `%ProgramData%\SentinelAI\Setup\setup-installation.json`), Desktop trusts no Windows account as a writer of Core's files: only Administrators, SYSTEM, TrustedInstaller and Core's own service where it writes state, so initial setup there always needs administrator permission and works for any administrator. Only the separate console pilot, whose Core runs as its installing operator's console process, also trusts the current account. Enter a username and a password of 15–1,024 characters there. No password crosses the UAC process boundary or appears in process arguments.

The trusted installed Core executable receives bounded setup input through a private redirected standard-input pipe. It uses the existing password hasher and immediate SQLite transaction, creates one administrator only, then exits. A second creation attempt cannot replace or reset the existing administrator. Its read-only state command distinguishes missing administrator state from inaccessible or corrupt storage; an unavailable HTTP listener never establishes that first-run setup is required.

After setup, sign in from the normal desktop window. Desktop setup does not install, start or stop the service. Service mode continues to refuse administrator bootstrap and requires an initialized administrator.

## Existing installation and sessions

Sign in with your SentinelAI account. If an administrator issued a temporary password, follow the [password change instructions](OPERATOR-ACCESS.md#password-changes-and-lockouts). Core checks the password and requires an authenticator or single-use recovery code for enrolled accounts. New accounts enroll their authenticator during first sign-in. The initial administrator can enable MFA on their existing account. Unknown usernames and wrong passwords produce the same generic error. Throttling and unavailable or untrusted Core produce explicit errors without echoing server bodies or credentials.

The fixed local destination accepts no UI-selected host or path. Redirects, proxies, cookies and ambient authentication are disabled. For managed Core, administrator-controlled SCM registration identifies the expected virtual account, executable and live PID. Before HTTP can transmit a password or bearer, the connected TCP peer's exact server-side connection tuple must belong to that Core process. This prevents an unrelated process occupying port 5000 from receiving credentials. Console fallback additionally requires the operator's existing trusted installation access and exact executable/configuration command.

Passwords enter a native `PasswordBox`, are cleared on submission, and pass only through short-lived buffers erased after use. Credential fields are disabled while authentication is pending. Bearers stay private in memory for Core's 15-minute session lifetime. **Sign out** revokes the current Core session when Core is reachable, erases local session state, clears inputs and invalidates pending operations. Account access changes are applied in Core and can end sessions on other Desktops.

The desktop revalidates an active session every five seconds. Local expiry, Core `401`, Core restart or connection loss returns it to a safe signed-out state. Reconnection requires explicit sign-in; it never replays a saved password. Closing either desktop window clears its own state and leaves Core and Agent running. Closing normal Desktop fully exits it; reopening activates the existing same-user/session UI when present or starts signed out against the same initialized local Core. See [browserless operation](DESKTOP-OPERATION.md). Core rejects remote plaintext login before reading credentials; normal HTTPS authentication remains supported by Core.

Successful validation preserves open native detail and retained report metadata. Session loss clears every workspace, cancels pending reads/saves and disposes retained report bytes before accepting another UI operation. A late response cannot restore data or sign out a replacement session. Files explicitly saved through Reports remain local operator exports.

## Verification

`./scripts/build.sh` and `./scripts/test.sh` include Core setup/authentication and portable session-state tests. The Windows WPF runner also checks password clearing, gated navigation, bootstrap, invalid credentials, sign-out and expiry.

On a fresh elevated interactive Windows x64 test machine without the default Core installation/service, run:

```powershell
.\tests\desktop\Authentication.Acceptance.ps1 -BundleDirectory 'C:\SentinelAI-Pilot' `
  -PublicKeyPath 'C:\SentinelAI-Trust\dev-pilot.public.pem' -KeyId dev-pilot `
  -Environment development -Channel pilot `
  -ExecutablePath .\artifacts\desktop\win-x64\SentinelAI.Desktop.exe
```

The acceptance fixture stages generated public inputs into fresh protected directories, installs signed Core files, creates the administrator through the actual published desktop, registers the existing managed service, and verifies real sign-in, generic invalid credentials, sign-out, foreign-listener rejection, restart/reconnect and independent Core lifetime. Add `-VerifyBrowserless` for actual duplicate executable activation, minimized-window restoration and close/reopen with unchanged Core PID/health and Agent status/PID if installed; it makes no extra login or registry change. It retains protected test state and removes only its installer-owned service. Private signing keys and synthetic password values never become source/release assets. Record native CI results in [development status](DEVELOPMENT-HISTORY.md) before declaring verification complete.

The native fixture runs under the elevated installing operator. The interactive UAC prompt and the setup window opened from an unelevated Desktop require a separate manual Windows check; CI does not automatically approve that prompt.

See [native AI and local settings](DESKTOP-AI-LICENSING.md) for assistive explanations and session consent.
