# Operator accounts, roles and MFA

Each operator signs in to SentinelAI Desktop with their own local account. A SentinelAI account controls the workspaces and actions available in Core. The Windows account and the installation's access controls still govern access to the computer, service configuration and protected files. [Desktop setup and sign-in](DESKTOP-AUTH.md)

## Accounts and roles

The initial administrator is the owner and can still use the existing password after upgrade. Select **Set up multi-factor authentication** on the sign-in screen to enroll the owner's authenticator. The owner stays an enabled administrator. Other administrators cannot reset the owner's password or MFA or revoke the owner's sessions. The owner can manage those changes for their own account while signed in.

If an older database contains additional administrator accounts, Core keeps their usernames and existing passwords and leaves MFA optional until they enroll or an administrator resets MFA for them. The administrator manages these accounts in the same **Accounts and sessions** workspace.

In **Accounts and sessions**, an administrator creates accounts for other operators and assigns each person a role. New names contain 3–64 ASCII letters, digits, periods, underscores or hyphens and start with a letter or digit. New and reset passwords contain 15–1,024 characters. Existing passwords continue to work. Core upgrades the hash after verifying an older password. Each new operator enrolls an authenticator before opening a session. Use the current Desktop to set up MFA and sign in to MFA-enabled accounts.

Select an account to set an optional display name of up to 100 characters. The account list shows the label beside the sign-in name. Changing the label leaves the username, ticket assignments and audit identity intact. Clear the label to show the username alone. Saving a profile change ends existing sessions for that account.

Select an account to see its role, enabled state, MFA state, active session count and last successful sign-in in UTC. Use the available controls to change access, reset the password or MFA, or end all sessions for that account. Resetting MFA invalidates the previous authenticator and recovery codes. The operator sets them up again at the next sign-in. If the owner changes their own security settings, the current session ends.

| Role | Access |
| --- | --- |
| Administrator | Perform technician work and manage accounts, enrollment, retirement, security profiles and exceptions, business risks, notifications, backups, reports and exports, cloud AI and installation settings. |
| Technician | Read the same operational workspaces as Reader, change alert status, and manage [internal tickets and their history](RESPONSE-CASES.md), Defender case links, remediation tasks and verification. |
| Reader | Read Overview, Devices, Fleet, Alerts, Risk and trends, Monitoring coverage, Software catalog, Vulnerability Center and Windows updates and restarts. |

Core enforces permissions for each API operation. Desktop uses the same permissions to show available workspaces and controls. Agents authenticate with their own endpoint credentials on the Agent listener. Operators sign in through Desktop on the central computer.

## Password changes and lockouts

To change your own password, sign out, enter your username and current password, and expand **Change password**. Enter a different password twice and select **Sign in**. Complete the MFA prompt if one appears. Other sessions and outstanding challenges for this account end when the change succeeds.

If an administrator resets another operator’s password, the replacement is temporary. Give it to the operator through a private channel. The operator must use **Change password** before opening a workspace. The existing authenticator still applies. Resetting MFA is a separate action. Use the updated Desktop with this version of Core.

Five failed password checks on the same account within a 15-minute window lock password sign-in for five minutes. Requests during the lock leave its expiry unchanged. Restarting Core preserves the lock. A correct password outside a lock clears the count. The central computer also limits password requests across accounts to five per minute. Wait for the limit to expire before trying again.

## Sign-in and recovery

1. Sign in with your account and password. When prompted to set up MFA, add the displayed key to an authenticator app that supports manual TOTP configuration. Choose SHA-256, eight digits and 30 seconds.
2. Save the ten single-use recovery codes in a protected location you can reach if the authenticator is unavailable. Confirm that you saved them and enter a current eight-digit code from the authenticator. The recovery codes become usable once enrollment is confirmed.
3. Use your authenticator's current code for regular sign-in. If the authenticator is unavailable, sign in with your password and one unused recovery code. MFA remains enabled for subsequent sign-ins. An administrator can reset MFA for other accounts. The owner can reset their own MFA after signing in.

The encrypted database backup carries the accounts, password hashes, protected authenticator secrets and recovery-code hashes. A restore on the same computer preserves the complete current registry when Core can still read it, including disabled accounts, MFA and used-code state. When the current registry cannot be read, Core uses the accounts from the backup. Review access against changes made since the backup in that case. [Backup and recovery](BACKUP-RECOVERY.md)

Before migrating Core, confirm that you have the owner's password as of the selected restore point. If that account uses MFA, have an unused recovery code from the backed-up account ready. The authenticator secret uses Windows machine protection on the original Core. On the replacement computer, sign in using the password and recovery code, then reset the owner's MFA and enroll a new authenticator. Reset MFA for other affected accounts and have their operators re-enroll. [Migration procedure](BACKUP-RECOVERY.md#migrate-after-loss-of-the-central-computer)

## Sessions

Core issues a session after successful authentication. Desktop keeps it in memory. It expires after 15 minutes without automatic renewal. Sign-out revokes the current session when Core is reachable. Administrators can revoke all sessions for an account they administer. Account changes and revocation also apply to already open Desktop sessions. A restart of Core clears all current sessions. [Setup](SETUP.md)

Select **Sessions** next to **Sign out** to see your sign-in and expiry times in UTC. **End session** ends one other session for your account. **Sign out everywhere** also ends this session and cancels outstanding MFA challenges. Administrators can still revoke all sessions for an account from **Accounts and sessions**.

### Replace recovery codes

1. Sign in with MFA and select **Sessions** within five minutes.
2. Select **Replace recovery codes** and confirm. Core replaces the old set immediately. Your authenticator keeps working.
3. Save the ten new single-use codes in a protected location. Desktop clears them when you refresh, close the window or sign out. If a connection drops during replacement, sign in with your authenticator and replace the set again.

Core stores only the one-way verification hashes for these codes. The audit records who replaced them and when. A backup can contain an earlier code set. After recovering a registry from an older backup, replace the codes again.

### Recent sign-in

Core requires a sign-in less than five minutes old to replace recovery codes or create an account, change account access, edit display names, reset passwords or reset MFA. Sign out and sign in again when prompted. Reading the account list and ending sessions remain available throughout a valid session.

## Local API and limits

- `POST /api/auth/change-password` takes `username`, `password`, `newPassword` and an optional `enrollMfa` flag. It uses the same login limit and challenge flow as sign-in. A temporary password on the ordinary login route returns HTTP 428 after verification. A successful password change creates an `operator.password` audit entry.
- `POST /api/auth/login` takes the username and password. If a second step is needed, Core returns `202` with an enrollment or verification challenge instead of a session. `POST /api/auth/mfa` completes that challenge. A challenge can be used for up to five attempts within five minutes.
- `GET /api/auth/sessions` lists the signed-in operator’s sessions. Each entry has a separate revocation reference and a current-session flag. Use `POST /api/auth/sessions/{reference}/revoke` to end another session.
- Send the current account version as `expectedVersion` to `POST /api/auth/sessions/revoke-all` or `POST /api/auth/sessions/recovery-codes`. Only the latter returns new recovery codes. A stale version returns HTTP 409. A sensitive action that needs a fresh sign-in returns HTTP 428. Session management uses the existing local credential transport restrictions.
- `GET /api/admin/me` returns the signed-in username and role. `POST /api/auth/logout` revokes the presented session. Both routes require a live session. Each account can have up to eight live sessions.
- `GET` and `POST` on `/api/admin/operators` list and create accounts. `PUT /api/admin/operators/{accountId}` updates role, enabled state and optional `displayName`. Omit the label to preserve it or send an empty string to clear it. Account summaries include `mustChangePassword` when a password change is pending. `POST` on the `/password`, `/mfa/reset` and `/sessions/revoke` subroutes performs the named operation. Each edit supplies the account version it read. The account list is bounded to 100 accounts.

See the [Polish pilot guide](pilot/KONTA-ROLE-I-MFA.pl.md).
