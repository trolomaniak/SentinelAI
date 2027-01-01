# Expanded pilot 13 — Operator accounts, roles and MFA

Give each person a named local SentinelAI account and an explicit role. Keep access decisions in Core and show workspaces and actions in Desktop according to the signed-in account's permissions.

- Preserve the initial administrator, its password and the existing Setup and Agent workflows during upgrade. Let the initial administrator enable MFA for their own account. Require authenticator enrollment for newly created accounts before they can open a session.
- Give administrators account and deployment administration, technicians day-to-day response work, and readers operational visibility. Require an explicit policy for each protected operation and keep LAN Agent traffic on its existing enrollment and credential boundary.
- Use authenticator-app TOTP and single-use recovery codes. Protect the factor secrets and recovery material, preserve a recovery path when migrating Core and revoke existing sessions when access changes.
- Keep session tokens in memory with a fixed 15-minute expiry. Support sign-out and administrator revocation. Verify expiry, revocation, changes of role, MFA replay and one-time recovery with synthetic fixtures.
- Deliver English and Polish native workflows and test role denial at Core, the matching Desktop behavior, legacy data, backup compatibility and the WPF entry points on Windows.
