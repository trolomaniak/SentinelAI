# Native AI and local settings

Settings shows the fixed local Core address, Desktop version, connection status and session policy. **Check Core connection** runs a bounded health check. Administrators configure the [AI gateway](AI.md) outside Desktop.

Cloud requests default to off. Enable **Allow cloud AI requests for this session**, open a supported alert and choose **Explain with AI**. Selecting an alert or enabling consent sends nothing automatically. Core requires administrator authorization and checks the evidence before contacting a configured gateway.

The explicit request sends only the alert ID to Core. Existing Core minimization excludes arbitrary text, hostnames, identifiers, actors and raw logs from gateway context. Desktop receives the existing structured explanation, impact, investigation/remediation suggestions, qualitative confidence and uncertainty. All text is literal under **AI assistive analysis**, with administrator review required; there are no execution controls or automatic endpoint changes. No provider key or gateway credential reaches Desktop.

AI outage, unsupported evidence, throttling and malformed responses are explicit safe states. Restore availability and explicitly request again; there is no automatic paid retry. Leaving Alerts, changing the selected alert/version or disabling consent cancels pending work and clears analysis. Navigation preserves the local session preference; sign-out, session expiry and close clear both analysis and consent. Obsolete replies cannot restore content or sign out a newer session. Analysis and preferences are not persisted or intentionally logged.

Windows CI exercises these controls with `tests/desktop/Authentication.Acceptance.ps1 -VerifyDevices -VerifyAlerts -VerifyRiskReports -VerifyAiSettings`.
