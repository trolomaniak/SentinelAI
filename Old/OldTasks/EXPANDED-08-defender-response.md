# Expanded pilot 08 — Defender detection response

Add a Defender detection timeline to an enrolled computer's native Desktop details and let the administrator open a durable local response case for a detection.

- Group retained Defender malware events by active endpoint and non-empty detection GUID. Keep the current history available for records without a usable ID. Use recorded chronology and existing receipt-time retention.
- Link the two Defender malware alert rules only when the current tracked evidence names the exact detection on that endpoint. Return allowlisted alert references and preserve the distinction between a reported Defender action and verified remediation.
- Let an authenticated local administrator create a persistent case and typed detection link with one explicit action. Require retained evidence for new cases. Retry safely and preserve an existing case independently of event retention. Keep the initial case records usable by the next case-management stage.
- Support bounded local endpoints, English and Polish Desktop views, visible scope and status, session cancellation and Windows layout. Test exact matching, concurrent case creation, restart, retention, device retirement and Agent listener denial.
