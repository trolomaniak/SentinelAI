# Expanded pilot 14 — Audit and diagnostics

Give local administrators a durable history of security-relevant operator actions and a minimal diagnostic package for support. This stage uses the corresponding audit requirements in [TASK-040](040-audit-trail-recovery.md) and the existing [backup and recovery workflow](../../docs/BACKUP-RECOVERY.md).

- Record the start and observed outcome of actions from a fixed catalog. Identify the authenticated operator, action, scope, UTC time and result. Preserve evidence of interruption when Core stops before completing the audit entry.
- Provide an administrator-only, loopback audit page with filters, pagination and bounded retention. Preserve encrypted backup compatibility and record restore behavior for current and previous schemas.
- Provide a fixed support ZIP with minimal Core status and aggregate audit counts. Save it locally on explicit operator request. Keep the entries closed and bounded.
- Deliver an English and Polish native workspace. Test authorization, interrupted operations, audit retention, recovery, ZIP data minimization, export cancellation and the WPF entry points using synthetic data.
