# Expanded pilot 12 — Windows updates and restarts

Give the local administrator a fleet view of missing Windows updates, recent installation failures and restart evidence for enrolled computers. Use that evidence to plan work in existing response cases and tasks.

- Collect a bounded list of updates the local Windows Update Agent reports as applicable, uninstalled and visible. Read its recent installation failures, the standard pending restart indicators and the last system boot time. Keep availability independent for each source and use the local Windows Update cache.
- Report the collection and receipt times and the last successful Windows Update search, when available. Distinguish current, stale and missing data, including partial results. A failed, unavailable or stale reading cannot establish that the computer is up to date.
- Deliver a Polish and English Windows workspace with fleet search, per-device evidence, guidance and related open cases. The administrator owns the maintenance plan and carries out updates and restarts through the organization's existing process.
- Preserve existing Agent, Core and Desktop contracts and provide backup-compatible, newest-wins storage for maintenance snapshots. Keep the existing Agent identity and transport and the loopback administrator boundary.
- Schedule the two Windows Update Agent reads through the protected Updater installed by Setup. Run the fixed command as SYSTEM, write only the bounded observation to a protected folder, and grant the Agent's service SID read access to that folder. Track the Windows Update observation time separately from the Agent's restart observation time.
- Use synthetic fixtures to check validation, availability, freshness, mixed-version operation, backups and cases. Exercise native collection on Windows and the WPF workspace in CI.
