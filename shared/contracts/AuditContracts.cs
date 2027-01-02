namespace SentinelAI.Contracts.Auditing;

public static class AuditContract
{
    public const int DefaultPageSize = 50;
    public const int MaximumPageSize = 100;
    public const int MaximumActorNameLength = 128;
    public const int RetentionDays = 90;
    public const int MaximumEntries = 20_000;
    public const int MaximumAuthenticationAttemptsWithoutSession = 1_000;
    public const int MaximumDiagnosticBytes = 256 * 1024;
    public const string RecoveryHeader = "X-SentinelAI-Audit-Recovery";
    public const string TicketPolicyHeader = "X-SentinelAI-Audit-Tickets";
    public const string PolicyCatalogHeader = "X-SentinelAI-Audit-Policy";
    public const string CatalogHeader = "X-SentinelAI-Audit-Catalog";
    public const string ExtendedCatalog = "2";
    public const string OperationsCatalogHeader = "X-SentinelAI-Audit-Operations";
    public const string OperationsCatalog = "1";

    public static IReadOnlyList<string> Actions { get; } = Array.AsReadOnly(new[]
    {
        "auth.login", "auth.mfa", "auth.logout",
        "operator.create", "operator.access", "operator.password", "operator.mfa.reset", "operator.recovery.rotate", "operator.sessions.revoke",
        "enrollment.issue", "enrollment.revoke", "enrollment.legacy.issue", "device.retire",
        "alert.status", "alert.explanation",
        "ticket.policy", "case.create", "case.edit", "case.task.create", "case.task.edit", "case.comment", "case.links", "case.verify", "case.defender",
        "risk.policy", "risk.create", "risk.edit", "risk.review",
        "profile.create", "profile.edit", "profile.assign", "profile.exception",
        "backup.key", "backup.policy", "backup.create", "backup.verify", "backup.download", "backup.restore",
        "notification.read", "notification.policy", "settings.language",
        "license.pilot", "license.renew", "license.verify", "update.settings", "update.check",
        "vulnerability.feed", "report.generate", "incident.export", "diagnostics.export",
        "fleet.group.create", "fleet.group.rename", "fleet.group.delete", "fleet.device.assign", "fleet.enrollment.issue",
        "controlled-action.run", "ticket.integration.configure", "ticket.delivery.send"
    });

    public static IReadOnlyList<string> Outcomes { get; } = Array.AsReadOnly(new[]
    {
        "started", "succeeded", "accepted", "rejected", "failed", "interrupted"
    });

    public static bool IsAction(string? action) => action is not null && Actions.Contains(action, StringComparer.Ordinal);
    public static bool IsExtendedAction(string action) => action.StartsWith("fleet.", StringComparison.Ordinal);
    public static bool IsOperationsAction(string action) => action is "ticket.policy" or "controlled-action.run" or "ticket.integration.configure" or "ticket.delivery.send";
    public static bool IsOutcome(string? outcome) => outcome is not null && Outcomes.Contains(outcome, StringComparer.Ordinal);
    public static bool IsTargetKind(string? kind) => kind is "operator" or "device" or "enrollment-code" or "alert" or
        "case" or "risk" or "profile" or "backup" or "notification" or "fleet-group" or "controlled-action" or "ticket-delivery";
}

public sealed record AuditActor(Guid? AccountId, string? Username, string? Role);

public sealed record AuditEntry(Guid EventId, long Sequence, DateTimeOffset OccurredUtc, string Action,
    string? TargetKind, Guid? TargetId, AuditActor? Actor, string Outcome, int? StatusCode);

public sealed record AuditPage(IReadOnlyList<AuditEntry> Items, long? NextBefore);

public sealed record AuditActionCount(string Action, string Outcome, int Count);
