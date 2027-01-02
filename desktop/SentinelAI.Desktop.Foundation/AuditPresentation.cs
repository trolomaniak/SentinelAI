using System.Globalization;
using SentinelAI.Contracts.Auditing;
using static SentinelAI.Localization.Localizer;

namespace SentinelAI.Desktop.Foundation;

public sealed record AuditActionOption(string? Code, string Label);
public sealed record AuditRow(string OccurredText, string ActorText, string ActionText, string TargetText, string OutcomeText);

internal static class AuditPresentation
{
    internal static AuditRow ToRow(AuditEntry item)
    {
        var occurred = item.OccurredUtc.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture);
        var actor = ActorLabel(item.Actor);
        var target = item.TargetKind is { } kind
            ? item.TargetId is { } id ? F("{0} · {1}", TargetLabel(kind), id.ToString("D")) : TargetLabel(kind)
            : T("No target");
        var outcome = OutcomeLabel(item.Outcome);
        if (item.StatusCode is { } status) outcome = F("{0} · HTTP {1}", outcome, status);
        return new(occurred, actor, ActionLabel(item.Action), target, outcome);
    }

    private static string ActorLabel(AuditActor? actor)
    {
        if (actor is null) return T("No verified actor");
        var name = actor.Username ?? actor.AccountId?.ToString("D") ?? T("No verified actor");
        return actor.Role is { } role ? F("{0} · {1}", name, AccountsSessionsViewModel.RoleLabel(role)) : name;
    }

    internal static string ActionLabel(string action) => action switch
    {
        "auth.login" => T("Password sign-in"),
        "auth.mfa" => T("MFA verification"),
        "auth.logout" => T("Sign out"),
        "operator.create" => T("Create operator account"),
        "operator.access" => T("Change operator access"),
        "operator.password" => T("Reset operator password"),
        "operator.recovery.rotate" => T("Replace recovery codes"),
        "operator.mfa.reset" => T("Reset operator MFA"),
        "operator.sessions.revoke" => T("Revoke operator sessions"),
        "enrollment.issue" => T("Issue enrollment codes"),
        "enrollment.revoke" => T("Revoke enrollment code"),
        "enrollment.legacy.issue" => T("Issue legacy enrollment token"),
        "device.retire" => T("Remove computer"),
        "alert.status" => T("Change alert status"),
        "alert.explanation" => T("Generate alert explanation"),
        "ticket.policy" => T("Change ticket automation policy"),
        "case.create" => T("Create response case"),
        "case.edit" => T("Edit response case"),
        "case.task.create" => T("Create remediation task"),
        "case.task.edit" => T("Edit remediation task"),
        "case.comment" => T("Add case comment"),
        "case.links" => T("Change case links"),
        "case.verify" => T("Request remediation verification"),
        "case.defender" => T("Link Defender response case"),
        "risk.policy" => T("Change risk scoring policy"),
        "risk.create" => T("Create business risk"),
        "risk.edit" => T("Edit business risk"),
        "risk.review" => T("Review business risk"),
        "profile.create" => T("Create security profile"),
        "profile.edit" => T("Edit security profile"),
        "profile.assign" => T("Change profile assignment"),
        "profile.exception" => T("Change profile exception"),
        "backup.key" => T("Create backup recovery key"),
        "backup.policy" => T("Change backup settings"),
        "backup.create" => T("Create backup"),
        "backup.verify" => T("Verify backup"),
        "backup.download" => T("Export backup"),
        "backup.restore" => T("Restore backup"),
        "notification.read" => T("Mark notification as read"),
        "notification.policy" => T("Change notification settings"),
        "settings.language" => T("Change application language"),
        "license.pilot" => T("Activate pilot license"),
        "license.renew" => T("Renew license"),
        "license.verify" => T("Verify license"),
        "update.settings" => T("Change central update settings"),
        "update.check" => T("Check for central updates"),
        "vulnerability.feed" => T("Change vulnerability data"),
        "report.generate" => T("Generate security report"),
        "incident.export" => T("Export incident evidence"),
        "diagnostics.export" => T("Generate support package"),
        "fleet.group.create" => T("Create fleet group"),
        "fleet.group.rename" => T("Rename fleet group"),
        "fleet.group.delete" => T("Delete fleet group"),
        "fleet.device.assign" => T("Change computer placement"),
        "fleet.enrollment.issue" => T("Issue planned enrollment codes"),
        "controlled-action.run" => T("Request controlled check"),
        "ticket.integration.configure" => T("Change ticket integration settings"),
        "ticket.delivery.send" => T("Request ticket delivery"),
        _ => T("Unknown")
    };

    private static string TargetLabel(string target) => target switch
    {
        "operator" => T("Operator account"),
        "device" => T("Computer"),
        "enrollment-code" => T("Enrollment code"),
        "alert" => T("Alert"),
        "case" => T("Case"),
        "risk" => T("Business risk"),
        "profile" => T("Security profile"),
        "backup" => T("Backup"),
        "notification" => T("Notification"),
        "fleet-group" => T("Fleet group"),
        "controlled-action" => T("Controlled check"),
        "ticket-delivery" => T("Ticket delivery"),
        _ => T("Unknown")
    };

    private static string OutcomeLabel(string outcome) => outcome switch
    {
        "started" => T("Started"),
        "succeeded" => T("Succeeded"),
        "accepted" => T("Accepted"),
        "rejected" => T("Rejected"),
        "failed" => T("Failed"),
        "interrupted" => T("Interrupted"),
        _ => T("Unknown")
    };
}
