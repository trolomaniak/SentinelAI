#:project ../rules/SentinelAI.Rules.csproj
#:property PublishAot=false

using SentinelAI.Contracts.Inventory;
using SentinelAI.Rules;

// Synthetic observations only. The example never reads or changes the host firewall.
var engine = RuleEngine.CreateDefault();
var device = Guid.Parse("5d6e661d-3934-4df2-afae-0f7d15c92ed3");
var observed = DateTimeOffset.UnixEpoch;

foreach (bool? enabled in new bool?[] { false, true, null })
{
    var posture = new SecurityPostureInventory(
        DomainFirewallEnabled: enabled, PrivateFirewallEnabled: null, PublicFirewallEnabled: null);
    var alerts = engine.Evaluate(new EndpointState(device, observed, IsWindows: true, posture));

    if (enabled is false)
    {
        var alert = alerts.Single();
        if (alert.RuleId != "SA-FW-001")
            throw new InvalidOperationException($"Unexpected rule {alert.RuleId}");

        Console.WriteLine($"Disabled -> {alert.RuleId} ({alert.Severity}) {alert.Title}");
        Console.WriteLine($"            {alert.RecommendedAction}");
    }
    else
    {
        if (alerts.Count != 0)
            throw new InvalidOperationException("Only an explicitly disabled profile should trigger this rule.");

        Console.WriteLine(enabled is true ? "Enabled  -> no alert" : "Unknown  -> no alert, coverage unknown");
    }
}
