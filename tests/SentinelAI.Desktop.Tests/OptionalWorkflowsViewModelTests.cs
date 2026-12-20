using SentinelAI.Contracts.Ai;
using SentinelAI.Desktop.Foundation;

internal static class OptionalWorkflowsViewModelTests
{
    private static int _assertions;
    internal static async Task<int> RunAsync()
    {
        await AiAsync();
        Console.WriteLine($"Desktop optional workflows: {_assertions} assertions passed.");
        return _assertions;
    }

    private static AlertDetail Alert(Guid id, long version = 1) => new(
        new(id, Guid.NewGuid(), "synthetic-endpoint", "SA-FW-001", "Firewall", "high", "open",
            DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, version), "Local reason",
        [new("securityPosture.domainFirewallEnabled", AlertEvidenceKind.Boolean, false)], "Review", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, [], 0);
    private static readonly AiExplanation Analysis = new("<script>literal</script>", "Local impact",
        ["Inspect the local configuration."], ["Review before changing configuration."], "medium", "Synthetic evidence only.");

    private static async Task AiAsync()
    {
        var client = new AiClient();
        using var vm = new AiExplanationViewModel(client);
        var first = Alert(Guid.NewGuid());
        vm.SetAlert(first);
        Check(!vm.CloudRequestsEnabled && !vm.CanExplain && client.Calls == 0, "AI requests require explicit session consent.");
        await vm.ExplainAsync();
        Check(client.Calls == 0, "Disabled AI sent a request.");
        vm.CloudRequestsEnabled = true;
        Check(vm.CanExplain && client.Calls == 0, "Enabling consent made an automatic request.");
        await vm.ExplainAsync();
        Check(vm.HasAnalysis && vm.Label == "AI assistive analysis" && vm.Analysis!.Explanation == Analysis.Explanation && client.LastId == first.Alert.AlertId,
            "Explicit selected-alert analysis lost its literal assistive output.");
        vm.SetAlert(first);
        Check(vm.HasAnalysis, "Unchanged alert notifications unnecessarily erased analysis.");
        vm.SetAlert(Alert(first.Alert.AlertId, 2));
        Check(!vm.HasAnalysis && vm.CanExplain, "New alert version retained obsolete analysis.");
        foreach (var outcome in new[] { AiExplanationOutcome.Unavailable, AiExplanationOutcome.Throttled, AiExplanationOutcome.InvalidResponse,
            AiExplanationOutcome.UntrustedConnection, AiExplanationOutcome.Disabled, AiExplanationOutcome.Unsupported, AiExplanationOutcome.NotFound })
        {
            vm.SetAlert(Alert(Guid.NewGuid()));
            client.Answer = _ => Task.FromResult(new AiExplanationResult(outcome));
            var before = client.Calls;
            await vm.ExplainAsync();
            Check(!vm.HasAnalysis && vm.ErrorText.Length > 0 && client.Calls == before + 1, "AI failure displayed analysis or retried.");
            Check(vm.StatusText.Contains("Local", StringComparison.Ordinal), "AI failure did not explain continued local security availability.");
        }
        vm.SetAlert(first);
        client.Answer = _ => Task.FromException<AiExplanationResult>(new Exception("synthetic-gateway-key"));
        await vm.ExplainAsync();
        Check(!vm.ErrorText.Contains("synthetic-gateway", StringComparison.Ordinal), "AI exception text exposed private material.");
        var held = new TaskCompletionSource<AiExplanationResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        CancellationToken heldToken = default;
        client.Answer = token => { heldToken = token; return held.Task; };
        var old = vm.ExplainAsync();
        Check(ReferenceEquals(old, vm.ExplainAsync()) && vm.IsBusy, "Concurrent AI actions did not join the explicit request.");
        vm.CloudRequestsEnabled = false;
        Check(heldToken.IsCancellationRequested && !vm.HasAnalysis && !vm.CanExplain, "Disabling AI did not cancel and clear the request.");
        vm.CloudRequestsEnabled = true;
        var second = Alert(Guid.NewGuid());
        vm.SetAlert(second);
        client.Answer = _ => Task.FromResult(new AiExplanationResult(AiExplanationOutcome.Success, Analysis));
        await vm.ExplainAsync();
        held.SetResult(new(AiExplanationOutcome.Success, Analysis with { Explanation = "obsolete" }));
        await old.WaitAsync(TimeSpan.FromSeconds(3));
        Check(vm.SelectedAlertId == second.Alert.AlertId && vm.Analysis!.Explanation != "obsolete", "Obsolete AI overwrote a new alert.");
        vm.SetAlert(null);
        Check(vm.CloudRequestsEnabled && !vm.HasAnalysis && vm.SelectedAlertId is null, "Navigation must clear AI content while keeping the session setting.");
        vm.SetAlert(first with { Evidence = [] });
        Check(!vm.IsSupportedAlert && !vm.CanExplain, "Unsupported evidence enabled AI.");
        vm.SetAlert(first with { Alert = first.Alert with { RuleId = "unsupported" } });
        Check(!vm.IsSupportedAlert, "Unknown rule enabled cloud requests.");
        vm.SetAlert(first);
        var expiry = 0;
        vm.SessionExpired += (_, _) => expiry++;
        held = new(TaskCreationOptions.RunContinuationsAsynchronously);
        client.Answer = _ => held.Task;
        old = vm.ExplainAsync();
        vm.Clear();
        vm.SetAlert(second); vm.CloudRequestsEnabled = true;
        held.SetResult(new(AiExplanationOutcome.Unauthenticated));
        await old.WaitAsync(TimeSpan.FromSeconds(3));
        Check(expiry == 0 && vm.SelectedAlertId == second.Alert.AlertId && vm.CanExplain, "Old AI 401 expired a fresh workspace.");
        client.Answer = _ => Task.FromResult(new AiExplanationResult(AiExplanationOutcome.Unauthenticated));
        await vm.ExplainAsync();
        Check(expiry == 1 && !vm.CloudRequestsEnabled && vm.SelectedAlertId is null, "Current AI 401 did not clear session consent and selection.");
        vm.Dispose();
        Check(!vm.CanExplain && !vm.HasAnalysis && !vm.CloudRequestsEnabled, "Closing retained AI output or session consent.");
        await vm.ExplainAsync();
    }
    private static void Check(bool condition, string message) { if (!condition) throw new InvalidOperationException(message); _assertions++; }
    private sealed class AiClient : IAiExplanationClient
    {
        internal int Calls; internal Guid LastId;
        internal Func<CancellationToken, Task<AiExplanationResult>> Answer = _ => Task.FromResult(new AiExplanationResult(AiExplanationOutcome.Success, Analysis));
        public Task<AiExplanationResult> ExplainAlertAsync(Guid id, CancellationToken token) { Calls++; LastId = id; return Answer(token); }
    }
}
