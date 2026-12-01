using System.Text.Json;
using SentinelAI.Contracts.DefenderDetections;

namespace SentinelAI.Desktop.Foundation;

public sealed partial class HttpAuthenticationClient : IDefenderResponseClient
{
    public Task<DeviceReadResult<DefenderDetectionTimeline>> GetDefenderTimelineAsync(Guid endpointId, Guid detectionId,
        int offset, int limit, CancellationToken cancellationToken)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(offset, 0);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(offset, DefenderResponseContract.MaximumOffset);
        ArgumentOutOfRangeException.ThrowIfLessThan(limit, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(limit, DefenderResponseContract.MaximumLimit);
        var path = DefenderResponsePath(endpointId, detectionId) + FormattableString.Invariant($"?offset={offset}&limit={limit}");
        return ReadDeviceResourceAsync(path, DefenderResponseContract.MaximumResponseBytes,
            root => ParseDefenderTimeline(root, endpointId, detectionId, offset, limit), allowNotFound: true, cancellationToken);
    }

    public async Task<DeviceReadResult<DefenderCaseReference>> CreateDefenderCaseAsync(Guid endpointId, Guid detectionId,
        CancellationToken cancellationToken)
    {
        var path = DefenderResponsePath(endpointId, detectionId) + "/case";
        var response = await SendEnrollmentAsync(HttpMethod.Post, path, null, maximumBytes: 4096,
            ParseDefenderCase, cancellationToken).ConfigureAwait(false);
        var outcome = response.Outcome switch
        {
            ComputerEnrollmentOutcome.Success => DeviceReadOutcome.Success,
            ComputerEnrollmentOutcome.Unauthenticated => DeviceReadOutcome.Unauthenticated,
            ComputerEnrollmentOutcome.UntrustedConnection => DeviceReadOutcome.UntrustedConnection,
            ComputerEnrollmentOutcome.NotFound => DeviceReadOutcome.NotFound,
            ComputerEnrollmentOutcome.Rejected or ComputerEnrollmentOutcome.TooLarge => DeviceReadOutcome.TooLarge,
            ComputerEnrollmentOutcome.InvalidResponse => DeviceReadOutcome.InvalidResponse,
            _ => DeviceReadOutcome.Unavailable
        };
        return new(outcome, response.Value);
    }

    private static string DefenderResponsePath(Guid endpointId, Guid detectionId)
    {
        if (endpointId == Guid.Empty) throw new ArgumentException("An enrolled endpoint is required.", nameof(endpointId));
        if (detectionId == Guid.Empty) throw new ArgumentException("A Defender detection ID is required.", nameof(detectionId));
        return $"api/admin/defender-response/{endpointId:D}/{detectionId:D}";
    }

    private static DefenderDetectionTimeline ParseDefenderTimeline(JsonElement root, Guid endpointId, Guid detectionId, int offset, int limit)
    {
        var fields = ReadProperties(root, ["endpointId", "detectionId", "generatedUtc", "retentionDays", "offset", "limit",
            "totalCount", "events", "alerts", "case"]);
        if (fields.Count != 10 || DefenderReferenceId(fields["endpointId"]) != endpointId ||
            DefenderReferenceId(fields["detectionId"]) != detectionId ||
            DefenderNumber(fields["offset"], 0, DefenderResponseContract.MaximumOffset) != offset ||
            DefenderNumber(fields["limit"], 1, DefenderResponseContract.MaximumLimit) != limit ||
            fields["events"].ValueKind != JsonValueKind.Array || fields["alerts"].ValueKind != JsonValueKind.Array ||
            fields["alerts"].GetArrayLength() > DefenderResponseContract.MaximumAlerts)
            throw new InvalidResponseException();

        var total = (int)DefenderNumber(fields["totalCount"], 0, DefenderResponseContract.MaximumOffset);
        if (fields["events"].GetArrayLength() != Math.Min(limit, Math.Max(0, total - offset))) throw new InvalidResponseException();
        var events = fields["events"].EnumerateArray().Select(ParseDefenderDetection).ToArray();
        if (events.Any(item => item.DetectionId != detectionId) ||
            events.Zip(events.Skip(1)).Any(pair => pair.First.TimeCreatedUtc > pair.Second.TimeCreatedUtc))
            throw new InvalidResponseException();

        var alerts = fields["alerts"].EnumerateArray().Select(ParseDefenderAlert).ToArray();
        if (alerts.Select(alert => alert.AlertId).Distinct().Count() != alerts.Length ||
            alerts.Select(alert => alert.RuleId).Distinct(StringComparer.Ordinal).Count() != alerts.Length)
            throw new InvalidResponseException();

        var responseCase = fields["case"].ValueKind == JsonValueKind.Null ? null : ParseDefenderCase(fields["case"]);
        if (total == 0 && responseCase is null) throw new InvalidResponseException();
        return new(endpointId, detectionId, OptionalDeviceDate(fields, "generatedUtc") ?? throw new InvalidResponseException(),
            (int)DefenderNumber(fields["retentionDays"], 1, 3650), offset, limit, total,
            Array.AsReadOnly(events), Array.AsReadOnly(alerts), responseCase);
    }

    private static DefenderAlertReference ParseDefenderAlert(JsonElement element)
    {
        var fields = ReadProperties(element, ["alertId", "ruleId", "status", "lastObservedUtc"]);
        if (fields.Count != 4 || OptionalDeviceText(fields, "ruleId", 14) is not ("SA-EVT-DEF-001" or "SA-EVT-DEF-002") ||
            OptionalDeviceText(fields, "status", 20) is not ("open" or "investigating" or "accepted" or "resolved"))
            throw new InvalidResponseException();
        return new(DefenderReferenceId(fields["alertId"]), fields["ruleId"].GetString()!, fields["status"].GetString()!,
            OptionalDeviceDate(fields, "lastObservedUtc") ?? throw new InvalidResponseException());
    }

    private static DefenderCaseReference ParseDefenderCase(JsonElement element)
    {
        var fields = ReadProperties(element, ["caseId", "createdUtc"]);
        if (fields.Count != 2) throw new InvalidResponseException();
        return new(DefenderReferenceId(fields["caseId"]), OptionalDeviceDate(fields, "createdUtc") ?? throw new InvalidResponseException());
    }

    private static Guid DefenderReferenceId(JsonElement element) =>
        element.ValueKind == JsonValueKind.String && Guid.TryParseExact(element.GetString(), "D", out var id) && id != Guid.Empty
            ? id : throw new InvalidResponseException();
}
