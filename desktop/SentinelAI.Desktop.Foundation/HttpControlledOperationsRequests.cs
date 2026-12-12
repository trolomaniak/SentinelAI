using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using SentinelAI.Contracts.Notifications;
using SentinelAI.Contracts.Operations;

namespace SentinelAI.Desktop.Foundation;

internal static class TicketInput
{
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    internal static bool IsDestination(ReadOnlySpan<char> value) => value.Length <= 2048 && IsText(value, 0, 8192);
    internal static bool IsSecret(ReadOnlySpan<char> value) => value.IsEmpty || WebhookSigningKey.IsValidNew(value);

    private static bool IsText(ReadOnlySpan<char> value, int minimumBytes, int maximumBytes)
    {
        foreach (var character in value)
            if (char.IsControl(character)) return false;
        try
        {
            var count = StrictUtf8.GetByteCount(value);
            return count >= minimumBytes && count <= maximumBytes;
        }
        catch (EncoderFallbackException) { return false; }
    }
}

public interface IControlledOperationsClient
{
    Task<ComputerEnrollmentResult<ControlledActionPage>> GetActionsAsync(int offset, int limit, CancellationToken cancellationToken);
    Task<ComputerEnrollmentResult<ControlledActionEntry>> RunActionAsync(Guid actionId, ControlledActionRequest request, CancellationToken cancellationToken);
    Task<ComputerEnrollmentResult<TicketIntegrationSettings>> GetTicketSettingsAsync(CancellationToken cancellationToken);
    Task<ComputerEnrollmentResult<TicketIntegrationSettings>> SaveTicketSettingsAsync(TicketIntegrationUpdate update,
        ReadOnlyMemory<char> destination, ReadOnlyMemory<char> secret, CancellationToken cancellationToken);
    Task<ComputerEnrollmentResult<TicketDeliveryPage>> GetDeliveriesAsync(int offset, int limit, CancellationToken cancellationToken);
    Task<ComputerEnrollmentResult<TicketDeliveryView>> SendTicketAsync(Guid deliveryId, TicketDeliveryRequest request, CancellationToken cancellationToken);
}

public sealed partial class HttpAuthenticationClient : IControlledOperationsClient
{
    private const string ActionsPath = "api/admin/controlled-actions";
    private const string TicketPath = "api/admin/ticket-integration";
    private const string DeliveriesPath = TicketPath + "/deliveries";
    private const int MaximumHistoryResponseBytes = 64 * 1024;
    private const int MaximumOperationResponseBytes = 4096;
    private const int MaximumTicketSettingsRequestBytes = 8 * 1024;
    private static readonly JsonSerializerOptions OperationsJson = new(JsonSerializerDefaults.Web)
    {
        AllowDuplicateProperties = false,
        NumberHandling = JsonNumberHandling.Strict,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true,
        RespectNullableAnnotations = true,
        PropertyNameCaseInsensitive = false
    };

    public Task<ComputerEnrollmentResult<ControlledActionPage>> GetActionsAsync(int offset, int limit, CancellationToken cancellationToken) =>
        OperationsContract.IsPage(offset, limit)
            ? SendOperationAsync(HttpMethod.Get, HistoryPath(ActionsPath, offset, limit), null, MaximumHistoryResponseBytes,
                root => RequireOperations(DecodeOperations<ControlledActionPage>(root), page =>
                    page.Offset == offset && page.Limit == limit && OperationsContract.IsValid(page)),
                cancellationToken)
            : RejectOperation<ControlledActionPage>();

    public Task<ComputerEnrollmentResult<ControlledActionEntry>> RunActionAsync(Guid actionId, ControlledActionRequest request,
        CancellationToken cancellationToken) =>
        actionId != Guid.Empty && request is { EndpointId: var endpoint } && endpoint != Guid.Empty && OperationsContract.IsKind(request.Kind)
            ? SendOperationAsync(HttpMethod.Post, $"{ActionsPath}/{actionId:D}", JsonSerializer.SerializeToUtf8Bytes(request, OperationsJson),
                MaximumOperationResponseBytes, root => RequireOperations(DecodeOperations<ControlledActionEntry>(root), entry =>
                    entry.ActionId == actionId && entry.EndpointId == endpoint && entry.Kind == request.Kind && OperationsContract.IsValid(entry)),
                cancellationToken, allowAccepted: true)
            : RejectOperation<ControlledActionEntry>();

    public Task<ComputerEnrollmentResult<TicketIntegrationSettings>> GetTicketSettingsAsync(CancellationToken cancellationToken) =>
        SendOperationAsync(HttpMethod.Get, TicketPath, null, MaximumOperationResponseBytes,
            root => RequireOperations(DecodeOperations<TicketIntegrationSettings>(root), OperationsContract.IsValid), cancellationToken);

    public Task<ComputerEnrollmentResult<TicketIntegrationSettings>> SaveTicketSettingsAsync(TicketIntegrationUpdate update,
        ReadOnlyMemory<char> destination, ReadOnlyMemory<char> secret, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (update is not { ExpectedVersion: >= 1 and < long.MaxValue, Destination: null, Secret: null } || !TicketInput.IsDestination(destination.Span) ||
            !TicketInput.IsSecret(secret.Span) ||
            update.ClearDestination && !destination.IsEmpty || update.ClearSecret && !secret.IsEmpty)
            return RejectOperation<TicketIntegrationSettings>();

        // The native fields are consumed before the first await. Both URL and key are serialized from
        // their spans, so this method creates no immutable plaintext strings for protected inputs.
        using var buffer = new RequestBuffer();
        using (var json = new Utf8JsonWriter(buffer))
        {
            json.WriteStartObject();
            json.WriteNumber("expectedVersion", update.ExpectedVersion);
            json.WriteBoolean("enabled", update.Enabled);
            WriteInput(json, "destination", destination.Span);
            WriteInput(json, "secret", secret.Span);
            json.WriteBoolean("clearDestination", update.ClearDestination);
            json.WriteBoolean("clearSecret", update.ClearSecret);
            json.WriteEndObject();
        }
        if (buffer.Length > MaximumTicketSettingsRequestBytes) return RejectOperation<TicketIntegrationSettings>();
        return SendOperationAsync(HttpMethod.Put, TicketPath, buffer.Buffer.AsSpan(0, buffer.Length).ToArray(),
            MaximumOperationResponseBytes, root => RequireOperations(DecodeOperations<TicketIntegrationSettings>(root), settings =>
                settings.Version == update.ExpectedVersion + 1 &&
                settings.Enabled == update.Enabled && OperationsContract.IsValid(settings)), cancellationToken);
    }

    public Task<ComputerEnrollmentResult<TicketDeliveryPage>> GetDeliveriesAsync(int offset, int limit, CancellationToken cancellationToken) =>
        OperationsContract.IsPage(offset, limit)
            ? SendOperationAsync(HttpMethod.Get, HistoryPath(DeliveriesPath, offset, limit), null, MaximumHistoryResponseBytes,
                root => RequireOperations(DecodeOperations<TicketDeliveryPage>(root), page =>
                    page.Offset == offset && page.Limit == limit && OperationsContract.IsValid(page)),
                cancellationToken)
            : RejectOperation<TicketDeliveryPage>();

    public Task<ComputerEnrollmentResult<TicketDeliveryView>> SendTicketAsync(Guid deliveryId, TicketDeliveryRequest request,
        CancellationToken cancellationToken) =>
        deliveryId != Guid.Empty && request is { ExpectedCaseVersion: > 0, ExpectedPolicyVersion: > 0 } && request.CaseId != Guid.Empty
            ? SendOperationAsync(HttpMethod.Post, $"{DeliveriesPath}/{deliveryId:D}", JsonSerializer.SerializeToUtf8Bytes(request, OperationsJson),
                MaximumOperationResponseBytes, root => RequireOperations(DecodeOperations<TicketDeliveryView>(root), entry =>
                    entry.DeliveryId == deliveryId && entry.CaseId == request.CaseId && entry.CaseVersion == request.ExpectedCaseVersion &&
                    entry.PolicyVersion == request.ExpectedPolicyVersion && OperationsContract.IsValid(entry)), cancellationToken, allowAccepted: true)
            : RejectOperation<TicketDeliveryView>();

    private async Task<ComputerEnrollmentResult<T>> SendOperationAsync<T>(HttpMethod method, string path, byte[]? body,
        int maximumBytes, Func<JsonElement, T> parse, CancellationToken cancellationToken, bool allowAccepted = false) where T : class
    {
        try
        {
            return await SendEnrollmentAsync(method, path, body, maximumBytes, parse, cancellationToken, maximumDepth: 6,
                timeout: TimeSpan.FromSeconds(30), allowAccepted: allowAccepted).ConfigureAwait(false);
        }
        finally
        {
            // The common sender may refuse before taking ownership (including signed out sessions).
            if (body is not null) CryptographicOperations.ZeroMemory(body);
        }
    }

    private static T DecodeOperations<T>(JsonElement root) where T : class =>
        root.Deserialize<T>(OperationsJson) ?? throw new InvalidResponseException();

    private static T RequireOperations<T>(T value, Func<T, bool> predicate) => predicate(value) ? value : throw new InvalidResponseException();

    private static Task<ComputerEnrollmentResult<T>> RejectOperation<T>() where T : class =>
        Task.FromResult(new ComputerEnrollmentResult<T>(ComputerEnrollmentOutcome.Rejected));

    private static string HistoryPath(string path, int offset, int limit) => FormattableString.Invariant($"{path}?offset={offset}&limit={limit}");

}
