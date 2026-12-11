using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.Sqlite;
using SentinelAI.Contracts.Operations;
using SentinelAI.Core.Auditing;

namespace SentinelAI.Core.Operations;

internal static class TicketIntegrationEndpoints
{
    internal const string Route = "/api/admin/ticket-integration";
    private const int MaximumSettingsBytes = 8 * 1024;
    private const int MaximumDeliveryRequestBytes = 1024;
    private static readonly JsonSerializerOptions InputJson = new(JsonSerializerDefaults.Web)
    {
        AllowDuplicateProperties = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true,
        RespectNullableAnnotations = true,
        NumberHandling = JsonNumberHandling.Strict,
        PropertyNameCaseInsensitive = false,
        MaxDepth = 3
    };

    internal static void MapTicketIntegration(this WebApplication app)
    {
        var group = app.MapGroup(Route).RequireAuthorization();
        group.MapGet("", ReadSettingsAsync);
        group.MapPut("", UpdateSettingsAsync)
            .WithMetadata(new RequestSizeLimitAttribute(MaximumSettingsBytes))
            .WithAudit("ticket.integration.configure");
        group.MapGet("/deliveries", ListAsync);
        group.MapPost("/deliveries/{deliveryId:guid}", SendAsync)
            .WithMetadata(new RequestSizeLimitAttribute(MaximumDeliveryRequestBytes))
            .WithAudit("ticket.delivery.send", "ticket-delivery", "deliveryId");
    }

    private static async Task<IResult> ReadSettingsAsync(HttpContext context, TicketIntegrationStore store, CancellationToken token)
    {
        if (context.Request.Query.Count != 0) return Results.BadRequest();
        try { return Results.Ok(await store.GetSettingsAsync(token)); }
        catch (Exception exception) when (IsStorageFailure(exception)) { return Results.StatusCode(503); }
    }

    private static async Task<IResult> UpdateSettingsAsync(HttpContext context, TicketIntegrationStore store, CancellationToken token)
    {
        var request = context.Request;
        if (request.Query.Count != 0) return Results.BadRequest();
        if (!request.HasJsonContentType()) return Results.StatusCode(415);
        if (request.ContentLength > MaximumSettingsBytes) return Results.StatusCode(413);

        var body = new byte[MaximumSettingsBytes + 1];
        try
        {
            var length = 0;
            while (length < body.Length)
            {
                var read = await request.Body.ReadAsync(body.AsMemory(length), token);
                if (read == 0) break;
                length += read;
            }
            if (length > MaximumSettingsBytes) return Results.StatusCode(413);
            var update = JsonSerializer.Deserialize<TicketIntegrationUpdate>(body.AsSpan(0, length), InputJson);
            if (update is null) return Results.BadRequest();
            var settings = await store.UpdateSettingsAsync(update, token);
            return settings is null ? Results.Conflict() : Results.Ok(settings);
        }
        catch (BadHttpRequestException exception) { return Results.StatusCode(exception.StatusCode); }
        catch (Exception exception) when (exception is JsonException or ArgumentException) { return Results.BadRequest(); }
        catch (Exception exception) when (IsStorageFailure(exception)) { return Results.StatusCode(503); }
        finally { CryptographicOperations.ZeroMemory(body); }
    }

    private static async Task<IResult> ListAsync(HttpContext context, TicketIntegrationStore store, CancellationToken token)
    {
        var offset = 0;
        var limit = OperationsContract.DefaultPageSize;
        foreach (var (key, values) in context.Request.Query)
        {
            if (values.Count != 1 || !int.TryParse(values[0], NumberStyles.None, CultureInfo.InvariantCulture, out var value))
                return Results.BadRequest();
            switch (key)
            {
                case "offset": offset = value; break;
                case "limit": limit = value; break;
                default: return Results.BadRequest();
            }
        }
        if (!OperationsContract.IsPage(offset, limit)) return Results.BadRequest();
        try { return Results.Ok(await store.ListAsync(offset, limit, token)); }
        catch (Exception exception) when (IsStorageFailure(exception)) { return Results.StatusCode(503); }
    }

    private static async Task<IResult> SendAsync(Guid deliveryId, HttpContext context, TicketIntegrationStore store, CancellationToken token)
    {
        if (context.Request.Query.Count != 0 || deliveryId == Guid.Empty) return Results.BadRequest();
        var (input, failure) = await AgentJsonRequestReader.ReadAsync<TicketDeliveryRequest>(context.Request, MaximumDeliveryRequestBytes, InputJson, token);
        if (failure is { } status) return Results.StatusCode(status);
        if (input is null || input.CaseId == Guid.Empty || input.ExpectedCaseVersion < 1 || input.ExpectedPolicyVersion < 1)
            return Results.BadRequest();

        try
        {
            var result = await store.SendAsync(deliveryId, input, token);
            return result.Outcome switch
            {
                TicketSendOutcome.NotFound => Results.NotFound(),
                TicketSendOutcome.Conflict => Results.Conflict(),
                TicketSendOutcome.Unavailable => Results.StatusCode(503),
                TicketSendOutcome.Capacity => Results.StatusCode(429),
                _ when result.Delivery?.Status == "sending" => Results.Accepted(value: result.Delivery),
                _ => Results.Ok(result.Delivery)
            };
        }
        catch (Exception exception) when (IsStorageFailure(exception)) { return Results.StatusCode(503); }
        catch (OperationCanceledException) when (!token.IsCancellationRequested) { return Results.StatusCode(503); }
    }

    private static bool IsStorageFailure(Exception exception) =>
        exception is SqliteException or IOException or InvalidDataException or UnauthorizedAccessException or InvalidOperationException;
}
