using System.Globalization;
using System.Security.Claims;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.Sqlite;
using SentinelAI.Contracts.SecurityEvents;
using SentinelAI.Contracts.SecurityProfiles;
using SentinelAI.Core.Persistence;
using SentinelAI.Core.Auditing;

namespace SentinelAI.Core;

internal static class SecurityProfileEndpoints
{
    internal const string Route = "/api/admin/security-profiles";
    private static readonly JsonSerializerOptions InputJson = new(JsonSerializerDefaults.Web)
    {
        AllowDuplicateProperties = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true,
        RespectNullableAnnotations = true,
        PropertyNameCaseInsensitive = false,
        NumberHandling = JsonNumberHandling.Strict,
        MaxDepth = 8
    };

    internal static void MapSecurityProfileEndpoints(this WebApplication app)
    {
        var group = app.MapGroup(Route).RequireAuthorization();
        group.MapGet("/policy", (HttpContext context, SecurityProfileStore profiles, CancellationToken token) =>
            context.Request.Query.Count == 0 ? ReadAsync(app.Logger, () => profiles.ReadPolicyAsync(token))
                : Task.FromResult(Results.BadRequest()));
        group.MapPut("/policy", async (HttpContext context, SecurityProfileStore profiles, CancellationToken token) =>
        {
            if (context.Request.Query.Count != 0) return Results.BadRequest();
            var actor = context.User.FindFirstValue(ClaimTypes.NameIdentifier);
            if (string.IsNullOrWhiteSpace(actor)) return Results.Unauthorized();
            var (edit, error) = await AgentJsonRequestReader.ReadAsync<RiskPolicyEdit>(context.Request,
                SecurityProfileContract.MaximumRequestBytes, InputJson, token);
            if (error.HasValue) return Results.StatusCode(error.Value);
            if (edit is null || edit.ExpectedRevision < 0 || edit.ExpectedFingerprint.Length != 64 ||
                !SecurityEventContract.IsBoundedText(edit.Key, 100) ||
                !SecurityEventContract.IsBoundedText(edit.Rationale, SecurityProfileContract.MaximumReasonLength))
                return Results.BadRequest();
            var result = await profiles.EditPolicyAsync(edit, actor, token);
            return result.Outcome switch
            {
                SecurityProfileWriteOutcome.Saved => (IResult)Results.Ok(result.Policy),
                SecurityProfileWriteOutcome.Conflict => Results.Conflict(),
                _ => Results.UnprocessableEntity()
            };
        }).WithMetadata(new RequestSizeLimitAttribute(SecurityProfileContract.MaximumRequestBytes)).WithAudit("risk.policy");
        group.MapGet("", (HttpContext context, SecurityProfileStore profiles, CancellationToken cancellationToken) =>
            context.Request.Query.Count == 0
                ? ReadAsync(app.Logger, () => profiles.ListAsync(cancellationToken))
                : Task.FromResult(Results.BadRequest()));
        group.MapGet("/candidates", (HttpContext context, SecurityProfileStore profiles, CancellationToken cancellationToken) =>
            TryReadSearch(context.Request.Query, out var search)
                ? ReadAsync(app.Logger, () => profiles.CandidatesAsync(search, cancellationToken))
                : Task.FromResult(Results.BadRequest()));
        group.MapGet("/{profileId:guid}", (Guid profileId, HttpContext context, SecurityProfileStore profiles,
            CancellationToken cancellationToken) =>
            profileId != Guid.Empty && TryReadPage(context.Request.Query, out var offset, out var limit)
                ? ReadAsync(app.Logger, () => profiles.FindAsync(profileId, offset, limit, cancellationToken))
                : Task.FromResult(Results.BadRequest()));

        var sizeLimit = new RequestSizeLimitAttribute(SecurityProfileContract.MaximumRequestBytes);
        group.MapPost("", (HttpContext context, SecurityProfileStore profiles, CancellationToken cancellationToken) =>
            WriteAsync<SecurityProfileCreate>(context, app.Logger, (input, actor) => input.ProfileId != Guid.Empty &&
                Prepare(input.Profile) is { } profile ? profiles.CreateAsync(input.ProfileId, profile, actor, cancellationToken) : null,
                cancellationToken)).WithMetadata(sizeLimit).WithAudit("profile.create", "profile");
        group.MapPut("/{profileId:guid}", (Guid profileId, HttpContext context, SecurityProfileStore profiles,
            CancellationToken cancellationToken) =>
            WriteAsync<SecurityProfileUpdate>(context, app.Logger, (input, actor) => ValidVersion(profileId, input.ExpectedVersion) &&
                Prepare(input.Profile) is { } profile ? profiles.UpdateAsync(profileId, input.ExpectedVersion, profile, actor, cancellationToken) : null,
                cancellationToken)).WithMetadata(sizeLimit).WithAudit("profile.edit", "profile", "profileId");
        group.MapPut("/{profileId:guid}/assignment", (Guid profileId, HttpContext context, SecurityProfileStore profiles,
            CancellationToken cancellationToken) =>
            WriteAsync<SecurityProfileAssignmentWrite>(context, app.Logger, (input, actor) =>
                ValidVersion(profileId, input.ExpectedVersion) && input.EndpointId != Guid.Empty
                    ? profiles.AssignAsync(profileId, input, actor, cancellationToken) : null,
                cancellationToken)).WithMetadata(sizeLimit).WithAudit("profile.assign", "profile", "profileId");
        group.MapPut("/{profileId:guid}/exception", (Guid profileId, HttpContext context, SecurityProfileStore profiles,
            CancellationToken cancellationToken) =>
            WriteAsync<SecurityProfileExceptionWrite>(context, app.Logger, (input, actor) =>
                ValidVersion(profileId, input.ExpectedVersion) && Prepare(input) is { } exception
                    ? profiles.SetExceptionAsync(profileId, exception, actor, cancellationToken) : null,
                cancellationToken)).WithMetadata(sizeLimit).WithAudit("profile.exception", "profile", "profileId");
    }

    private static async Task<IResult> ReadAsync<T>(ILogger logger, Func<Task<T>> read)
    {
        try
        {
            var value = await read();
            return value is null ? Results.NotFound() : Results.Ok(value);
        }
        catch (Exception error) when (IsStoreError(error))
        {
            logger.LogWarning("Security profile read failed ({ErrorType}).", error.GetType().Name);
            return Results.StatusCode(StatusCodes.Status500InternalServerError);
        }
    }

    private static async Task<IResult> WriteAsync<T>(HttpContext context, ILogger logger,
        Func<T, string, Task<SecurityProfileWriteResult>?> write, CancellationToken cancellationToken) where T : class
    {
        if (context.Request.Query.Count != 0) return Results.BadRequest();
        var actor = context.User.FindFirstValue(ClaimTypes.NameIdentifier);
        if (string.IsNullOrWhiteSpace(actor)) return Results.Unauthorized();
        var (input, errorStatus) = await AgentJsonRequestReader.ReadAsync<T>(context.Request,
            SecurityProfileContract.MaximumRequestBytes, InputJson, cancellationToken);
        if (errorStatus is { } status) return Results.StatusCode(status);
        try
        {
            if (write(input!, actor) is not { } operation) return Results.BadRequest();
            var result = await operation;
            return result.Outcome switch
            {
                SecurityProfileWriteOutcome.Saved when result.Profile is not null => Results.Ok(result.Profile),
                SecurityProfileWriteOutcome.NotFound => Results.NotFound(),
                SecurityProfileWriteOutcome.Conflict => Results.Conflict(),
                SecurityProfileWriteOutcome.Rejected => Results.StatusCode(StatusCodes.Status422UnprocessableEntity),
                _ => Results.StatusCode(StatusCodes.Status500InternalServerError)
            };
        }
        catch (Exception error) when (IsStoreError(error))
        {
            logger.LogWarning("Security profile write failed ({ErrorType}).", error.GetType().Name);
            return Results.StatusCode(StatusCodes.Status500InternalServerError);
        }
    }

    private static SecurityProfileInput? Prepare(SecurityProfileInput? input)
    {
        var name = input?.Name?.Trim();
        if (input is null || !SecurityEventContract.IsBoundedText(name, SecurityProfileContract.MaximumNameLength) ||
            input.RuleIds is not { Count: > 0 } rules || rules.Count > SecurityProfileContract.RuleIds.Count)
            return null;

        var description = string.IsNullOrWhiteSpace(input.Description) ? null : input.Description.Trim();
        if (description is not null && !SecurityEventContract.IsBoundedText(description, SecurityProfileContract.MaximumDescriptionLength))
            return null;

        var selected = rules.ToHashSet(StringComparer.Ordinal);
        var canonical = SecurityProfileContract.RuleIds.Where(selected.Contains).ToArray();
        return canonical.Length == rules.Count ? input with { Name = name, Description = description, RuleIds = canonical } : null;
    }

    private static SecurityProfileExceptionWrite? Prepare(SecurityProfileExceptionWrite input)
    {
        if (input.EndpointId == Guid.Empty || input.RuleId is null || !SecurityProfileContract.RuleIds.Contains(input.RuleId)) return null;
        if (input.Exception is not { } grant) return input;
        var reason = grant.Reason?.Trim();
        return SecurityEventContract.IsBoundedText(reason, SecurityProfileContract.MaximumReasonLength)
            ? input with { Exception = grant with { Reason = reason } } : null;
    }

    private static bool TryReadSearch(IQueryCollection filters, out string search)
    {
        search = string.Empty;
        if (filters.Count == 0) return true;
        if (filters.Count != 1) return false;
        var (key, values) = filters.Single();
        if (key != "q" || values.Count != 1 || values[0] is not { } value ||
            !SecurityEventContract.IsBoundedText($"[{value}]", SecurityProfileContract.MaximumSearchLength + 2)) return false;
        search = value.Trim();
        return true;
    }

    private static bool TryReadPage(IQueryCollection filters, out int offset, out int limit)
    {
        offset = 0;
        limit = SecurityProfileContract.DefaultLimit;
        foreach (var (key, values) in filters)
        {
            if (values.Count != 1 || !int.TryParse(values[0], NumberStyles.None, CultureInfo.InvariantCulture, out var number)) return false;
            switch (key)
            {
                case "offset" when number is >= 0 and <= SecurityProfileContract.MaximumAssignments: offset = number; break;
                case "limit" when number is >= 1 and <= SecurityProfileContract.MaximumLimit: limit = number; break;
                default: return false;
            }
        }
        return true;
    }

    private static bool ValidVersion(Guid id, long version) => id != Guid.Empty && version is > 0 and < long.MaxValue;

    private static bool IsStoreError(Exception error) => error is SqliteException or InvalidDataException or FormatException or OverflowException;
}
