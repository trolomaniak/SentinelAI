using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Mvc;

namespace SentinelAI.Core.Auditing;

internal static class SupportDiagnosticEndpoints
{
    internal const string Route = "/api/admin/diagnostics";
    internal const string FileName = "sentinelai-support-diagnostics.zip";

    internal static void MapSupportDiagnostics(this WebApplication app)
    {
        app.MapPost(Route, async (HttpContext context, SupportDiagnosticService diagnostics, CancellationToken cancellationToken) =>
        {
            if (context.Request.ContentLength is > 0 ||
                context.Features.Get<IHttpRequestBodyDetectionFeature>()?.CanHaveBody == true)
            {
                return Results.BadRequest();
            }

            var archive = await diagnostics.CreateAsync(cancellationToken);
            return archive is not null ? Results.File(archive, "application/zip", FileName) :
                Results.StatusCode(StatusCodes.Status422UnprocessableEntity);
        }).RequireAuthorization().WithMetadata(new RequestSizeLimitAttribute(0)).WithAudit("diagnostics.export");
    }
}
