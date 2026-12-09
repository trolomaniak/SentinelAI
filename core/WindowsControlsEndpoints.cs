using System.Globalization;
using SentinelAI.Contracts.WindowsControls;
using SentinelAI.Core.OperatorAccess;
using SentinelAI.Core.Persistence;

namespace SentinelAI.Core;

internal static class WindowsControlsEndpoints
{
    internal const string Route = "/api/windows-controls";

    internal static void MapWindowsControlsEndpoints(this WebApplication app)
    {
        app.MapGet(Route + "/{endpointId:guid}", async (Guid endpointId, HttpContext context,
            WindowsControlsReadStore store, CancellationToken cancellationToken) =>
        {
            if (endpointId == Guid.Empty || !TryReadPage(context.Request.Query, out var offset, out var limit))
                return Results.BadRequest();
            var view = await store.GetAsync(endpointId, offset, limit, cancellationToken);
            return view is null ? Results.NotFound() : Results.Ok(view);
        }).RequireAuthorization(OperatorAccessEndpoints.ReadPolicy);
    }

    private static bool TryReadPage(IQueryCollection query, out int offset, out int limit)
    {
        offset = 0;
        limit = WindowsControlContract.DefaultPageSize;
        foreach (var (key, values) in query)
        {
            if (values.Count != 1 || !int.TryParse(values[0], NumberStyles.None, CultureInfo.InvariantCulture, out var number))
                return false;
            switch (key)
            {
                case "offset" when number <= WindowsControlContract.MaximumOffset: offset = number; break;
                case "limit" when number is >= 1 and <= WindowsControlContract.MaximumPageSize: limit = number; break;
                default: return false;
            }
        }
        return true;
    }
}
