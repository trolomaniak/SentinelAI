using SentinelAI.Core.OperatorAccess;
using System.Globalization;
using SentinelAI.Contracts.SecurityEvents;
using SentinelAI.Contracts.WindowsMaintenance;
using SentinelAI.Core.Persistence;

namespace SentinelAI.Core;

internal static class WindowsMaintenanceEndpoints
{
    internal const string Route = "/api/windows-maintenance";
    internal const string IngestRoute = "/api/agent/windows-maintenance";

    internal static void MapWindowsMaintenanceEndpoints(this WebApplication app)
    {
        var group = app.MapGroup(Route).RequireAuthorization(OperatorAccessEndpoints.ReadPolicy);
        group.MapGet("", async (HttpContext context, WindowsMaintenanceStore maintenance, CancellationToken cancellationToken) =>
        {
            if (!TryReadQuery(context.Request.Query, out var query, out var offset, out var limit)) return Results.BadRequest();
            return Results.Ok(await maintenance.ListAsync(query, offset, limit, cancellationToken));
        });

        group.MapGet("/{endpointId:guid}", async (Guid endpointId, HttpContext context, WindowsMaintenanceStore maintenance,
            CancellationToken cancellationToken) =>
        {
            if (endpointId == Guid.Empty || context.Request.Query.Count != 0) return Results.BadRequest();
            var detail = await maintenance.FindAsync(endpointId, cancellationToken);
            return detail is null ? Results.NotFound() : Results.Ok(detail);
        });
    }

    private static bool TryReadQuery(IQueryCollection filters, out string query, out int offset, out int limit)
    {
        query = string.Empty;
        offset = 0;
        limit = WindowsMaintenanceReadContract.DefaultPageSize;
        foreach (var (key, values) in filters)
        {
            if (values.Count != 1) return false;
            var value = values[0] ?? string.Empty;
            if (key == "q")
            {
                if (!SecurityEventContract.IsBoundedText("[" + value + "]", WindowsMaintenanceReadContract.MaximumQueryLength + 2))
                    return false;
                query = value.Trim();
                continue;
            }

            if (!int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var number)) return false;
            switch (key)
            {
                case "offset" when number <= WindowsMaintenanceReadContract.MaximumOffset: offset = number; break;
                case "limit" when number is >= 1 and <= WindowsMaintenanceReadContract.MaximumPageSize: limit = number; break;
                default: return false;
            }
        }
        return true;
    }
}
