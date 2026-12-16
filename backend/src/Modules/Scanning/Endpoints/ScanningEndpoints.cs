using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Scanning.Services;

namespace TrombaPortal.Modules.Scanning.Endpoints;

internal static class ScanningEndpoints
{
    public static IEndpointRouteBuilder MapActiveScanningEndpoints(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapPost("/api/v1/scanning/run", async (
            ActiveScanCoordinator coordinator,
            CancellationToken ct) =>
        {
            var result = await coordinator.RunOnceAsync(ct);
            return Results.Ok(result);
        })
        .RequireAuthorization(AuthPolicies.RequireAdmin)
        .WithName("RunActiveScan")
        .WithTags("Scanning")
        .Produces<ActiveScanRunResponse>(StatusCodes.Status200OK)
        .ProducesProblem(StatusCodes.Status401Unauthorized)
        .ProducesProblem(StatusCodes.Status403Forbidden);

        return endpoints;
    }
}
