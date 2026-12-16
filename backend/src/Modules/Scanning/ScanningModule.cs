using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace TrombaPortal.Modules.Scanning;

public static class ScanningModule
{
    public static IServiceCollection AddScanningModule(this IServiceCollection services)
    {
        return services;
    }

    public static IEndpointRouteBuilder MapScanningEndpoints(this IEndpointRouteBuilder endpoints)
    {
        return endpoints;
    }
}
