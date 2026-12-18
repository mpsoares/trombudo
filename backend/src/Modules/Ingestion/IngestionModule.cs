using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using TrombaPortal.Modules.Ingestion.Endpoints;
using TrombaPortal.Modules.Ingestion.Services;

namespace TrombaPortal.Modules.Ingestion;

public static class IngestionModule
{
    public static IServiceCollection AddIngestionModule(this IServiceCollection services)
    {
        services.AddMemoryCache();
        services.AddScoped<ScanIngestionService>();
        services.AddScoped<ReachabilityIngestionService>();
        return services;
    }

    public static IEndpointRouteBuilder MapIngestionEndpoints(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapScanIngestionEndpoints();
        endpoints.MapReachabilityUploadEndpoints();
        endpoints.MapIngestionReadEndpoints();
        endpoints.MapProjectManagementEndpoints();
        endpoints.MapDashboardAndTriageEndpoints();
        endpoints.MapComplianceReportEndpoints();
        endpoints.MapUpgradeEndpoints();
        endpoints.MapBadgeEndpoints();
        endpoints.MapLicenseInventoryEndpoints();
        return endpoints;
    }
}
