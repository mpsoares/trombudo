using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using TrombaPortal.Modules.Ingestion.Endpoints;
using TrombaPortal.Modules.Ingestion.Reporting;
using TrombaPortal.Modules.Ingestion.Sbom;
using TrombaPortal.Modules.Ingestion.Services;

namespace TrombaPortal.Modules.Ingestion;

public static class IngestionModule
{
    public static IServiceCollection AddIngestionModule(this IServiceCollection services, IConfiguration? configuration = null)
    {
        services.AddMemoryCache();
        if (configuration is not null)
        {
            services.Configure<IngestionOptions>(configuration.GetSection(IngestionOptions.SectionName));
            services.Configure<ReportOptions>(configuration.GetSection(ReportOptions.SectionName));
            services.Configure<SbomImportOptions>(configuration.GetSection(SbomImportOptions.SectionName));
        }
        services.AddSingleton<ReportArtifactStorage>();
        services.AddScoped<ReportJobService>();
        services.AddScoped<ScanIngestionService>();
        services.AddScoped<SbomImportService>();
        services.AddScoped<ReachabilityIngestionService>();
        return services;
    }

    public static IEndpointRouteBuilder MapIngestionEndpoints(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapScanIngestionEndpoints();
        endpoints.MapSbomImportEndpoints();
        endpoints.MapReleaseEndpoints();
        endpoints.MapProductEvidenceEndpoints();
        endpoints.MapReachabilityUploadEndpoints();
        endpoints.MapIngestionReadEndpoints();
        endpoints.MapProjectComponentEndpoints();
        endpoints.MapProjectManagementEndpoints();
        endpoints.MapDashboardAndTriageEndpoints();
        endpoints.MapComplianceReportEndpoints();
        endpoints.MapVexAndPipelineExportEndpoints();
        endpoints.MapReportWorkspaceEndpoints();
        endpoints.MapRemediationPlanEndpoints();
        endpoints.MapUpgradeEndpoints();
        endpoints.MapBadgeEndpoints();
        endpoints.MapLicenseInventoryEndpoints();
        return endpoints;
    }
}
