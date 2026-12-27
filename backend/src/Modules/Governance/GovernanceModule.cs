using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using TrombaPortal.Modules.Governance.Endpoints;
using TrombaPortal.Modules.Governance.Services;

namespace TrombaPortal.Modules.Governance;

public static class GovernanceModule
{
    public static IServiceCollection AddGovernanceModule(this IServiceCollection services)
    {
        services.AddMemoryCache();
        services.AddSingleton<PolicyCache>();
        return services;
    }

    public static IEndpointRouteBuilder MapGovernanceEndpoints(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapLicensePolicyEndpoints();
        endpoints.MapSlaPolicies();
        endpoints.MapSlaMetrics();
        endpoints.MapSuppressionEndpoints();
        endpoints.MapPolicySyncEndpoints();
        endpoints.MapLicenseIdentificationEndpoints();
        endpoints.MapPackageApprovalEndpoints();
        endpoints.MapPackagePermissionEndpoint();
        endpoints.MapRepositorySyncEndpoint();
        endpoints.MapAuditLogEndpoints();
        endpoints.MapCompanyProfile();
        endpoints.MapProducts();
        endpoints.MapCraCases();
        return endpoints;
    }
}
