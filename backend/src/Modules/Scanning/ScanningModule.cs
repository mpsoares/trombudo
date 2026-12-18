using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using TrombaPortal.Modules.Scanning.Endpoints;
using TrombaPortal.Modules.Scanning.Services;

namespace TrombaPortal.Modules.Scanning;

public static class ScanningModule
{
    public static IServiceCollection AddScanningModule(
        this IServiceCollection services,
        IConfiguration? configuration = null)
    {
        if (configuration is not null)
        {
            services.Configure<ScanningOptions>(configuration.GetSection(ScanningOptions.SectionName));
        }
        else
        {
            services.Configure<ScanningOptions>(_ => { });
        }

        services.AddHttpClient(HttpVulnerabilityFeedClient.HttpClientName, client =>
        {
            client.Timeout = TimeSpan.FromSeconds(30);
            client.DefaultRequestHeaders.UserAgent.ParseAdd("TrombaPortal/1.0");
        });

        services.AddScoped<IVulnerabilityFeedClient, HttpVulnerabilityFeedClient>();
        services.Configure<ScanningOptions>(o => o.ProjectBatchSize =
            configuration?.GetValue<int?>("BackgroundJobs:ActiveScan:ProjectBatchSize") ?? 20);
        services.AddScoped<FeedSyncService>();
        services.AddScoped<ActiveScanCoordinator>();

        return services;
    }

    public static IEndpointRouteBuilder MapScanningEndpoints(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapActiveScanningEndpoints();
        return endpoints;
    }
}
