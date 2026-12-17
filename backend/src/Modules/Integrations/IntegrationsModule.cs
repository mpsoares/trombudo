using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using TrombaPortal.Modules.Integrations.Endpoints;
using TrombaPortal.Modules.Integrations.Services;

namespace TrombaPortal.Modules.Integrations;

public static class IntegrationsModule
{
    public static IServiceCollection AddIntegrationsModule(
        this IServiceCollection services,
        IConfiguration? configuration = null)
    {
        if (configuration is not null)
        {
            services.Configure<IntegrationsOptions>(configuration.GetSection(IntegrationsOptions.SectionName));
        }
        else
        {
            services.Configure<IntegrationsOptions>(_ => { });
        }

        var protection = services.AddDataProtection().SetApplicationName("TrombaPortal");
        if (configuration?["DataProtection:KeyDirectory"] is { Length: > 0 } directory)
            protection.PersistKeysToFileSystem(new DirectoryInfo(directory));

        services.AddMemoryCache();
        services.AddScoped<AdvisoryService>();
        services.AddScoped<IncidentService>();
        services.AddHttpClient(AdvisoryService.ClientName, client =>
        {
            client.Timeout = TimeSpan.FromSeconds(8);
            client.MaxResponseContentBufferSize = 4 * 1024 * 1024;
            client.DefaultRequestHeaders.UserAgent.ParseAdd("TrombaPortal/1.0");
        }).ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false });

        services.AddHttpClient(TeamsWebhookConnector.HttpClientName, client =>
        {
            client.Timeout = TimeSpan.FromSeconds(15);
        });

        services.AddHttpClient(AzureDevOpsConnector.HttpClientName, client =>
        {
            client.Timeout = TimeSpan.FromSeconds(20);
        });

        services.AddScoped<TeamsWebhookConnector>();
        services.AddScoped<AzureDevOpsConnector>();
        services.AddScoped<IIntegrationEventHandler>(sp => sp.GetRequiredService<TeamsWebhookConnector>());
        services.AddScoped<IIntegrationEventHandler>(sp => sp.GetRequiredService<AzureDevOpsConnector>());
        services.AddScoped<OutboxDispatcherService>();
        services.AddScoped<ExecutiveDigestService>();
        services.AddHostedService<OutboxBackgroundService>();

        return services;
    }

    public static IEndpointRouteBuilder MapIntegrationsEndpoints(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapIntegrationsApiEndpoints();
        endpoints.MapAdvisoryEndpoints();
        endpoints.MapIncidents();
        return endpoints;
    }
}
