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
        return endpoints;
    }
}
