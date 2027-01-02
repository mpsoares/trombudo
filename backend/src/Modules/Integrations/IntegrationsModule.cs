using MailKit.Net.Smtp;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using TrombaPortal.Modules.Integrations.Contracts;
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
        }).ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false });
        services.AddSingleton<AzureDevOpsCredentials>();

        services.AddHttpClient(GitHubAppClient.HttpClientName, client =>
        {
            client.Timeout = TimeSpan.FromSeconds(20);
            client.MaxResponseContentBufferSize = 16 * 1024 * 1024;
            client.DefaultRequestHeaders.UserAgent.ParseAdd("TrombaPortal/1.0");
        }).ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false });
        services.AddSingleton<GitHubCredentials>();
        services.AddScoped<GitHubAppClient>();
        services.AddScoped<GitHubRepositoryAccess>();
        services.AddScoped<GitHubIssueService>();
        services.AddScoped<WorkItemService>();
        services.AddScoped<ProviderSettingsService>();

        services.AddScoped<TeamsWebhookConnector>();
        services.AddScoped<AzureDevOpsConnector>();
        services.AddScoped<IPullRequestCommentPoster, AzureDevOpsPrCommentPoster>();
        services.AddScoped<IPullRequestCommentPoster, GitHubPrCommentPoster>();
        services.AddScoped<OutboxDispatcherService>();
        // Whether a certificate was revoked is not checked, as in the other connections of the portal. That needs a further
        // server, and without it no reminder would go out.
        services.AddSingleton<Func<SmtpClient>>(() => new SmtpClient { CheckCertificateRevocation = false });
        services.AddSingleton(p => EmailSettings.Read(p.GetRequiredService<IConfiguration>(), p.GetRequiredService<IHostEnvironment>()));
        services.AddSingleton<EmailSender>();
        services.AddScoped<EmailReminders>();
        services.AddScoped<CraDeadlineAlerts>();
        services.AddScoped<ExploitationAlerts>();
        services.AddScoped<AdvisoryAlerts>();
        services.AddScoped<IEmailReminderSource, CraReminderSource>();
        services.AddScoped<IEmailReminderSource, ExploitationAlertSource>();
        services.AddScoped<IEmailReminderSource, AdvisoryAlertSource>();
        services.AddScoped<ExecutiveDigestService>();
        services.AddScoped<JobRunner>();

        return services;
    }

    public static IEndpointRouteBuilder MapIntegrationsEndpoints(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapIntegrationsApiEndpoints();
        endpoints.MapProviders();
        endpoints.MapAdvisoryEndpoints();
        endpoints.MapIncidents();
        endpoints.MapNotifications();
        endpoints.MapEmail();
        endpoints.MapAdvisoryAlerts();
        return endpoints;
    }
}
