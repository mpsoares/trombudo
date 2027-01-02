using System.Net;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using TrombaPortal.Modules.Scanning.AiFix;
using TrombaPortal.Modules.Scanning.Endpoints;
using TrombaPortal.Modules.Scanning.Reviews;
using TrombaPortal.Modules.Scanning.Services;
using TrombaPortal.Modules.Scanning.Services.LicenseEvaluation;
using TrombaPortal.Modules.Scanning.Services.PackageHealth;
using TrombaPortal.Modules.Scanning.Services.PackageScoring;
using TrombaPortal.Modules.Scanning.Services.Watchlist;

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

        services.AddHttpClient(NvdRatings.HttpClientName, client =>
        {
            client.Timeout = TimeSpan.FromSeconds(30);
            client.DefaultRequestHeaders.UserAgent.ParseAdd("TrombaPortal/1.0");
        }).ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler
        {
            AllowAutoRedirect = false,
            AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate
        });

        services.AddHttpClient(EuvdClient.HttpClientName, client =>
        {
            client.Timeout = TimeSpan.FromSeconds(30);
            client.DefaultRequestHeaders.UserAgent.ParseAdd("TrombaPortal/1.0");
        }).ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler
        {
            AllowAutoRedirect = false,
            AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate
        });

        services.AddHttpClient(HttpPackageRegistryClient.HttpClientName, client =>
        {
            client.Timeout = TimeSpan.FromSeconds(20);
            client.DefaultRequestHeaders.UserAgent.ParseAdd("TrombaPortal/1.0");
        }).ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler
        {
            AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate
        });

        services.AddHttpClient(PackageFactsClient.HttpClientName, client =>
        {
            client.Timeout = TimeSpan.FromSeconds(20);
            client.MaxResponseContentBufferSize = PackageFactsClient.MaxResponseBytes;
            client.DefaultRequestHeaders.UserAgent.ParseAdd("TrombaPortal/1.0");
        }).ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler
        {
            AllowAutoRedirect = false,
            AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate
        });

        services.AddScoped<IVulnerabilityFeedClient, HttpVulnerabilityFeedClient>();
        services.TryAddSingleton(TimeProvider.System);
        services.AddSingleton<NvdRatings>();
        services.AddSingleton<EuvdClient>();
        services.AddSingleton<TyposquatMatcher>();
        services.AddScoped<IPackageRegistryClient, HttpPackageRegistryClient>();
        services.Configure<ScanningOptions>(o =>
        {
            o.ProjectBatchSize = configuration?.GetValue<int?>("BackgroundJobs:ActiveScan:ProjectBatchSize") ?? 20;
            o.PackageHealthRefreshHours = configuration?.GetValue<int?>("BackgroundJobs:PackageHealthSync:RefreshHours") ?? 24;
            o.PackageHealthErrorRetryHours = configuration?.GetValue<int?>("BackgroundJobs:PackageHealthSync:ErrorRetryHours") ?? 6;
            o.PackageHealthMaxNamesPerRun = configuration?.GetValue<int?>("BackgroundJobs:PackageHealthSync:MaxNamesPerRun") ?? 2000;
            o.PackageHealthMaxConcurrency = configuration?.GetValue<int?>("BackgroundJobs:PackageHealthSync:MaxConcurrency") ?? 4;
            o.PackageHealthNpmMaxBytes = configuration?.GetValue<long?>("BackgroundJobs:PackageHealthSync:NpmMaxBytes") ?? 67_108_864L;
            o.PackageScoreRefreshHours = configuration?.GetValue<int?>("BackgroundJobs:PackageScoreSync:RefreshHours") ?? 48;
            o.PackageScoreErrorRetryHours = configuration?.GetValue<int?>("BackgroundJobs:PackageScoreSync:ErrorRetryHours") ?? 6;
            o.PackageScoreMaxPackagesPerRun = configuration?.GetValue<int?>("BackgroundJobs:PackageScoreSync:MaxPackagesPerRun") ?? 1000;
            o.PackageScoreMaxConcurrency = configuration?.GetValue<int?>("BackgroundJobs:PackageScoreSync:MaxConcurrency") ?? 4;
            o.LicenseEvaluationProjectBatchSize = configuration?.GetValue<int?>("BackgroundJobs:LicenseEvaluation:ProjectBatchSize") ?? 50;
        });
        var reviews = configuration?.GetSection("AiReview").Get<AiReviewOptions>() ?? new();
        services.AddSingleton(reviews);
        services.AddSingleton<ProviderCredentials>();
        services.AddSingleton<ReviewQueue>();
        services.AddSingleton<BenchmarkQueue>();
        services.AddSingleton<BenchmarkPreviews>();
        services.AddSingleton<ReviewProvider>();
        services.AddSingleton<AiFixQuotaCoordinator>();
        services.AddSingleton<AiFixProvider>();
        services.AddScoped<ReviewFindings>();
        services.AddScoped<ReviewAdmission>();
        services.AddHttpClient("AiReview", client =>
        {
            client.Timeout = Timeout.InfiniteTimeSpan;
            client.MaxResponseContentBufferSize = 2 * 1024 * 1024;
        }).RemoveAllLoggers().ConfigurePrimaryHttpMessageHandler(reviews.Handler);
        services.AddHostedService<AiReviewWorker>();
        services.AddHostedService<AiBenchmarkWorker>();
        services.AddScoped<FeedSyncService>();
        services.AddScoped<ActiveScanCoordinator>();
        services.AddScoped<PackageHealthSyncService>();
        services.AddScoped<PackageScoreSyncService>();
        services.AddScoped<LicenseEvaluationCoordinator>();
        services.AddScoped<WatchlistSyncService>();

        return services;
    }

    public static IEndpointRouteBuilder MapScanningEndpoints(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapActiveScanningEndpoints();
        endpoints.MapPackageHealthEndpoints();
        endpoints.MapPackageScoringEndpoints();
        endpoints.MapExploitationSignals();
        endpoints.MapNvdEndpoints();
        endpoints.MapWatchlistEndpoints();
        endpoints.MapAiReviews();
        endpoints.MapAiFix();
        return endpoints;
    }
}
