using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using TrombaPortal.Api.Auth;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Observability;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Integrations.Contracts;
using TrombaPortal.Modules.Integrations.Services;

namespace TrombaPortal.Api;

public sealed record AboutProductResponse(
    string Name,
    string Description,
    string RepositoryUrl,
    string? CompanyName);

public sealed record AboutVersionsResponse(
    string PortalApi,
    string? CommitSha,
    string DotnetRuntime,
    string? PostgresVersion);

public sealed record AboutModuleResponse(
    string Key,
    string Label,
    bool Enabled,
    string? Detail);

public sealed record AboutLicenseResponse(
    string SpdxId,
    string Text);

public sealed record AboutThirdPartyNoticesResponse(
    string GeneratedBy,
    string Text);

public sealed record AboutResponse(
    AboutProductResponse Product,
    AboutVersionsResponse Versions,
    IReadOnlyList<AboutModuleResponse> Modules,
    AboutLicenseResponse License,
    AboutThirdPartyNoticesResponse ThirdPartyNotices);

public static class AboutEndpoints
{
    private const string ProductName = "Tromba Portal";
    private const string ProductDescription =
        "Centralized dependency vulnerability, license compliance, and security governance platform for Tromba.";
    private const string ProductRepositoryUrl = "https://github.com/mpsoares/trombudo";

    private static readonly Lazy<(string Version, string? CommitSha)> ParsedVersion = new(ReadApiVersion);
    private static readonly Lazy<string> LicenseText = new(() => ReadEmbeddedText("TrombaPortal.Api.Resources.LICENSE", "MIT License (LICENSE file unavailable in this build)."));
    private static readonly Lazy<string> NoticesText = new(() => ReadEmbeddedText("TrombaPortal.Api.Resources.THIRD-PARTY-NOTICES.txt", "Third-party notices were not bundled in this build."));

    public static IEndpointRouteBuilder MapAboutEndpoints(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapGet("/api/v1/about", async (
            TrombaDbContext db,
            PortalJobs jobs,
            IOptions<AuthOptions> authOptions,
            IOptions<ObservabilityOptions> obsOptions,
            EmailSettings emailSettings,
            IConfiguration config,
            IHostEnvironment env,
            CancellationToken ct) =>
        {
            string? companyName = null;
            string ticketProvider = IntegrationProviders.None;
            AiReviewSettings? aiSettings = null;
            string? pgVersion = null;

            try
            {
                var company = await db.CompanyProfiles.AsNoTracking().FirstOrDefaultAsync(ct);
                if (!string.IsNullOrWhiteSpace(company?.Name))
                {
                    companyName = company.Name;
                }
            }
            catch
            {
                // Keep /api/v1/about resilient if optional tables are unavailable.
            }

            try
            {
                var integration = await db.IntegrationProvider.AsNoTracking().FirstOrDefaultAsync(ct);
                if (!string.IsNullOrWhiteSpace(integration?.Provider))
                {
                    ticketProvider = integration.Provider;
                }
            }
            catch
            {
            }

            try
            {
                aiSettings = await db.Set<AiReviewSettings>().AsNoTracking().FirstOrDefaultAsync(ct);
            }
            catch
            {
            }

            try
            {
                var rawPg = await db.Database
                    .SqlQueryRaw<string>("""SELECT current_setting('server_version') AS "Value" """)
                    .FirstOrDefaultAsync(ct);
                if (!string.IsNullOrWhiteSpace(rawPg))
                {
                    pgVersion = rawPg.Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
                }
            }
            catch
            {
            }

            var authMode = authOptions.Value.ResolveMode(env).ToString();
            var otlpEnabled = obsOptions.Value.ResolveOtlpEndpoint(config["OTEL_EXPORTER_OTLP_ENDPOINT"]) is not null;
            var emailConfigured = emailSettings.State == EmailState.Ready;
            var hasAiProvider = !string.IsNullOrWhiteSpace(aiSettings?.BaseUrl);
            var aiReviewEnabled = aiSettings is { Enabled: true } && hasAiProvider && !string.IsNullOrWhiteSpace(aiSettings.Model);
            var aiFixEnabled = aiSettings is { AiFixMonthlyTokenLimit: > 0 } && hasAiProvider
                && (!string.IsNullOrWhiteSpace(aiSettings.AiFixModel) || !string.IsNullOrWhiteSpace(aiSettings.Model));

            bool JobEnabled(string name) => jobs.Schedules.FirstOrDefault(j => j.Name == name)?.Enabled ?? false;

            var ticketLabel = ticketProvider switch
            {
                IntegrationProviders.AzureDevOps => "Azure DevOps",
                IntegrationProviders.GitHub => "GitHub",
                _ => "None",
            };

            var modules = new List<AboutModuleResponse>
            {
                new("authMode", "Authentication", true, authMode),
                new("activeVulnerabilityScanning", "Active Vulnerability Scanning", JobEnabled("ActiveScan"), null),
                new("outboxDelivery", "Outbox Delivery", JobEnabled("OutboxDispatcher"), null),
                new("ticketProvider", "Ticket & PR Integration", !string.Equals(ticketProvider, IntegrationProviders.None, StringComparison.OrdinalIgnoreCase), ticketLabel),
                new("emailDelivery", "E-mail Delivery", emailConfigured, emailConfigured ? "Configured" : "Not configured"),
                new("aiPrReview", "AI PR Security Review", aiReviewEnabled, null),
                new("aiAssistedFix", "Developer AI-Assisted Fix", aiFixEnabled, aiFixEnabled ? "Pool active" : "Paused / unconfigured"),
                new("packageHealth", "Package Health Sync", JobEnabled("PackageHealthSync"), null),
                new("packageScoring", "Package Scoring", JobEnabled("PackageScoreSync"), null),
                new("watchlist", "Product Watchlist Sync", JobEnabled("WatchlistSync"), null),
                new("slaEngine", "SLA Engine & Alerts", JobEnabled("SlaAlerts"), null),
                new("craCompliance", "EU CRA Compliance", true, "Built-in"),
                new("telemetry", "OpenTelemetry Export (OTLP)", otlpEnabled, null),
            };

            var (apiVersion, commitSha) = ParsedVersion.Value;
            return Results.Ok(new AboutResponse(
                Product: new AboutProductResponse(ProductName, ProductDescription, ProductRepositoryUrl, companyName),
                Versions: new AboutVersionsResponse(apiVersion, commitSha, RuntimeInformation.FrameworkDescription, pgVersion),
                Modules: modules,
                License: new AboutLicenseResponse("MIT", LicenseText.Value),
                ThirdPartyNotices: new AboutThirdPartyNoticesResponse("Tromba", NoticesText.Value)));
        })
        .RequireAuthorization(AuthPolicies.RequireDev)
        .WithName("GetAbout")
        .WithTags("System")
        .Produces<AboutResponse>(StatusCodes.Status200OK)
        .ProducesProblem(StatusCodes.Status401Unauthorized)
        .ProducesProblem(StatusCodes.Status403Forbidden);

        return endpoints;
    }

    private static (string Version, string? CommitSha) ReadApiVersion()
    {
        var raw = typeof(AboutEndpoints).Assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
            ?? TrombaTelemetry.ServiceVersion;

        if (string.IsNullOrWhiteSpace(raw))
        {
            return ("0.0.0-dev", null);
        }

        var plusIdx = raw.IndexOf('+', StringComparison.Ordinal);
        if (plusIdx < 0)
        {
            return (raw.Trim(), null);
        }

        var ver = raw[..plusIdx].Trim();
        var meta = raw[(plusIdx + 1)..].Trim();
        if (meta.Length > 12)
        {
            meta = meta[..12];
        }

        return (ver.Length > 0 ? ver : "0.0.0-dev", meta.Length > 0 ? meta : null);
    }

    private static string ReadEmbeddedText(string resourceName, string fallback)
    {
        var asm = typeof(AboutEndpoints).Assembly;
        using var stream = asm.GetManifestResourceStream(resourceName);
        if (stream is null)
        {
            return fallback;
        }

        using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
        var text = reader.ReadToEnd().TrimEnd();
        return text.Length > 0 ? text : fallback;
    }
}
