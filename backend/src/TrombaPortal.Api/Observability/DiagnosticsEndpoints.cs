using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using TrombaPortal.Infrastructure.Observability;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Integrations.Services;

namespace TrombaPortal.Api.Observability;

public sealed record LivenessResponse(string Status, string Version, DateTimeOffset TimestampUtc);

public sealed record ReadinessResponse(string Status, string Database, string Version, DateTimeOffset TimestampUtc);

public sealed record DiagnosticsLinksResponse(string? LogsUrl, string? TracesUrl, string? DashboardsUrl);

public sealed record AdminDiagnosticsResponse(
    string ServiceName,
    string Version,
    string Environment,
    string LivenessStatus,
    string ReadinessStatus,
    string DatabaseStatus,
    bool OtlpEnabled,
    string? OtlpEndpointHost,
    double TraceSamplingRatio,
    long OutboxPendingCount,
    long OutboxDeadLetterCount,
    DiagnosticsLinksResponse Links,
    DateTimeOffset TimestampUtc);

public static class DiagnosticsEndpoints
{
    public static IEndpointRouteBuilder MapDiagnosticsEndpoints(this IEndpointRouteBuilder endpoints)
    {
        // Liveness probe: process is running and serving HTTP. No DB dependency.
        endpoints.MapGet("/healthz", () =>
            Results.Ok(new LivenessResponse("Alive", TrombaTelemetry.ServiceVersion, DateTimeOffset.UtcNow)))
            .WithName("GetHealthz")
            .WithTags("System")
            .Produces<LivenessResponse>(StatusCodes.Status200OK);

        // Readiness probe: verifies PostgreSQL connectivity before serving traffic.
        endpoints.MapGet("/readyz", async (TrombaDbContext db, InstallationPolicy policy, HttpContext context, CancellationToken ct) =>
        {
            var applied = policy.Refresh()?.Revision;
            if (applied.HasValue)
                context.Response.Headers["X-Tromba-Policy-Revision"] = applied.Value.ToString(System.Globalization.CultureInfo.InvariantCulture);
            if (policy.ExpectedRevision.HasValue && applied != policy.ExpectedRevision)
                return Results.Problem(title: "Policy revision pending", statusCode: 503);
            var now = DateTimeOffset.UtcNow;
            try
            {
                var dbConnected = await db.Database.CanConnectAsync(ct);
                return dbConnected
                    ? Results.Ok(new ReadinessResponse("Ready", "Connected", TrombaTelemetry.ServiceVersion, now))
                    : Results.Problem(
                        title: "Service not ready",
                        detail: "Database connectivity check failed.",
                        statusCode: StatusCodes.Status503ServiceUnavailable);
            }
            catch
            {
                return Results.Problem(
                    title: "Service not ready",
                    detail: "Database connectivity check failed.",
                    statusCode: StatusCodes.Status503ServiceUnavailable);
            }
        })
        .WithName("GetReadyz")
        .WithTags("System")
        .Produces<ReadinessResponse>(StatusCodes.Status200OK)
        .ProducesProblem(StatusCodes.Status503ServiceUnavailable);

        // Admin diagnostics summary for /admin/integrations (ADM-01 + OBS-01).
        endpoints.MapGet("/api/v1/admin/diagnostics", async (
            TrombaDbContext db,
            OutboxDispatcherService outbox,
            IOptions<ObservabilityOptions> options,
            IConfiguration config,
            IHostEnvironment env,
            CancellationToken ct) =>
        {
            var now = DateTimeOffset.UtcNow;
            bool dbConnected;
            try
            {
                dbConnected = await db.Database.CanConnectAsync(ct);
            }
            catch
            {
                dbConnected = false;
            }

            long pending = 0;
            long deadLetter = 0;
            if (dbConnected)
            {
                try
                {
                    var counts = await db.Database.SqlQueryRaw<OutboxCountRow>("""
                        SELECT count(*) FILTER (WHERE "Status" = 'Pending') AS "Pending",
                               count(*) FILTER (WHERE "Status" = 'DeadLetter') AS "DeadLetter"
                        FROM outbox_messages
                        """).SingleAsync(ct);
                    pending = counts.Pending;
                    deadLetter = counts.DeadLetter;
                    await outbox.RefreshOutboxMetricsAsync(ct);
                }
                catch
                {
                    // Keep diagnostics resilient if outbox table isn't initialized yet.
                }
            }

            var obs = options.Value;
            var serviceName = obs.ResolveServiceName(config["OTEL_SERVICE_NAME"]);
            var otlpUri = obs.ResolveOtlpEndpoint(config["OTEL_EXPORTER_OTLP_ENDPOINT"]);
            // Expose only scheme + host[:port] — never userinfo, path tokens, or query strings.
            var otlpHost = otlpUri is null
                ? null
                : $"{otlpUri.Scheme}://{otlpUri.Authority}";

            var links = new DiagnosticsLinksResponse(
                ObservabilityLinksOptions.SanitizeHttpUrl(obs.Links.LogsUrl),
                ObservabilityLinksOptions.SanitizeHttpUrl(obs.Links.TracesUrl),
                ObservabilityLinksOptions.SanitizeHttpUrl(obs.Links.DashboardsUrl));

            return Results.Ok(new AdminDiagnosticsResponse(
                ServiceName: serviceName,
                Version: TrombaTelemetry.ServiceVersion,
                Environment: env.EnvironmentName,
                LivenessStatus: "Alive",
                ReadinessStatus: dbConnected ? "Ready" : "Degraded",
                DatabaseStatus: dbConnected ? "Connected" : "Unavailable",
                OtlpEnabled: otlpUri is not null,
                OtlpEndpointHost: otlpHost,
                TraceSamplingRatio: obs.EffectiveSamplingRatio,
                OutboxPendingCount: pending,
                OutboxDeadLetterCount: deadLetter,
                Links: links,
                TimestampUtc: now));
        })
        .RequireAuthorization(AuthPolicies.RequireAdmin)
        .WithName("GetAdminDiagnostics")
        .WithTags("Admin")
        .Produces<AdminDiagnosticsResponse>(StatusCodes.Status200OK)
        .ProducesProblem(StatusCodes.Status401Unauthorized)
        .ProducesProblem(StatusCodes.Status403Forbidden);

        return endpoints;
    }

    private sealed record OutboxCountRow(long Pending, long DeadLetter);
}
