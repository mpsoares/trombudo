using System.Diagnostics;
using System.Security.Claims;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Logging;
using TrombaPortal.Infrastructure.Observability;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Ingestion.Contracts;
using TrombaPortal.Modules.Ingestion.Services;

namespace TrombaPortal.Modules.Ingestion.Endpoints;

internal static class ScanIngestionEndpoints
{
    public static IEndpointRouteBuilder MapScanIngestionEndpoints(this IEndpointRouteBuilder endpoints)
    {
        // The body is read by hand so that an unknown enum value from a newer CLI becomes a warning instead of a 400
        // (see ScanRequestReader). Declare the body explicitly for OpenAPI.
        endpoints.MapPost("/api/v1/scans", async (
            HttpRequest httpRequest,
            ClaimsPrincipal user,
            ScanIngestionService ingestionService,
            ILoggerFactory loggerFactory,
            CancellationToken ct) =>
        {
            var logger = loggerFactory.CreateLogger("TrombaPortal.Ingestion.Scans");
            var sw = Stopwatch.StartNew();

            if (!httpRequest.HasJsonContentType())
            {
                TrombaTelemetry.RecordIngestFailure("schema");
                TrombaTelemetry.RecordIngestDuration(sw.Elapsed.TotalMilliseconds, "validation_error");
                return Results.Problem(
                    title: "Unsupported media type",
                    detail: "The scan must be sent as application/json.",
                    statusCode: StatusCodes.Status415UnsupportedMediaType);
            }

            var read = await ScanRequestReader.ReadAsync(httpRequest.Body, ct);
            if (read.Request is null)
            {
                TrombaTelemetry.RecordIngestFailure("schema");
                TrombaTelemetry.RecordIngestDuration(sw.Elapsed.TotalMilliseconds, "validation_error");
                return Results.Problem(
                    title: "Invalid request body",
                    detail: read.Error,
                    statusCode: StatusCodes.Status400BadRequest);
            }

            using var scope = logger.BeginScope(new Dictionary<string, object?>
            {
                ["ProjectSlug"] = read.Request.ProjectSlug
            });

            Guid? scopedProjectId = null;
            var scopedClaim = user.FindFirstValue(AuthClaimTypes.ScopedProjectId);
            if (!string.IsNullOrWhiteSpace(scopedClaim) && Guid.TryParse(scopedClaim, out var parsedProjectId))
            {
                scopedProjectId = parsedProjectId;
            }

            try
            {
                var apiKeyId = Guid.Parse(user.FindFirstValue(AuthClaimTypes.ApiKeyId)!);
                var result = await ingestionService.IngestAsync(
                    read.Request, scopedProjectId, apiKeyId, user.Identity!.Name!, ct, read.Notes);

                if (result.ValidationErrors is not null)
                {
                    TrombaTelemetry.RecordIngestFailure("validation");
                    TrombaTelemetry.RecordIngestDuration(sw.Elapsed.TotalMilliseconds, "validation_error");
                    logger.LogInformation("Scan ingest rejected ({Outcome})", "validation_error");
                    return Results.ValidationProblem(result.ValidationErrors);
                }

                if (result.ForbiddenDetail is not null)
                {
                    TrombaTelemetry.RecordIngestDuration(sw.Elapsed.TotalMilliseconds, "failed");
                    logger.LogWarning("Scan ingest forbidden ({Outcome})", "forbidden");
                    return Results.Problem(
                        title: "Forbidden",
                        detail: result.ForbiddenDetail,
                        statusCode: StatusCodes.Status403Forbidden);
                }

                if (result.MissingProjectSlug is { } slug)
                {
                    TrombaTelemetry.RecordIngestFailure("project_not_found");
                    TrombaTelemetry.RecordIngestDuration(sw.Elapsed.TotalMilliseconds, "validation_error");
                    return Results.Problem(
                        title: "Project not found",
                        detail: $"Project '{slug}' does not exist. Create it in the portal (Admin > Projects, or POST /api/v1/projects) or upload with createProject=true (tromba --portal-create-project) using a global API key.",
                        statusCode: StatusCodes.Status404NotFound,
                        extensions: new Dictionary<string, object?>
                        {
                            ["code"] = "project_not_found",
                            ["projectSlug"] = slug
                        });
                }

                if (result.ProjectConflict)
                {
                    TrombaTelemetry.RecordIngestDuration(sw.Elapsed.TotalMilliseconds, "failed");
                    return Results.Problem(title: "Duplicate project", statusCode: StatusCodes.Status409Conflict);
                }

                var response = result.Response!;
                TrombaTelemetry.RecordIngestDuration(sw.Elapsed.TotalMilliseconds, "succeeded");
                if (response.Warnings is { Count: > 0 } warnings)
                {
                    TrombaTelemetry.RecordIngestWarnings(warnings.Count, "scan");
                }
                logger.LogInformation("Scan {ScanId} ingested ({Outcome}, {WarningCount} warnings)",
                    response.ScanId, "succeeded", response.Warnings?.Count ?? 0);
                return Results.Created($"/api/v1/projects/{response.ProjectId}/scans", response);
            }
            catch (Exception)
            {
                TrombaTelemetry.RecordIngestFailure("unexpected");
                TrombaTelemetry.RecordIngestDuration(sw.Elapsed.TotalMilliseconds, "failed");
                throw;
            }
        })
        .RequireAuthorization(AuthPolicies.RequirePipeline)
        .WithName("CreateScan")
        .WithTags("Ingestion")
        .Accepts<CreateScanRequest>("application/json")
        .Produces<CreateScanResponse>(StatusCodes.Status201Created)
        .ProducesValidationProblem(StatusCodes.Status400BadRequest)
        .ProducesProblem(StatusCodes.Status401Unauthorized)
        .ProducesProblem(StatusCodes.Status403Forbidden)
        .ProducesProblem(StatusCodes.Status404NotFound)
        .ProducesProblem(StatusCodes.Status409Conflict);

        return endpoints;
    }
}
