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

internal static class ReachabilityUploadEndpoints
{
    public static IEndpointRouteBuilder MapReachabilityUploadEndpoints(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapPost("/api/v1/projects/{slug}/reachability", async (
            string slug,
            IReadOnlyList<ReachabilityUploadItem>? items,
            ClaimsPrincipal user,
            ReachabilityIngestionService service,
            ILoggerFactory loggerFactory,
            CancellationToken ct) =>
        {
            var logger = loggerFactory.CreateLogger("TrombaPortal.Ingestion.Reachability");
            var sw = Stopwatch.StartNew();
            using var scope = logger.BeginScope(new Dictionary<string, object?> { ["ProjectSlug"] = slug });

            Guid? scopedProjectId = null;
            var scopedClaim = user.FindFirstValue(AuthClaimTypes.ScopedProjectId);
            if (!string.IsNullOrWhiteSpace(scopedClaim) && Guid.TryParse(scopedClaim, out var parsedProjectId))
            {
                scopedProjectId = parsedProjectId;
            }

            try
            {
                var result = await service.UploadAsync(slug, scopedProjectId, items, ct);

                if (result.ValidationErrors is not null)
                {
                    TrombaTelemetry.RecordIngestFailure("validation");
                    TrombaTelemetry.RecordIngestDuration(sw.Elapsed.TotalMilliseconds, "validation_error");
                    return Results.ValidationProblem(result.ValidationErrors);
                }

                if (result.ForbiddenDetail is not null)
                {
                    TrombaTelemetry.RecordIngestDuration(sw.Elapsed.TotalMilliseconds, "failed");
                    return Results.Problem(
                        title: "Forbidden",
                        detail: result.ForbiddenDetail,
                        statusCode: StatusCodes.Status403Forbidden);
                }

                if (result.NotFoundDetail is not null)
                {
                    TrombaTelemetry.RecordIngestFailure("project_not_found");
                    TrombaTelemetry.RecordIngestDuration(sw.Elapsed.TotalMilliseconds, "validation_error");
                    return Results.Problem(
                        title: "Project not found",
                        detail: result.NotFoundDetail,
                        statusCode: StatusCodes.Status404NotFound);
                }

                var response = result.Response!;
                TrombaTelemetry.RecordIngestDuration(sw.Elapsed.TotalMilliseconds, "succeeded");
                if (response.Warnings.Count > 0)
                {
                    TrombaTelemetry.RecordIngestWarnings(response.Warnings.Count, "reachability");
                }
                logger.LogInformation("Reachability uploaded ({Outcome}, {Updated} updated, {WarningCount} warnings)",
                    "succeeded", response.Updated, response.Warnings.Count);
                return Results.Ok(response);
            }
            catch (Exception)
            {
                TrombaTelemetry.RecordIngestFailure("unexpected");
                TrombaTelemetry.RecordIngestDuration(sw.Elapsed.TotalMilliseconds, "failed");
                throw;
            }
        })
        .RequireAuthorization(AuthPolicies.RequirePipeline)
        .WithName("UploadReachability")
        .WithTags("Ingestion")
        .Produces<ReachabilityUploadResponse>(StatusCodes.Status200OK)
        .ProducesValidationProblem(StatusCodes.Status400BadRequest)
        .ProducesProblem(StatusCodes.Status401Unauthorized)
        .ProducesProblem(StatusCodes.Status403Forbidden)
        .ProducesProblem(StatusCodes.Status404NotFound);

        return endpoints;
    }
}
