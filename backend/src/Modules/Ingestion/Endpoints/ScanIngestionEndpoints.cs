using System.Security.Claims;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Ingestion.Contracts;
using TrombaPortal.Modules.Ingestion.Services;

namespace TrombaPortal.Modules.Ingestion.Endpoints;

internal static class ScanIngestionEndpoints
{
    public static IEndpointRouteBuilder MapScanIngestionEndpoints(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapPost("/api/v1/scans", async (
            CreateScanRequest request,
            ClaimsPrincipal user,
            ScanIngestionService ingestionService,
            CancellationToken ct) =>
        {
            Guid? scopedProjectId = null;
            var scopedClaim = user.FindFirstValue(AuthClaimTypes.ScopedProjectId);
            if (!string.IsNullOrWhiteSpace(scopedClaim) && Guid.TryParse(scopedClaim, out var parsedProjectId))
            {
                scopedProjectId = parsedProjectId;
            }

            var result = await ingestionService.IngestAsync(request, scopedProjectId, ct);

            if (result.ValidationErrors is not null)
            {
                return Results.ValidationProblem(result.ValidationErrors);
            }

            if (result.ForbiddenDetail is not null)
            {
                return Results.Problem(
                    title: "Forbidden",
                    detail: result.ForbiddenDetail,
                    statusCode: StatusCodes.Status403Forbidden);
            }

            var response = result.Response!;
            return Results.Created($"/api/v1/projects/{response.ProjectId}/scans", response);
        })
        .RequireAuthorization(AuthPolicies.RequirePipeline)
        .WithName("CreateScan")
        .WithTags("Ingestion")
        .Produces<CreateScanResponse>(StatusCodes.Status201Created)
        .ProducesValidationProblem(StatusCodes.Status400BadRequest)
        .ProducesProblem(StatusCodes.Status401Unauthorized)
        .ProducesProblem(StatusCodes.Status403Forbidden);

        return endpoints;
    }
}
