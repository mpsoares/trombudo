using System.Security.Claims;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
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
            CancellationToken ct) =>
        {
            Guid? scopedProjectId = null;
            var scopedClaim = user.FindFirstValue(AuthClaimTypes.ScopedProjectId);
            if (!string.IsNullOrWhiteSpace(scopedClaim) && Guid.TryParse(scopedClaim, out var parsedProjectId))
            {
                scopedProjectId = parsedProjectId;
            }

            var result = await service.UploadAsync(slug, scopedProjectId, items, ct);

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

            if (result.NotFoundDetail is not null)
            {
                return Results.Problem(
                    title: "Project not found",
                    detail: result.NotFoundDetail,
                    statusCode: StatusCodes.Status404NotFound);
            }

            return Results.Ok(result.Response!);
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
