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
        // The body is read by hand so that an unknown enum value from a newer CLI becomes a warning instead of a 400
        // (see ScanRequestReader). The contract is unchanged, so it is declared for OpenAPI.
        endpoints.MapPost("/api/v1/scans", async (
            HttpRequest httpRequest,
            ClaimsPrincipal user,
            ScanIngestionService ingestionService,
            CancellationToken ct) =>
        {
            if (!httpRequest.HasJsonContentType())
            {
                return Results.Problem(
                    title: "Unsupported media type",
                    detail: "The scan must be sent as application/json.",
                    statusCode: StatusCodes.Status415UnsupportedMediaType);
            }

            var read = await ScanRequestReader.ReadAsync(httpRequest.Body, ct);
            if (read.Request is null)
            {
                return Results.Problem(
                    title: "Invalid request body",
                    detail: read.Error,
                    statusCode: StatusCodes.Status400BadRequest);
            }

            Guid? scopedProjectId = null;
            var scopedClaim = user.FindFirstValue(AuthClaimTypes.ScopedProjectId);
            if (!string.IsNullOrWhiteSpace(scopedClaim) && Guid.TryParse(scopedClaim, out var parsedProjectId))
            {
                scopedProjectId = parsedProjectId;
            }

            var result = await ingestionService.IngestAsync(read.Request, scopedProjectId, ct, read.Notes);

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
        .Accepts<CreateScanRequest>("application/json")
        .Produces<CreateScanResponse>(StatusCodes.Status201Created)
        .ProducesValidationProblem(StatusCodes.Status400BadRequest)
        .ProducesProblem(StatusCodes.Status401Unauthorized)
        .ProducesProblem(StatusCodes.Status403Forbidden);

        return endpoints;
    }
}
