using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Integrations.Contracts;
using TrombaPortal.Modules.Integrations.Services;

namespace TrombaPortal.Modules.Integrations.Endpoints;

internal static class AdvisoryEndpoints
{
    internal static void MapAdvisoryEndpoints(this IEndpointRouteBuilder endpoints)
    {
        var admin = endpoints.MapGroup("/api/v1/integrations/advisory-feeds")
            .RequireAuthorization(AuthPolicies.RequireAdmin).WithTags("Integrations");

        admin.MapGet("", (AdvisoryService service, CancellationToken ct) => service.StatusAsync(ct))
            .WithName("GetAdvisoryFeeds");

        admin.MapPut("", async (UpdateAdvisoryFeed update, AdvisoryService service, ClaimsPrincipal user, CancellationToken ct) =>
        {
            var token = update.GitHubToken?.Trim();
            if (!IsValid(token, update.ClearSavedToken))
                return Results.Problem(statusCode: 400, title: "Supply a GitHub token or explicitly clear the saved token.");
            return Results.Ok(await service.UpdateAsync(update.ClearSavedToken ? null : token, Actor(user), ct));
        }).WithName("UpdateAdvisoryFeeds").Produces<AdvisoryFeedStatus>().ProducesProblem(400);

        admin.MapPut("/nvd", async (UpdateNvdApiKey update, AdvisoryService service, ClaimsPrincipal user, CancellationToken ct) =>
        {
            var key = update.ApiKey?.Trim();
            if (!IsValid(key, update.ClearSavedKey))
                return Results.Problem(statusCode: 400, title: "Supply an NVD API key or explicitly clear the saved key.");
            return Results.Ok(await service.UpdateNvdKeyAsync(update.ClearSavedKey ? null : key, Actor(user), ct));
        }).WithName("UpdateNvdApiKey").Produces<AdvisoryFeedStatus>().ProducesProblem(400);

        admin.MapPost("/test", async (AdvisoryService service, CancellationToken ct) =>
        {
            try
            {
                return await service.TestAsync(ct) ? Results.NoContent() : Results.Problem(statusCode: 502,
                    title: "GitHub advisory lookup failed. Check credentials, connectivity and rate limits.");
            }
            catch (CryptographicException) { return KeyError(); }
        }).WithName("TestAdvisoryFeeds").Produces(204).ProducesProblem(502).ProducesProblem(503);

        endpoints.MapGet("/api/v1/advisories/{externalId}", async (string externalId, AdvisoryService service, CancellationToken ct) =>
        {
            if (!AdvisoryService.IsSupported(externalId))
                return Results.Problem(statusCode: 400, title: "Unsupported public advisory identifier.");
            try
            {
                var details = await service.LookupAsync(externalId, ct);
                if (details.Sources.Length > 0) return Results.Ok(details);
                return details.UnavailableSources.Length > 0
                    ? Results.Problem(statusCode: 502, title: "Advisory providers unavailable. Try again later.")
                    : Results.Problem(statusCode: 404, title: "No public advisory details found.");
            }
            catch (CryptographicException) { return KeyError(); }
        }).RequireAuthorization(AuthPolicies.RequireDev).WithTags("Advisories")
            .WithName("GetAdvisory").Produces<AdvisoryDetails>().ProducesProblem(400)
            .ProducesProblem(404).ProducesProblem(502).ProducesProblem(503);
    }

    private static bool IsValid(string? credential, bool clear) => clear
        ? string.IsNullOrEmpty(credential)
        : !string.IsNullOrEmpty(credential) && credential.Length <= 512 && credential.All(c => c is >= '!' and <= '~');

    private static string Actor(ClaimsPrincipal user) => user.Identity?.Name ?? user.FindFirstValue(ClaimTypes.NameIdentifier) ?? "unknown";

    private static IResult KeyError() => Results.Problem(statusCode: 503,
        title: "Cannot read the saved feed credential. Ask an administrator to check the key ring or replace the token.");
}
