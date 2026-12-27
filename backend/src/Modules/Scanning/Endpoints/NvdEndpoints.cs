using System.Security.Cryptography;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Integrations.Services;
using TrombaPortal.Modules.Scanning.Services;

namespace TrombaPortal.Modules.Scanning.Endpoints;

/// <summary>The key itself belongs to the advisory feed settings. The test is here because it shares the request limit with the scans.</summary>
internal static class NvdEndpoints
{
    internal static void MapNvdEndpoints(this IEndpointRouteBuilder endpoints) =>
        endpoints.MapPost("/api/v1/integrations/advisory-feeds/nvd/test", async (NvdRatings nvd, AdvisoryService settings, CancellationToken ct) =>
        {
            try
            {
                return await nvd.TestAsync(settings.ReadNvdKeyAsync, ct) switch
                {
                    NvdTestResult.Reachable => Results.NoContent(),
                    NvdTestResult.Disabled => Results.Problem(statusCode: 409, title: "NVD is turned off on this server (Scanning__NvdEnabled)."),
                    NvdTestResult.KeyRejected => Results.Problem(statusCode: 502, title: "NVD rejected the API key. Replace or clear it."),
                    _ => Results.Problem(statusCode: 502, title: "NVD lookup failed. Check connectivity and try again later.")
                };
            }
            catch (CryptographicException)
            {
                return Results.Problem(statusCode: 503,
                    title: "Cannot read the saved NVD API key. Ask an administrator to check the key ring or replace the key.");
            }
        }).RequireAuthorization(AuthPolicies.RequireAdmin).WithTags("Integrations").WithName("TestNvdAccess")
            .Produces(204).ProducesProblem(409).ProducesProblem(502).ProducesProblem(503);
}
