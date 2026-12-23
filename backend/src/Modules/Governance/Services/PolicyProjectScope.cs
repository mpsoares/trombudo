using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;

namespace TrombaPortal.Modules.Governance.Services;

/// <summary>Which project a policy request is about, and whether its API key may ask. Shared by every policy endpoint the CLI calls.</summary>
internal static class PolicyProjectScope
{
    public static async Task<(Guid? ProjectId, string? Slug, IResult? Error)> ResolveAsync(
        ClaimsPrincipal user, TrombaDbContext db, string? project, CancellationToken ct)
    {
        Guid? scopedProjectId = Guid.TryParse(user.FindFirstValue(AuthClaimTypes.ScopedProjectId), out var parsed) ? parsed : null;
        var slug = string.IsNullOrWhiteSpace(project) ? null : project.Trim().ToLowerInvariant();
        if (slug is null)
        {
            return scopedProjectId is null
                ? (null, null, null)
                : (null, null, Forbidden("A project-scoped API key must specify its own project slug."));
        }

        var projectId = await db.Projects.AsNoTracking().Where(p => p.Slug == slug).Select(p => (Guid?)p.Id).FirstOrDefaultAsync(ct);
        if (scopedProjectId is not null && projectId != scopedProjectId)
            return (null, slug, Forbidden("This API key is not authorized for the requested project."));
        if (projectId is null)
            return (null, slug, Results.Problem(title: "Project not found", detail: $"Project '{slug}' was not found.",
                statusCode: StatusCodes.Status404NotFound));
        return (projectId, slug, null);
    }

    private static IResult Forbidden(string detail) =>
        Results.Problem(title: "Forbidden", detail: detail, statusCode: StatusCodes.Status403Forbidden);
}
