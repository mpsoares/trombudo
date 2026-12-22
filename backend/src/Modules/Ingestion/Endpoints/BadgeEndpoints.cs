using System.Buffers.Text;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Configuration;
using Npgsql;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Ingestion.Contracts;
using TrombaPortal.Modules.Ingestion.Services;

namespace TrombaPortal.Modules.Ingestion.Endpoints;

/// <summary>
/// Embeddable SVG badges for READMEs. A README fetches them without credentials, so each project has to be
/// enabled by an Admin and the badge URL carries a secret token that can be rotated or revoked.
/// </summary>
internal static class BadgeEndpoints
{
    private const string Tag = "Badges";
    private const int StaleDays = 14;
    private const string SvgType = "image/svg+xml; charset=utf-8";

    internal static IEndpointRouteBuilder MapBadgeEndpoints(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapGet("/api/v1/badges/{slug}.svg", GetBadgeAsync)
            .AllowAnonymous().WithTags(Tag).WithName("GetProjectBadge")
            .WithSummary("Render a live SVG badge. Requires the project's badge token. Use badge=health, findings or licenses.")
            .Produces<string>(200, SvgType).Produces<string>(400, SvgType).Produces<string>(404, SvgType);

        var admin = endpoints.MapGroup("/api/v1/projects/{id:guid}/badges").WithTags(Tag)
            .RequireAuthorization(AuthPolicies.RequireAdmin);
        admin.MapGet("", GetSettingsAsync).WithName("GetProjectBadgeSettings")
            .Produces<BadgeSettingsResponse>().ProducesProblem(404);
        admin.MapPut("", EnableAsync).WithName("EnableProjectBadges")
            .Produces<BadgeSettingsResponse>().ProducesProblem(404);
        admin.MapPost("/rotate", RotateAsync).WithName("RotateProjectBadgeToken")
            .Produces<BadgeSettingsResponse>().ProducesProblem(404).ProducesProblem(409);
        admin.MapDelete("", DisableAsync).WithName("DisableProjectBadges")
            .Produces(204).ProducesProblem(404);
        return endpoints;
    }

    // ---- Public badge ----

    private static async Task<IResult> GetBadgeAsync(string slug, string? token, string? badge, HttpContext http,
        TrombaDbContext db, IMemoryCache cache, IConfiguration configuration, CancellationToken ct)
    {
        var enabled = await db.ProjectBadges.AsNoTracking()
            .Where(b => b.Project.Slug == slug && !b.Project.IsArchived)
            .Select(b => new { b.ProjectId, b.Token, b.Project.LastScanAt })
            .FirstOrDefaultAsync(ct);

        // An unknown project, a project without badges and a wrong token all give the same answer.
        if (enabled is null || !TokenMatches(token, enabled.Token))
            return Svg(http, StatusCodes.Status404NotFound, BadgeRenderer.Unavailable(), "no-store");
        if (!BadgeRenderer.TryParseKind(badge, out var kind))
            return Svg(http, StatusCodes.Status400BadRequest,
                BadgeRenderer.Render(new BadgeContent("badge", "unknown type", BadgeRenderer.Grey)), "no-store");

        var health = await LoadHealthAsync(db, cache, enabled.ProjectId, configuration.GetValue("Badges:CacheSeconds", 60), ct);
        var content = BadgeRenderer.Describe(kind, health.Snapshot, enabled.LastScanAt, DateTimeOffset.UtcNow, StaleDays,
            health.HasData, health.UnknownLicenses);
        return Svg(http, StatusCodes.Status200OK, BadgeRenderer.Render(content), "public, max-age=300");
    }

    private sealed record BadgeHealth(PostureCalculator.ProjectHealthSnapshot Snapshot, bool HasData, int UnknownLicenses);

    private static async Task<BadgeHealth> LoadHealthAsync(TrombaDbContext db, IMemoryCache cache,
        Guid projectId, int cacheSeconds, CancellationToken ct)
    {
        if (cacheSeconds > 0 && cache.TryGetValue($"badge-health:{projectId}", out BadgeHealth? cached) && cached is not null)
            return cached;

        var open = await db.Findings.AsNoTracking()
            .Where(f => f.ProjectId == projectId
                && f.Status == FindingStatus.Open
                && (!f.IsNonProduction || f.Project.SlaIncludesNonProduction))
            .Select(f => new { f.Severity, f.IsKev, f.Type }).ToListAsync(ct);
        var licenses = await db.ProjectDependencies.AsNoTracking()
            .Where(d => d.ProjectId == projectId)
            .GroupBy(d => d.License != null && d.License.Trim() != "" ? d.License : d.Package.License)
            .Select(g => new { License = g.Key, Count = g.Count() }).ToListAsync(ct);
        var hasData = licenses.Count > 0
            || await db.Findings.AnyAsync(f => f.ProjectId == projectId && f.Status != FindingStatus.Resolved, ct);
        var health = new BadgeHealth(PostureCalculator.Summarize(open.Select(f => (f.Severity, f.IsKev, f.Type))), hasData,
            licenses.Where(l => IsUnknownLicense(l.License)).Sum(l => l.Count));
        if (cacheSeconds > 0) cache.Set($"badge-health:{projectId}", health, TimeSpan.FromSeconds(cacheSeconds));
        return health;
    }

    private static bool IsUnknownLicense(string? license) =>
        license?.Trim().ToUpperInvariant() is null or "" or "UNKNOWN" or "NOASSERTION" or "NONE";

    // Hashing first compares equal-length values in constant time, whatever was supplied.
    private static bool TokenMatches(string? supplied, string expected) =>
        CryptographicOperations.FixedTimeEquals(
            SHA256.HashData(Encoding.UTF8.GetBytes(supplied ?? "")), SHA256.HashData(Encoding.UTF8.GetBytes(expected)));

    private static IResult Svg(HttpContext http, int status, string svg, string cacheControl)
    {
        http.Response.Headers.CacheControl = cacheControl;
        http.Response.Headers.XContentTypeOptions = "nosniff";
        http.Response.Headers.ContentSecurityPolicy = "default-src 'none'; style-src 'unsafe-inline'";
        return Results.Text(svg, SvgType, Encoding.UTF8, status);
    }

    // ---- Admin management ----

    private static async Task<IResult> GetSettingsAsync(Guid id, TrombaDbContext db, CancellationToken ct)
    {
        var project = await FindProjectAsync(db, id, ct);
        if (project is null) return NotFound();
        var badge = await db.ProjectBadges.AsNoTracking().FirstOrDefaultAsync(b => b.ProjectId == id, ct);
        return Results.Ok(ToResponse(project.Slug, badge));
    }

    private static async Task<IResult> EnableAsync(Guid id, ClaimsPrincipal user, TrombaDbContext db, CancellationToken ct)
    {
        var project = await FindProjectAsync(db, id, ct);
        if (project is null) return NotFound();
        var existing = await db.ProjectBadges.AsNoTracking().FirstOrDefaultAsync(b => b.ProjectId == id, ct);
        if (existing is not null) return Results.Ok(ToResponse(project.Slug, existing));

        var now = DateTimeOffset.UtcNow;
        var actor = Actor(user);
        db.ProjectBadges.Add(new ProjectBadge { ProjectId = id, Token = NewToken(), EnabledAt = now, UpdatedBy = actor });
        AddAudit(db, actor, "Badge.Enabled", id, new { project.Slug }, now);
        try
        {
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateException e) when (e.InnerException is PostgresException { SqlState: PostgresErrorCodes.UniqueViolation })
        {
            // Another admin enabled badges at the same moment. Show what they created.
        }
        db.ChangeTracker.Clear();
        return Results.Ok(ToResponse(project.Slug, await db.ProjectBadges.AsNoTracking().FirstAsync(b => b.ProjectId == id, ct)));
    }

    private static async Task<IResult> RotateAsync(Guid id, ClaimsPrincipal user, TrombaDbContext db, CancellationToken ct)
    {
        var project = await FindProjectAsync(db, id, ct);
        if (project is null) return NotFound();
        var badge = await db.ProjectBadges.FirstOrDefaultAsync(b => b.ProjectId == id, ct);
        if (badge is null) return Results.Problem(statusCode: 409, title: "Enable badges for this project first.");

        var now = DateTimeOffset.UtcNow;
        badge.Token = NewToken();
        badge.RotatedAt = now;
        badge.UpdatedBy = Actor(user);
        AddAudit(db, badge.UpdatedBy, "Badge.TokenRotated", id, new { project.Slug }, now);
        await db.SaveChangesAsync(ct);
        return Results.Ok(ToResponse(project.Slug, badge));
    }

    private static async Task<IResult> DisableAsync(Guid id, ClaimsPrincipal user, TrombaDbContext db, CancellationToken ct)
    {
        var project = await FindProjectAsync(db, id, ct);
        if (project is null) return NotFound();
        var badge = await db.ProjectBadges.FirstOrDefaultAsync(b => b.ProjectId == id, ct);
        if (badge is not null)
        {
            db.ProjectBadges.Remove(badge);
            AddAudit(db, Actor(user), "Badge.Disabled", id, new { project.Slug }, DateTimeOffset.UtcNow);
            await db.SaveChangesAsync(ct);
        }
        return Results.NoContent();
    }

    // ---- Helpers ----

    private static async Task<ProjectRef?> FindProjectAsync(TrombaDbContext db, Guid id, CancellationToken ct) =>
        await db.Projects.AsNoTracking().Where(p => p.Id == id).Select(p => new ProjectRef(p.Id, p.Slug)).FirstOrDefaultAsync(ct);

    private static IResult NotFound() => Results.Problem(statusCode: 404, title: "Project not found.");

    private static BadgeSettingsResponse ToResponse(string slug, ProjectBadge? badge) =>
        new(badge is not null, slug, badge?.Token, badge?.EnabledAt, badge?.RotatedAt);

    /// <summary>192 random bits with a recognizable prefix so secret scanners can spot a leaked token.</summary>
    private static string NewToken() => "tbg_" + Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(24));

    private static string Actor(ClaimsPrincipal user) =>
        user.Identity?.Name ?? user.FindFirstValue(ClaimTypes.NameIdentifier) ?? "unknown";

    // The token is never written to the audit trail.
    private static void AddAudit(TrombaDbContext db, string actor, string action, Guid projectId, object details, DateTimeOffset at) =>
        db.AuditLogs.Add(new AuditLog
        {
            Id = Guid.NewGuid(), Actor = actor, Action = action, EntityType = "Project", EntityId = projectId.ToString(),
            DetailsJson = JsonSerializer.Serialize(details), Timestamp = at
        });

    private sealed record ProjectRef(Guid Id, string Slug);
}
