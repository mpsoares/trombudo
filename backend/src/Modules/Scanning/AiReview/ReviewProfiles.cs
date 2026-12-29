using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;

namespace TrombaPortal.Modules.Scanning.Reviews;

public sealed record ReviewProfile(string Id, string Name, string Checklist);
public sealed record ReviewComponentChoice(Guid Id, string Path, string Kind);
public sealed record ReviewComponentInput(Guid ComponentId, string? ProfileId = null, string? Instructions = null);
public sealed record AppliedReviewGroup(string? ComponentPath, int FileCount, ReviewProfile? Profile, string? Instructions);
public sealed record AppliedReviewGuidance(ReviewGuidanceFields Fields, AppliedReviewGroup[] Groups);

internal static class ReviewProfiles
{
    // Published IDs are immutable. Retain old definitions when introducing a new version.
    internal static readonly ReviewProfile[] Catalog =
    [
        new("web-v1", "Web application",
            "Check browser output encoding, cross-site request protections, session cookies and redirect destinations."),
        new("api-v1", "REST API",
            "Check object and operation authorization, input binding, response data exposure and request limits."),
        new("desktop-v1", "Desktop application",
            "Check local credential storage, file handling, update integrity and boundaries between privileged and unprivileged operations."),
        new("finance-v1", "Financial application",
            "Check transaction authorization, amount and currency validation, duplicate processing and audit integrity."),
        new("saas-v1", "Multi-tenant SaaS",
            "Check tenant isolation in data access, caches, background jobs and exports. Verify tenant identity comes from a trusted source."),
        new("iac-v1", "Infrastructure as Code",
            "Check public exposure, least privilege, secret handling, encryption defaults and deployment identities.")
    ];

    internal static ReviewProfile? Find(string? id) => Catalog.SingleOrDefault(p => p.Id == id);

    internal static Task<ReviewComponentChoice[]> ComponentsAsync(TrombaDbContext db, Guid project, CancellationToken ct) =>
        db.ProjectComponents.AsNoTracking()
            .Where(c => c.ProjectId == project && c.Status == ComponentStatus.Active &&
                c.Kind != ComponentKind.Unattributed && c.Path != "")
            .OrderBy(c => c.Path)
            .Select(c => new ReviewComponentChoice(c.Id, c.Path, c.Kind.ToString()))
            .ToArrayAsync(ct);

    private static string DirectoryOf(string path) => path.LastIndexOf('/') is >= 0 and var i ? path[..i] : "";

    private static Guid? Match(string path, ILookup<string, ReviewComponentChoice> directories)
    {
        path = path.Replace('\\', '/');
        if (path.Contains(':') || path.Split('/').Any(s => s is "" or "." or "..")) return null;
        var directory = DirectoryOf(path);
        while (true)
        {
            var candidates = directories[directory];
            if (candidates.Any())
            {
                var web = Path.GetExtension(path).ToLowerInvariant() is ".js" or ".ts" or ".jsx" or ".tsx" or ".vue" or ".mjs";
                return (candidates.FirstOrDefault(c => c.Path.Equals(path, StringComparison.OrdinalIgnoreCase))
                    ?? candidates.FirstOrDefault(c => web == (c.Kind == nameof(ComponentKind.NpmPackage)))
                    ?? candidates.First()).Id;
            }
            if (directory.Length == 0) return null;
            directory = DirectoryOf(directory);
        }
    }

    // Group zero uses project defaults. Match against all active manifests, including those without a rule.
    internal static async Task<int[]> AssignAsync(TrombaDbContext db, ProjectAiReviewGuidance guidance,
        ReviewFile[] files, CancellationToken ct)
    {
        if (guidance.ComponentRules is not { Length: > 0 } rules) return new int[files.Length];
        var components = await ComponentsAsync(db, guidance.ProjectId, ct);
        var directories = components.OrderBy(c => c.Path, StringComparer.Ordinal)
            .ToLookup(c => DirectoryOf(c.Path), StringComparer.OrdinalIgnoreCase);
        var groups = rules.Select((r, i) => (r.ComponentId, Group: i + 1)).ToDictionary(x => x.ComponentId, x => x.Group);
        return files.Select(f => Match(f.Path, directories) is Guid id ? groups.GetValueOrDefault(id) : 0).ToArray();
    }

    internal static AppliedReviewGroup Resolve(ProjectAiReviewGuidance revision, int index, int count)
    {
        var rule = index == 0 ? null : revision.ComponentRules![index - 1];
        return new(rule?.Path, count, Find(rule?.ProfileId ?? revision.ProfileId), rule?.Instructions);
    }
}
