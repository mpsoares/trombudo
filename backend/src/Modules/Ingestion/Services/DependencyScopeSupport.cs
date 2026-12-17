using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Assessments;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Modules.Ingestion.Contracts;

namespace TrombaPortal.Modules.Ingestion.Services;

/// <summary>
/// Filter on where a finding's package is used (<c>scope=production,dev,test</c>). The scope comes from the project's current
/// dependency list. A finding whose package is no longer on that list counts as production: when in doubt, never hide it.
/// Information only: the health score, SLA and alerts do not read it.
/// </summary>
public sealed class DependencyScopeFilter
{
    private DependencyScopeFilter(IReadOnlySet<DependencyScope> scopes) => Scopes = scopes;

    public IReadOnlySet<DependencyScope> Scopes { get; }

    /// <summary>No text means no filter. Anything that is not a known value is an error, never a silent "show everything".</summary>
    public static bool TryParse(string? text, out DependencyScopeFilter? filter, out string? error)
    {
        filter = null;
        error = null;
        if (string.IsNullOrWhiteSpace(text)) return true;

        var scopes = new HashSet<DependencyScope>();
        foreach (var token in text.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            switch (token.ToLowerInvariant())
            {
                case "production" or "prod": scopes.Add(DependencyScope.Production); break;
                case "dev": scopes.Add(DependencyScope.Dev); break;
                case "test": scopes.Add(DependencyScope.Test); break;
                default:
                    error = $"'{token}' is not a scope. Use production, dev or test, separated by commas.";
                    return false;
            }
        }

        if (scopes.Count == 0 || scopes.Count == 3) return true;
        filter = new DependencyScopeFilter(scopes);
        return true;
    }

    public IQueryable<Finding> Apply(IQueryable<Finding> query, TrombaDbContext db)
    {
        var production = Scopes.Contains(DependencyScope.Production);
        var dev = Scopes.Contains(DependencyScope.Dev);
        var test = Scopes.Contains(DependencyScope.Test);
        return query.Where(f =>
            (production && !db.ProjectDependencies.Any(d =>
                d.ProjectId == f.ProjectId && d.PackageId == f.PackageId && (d.IsTestProject || d.IsDev == true)))
            || (dev && db.ProjectDependencies.Any(d =>
                d.ProjectId == f.ProjectId && d.PackageId == f.PackageId && !d.IsTestProject && d.IsDev == true))
            || (test && db.ProjectDependencies.Any(d =>
                d.ProjectId == f.ProjectId && d.PackageId == f.PackageId && d.IsTestProject)));
    }

    public IQueryable<ProjectDependency> Apply(IQueryable<ProjectDependency> query)
    {
        var production = Scopes.Contains(DependencyScope.Production);
        var dev = Scopes.Contains(DependencyScope.Dev);
        var test = Scopes.Contains(DependencyScope.Test);
        return query.Where(d =>
            (production && !d.IsTestProject && d.IsDev != true)
            || (dev && !d.IsTestProject && d.IsDev == true)
            || (test && d.IsTestProject));
    }
}

/// <summary>Reads the scope of the dependency each finding in a page refers to.</summary>
public static class DependencyScopeLookup
{
    public readonly record struct Entry(DependencyScope Scope, bool Excluded);

    public static async Task<Dictionary<(Guid ProjectId, Guid PackageId), Entry>> LoadAsync(
        TrombaDbContext db,
        IReadOnlyCollection<Guid> projectIds,
        IReadOnlyCollection<Guid> packageIds,
        CancellationToken ct)
    {
        var result = new Dictionary<(Guid, Guid), Entry>();
        if (projectIds.Count == 0 || packageIds.Count == 0)
        {
            return result;
        }

        var projects = projectIds.Distinct().ToArray();
        var packages = packageIds.Distinct().ToArray();
        var rows = await db.ProjectDependencies
            .AsNoTracking()
            .Where(d => projects.Contains(d.ProjectId) && packages.Contains(d.PackageId))
            .Select(d => new { d.ProjectId, d.PackageId, d.IsDev, d.IsTestProject, d.IsExcluded })
            .ToListAsync(ct);
        foreach (var r in rows)
        {
            result[(r.ProjectId, r.PackageId)] = new Entry(AssessmentRules.Classify(r.IsDev, r.IsTestProject), r.IsExcluded);
        }

        return result;
    }

    /// <summary>A finding whose package is no longer on the dependency list is treated as production.</summary>
    public static Entry Get(IReadOnlyDictionary<(Guid ProjectId, Guid PackageId), Entry> lookup, Guid projectId, Guid packageId) =>
        lookup.TryGetValue((projectId, packageId), out var entry) ? entry : new Entry(DependencyScope.Production, false);
}
