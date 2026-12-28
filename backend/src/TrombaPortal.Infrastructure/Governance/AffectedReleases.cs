using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;

namespace TrombaPortal.Infrastructure.Governance;

/// <param name="Packages">The affected packages with their versions.</param>
/// <param name="IsCurrent">False when the last check of the release did not find it any more, for example because the advisory was corrected.</param>
/// <param name="IsDevOnly">The release uses every affected package only to build or test.</param>
public sealed record AffectedRelease(Guid ReleaseId, Guid ProductId, string ProductName, string Version, DateOnly SupportEndsOn, string[] Packages, bool IsCurrent, bool IsDevOnly);

/// <summary>Finds the releases that an advisory affects, for signals and for the cases about them. Withdrawn releases do not count.</summary>
public sealed class AffectedReleases
{
    private sealed record Row(Guid ProjectId, Release Release, Product Product, string Package, string[] Ids, bool IsCurrent, bool IsDevOnly);

    private readonly ILookup<Guid, Row> rows;

    private AffectedReleases(ILookup<Guid, Row> rows) => this.rows = rows;

    public static async Task<AffectedReleases> LoadAsync(TrombaDbContext db, Guid[] projects, string[] ids, CancellationToken ct)
    {
        var found = ids.Length == 0 ? [] : await (
            from f in db.ReleaseFindings.AsNoTracking()
            where f.Ids.Any(i => ids.Contains(i)) && f.Release.WithdrawnAt == null
            join x in db.ReleasePackages on new { f.ReleaseId, f.PackageId } equals new { x.ReleaseId, x.PackageId }
            where projects.Contains(x.ProjectId)
            select new Row(x.ProjectId, f.Release, f.Release.Product, f.Package.Name + " " + f.Package.Version, f.Ids, f.LastSeenAt >= f.Release.CheckedAt,
                // Also when another project of the release is the one that runs with it.
                !db.ReleasePackages.Any(y => y.ReleaseId == f.ReleaseId && y.PackageId == f.PackageId && y.IsDev != true))).ToListAsync(ct);
        return new(found.ToLookup(r => r.ProjectId));
    }

    public AffectedRelease[] For(IEnumerable<Guid> projects, IEnumerable<string> ids)
    {
        var known = ids.ToHashSet(StringComparer.OrdinalIgnoreCase);
        return
        [
            .. projects.SelectMany(p => rows[p]).Where(r => r.Ids.Any(known.Contains)).GroupBy(r => r.Release.Id).Select(g => (g.First().Release, g.First().Product, Rows: g))
                .OrderBy(g => g.Product.Name, StringComparer.OrdinalIgnoreCase).ThenByDescending(g => g.Release.ReleasedOn).ThenBy(g => g.Release.Version, StringComparer.Ordinal)
                .Select(g => new AffectedRelease(g.Release.Id, g.Product.Id, g.Product.Name, g.Release.Version, g.Release.SupportEndsOn,
                    [.. g.Rows.Select(r => r.Package).Distinct().Order(StringComparer.Ordinal)], g.Rows.Any(r => r.IsCurrent), g.Rows.All(r => r.IsDevOnly)))
        ];
    }
}
