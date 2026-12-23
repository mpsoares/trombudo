using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Modules.Governance.Contracts;

namespace TrombaPortal.Modules.Governance.Services;

/// <param name="Licenses">Distinct effective licenses across the projects that use the package; <c>UNKNOWN</c> when missing.</param>
/// <param name="Undeclared">At least one use reports no license and the registry has none either, so an identification rule can apply.</param>
internal sealed record InventoryPackage(
    Guid Id, string Ecosystem, string Name, string Version, string[] Licenses, bool Undeclared, Guid? RuleId, Guid[] ProjectIds)
{
    public PackageSample ToSample() => new(Ecosystem, Name, Version, string.Join(", ", Licenses));
}

/// <summary>Packages that active projects use, with the license each one effectively has.</summary>
internal static class PackageInventory
{
    public static async Task<List<InventoryPackage>> LoadAsync(TrombaDbContext db, Guid? projectId, CancellationToken ct)
    {
        var rows = await db.ProjectDependencies.AsNoTracking()
            .Where(d => !d.Project.IsArchived && (projectId == null || d.ProjectId == projectId))
            .Select(d => new
            {
                d.ProjectId, d.PackageId, d.Package.Ecosystem, d.Package.Name, d.Package.Version,
                Reported = d.License, d.Package.License, d.Package.LicenseSource, d.Package.IdentifiedLicense, d.Package.IdentificationRuleId
            })
            .ToListAsync(ct);

        return rows.GroupBy(r => r.PackageId)
            .Select(g =>
            {
                var p = g.First();
                return new InventoryPackage(g.Key, p.Ecosystem, p.Name, p.Version,
                    g.Select(r => PackagePermission.Snapshot(EffectiveLicense.Resolve(r.Reported, r.License, r.IdentifiedLicense)))
                        .Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase).ToArray(),
                    g.Any(r => EffectiveLicense.IsMissing(r.Reported) && !EffectiveLicense.IsFromRegistry(r.License, r.LicenseSource)),
                    p.IdentificationRuleId,
                    g.Select(r => r.ProjectId).ToArray());
            })
            .OrderBy(p => p.Ecosystem, StringComparer.Ordinal)
            .ThenBy(p => p.Name, StringComparer.OrdinalIgnoreCase)
            .ThenBy(p => p.Version, StringComparer.Ordinal)
            .ToList();
    }

    public static int CountProjects(IEnumerable<InventoryPackage> packages) => packages.SelectMany(p => p.ProjectIds).Distinct().Count();
}
