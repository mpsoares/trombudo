using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Persistence;

namespace TrombaPortal.Infrastructure.Governance;

/// <summary>Writes what the identification rules say onto the shared packages.</summary>
public static class PackageIdentification
{
    /// <param name="packageIds">Null for every package.</param>
    /// <returns>How many packages changed.</returns>
    public static async Task<int> ApplyAsync(TrombaDbContext db, IReadOnlyCollection<Guid>? packageIds, CancellationToken ct)
    {
        var rules = await db.LicenseIdentificationRules.AsNoTracking().ToListAsync(ct);
        var query = db.Packages.AsNoTracking();
        if (packageIds is not null) query = query.Where(p => packageIds.Contains(p.Id));
        // Without rules only leftovers of deleted ones can need a change.
        if (rules.Count == 0) query = query.Where(p => p.IdentifiedLicense != null);

        var packages = await query
            .Select(p => new { p.Id, p.Ecosystem, p.Name, p.Version, p.License, p.LicenseSource, p.IdentifiedLicense, p.IdentificationRuleId })
            .ToListAsync(ct);
        // In ID order, so two runs at once cannot deadlock on each other's rows.
        var changes = packages
            .Select(p => (Package: p, Rule: EffectiveLicense.IdentifiedBy(rules, p.Ecosystem, p.Name, p.Version, p.License, p.LicenseSource)))
            .Where(c => c.Rule?.Id != c.Package.IdentificationRuleId || c.Rule?.LicenseId != c.Package.IdentifiedLicense)
            .OrderBy(c => c.Package.Id)
            .ToList();
        if (changes.Count == 0) return 0;

        var ids = changes.Select(c => c.Package.Id).ToArray();
        var licenses = changes.Select(c => c.Rule?.LicenseId).ToArray();
        var ruleIds = changes.Select(c => c.Rule?.Id).ToArray();
        return await db.Database.ExecuteSqlAsync($"""
            UPDATE packages p SET "IdentifiedLicense" = t.license, "IdentificationRuleId" = t.rule
            FROM unnest({ids}, {licenses}, {ruleIds}) AS t(id, license, rule)
            WHERE p."Id" = t.id
            """, ct);
    }
}
