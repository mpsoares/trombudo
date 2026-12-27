using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Assessments;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;
using TrombaPortal.Infrastructure.Persistence;

namespace TrombaPortal.Modules.Ingestion.Services;

/// <summary>A package in the export. <see cref="Declared"/> is null when what the package itself says is not known.</summary>
public sealed record Spdx3Package(
    string Ecosystem,
    string Name,
    string Version,
    string? Concluded,
    string? Declared,
    bool IsTransitive,
    bool? IsDev,
    bool IsTestProject,
    IReadOnlyList<string> Hashes);

/// <summary>Everything the SPDX 3 export needs. Both the instant download and the report workspace load it here, so they give the same file.</summary>
public sealed record Spdx3Source(
    Project Project,
    Scan? BaselineScan,
    CompanyProfile? Company,
    IReadOnlyList<Spdx3Package> Packages,
    bool PackagesLeftOut)
{
    /// <summary>Null when the project does not exist.</summary>
    public static async Task<Spdx3Source?> LoadAsync(
        TrombaDbContext db, Guid projectId, bool includeDev, bool includeTest, bool includeExcluded, CancellationToken ct)
    {
        var project = await db.Projects.AsNoTracking().FirstOrDefaultAsync(p => p.Id == projectId, ct);
        if (project is null)
        {
            return null;
        }

        var scan = project.BaselineScanId is { } scanId
            ? await db.Scans.AsNoTracking().FirstOrDefaultAsync(s => s.Id == scanId, ct)
            : null;
        var company = await db.CompanyProfiles.AsNoTracking().FirstOrDefaultAsync(ct);
        var rows = await db.ProjectDependencies.AsNoTracking()
            .Where(d => d.ProjectId == projectId)
            .OrderBy(d => d.Package.Ecosystem)
            .ThenBy(d => d.Package.Name)
            .ThenBy(d => d.Package.Version)
            .Select(d => new
            {
                d.Package.Ecosystem,
                d.Package.Name,
                d.Package.Version,
                Concluded = EffectiveLicense.Resolve(d.License, d.Package.License, d.Package.IdentifiedLicense),
                Reported = d.License,
                PackageLicense = d.Package.License,
                PackageLicenseSource = d.Package.LicenseSource,
                d.CurationStatus,
                d.CurationDetectedLicense,
                d.IsTransitive,
                d.IsDev,
                d.IsTestProject,
                d.IsExcluded,
                d.Hashes
            })
            .ToListAsync(ct);

        var packages = rows
            .Where(d => (includeDev || d.IsDev != true) && (includeTest || !d.IsTestProject) && (includeExcluded || !d.IsExcluded))
            .Select(d => new Spdx3Package(
                d.Ecosystem,
                d.Name,
                d.Version,
                d.Concluded,
                DeclaredLicense(d.Reported, d.CurationStatus, d.CurationDetectedLicense, d.PackageLicense, d.PackageLicenseSource),
                d.IsTransitive,
                d.IsDev,
                d.IsTestProject,
                d.Hashes ?? []))
            .ToList();
        return new Spdx3Source(project, scan, company, packages, packages.Count < rows.Count);
    }

    /// <summary>
    /// What the package itself says: the license before a curation replaced it, else the one this project's scan reported, else the
    /// package registry's. An identification rule is our own conclusion, and a license from another project's scan may be one too.
    /// </summary>
    public static string? DeclaredLicense(
        string? reported, LicenseCurationStatus? curation, string? detected, string? package, string? packageSource)
    {
        var own = curation == LicenseCurationStatus.Curated ? detected : reported;
        return !EffectiveLicense.IsMissing(own) ? own
            : EffectiveLicense.IsFromRegistry(package, packageSource) ? package
            : null;
    }

    /// <summary>SPDX's word for how much of the project's direct dependencies the file lists.</summary>
    internal string Completeness =>
        PackagesLeftOut || AssessmentRules.IsIncomplete(Project.BaselineAssessmentStatus, Project.BaselineReportView) ? "incomplete"
        : Project.BaselineAssessmentStatus == AssessmentStatus.Complete && Project.BaselineReportView == AssessmentRules.ViewFull ? "complete"
        : "noAssertion";
}
