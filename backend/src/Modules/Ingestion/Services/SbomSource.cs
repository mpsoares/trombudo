using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Assessments;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;
using TrombaPortal.Infrastructure.Persistence;

namespace TrombaPortal.Modules.Ingestion.Services;

/// <summary>A package in the export. <see cref="Declared"/> is null when what the package itself says is not known.</summary>
public sealed record SbomPackage(
    string Ecosystem,
    string Name,
    string Version,
    string? Concluded,
    string? Declared,
    bool IsTransitive,
    bool? IsDev,
    bool IsTestProject,
    bool IsExcluded,
    IReadOnlyList<string> Hashes);

/// <summary>Everything the SPDX 3 and CycloneDX exports need. Both the instant download and the report workspace load it here, so they give the same file.</summary>
public sealed record SbomSource(
    Project Project,
    Scan? BaselineScan,
    CompanyProfile? Company,
    IReadOnlyList<SbomPackage> Packages,
    bool PackagesLeftOut,
    string? KnownVersion = null)
{
    public const string NotKnown = "noAssertion";

    /// <summary>Null when the project does not exist.</summary>
    public static async Task<SbomSource?> LoadAsync(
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
            .Select(d => new SbomPackage(
                d.Ecosystem,
                d.Name,
                d.Version,
                d.Concluded,
                DeclaredLicense(d.Reported, d.CurationStatus, d.CurationDetectedLicense, d.PackageLicense, d.PackageLicenseSource),
                d.IsTransitive,
                d.IsDev,
                d.IsTestProject,
                d.IsExcluded,
                d.Hashes ?? []))
            .ToList();
        return new SbomSource(project, scan, company, packages, packages.Count < rows.Count);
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

    /// <summary>How much of the project's direct dependencies the file lists, in SPDX's words.</summary>
    public string Completeness =>
        PackagesLeftOut || AssessmentRules.IsIncomplete(Project.BaselineAssessmentStatus, Project.BaselineReportView) ? "incomplete"
        : Project.BaselineAssessmentStatus == AssessmentStatus.Complete && Project.BaselineReportView == AssessmentRules.ViewFull
            // Indirect packages without a direct one cannot be all there is.
            && (Packages.Count == 0 || Packages.Any(p => !p.IsTransitive)) ? "complete"
        : NotKnown;

    /// <summary><see cref="KnownVersion"/>, else the scanned commit, else the default branch.</summary>
    public string ProjectVersion => KnownVersion ?? Commit ?? Project.DefaultBranch;

    /// <summary>The scanned commit. Null when it is not known: an SBOM import without a commit has a made-up one.</summary>
    public string? Commit
    {
        get
        {
            var commit = BaselineScan?.SourceRevision ?? BaselineScan?.CommitSha;
            return string.IsNullOrWhiteSpace(commit)
                || (BaselineScan!.Source == ScanSource.SbomImport && commit.StartsWith("sbom-", StringComparison.Ordinal))
                ? null
                : commit;
        }
    }

    /// <summary>Without a user name, which Azure DevOps puts into its clone addresses. Null for <c>git@host:path</c>.</summary>
    public string? RepositoryAddress =>
        Uri.TryCreate(Project.RepositoryUrl, UriKind.Absolute, out var url) && url.Scheme is "http" or "https"
            ? url.GetComponents(UriComponents.AbsoluteUri & ~UriComponents.UserInfo, UriFormat.UriEscaped)
            : null;
}
