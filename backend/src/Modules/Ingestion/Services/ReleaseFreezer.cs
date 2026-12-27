using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Assessments;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Modules.Ingestion.Contracts;
using TrombaPortal.Modules.Ingestion.Sbom;

namespace TrombaPortal.Modules.Ingestion.Services;

/// <summary>Takes the packages of a project into a release, where they never change again. Rules: <c>plan/specs/cra.md</c>, section 3.3.</summary>
internal static class ReleaseFreezer
{
    internal sealed record Upload(ParsedSbom Sbom, string? FileName);

    internal sealed record Frozen(ReleaseProject Row, IReadOnlyList<SbomPackage> Packages);

    /// <param name="project">Locked by the caller, so that no scan can move its baseline in the meantime.</param>
    internal static async Task<(Frozen? Frozen, IResult? Problem)> BaselineAsync(
        TrombaDbContext db, Project project, Guid seenScanId, bool acceptPartial, DateTimeOffset now, CancellationToken ct)
    {
        if (project.BaselineScanId is null)
            return (null, Problem(422, "A project has no scan yet", $"{project.Name} has no scan of its default branch. Scan it, or upload an SBOM for it."));
        if (project.BaselineScanId != seenScanId)
            return (null, Problem(409, "A project was scanned again", $"{project.Name} has a newer scan than the one you saw. Check it, and create the release again."));
        if (project.BaselineAssessmentStatus == AssessmentStatus.Failed)
            return (null, Problem(422, "The last scan of a project failed", $"The packages of {project.Name} are not known for sure. Scan it again, or upload an SBOM for it."));
        var isPartial = AssessmentRules.IsIncomplete(project.BaselineAssessmentStatus, project.BaselineReportView);
        if (isPartial && !acceptPartial) return (null, Partial($"The last scan of {project.Name} did not cover everything."));

        var source = (await SbomSource.LoadAsync(db, project.Id, true, true, true, ct))!;
        return (Freeze(source, isPartial, now, new ReleaseProject { ScanId = seenScanId, CommitSha = source.BaselineScan?.CommitSha }), null);
    }

    internal static async Task<(Frozen? Frozen, IResult? Problem)> UploadAsync(
        TrombaDbContext db, Project project, Upload upload, string version, bool acceptPartial, DateTimeOffset now, CancellationToken ct)
    {
        var isPartial = upload.Sbom.Skipped.Count > 0;
        if (isPartial && !acceptPartial) return (null, Partial($"Not every package in the file for {project.Name} can be read. {string.Join(" ", upload.Sbom.Warnings.Where(w => w.StartsWith("Skipped ", StringComparison.Ordinal)))}"));

        // Only what names the project. What its scans said about themselves is not true for this file.
        var subject = new Project { Id = project.Id, Slug = project.Slug, Name = project.Name, RepositoryUrl = project.RepositoryUrl };
        var packages = upload.Sbom.Packages
            .OrderBy(p => p.Ecosystem, StringComparer.Ordinal).ThenBy(p => p.Name, StringComparer.Ordinal).ThenBy(p => p.Version, StringComparer.Ordinal)
            .Select(p => new SbomPackage(p.Ecosystem, p.Name, p.Version, p.License, p.License, p.IsTransitive, p.IsDev, p.IsTestProject, p.Excluded,
                AssessmentEvidence.NormalizeScope(p)?.Hashes ?? []))
            .ToList();
        var company = await db.CompanyProfiles.AsNoTracking().FirstOrDefaultAsync(ct);
        var source = new SbomSource(subject, null, company, packages, isPartial, version);
        return (Freeze(source, isPartial, now, new ReleaseProject { UploadSha256 = upload.Sbom.Sha256, UploadFileName = upload.FileName }), null);
    }

    private static Frozen Freeze(SbomSource source, bool isPartial, DateTimeOffset now, ReleaseProject row)
    {
        row.ProjectId = source.Project.Id;
        row.IsPartial = isPartial;
        row.SbomJson = CycloneDxBuilder.Build(source, now);
        row.SbomSha256 = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(row.SbomJson)));
        return new(row, source.Packages);
    }

    /// <summary>Call after the release is saved, in the same transaction.</summary>
    internal static async Task SavePackagesAsync(TrombaDbContext db, Guid releaseId, Frozen frozen, CancellationToken ct)
    {
        var packages = frozen.Packages;
        var (ecosystems, names, versions) = (packages.Select(p => p.Ecosystem).ToArray(), packages.Select(p => p.Name).ToArray(), packages.Select(p => p.Version).ToArray());
        // Packages are shared by all projects. An existing one stays as it is, and a new one gets no license, because approvals read it.
        await db.Database.ExecuteSqlAsync($"""
            INSERT INTO packages ("Id", "Ecosystem", "Name", "Version")
            SELECT gen_random_uuid(), eco, nm, ver FROM unnest({ecosystems}, {names}, {versions}) AS t(eco, nm, ver) ORDER BY eco, nm, ver
            ON CONFLICT ("Ecosystem", "Name", "Version") DO NOTHING
            """, ct);

        var transitive = packages.Select(p => p.IsTransitive).ToArray();
        var dev = packages.Select(p => p.IsTestProject ? true : p.IsDev).ToArray();
        var licenses = packages.Select(p => p.Concluded).ToArray();
        await db.Database.ExecuteSqlAsync($"""
            INSERT INTO release_packages ("ReleaseId", "ProjectId", "PackageId", "IsTransitive", "IsDev", "License")
            SELECT {releaseId}, {frozen.Row.ProjectId}, p."Id", t.transitive, t.dev, t.license
            FROM unnest({ecosystems}, {names}, {versions}, {transitive}, {dev}, {licenses}) AS t(eco, nm, ver, transitive, dev, license)
            JOIN packages p ON p."Ecosystem" = t.eco AND p."Name" = t.nm AND p."Version" = t.ver
            """, ct);
    }

    private static IResult Partial(string detail) =>
        Problem(422, "The list of packages has gaps", $"{detail} Accept the gaps to create the release anyway. It will say so permanently.", "release_partial");

    private static IResult Problem(int status, string title, string detail, string? code = null) => Results.Problem(
        statusCode: status, title: title, detail: detail, extensions: code is null ? null : new Dictionary<string, object?> { ["code"] = code });
}
