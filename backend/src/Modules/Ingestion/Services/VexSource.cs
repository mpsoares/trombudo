using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Assessments;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;
using TrombaPortal.Infrastructure.Packages;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Vex;

namespace TrombaPortal.Modules.Ingestion.Services;

/// <summary>Loads what a VEX document says. Rules: <c>plan/specs/sbom-vex-generation.md</c>, sections 3.2 and 3.3.</summary>
internal static class VexSource
{
    private const string NoScan = "the project has no scan of its default branch yet";

    /// <param name="sbomSerialNumber">From <see cref="VexProduct.ReadSerialNumber"/>. Null names the packages by their purl only.</param>
    /// <returns>Null when the project does not exist.</returns>
    public static async Task<VexDocument?> ForProjectAsync(
        TrombaDbContext db, Guid projectId, string? sbomSerialNumber, bool includeResolved, DateTimeOffset now, CancellationToken ct)
    {
        var project = await db.Projects.AsNoTracking().FirstOrDefaultAsync(p => p.Id == projectId, ct);
        if (project is null) return null;
        var scan = project.BaselineScanId is { } scanId ? await db.Scans.AsNoTracking().FirstOrDefaultAsync(s => s.Id == scanId, ct) : null;
        var company = await db.CompanyProfiles.AsNoTracking().FirstOrDefaultAsync(ct);
        var approvals = await ApprovedSuppressions.LoadAsync(db, projectId, now, ct);
        // Every Active Scan compares all findings of the project with the KEV catalog, by all of their IDs. A match is a signal, and is
        // not always on the finding too.
        var exploited = await ExploitedAsync(db, [projectId], ct);
        // The scan is saved before the signals, so it only counts when its run came to the end.
        var runs = CompletedActiveScans(db);
        var kevCheckedAt = await db.Scans.Where(s => s.ProjectId == projectId && s.Source == ScanSource.ActiveScan
                && runs.Any(r => s.ScannedAt >= r.StartedAt && s.ScannedAt <= r.FinishedAt))
            .MaxAsync(s => (DateTimeOffset?)s.ScannedAt, ct);
        var findings = await db.Findings.AsNoTracking().Include(f => f.Package)
            .Where(f => f.ProjectId == projectId && f.Type == FindingType.Vulnerability && (includeResolved || f.Status != FindingStatus.Resolved))
            .ToListAsync(ct);

        var version = new SbomSource(project, scan, company, [], false).ProjectVersion;
        var product = VexProduct.ForProject(project.Slug, version, sbomSerialNumber);
        var gaps = project.BaselineScanId is null ? NoScan
            : AssessmentRules.IsIncomplete(project.BaselineAssessmentStatus, project.BaselineReportView) ? "the last scan did not cover everything"
            : null;
        return new VexDocument(project.Name, version, company?.Name, now, gaps, [.. findings.Select(f =>
        {
            var (verdict, detail) = f.Status == FindingStatus.Resolved ? VexMapper.Fixed : VexMapper.Analyze(
                approvals.FindForVulnerability(projectId, f.ExternalId, f.Aliases, f.Package), f.Reachability, Evidence(f),
                f.IsKev || exploited[projectId].Overlaps(f.Aliases.Prepend(f.ExternalId)), kevCheckedAt >= f.FirstSeenAt);
            return new VexStatement(product, f.ExternalId, f.Aliases, Purl(f.Package), f.Severity, f.CvssScore, f.FixedVersion, verdict, detail);
        })]);
    }

    /// <summary>What is known now about the vulnerabilities in the frozen packages. Null when the release does not exist.</summary>
    public static async Task<VexDocument?> ForReleaseAsync(TrombaDbContext db, Guid releaseId, DateTimeOffset now, CancellationToken ct)
    {
        var release = await db.Releases.AsNoTracking().Include(r => r.Product).Include(r => r.Projects).ThenInclude(p => p.Project)
            .FirstOrDefaultAsync(r => r.Id == releaseId, ct);
        if (release is null) return null;
        var company = await db.CompanyProfiles.AsNoTracking().FirstOrDefaultAsync(ct);
        var found = await db.ReleaseFindings.AsNoTracking().Include(f => f.Package)
            .Where(f => f.ReleaseId == releaseId && f.LastSeenAt >= release.CheckedAt).ToListAsync(ct);
        var packageIds = found.Select(f => f.PackageId).Distinct().ToArray();
        var contained = (await db.ReleasePackages.AsNoTracking().Where(p => p.ReleaseId == releaseId && packageIds.Contains(p.PackageId))
            .Select(p => new { p.ProjectId, p.PackageId }).ToListAsync(ct)).Select(p => (p.ProjectId, p.PackageId)).ToHashSet();
        var projectIds = release.Projects.Select(p => p.ProjectId).ToArray();
        var analyzed = (await db.Findings.AsNoTracking()
                .Where(f => projectIds.Contains(f.ProjectId) && packageIds.Contains(f.PackageId) && f.Type == FindingType.Vulnerability && f.Reachability != null)
                .ToListAsync(ct))
            .ToLookup(f => (f.ProjectId, f.PackageId));
        var exploited = await ExploitedAsync(db, projectIds, ct);
        var approvals = await ApprovedSuppressions.LoadAsync(db, null, now, ct);
        // The check that found the vulnerabilities reads the KEV catalog too, when it comes to the end.
        var kevChecked = await CompletedActiveScans(db).AnyAsync(r => release.CheckedAt >= r.StartedAt && release.CheckedAt <= r.FinishedAt, ct);

        var statements = new List<VexStatement>();
        foreach (var project in release.Projects)
        {
            var product = FrozenProduct(project.SbomJson);
            foreach (var finding in found.Where(f => contained.Contains((project.ProjectId, f.PackageId))))
            {
                // A verdict about another commit says nothing about what was sold.
                var verdictOf = analyzed[(project.ProjectId, finding.PackageId)].FirstOrDefault(f =>
                    project.CommitSha is { Length: > 0 } && string.Equals(f.ReachabilitySourceRevision, project.CommitSha, StringComparison.OrdinalIgnoreCase)
                    && f.Aliases.Prepend(f.ExternalId).Intersect(finding.Ids.Append(finding.AdvisoryId), StringComparer.OrdinalIgnoreCase).Any());
                var (verdict, detail) = VexMapper.Analyze(approvals.FindForVulnerability(project.ProjectId, finding.AdvisoryId, finding.Ids, finding.Package),
                    verdictOf?.Reachability, verdictOf is null ? null : Evidence(verdictOf),
                    finding.IsKev || exploited[project.ProjectId].Overlaps(finding.Ids.Append(finding.AdvisoryId)), kevChecked);
                statements.Add(new(product, finding.AdvisoryId, finding.Ids, Purl(finding.Package), finding.Severity, null, finding.FixedVersion, verdict, detail));
            }
        }

        string?[] gaps =
        [
            release.CheckedAt is null ? "the release was not checked for vulnerabilities yet" : null,
            release.Projects.Any(p => p.IsPartial) ? "the package list of the release has known gaps" : null
        ];
        var gap = string.Join("; ", gaps.OfType<string>());
        return new VexDocument(release.Product.Name, release.Version, company?.Name ?? release.Product.Manufacturer, now, gap.Length == 0 ? null : gap, statements);
    }

    private static IQueryable<CompletedRun> CompletedActiveScans(TrombaDbContext db) => db.Database.SqlQuery<CompletedRun>(
        $"""SELECT "StartedAt", "FinishedAt" FROM job_runs WHERE "JobName" = 'ActiveScan' AND "Status" = 'Succeeded' AND "FinishedAt" IS NOT NULL""");

    private sealed record CompletedRun(DateTimeOffset StartedAt, DateTimeOffset FinishedAt);

    /// <summary>Every ID of the advisories that are known to be exploited, by project.</summary>
    private static async Task<Dictionary<Guid, HashSet<string>>> ExploitedAsync(TrombaDbContext db, Guid[] projectIds, CancellationToken ct)
    {
        var signals = await db.ExploitationSignals.AsNoTracking().Where(s => projectIds.Contains(s.ProjectId)).Select(s => new { s.ProjectId, s.AdvisoryId, s.Ids }).ToListAsync(ct);
        return projectIds.ToDictionary(id => id, id => signals.Where(s => s.ProjectId == id).SelectMany(s => s.Ids.Append(s.AdvisoryId))
            .ToHashSet(StringComparer.OrdinalIgnoreCase));
    }

    private static VexProduct FrozenProduct(string sbomJson)
    {
        using var sbom = JsonDocument.Parse(sbomJson);
        var root = sbom.RootElement;
        return VexProduct.InSbom(root.GetProperty("serialNumber").GetString()!, root.GetProperty("metadata").GetProperty("component").GetProperty("bom-ref").GetString()!);
    }

    private static string Purl(Package p) => PackageUrl.Build(p.Ecosystem, p.Name, p.Version);

    private static string? Evidence(Finding f) =>
        f.ReachabilityEvidence is { Length: > 0 } evidence ? string.Join("; ", evidence) : f.ReachabilityReason;
}
