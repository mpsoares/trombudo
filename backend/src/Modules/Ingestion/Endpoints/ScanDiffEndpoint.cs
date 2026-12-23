using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Assessments;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Modules.Ingestion.Contracts;
using TrombaPortal.Modules.Ingestion.Services;

namespace TrombaPortal.Modules.Ingestion.Endpoints;

/// <summary>Compares two scans of a project by the findings each one reported (<c>plan/specs/scan-comparison.md</c>).</summary>
internal static class ScanDiffEndpoint
{
    public static async Task<IResult> GetAsync(
        Guid id,
        Guid scanId,
        TrombaDbContext db,
        Guid? compareTo = null,
        CancellationToken ct = default)
    {
        var current = await db.Scans
            .AsNoTracking()
            .Include(s => s.Project)
            .FirstOrDefaultAsync(s => s.ProjectId == id && s.Id == scanId, ct);

        if (current is null)
        {
            return Results.Problem(
                title: "Scan not found",
                detail: $"Scan '{scanId}' for project '{id}' was not found.",
                statusCode: StatusCodes.Status404NotFound);
        }

        var baseline = compareTo is null
            ? await FindBaselineAsync(db, current, ct)
            : await db.Scans.AsNoTracking().FirstOrDefaultAsync(s => s.ProjectId == id && s.Id == compareTo.Value, ct);
        if (compareTo is not null && baseline is null)
        {
            return Results.Problem(
                title: "Baseline scan not found",
                detail: $"Baseline scan '{compareTo}' for project '{id}' was not found.",
                statusCode: StatusCodes.Status404NotFound);
        }

        var currentItem = IngestionReadEndpoints.ToScanListItem(current);
        var baselineItem = baseline is null ? null : IngestionReadEndpoints.ToScanListItem(baseline);
        var cur = currentItem.Summary;
        var prev = baselineItem?.Summary ?? ScanSummary.Empty;

        var delta = new ScanDiffDelta(
            TotalPackagesDelta: cur.TotalPackages - prev.TotalPackages,
            DirectPackagesDelta: cur.DirectPackages - prev.DirectPackages,
            TransitivePackagesDelta: cur.TransitivePackages - prev.TransitivePackages,
            TotalFindingsDelta: cur.TotalFindings - prev.TotalFindings,
            CriticalDelta: cur.CriticalFindings - prev.CriticalFindings,
            HighDelta: cur.HighFindings - prev.HighFindings,
            MediumDelta: cur.MediumFindings - prev.MediumFindings,
            LowDelta: cur.LowFindings - prev.LowFindings);

        var (lists, introduced, resolved) = current.Source == ScanSource.ActiveScan
            ? (baseline is null ? ScanDiffFindingLists.NoBaseline : ScanDiffFindingLists.Compared, await FirstReportedByAsync(db, current, ct), [])
            : await CompareAsync(db, current, baseline, ct);

        return Results.Ok(new ScanDiffResponse(currentItem, baselineItem, delta, lists, Sort(introduced), Sort(resolved)));
    }

    /// <summary>
    /// The latest complete CI scan of the same folder on a protected branch, preferring the scan's own branch. A partial scan, or
    /// one of another folder, would make findings look new or fixed when they were only not looked at. Active Scans check stored
    /// packages for vulnerabilities only, so they compare with each other.
    /// </summary>
    private static Task<Scan?> FindBaselineAsync(TrombaDbContext db, Scan current, CancellationToken ct)
    {
        var earlier = db.Scans.AsNoTracking()
            .Where(s => s.ProjectId == current.ProjectId && s.Id != current.Id && s.ScannedAt <= current.ScannedAt);

        if (current.Source == ScanSource.ActiveScan)
        {
            return earlier.Where(s => s.Source == ScanSource.ActiveScan).OrderByDescending(s => s.ScannedAt).FirstOrDefaultAsync(ct);
        }

        var protectedBranches = current.Project.EffectiveProtectedBranches();
        var root = current.ScanRoot ?? string.Empty;
        return earlier
            .Where(s => s.Source == ScanSource.CI
                && protectedBranches.Contains(s.Branch)
                && (s.ScanRoot ?? string.Empty) == root
                // Keep in step with AssessmentRules.IsIncomplete, which cannot run in SQL.
                && s.AssessmentStatus != AssessmentStatus.Partial
                && s.AssessmentStatus != AssessmentStatus.Failed
                && s.ReportViewKind != AssessmentRules.ViewFiltered
                && s.ReportViewKind != AssessmentRules.ViewSplit)
            .OrderByDescending(s => s.Branch == current.Branch)
            .ThenByDescending(s => s.ScannedAt)
            .FirstOrDefaultAsync(ct);
    }

    private static async Task<(ScanDiffFindingLists Lists, IReadOnlyList<ScanDiffFinding> Introduced, IReadOnlyList<ScanDiffFinding> Resolved)>
        CompareAsync(TrombaDbContext db, Scan current, Scan? baseline, CancellationToken ct)
    {
        if (await LoadAsync(db, current.Id, ct) is not { } now)
        {
            return (ScanDiffFindingLists.CurrentNotStored, [], []);
        }
        if (baseline is null)
        {
            return (ScanDiffFindingLists.NoBaseline, now, []);
        }
        if (await LoadAsync(db, baseline.Id, ct) is not { } before)
        {
            return (ScanDiffFindingLists.BaselineNotStored, [], []);
        }

        // The key ingestion deduplicates by, and the one the CLI's baseline uses: a version bump that keeps an advisory is both.
        return (ScanDiffFindingLists.Compared, now.ExceptBy(before.Select(Key), Key).ToList(), before.ExceptBy(now.Select(Key), Key).ToList());

        static (string, string, string, string) Key(ScanDiffFinding f) => (f.Ecosystem, f.PackageName, f.PackageVersion, f.ExternalId);
    }

    private static async Task<List<ScanDiffFinding>?> LoadAsync(TrombaDbContext db, Guid scanId, CancellationToken ct) =>
        await db.ScanFindingLists.AsNoTracking().Where(l => l.ScanId == scanId).Select(l => l.FindingsJson).FirstOrDefaultAsync(ct) is { } json
            ? JsonSerializer.Deserialize<List<ScanDiffFinding>>(json, ScanIngestionService.SummaryJsonOptions)
            : null;

    /// <summary>An Active Scan stores no list, but it writes live findings and stamps the ones it creates with its own time.</summary>
    private static async Task<IReadOnlyList<ScanDiffFinding>> FirstReportedByAsync(TrombaDbContext db, Scan scan, CancellationToken ct)
    {
        var findings = await db.Findings.AsNoTracking().Include(f => f.Package)
            .Where(f => f.ProjectId == scan.ProjectId && f.FirstSeenAt == scan.ScannedAt)
            .ToListAsync(ct);
        return findings.Select(f => new ScanDiffFinding(
            f.Package.Ecosystem, f.Package.Name, f.Package.Version, f.Type, f.ExternalId, f.Severity, f.FixedVersion, f.EpssScore,
            f.IsKev, f.Status == FindingStatus.Suppressed,
            ReachabilityRollup.ToContract(f.Reachability, f.ReachabilityLevel, f.ReachabilitySymbols, f.ReachabilityEvidence,
                f.ReachabilityReason, f.ReachabilitySourceRevision, f.ReachabilityAnalyzedAt))).ToList();
    }

    private static List<ScanDiffFinding> Sort(IEnumerable<ScanDiffFinding> findings) => findings
        .OrderByDescending(f => f.Severity)
        .ThenByDescending(f => f.IsKev)
        .ThenBy(f => f.ExternalId, StringComparer.Ordinal)
        .ThenBy(f => f.PackageName, StringComparer.Ordinal)
        .ToList();
}
