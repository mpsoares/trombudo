using TrombaPortal.Infrastructure.Packages;
using TrombaPortal.Infrastructure.Governance;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Assessments;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Health;
using TrombaPortal.Infrastructure.PackageScoring;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Ingestion.Contracts;
using TrombaPortal.Modules.Ingestion.Services;

namespace TrombaPortal.Modules.Ingestion.Endpoints;

internal static class IngestionReadEndpoints
{
    public static IEndpointRouteBuilder MapIngestionReadEndpoints(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapGet("/api/v1/projects", GetProjectsAsync)
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("GetProjects")
            .WithTags("Ingestion")
            .Produces<PagedResponse<ProjectListItem>>(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden);

        endpoints.MapGet("/api/v1/projects/{id:guid}", GetProjectDetailResultAsync)
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("GetProjectById")
            .WithTags("Ingestion")
            .Produces<ProjectDetailResponse>(StatusCodes.Status200OK)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .ProducesProblem(StatusCodes.Status404NotFound);

        endpoints.MapGet("/api/v1/projects/{id:guid}/dependencies", GetProjectDependenciesAsync)
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("GetProjectDependencies")
            .WithTags("Ingestion")
            .Produces<PagedResponse<ProjectDependencyItem>>(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .ProducesProblem(StatusCodes.Status404NotFound);

        endpoints.MapGet("/api/v1/projects/{id:guid}/score-summary", async (Guid id, TrombaDbContext db, CancellationToken ct) =>
                await db.Projects.AnyAsync(p => p.Id == id, ct) ? Results.Ok(await ProjectScoreRollup.LoadAsync(db, id, ct)) : ProjectNotFound(id))
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("GetProjectScoreSummary")
            .WithTags("Projects")
            .Produces<ProjectScoreSummary>(StatusCodes.Status200OK)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status404NotFound);

        endpoints.MapGet("/api/v1/projects/{id:guid}/package-health", GetProjectPackageHealthAsync)
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("GetProjectPackageHealth")
            .WithTags("Ingestion")
            .Produces<ProjectPackageHealthSummary>(StatusCodes.Status200OK)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .ProducesProblem(StatusCodes.Status404NotFound);

        endpoints.MapGet("/api/v1/projects/{id:guid}/scans", GetProjectScansAsync)
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("GetProjectScans")
            .WithTags("Ingestion")
            .Produces<PagedResponse<ScanListItem>>(StatusCodes.Status200OK)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .ProducesProblem(StatusCodes.Status404NotFound);

        endpoints.MapGet("/api/v1/projects/{id:guid}/scans/{scanId:guid}/diff", ScanDiffEndpoint.GetAsync)
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("GetScanDiff")
            .WithTags("Ingestion")
            .Produces<ScanDiffResponse>(StatusCodes.Status200OK)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .ProducesProblem(StatusCodes.Status404NotFound);

        endpoints.MapGet("/api/v1/projects/{id:guid}/findings", GetProjectFindingsAsync)
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("GetProjectFindings")
            .WithTags("Ingestion")
            .Produces<PagedResponse<FindingListItem>>(StatusCodes.Status200OK)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .ProducesProblem(StatusCodes.Status404NotFound);

        endpoints.MapGet("/api/v1/packages/search", SearchPackagesAsync)
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("SearchPackages")
            .WithTags("Ingestion")
            .Produces<PagedResponse<PackageSearchResultItem>>(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden);

        return endpoints;
    }

    private static async Task<IResult> GetProjectsAsync(
        TrombaDbContext db,
        string? search = null,
        Guid? groupId = null,
        string? team = null,
        ProjectCriticalityTier? tier = null,
        string? tag = null,
        bool includeArchived = false,
        string? origin = null,
        string? vendor = null,
        int? page = null,
        int? pageSize = null,
        CancellationToken ct = default)
    {
        if (ProjectOriginFilter.Validate(origin) is { } originErrors)
        {
            return Results.ValidationProblem(originErrors);
        }

        var currentPageSize = Math.Clamp(pageSize ?? 50, 1, 200);
        var currentPage = Math.Clamp(page ?? 1, 1, int.MaxValue / currentPageSize);

        var query = db.Projects
            .AsNoTracking()
            .Include(p => p.Group)
            .OfOrigin(origin, vendor);

        if (!includeArchived)
        {
            query = query.Where(p => !p.IsArchived);
        }

        if (groupId is not null)
        {
            query = query.Where(p => p.GroupId == groupId.Value);
        }

        if (!string.IsNullOrWhiteSpace(team))
        {
            var teamPattern = $"%{EscapeLike(team.Trim())}%";
            query = query.Where(p => p.OwnerTeam != null && EF.Functions.ILike(p.OwnerTeam, teamPattern, "\\"));
        }

        if (tier is not null)
        {
            query = query.Where(p => p.CriticalityTier == tier.Value);
        }

        if (!string.IsNullOrWhiteSpace(tag))
        {
            var normalizedTag = JsonSerializer.Serialize(new[] { tag.Trim().ToLowerInvariant() });
            query = query.Where(p => EF.Functions.JsonContains(p.TagsJson, normalizedTag));
        }

        if (!string.IsNullOrWhiteSpace(search))
        {
            var pattern = $"%{EscapeLike(search.Trim())}%";
            query = query.Where(p =>
                EF.Functions.ILike(p.Slug, pattern, "\\") ||
                EF.Functions.ILike(p.Name, pattern, "\\") ||
                (p.OwnerTeam != null && EF.Functions.ILike(p.OwnerTeam, pattern, "\\")));
        }

        var totalCount = await query.CountAsync(ct);

        var projects = await query
            .OrderBy(p => p.IsArchived)
            .ThenByDescending(p => p.LastScanAt.HasValue)
            .ThenByDescending(p => p.LastScanAt)
            .ThenBy(p => p.Name)
            .ThenBy(p => p.Slug)
            .Skip((currentPage - 1) * currentPageSize)
            .Take(currentPageSize)
            .ToListAsync(ct);

        if (projects.Count == 0)
        {
            return Results.Ok(new PagedResponse<ProjectListItem>([], totalCount, currentPage, currentPageSize));
        }

        var projectIds = projects.Select(p => p.Id).ToArray();

        var depCounts = await db.ProjectDependencies
            .AsNoTracking()
            .Where(d => projectIds.Contains(d.ProjectId))
            .GroupBy(d => d.ProjectId)
            .Select(g => new { ProjectId = g.Key, Count = g.Count() })
            .ToDictionaryAsync(x => x.ProjectId, x => x.Count, ct);

        var openFindingRows = await db.Findings
            .AsNoTracking()
            .Where(f => projectIds.Contains(f.ProjectId) && f.Status == FindingStatus.Open)
            .GroupBy(f => new { f.ProjectId, f.Severity })
            .Select(g => new { g.Key.ProjectId, g.Key.Severity, Count = g.Count() })
            .ToListAsync(ct);

        var openFindingsByProject = openFindingRows
            .GroupBy(r => r.ProjectId)
            .ToDictionary(
                g => g.Key,
                g => BuildSeverityCounts(g.Select(x => (x.Severity, x.Count))));

        var latestScanIds = await db.Scans
            .AsNoTracking()
            .Where(s => projectIds.Contains(s.ProjectId))
            .GroupBy(s => s.ProjectId)
            .Select(g => g.OrderByDescending(s => s.ScannedAt).Select(s => s.Id).First())
            .ToListAsync(ct);

        var latestScansByProject = latestScanIds.Count == 0
            ? new Dictionary<Guid, ScanListItem>()
            : (await db.Scans
                .AsNoTracking()
                .Where(s => latestScanIds.Contains(s.Id))
                .ToListAsync(ct))
                .ToDictionary(s => s.ProjectId, ToScanListItem);

        var unconfirmedByProject = await db.Findings
            .AsNoTracking()
            .Where(f => projectIds.Contains(f.ProjectId) && f.IsUnconfirmed && f.Status != FindingStatus.Resolved)
            .GroupBy(f => f.ProjectId)
            .Select(g => new { ProjectId = g.Key, Count = g.Count() })
            .ToDictionaryAsync(x => x.ProjectId, x => x.Count, ct);

        var items = projects.Select(p => new ProjectListItem(
            Id: p.Id,
            Slug: p.Slug,
            Name: p.Name,
            DefaultBranch: p.DefaultBranch,
            RepositoryUrl: p.RepositoryUrl,
            GroupId: p.GroupId,
            GroupName: p.Group?.Name,
            OwnerTeam: p.OwnerTeam,
            OwnerEmail: p.OwnerEmail,
            CriticalityTier: p.CriticalityTier,
            Tags: ProjectManagementEndpoints.ParseTags(p.TagsJson),
            IsArchived: p.IsArchived,
            ArchivedAt: p.ArchivedAt,
            LastScanAt: p.LastScanAt,
            CreatedAt: p.CreatedAt,
            DependencyCount: depCounts.GetValueOrDefault(p.Id, 0),
            OpenFindings: openFindingsByProject.GetValueOrDefault(p.Id, FindingSeverityCounts.Empty),
            LatestScan: latestScansByProject.GetValueOrDefault(p.Id),
            AssessmentStatus: p.BaselineAssessmentStatus,
            AssessmentReportView: p.BaselineReportView,
            AssessmentIncomplete: AssessmentRules.IsIncomplete(p.BaselineAssessmentStatus, p.BaselineReportView),
            UnconfirmedFindings: unconfirmedByProject.GetValueOrDefault(p.Id, 0),
            ProtectedBranches: p.EffectiveProtectedBranches(),
            SlaIncludesNonProduction: p.SlaIncludesNonProduction,
            Origin: p.Origin,
            VendorName: p.VendorName,
            VendorContactEmail: p.VendorContactEmail,
            VendorProductVersion: p.VendorProductVersion)).ToList();

        return Results.Ok(new PagedResponse<ProjectListItem>(items, totalCount, currentPage, currentPageSize));
    }

    internal static async Task<IResult> GetProjectDetailResultAsync(
        Guid id,
        TrombaDbContext db,
        CancellationToken ct = default)
    {
        var project = await db.Projects
            .AsNoTracking()
            .Include(p => p.Group)
            .FirstOrDefaultAsync(p => p.Id == id, ct);

        if (project is null)
        {
            return ProjectNotFound(id);
        }

        var depCount = await db.ProjectDependencies
            .AsNoTracking()
            .CountAsync(d => d.ProjectId == id, ct);

        var openFindingRows = await db.Findings
            .AsNoTracking()
            .Where(f => f.ProjectId == id && f.Status == FindingStatus.Open)
            .GroupBy(f => f.Severity)
            .Select(g => new { Severity = g.Key, Count = g.Count() })
            .ToListAsync(ct);

        var openFindings = BuildSeverityCounts(openFindingRows.Select(x => (x.Severity, x.Count)));

        var latestScan = await db.Scans
            .AsNoTracking()
            .Where(s => s.ProjectId == id)
            .OrderByDescending(s => s.ScannedAt)
            .FirstOrDefaultAsync(ct);

        var sbomLicenseRows = await db.ProjectDependencies
            .AsNoTracking()
            .Where(d => d.ProjectId == id && EffectiveLicense.Resolve(d.License, d.Package.License, d.Package.IdentifiedLicense) != null)
            .GroupBy(d => EffectiveLicense.Resolve(d.License, d.Package.License, d.Package.IdentifiedLicense)!)
            .Select(g => new { SpdxId = g.Key, PackageCount = g.Count() })
            .ToListAsync(ct);

        var licenseFindingRows = await db.Findings
            .AsNoTracking()
            .Where(f => f.ProjectId == id && f.Type == FindingType.License && f.Status != FindingStatus.Resolved)
            .GroupBy(f => new { f.ExternalId, f.Status })
            .Select(g => new { g.Key.ExternalId, g.Key.Status, Count = g.Count() })
            .ToListAsync(ct);

        var mergedLicenses = new Dictionary<string, (int PackageCount, int OpenCount, int SuppressedCount)>(StringComparer.OrdinalIgnoreCase);
        foreach (var row in sbomLicenseRows)
        {
            mergedLicenses[row.SpdxId] = (row.PackageCount, 0, 0);
        }
        foreach (var row in licenseFindingRows)
        {
            mergedLicenses.TryGetValue(row.ExternalId, out var cur);
            if (row.Status == FindingStatus.Open)
            {
                cur.OpenCount += row.Count;
            }
            else if (row.Status == FindingStatus.Suppressed)
            {
                cur.SuppressedCount += row.Count;
            }
            mergedLicenses[row.ExternalId] = cur;
        }

        var licenseBreakdown = mergedLicenses
            .Select(kvp =>
            {
                var findingsTotal = kvp.Value.OpenCount + kvp.Value.SuppressedCount;
                var total = Math.Max(kvp.Value.PackageCount, findingsTotal);
                return new LicenseBreakdownItem(
                    SpdxId: kvp.Key,
                    PackageCount: kvp.Value.PackageCount,
                    OpenCount: kvp.Value.OpenCount,
                    SuppressedCount: kvp.Value.SuppressedCount,
                    TotalCount: total);
            })
            .OrderByDescending(x => x.TotalCount)
            .ThenBy(x => x.SpdxId, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var assessment = await BuildProjectAssessmentAsync(project, db, ct);

        var response = new ProjectDetailResponse(
            Id: project.Id,
            Slug: project.Slug,
            Name: project.Name,
            DefaultBranch: project.DefaultBranch,
            RepositoryUrl: project.RepositoryUrl,
            GroupId: project.GroupId,
            GroupName: project.Group?.Name,
            OwnerTeam: project.OwnerTeam,
            OwnerEmail: project.OwnerEmail,
            CriticalityTier: project.CriticalityTier,
            Tags: ProjectManagementEndpoints.ParseTags(project.TagsJson),
            IsArchived: project.IsArchived,
            ArchivedAt: project.ArchivedAt,
            LastScanAt: project.LastScanAt,
            CreatedAt: project.CreatedAt,
            DependencyCount: depCount,
            OpenFindings: openFindings,
            LatestScan: latestScan is null ? null : ToScanListItem(latestScan),
            LicenseBreakdown: licenseBreakdown,
            Assessment: assessment,
            ProtectedBranches: project.EffectiveProtectedBranches(),
            SlaIncludesNonProduction: project.SlaIncludesNonProduction,
            Origin: project.Origin,
            VendorName: project.VendorName,
            VendorContactEmail: project.VendorContactEmail,
            VendorProductVersion: project.VendorProductVersion);

        return Results.Ok(response);
    }

    private static async Task<ProjectAssessment> BuildProjectAssessmentAsync(Project project, TrombaDbContext db, CancellationToken ct)
    {
        var baselineScan = project.BaselineScanId is { } scanId
            ? await db.Scans.AsNoTracking().FirstOrDefaultAsync(s => s.Id == scanId, ct)
            : null;

        var unconfirmed = await db.Findings
            .AsNoTracking()
            .CountAsync(f => f.ProjectId == project.Id && f.IsUnconfirmed && f.Status != FindingStatus.Resolved, ct);

        var scopeRows = await db.ProjectDependencies
            .AsNoTracking()
            .Where(d => d.ProjectId == project.Id)
            .GroupBy(d => new { d.IsTestProject, IsDev = d.IsDev == true, d.IsExcluded })
            .Select(g => new { g.Key.IsTestProject, g.Key.IsDev, g.Key.IsExcluded, Count = g.Count() })
            .ToListAsync(ct);

        return new ProjectAssessment(
            Status: project.BaselineAssessmentStatus,
            ReportView: project.BaselineReportView,
            Incomplete: AssessmentRules.IsIncomplete(project.BaselineAssessmentStatus, project.BaselineReportView),
            ScanId: project.BaselineScanId,
            AssessedAt: baselineScan?.ScannedAt,
            AssessmentId: baselineScan?.AssessmentId,
            SourceRevision: baselineScan?.SourceRevision,
            ReportViewTotal: baselineScan?.ReportViewTotal,
            ReportViewVisible: baselineScan?.ReportViewVisible,
            ReportViewFilters: baselineScan?.ReportViewFilters ?? [],
            ReportViewSplitKey: baselineScan?.ReportViewSplitKey,
            UnconfirmedFindings: unconfirmed,
            Dependencies: ToScopeCounts(scopeRows.Select(r => (r.IsTestProject, r.IsDev, r.IsExcluded, r.Count))));
    }

    internal static DependencyScopeCounts ToScopeCounts(IEnumerable<(bool IsTest, bool IsDev, bool IsExcluded, int Count)> rows)
    {
        int production = 0, dev = 0, test = 0, excluded = 0;
        foreach (var (isTest, isDev, isExcluded, count) in rows)
        {
            switch (AssessmentRules.Classify(isDev, isTest))
            {
                case DependencyScope.Test: test += count; break;
                case DependencyScope.Dev: dev += count; break;
                default: production += count; break;
            }

            if (isExcluded)
            {
                excluded += count;
            }
        }

        return new DependencyScopeCounts(production, dev, test, excluded);
    }

    private static async Task<IResult> GetProjectDependenciesAsync(
        Guid id,
        TrombaDbContext db,
        string? ecosystem = null,
        string? license = null,
        bool? isTransitive = null,
        bool? vulnerableOnly = null,
        string? search = null,
        string? scope = null,
        bool? excluded = null,
        string? health = null,
        Guid? componentId = null,
        int? maxScore = null,
        string? sort = null,
        int? page = null,
        int? pageSize = null,
        CancellationToken ct = default)
    {
        var exists = await db.Projects.AsNoTracking().AnyAsync(p => p.Id == id, ct);
        if (!exists)
        {
            return ProjectNotFound(id);
        }

        var scoringEnabled = await PackageScoreRules.IsEnabledAsync(db, ct);
        if (PackageScoreQuery.Validate(maxScore, sort, scoringEnabled) is { } scoreErrors)
        {
            return Results.ValidationProblem(scoreErrors);
        }

        if (!DependencyScopeFilter.TryParse(scope, out var scopeFilter, out var scopeError))
        {
            return Results.ValidationProblem(new Dictionary<string, string[]> { ["scope"] = [scopeError!] });
        }

        if (!PackageHealthRules.TryParseFilter(health, out var healthSignals, out var healthAny, out var healthError))
        {
            return Results.ValidationProblem(new Dictionary<string, string[]> { ["health"] = [healthError!] });
        }

        var (healthEnabled, abandonedAfterDays) = await LoadPackageHealthSettingsAsync(db, ct);
        var hasHealthFilter = healthAny || healthSignals is not null;
        if (hasHealthFilter && !healthEnabled)
        {
            return Results.ValidationProblem(new Dictionary<string, string[]> { ["health"] = ["Package health is disabled."] });
        }

        var now = DateTimeOffset.UtcNow;
        var currentPageSize = Math.Clamp(pageSize ?? 50, 1, 200);
        var currentPage = Math.Clamp(page ?? 1, 1, int.MaxValue / currentPageSize);

        var query = db.ProjectDependencies
            .AsNoTracking()
            .Where(d => d.ProjectId == id);

        if (!string.IsNullOrWhiteSpace(ecosystem))
        {
            var eco = ecosystem.Trim().ToLowerInvariant();
            query = query.Where(d => d.Package.Ecosystem == eco);
        }

        if (!string.IsNullOrWhiteSpace(license))
        {
            var licPattern = $"%{EscapeLike(license.Trim())}%";
            query = query.Where(d => EF.Functions.ILike(EffectiveLicense.Resolve(d.License, d.Package.License, d.Package.IdentifiedLicense) ?? "", licPattern, "\\"));
        }

        if (isTransitive is not null)
        {
            query = query.Where(d => d.IsTransitive == isTransitive.Value);
        }

        if (scopeFilter is not null)
        {
            query = scopeFilter.Apply(query);
        }

        if (excluded is not null)
        {
            query = query.Where(d => d.IsExcluded == excluded.Value);
        }

        if (hasHealthFilter)
        {
            query = ApplyDependencyHealthFilter(query, healthAny, healthSignals, now.AddDays(-abandonedAfterDays));
        }

        if (componentId is not null)
        {
            var targetComponentId = componentId.Value;
            query = query.Where(d => db.ComponentDependencies.Any(cd =>
                cd.ComponentId == targetComponentId
                && cd.Component.ProjectId == id
                && cd.PackageId == d.PackageId));
        }

        if (vulnerableOnly == true)
        {
            query = query.Where(d => db.Findings.Any(f =>
                f.ProjectId == id
                && f.PackageId == d.PackageId
                && f.Type == FindingType.Vulnerability
                && f.Status == FindingStatus.Open));
        }

        if (!string.IsNullOrWhiteSpace(search))
        {
            var pattern = $"%{EscapeLike(search.Trim())}%";
            query = query.Where(d =>
                EF.Functions.ILike(d.Package.Name, pattern, "\\") ||
                EF.Functions.ILike(d.Package.Version, pattern, "\\"));
        }

        if (maxScore is not null)
        {
            query = query.Where(d => d.Package.Score!.OverallScore <= maxScore);
        }

        var totalCount = await query.CountAsync(ct);

        var byScore = PackageScoreQuery.Key(sort);
        var ordered = byScore is null ? query.OrderBy(d => d.IsTransitive) : query.OrderBy(PackageScoreQuery.Through<ProjectDependency>(d => d.Package, byScore));
        var deps = await ordered
            .ThenBy(d => d.Package.Ecosystem)
            .ThenBy(d => d.Package.Name)
            .ThenBy(d => d.Package.Version)
            .Skip((currentPage - 1) * currentPageSize)
            .Take(currentPageSize)
            .Select(d => new
            {
                d.PackageId,
                d.Package.Ecosystem,
                d.Package.Name,
                d.Package.Version,
                PackageLicense = d.Package.License,
                PackageLicenseSource = d.Package.LicenseSource,
                d.Package.IdentifiedLicense,
                DepLicense = d.License,
                DepLicenseSource = d.LicenseSource,
                d.IsTransitive,
                d.LastSeenScanId,
                d.IsDev,
                d.IsTestProject,
                d.IsExcluded,
                d.ExcludedBy,
                d.Hashes,
                Health = d.Package.Health,
                Score = d.Package.Score
            })
            .ToListAsync(ct);

        if (deps.Count == 0)
        {
            return Results.Ok(new PagedResponse<ProjectDependencyItem>([], totalCount, currentPage, currentPageSize));
        }

        var pkgIds = deps.Select(d => d.PackageId).ToArray();
        var vulnStats = await db.Findings
            .AsNoTracking()
            .Where(f => f.ProjectId == id
                && pkgIds.Contains(f.PackageId)
                && f.Type == FindingType.Vulnerability
                && f.Status == FindingStatus.Open)
            .Select(f => new { f.PackageId, f.Severity })
            .ToListAsync(ct);

        var vulnByPkg = vulnStats
            .GroupBy(v => v.PackageId)
            .ToDictionary(
                g => g.Key,
                g => (Count: g.Count(), MaxSeverity: g.Max(x => x.Severity)));

        var compCountByPkg = await db.ComponentDependencies
            .AsNoTracking()
            .Where(cd => cd.Component.ProjectId == id
                && cd.Component.Status == ComponentStatus.Active
                && pkgIds.Contains(cd.PackageId))
            .GroupBy(cd => cd.PackageId)
            .Select(g => new { PackageId = g.Key, Count = g.Count() })
            .ToDictionaryAsync(x => x.PackageId, x => x.Count, ct);

        var items = deps.Select(d =>
        {
            var hasVuln = vulnByPkg.TryGetValue(d.PackageId, out var stat);
            var effectiveLicense = EffectiveLicense.Resolve(d.DepLicense, d.PackageLicense, d.IdentifiedLicense);
            var effectiveLicenseSource = EffectiveLicense.Source(
                d.DepLicense, d.DepLicenseSource, d.PackageLicense, d.PackageLicenseSource, d.IdentifiedLicense);

            return new ProjectDependencyItem(
                PackageId: d.PackageId,
                Ecosystem: d.Ecosystem,
                Name: d.Name,
                Version: d.Version,
                License: d.PackageLicense,
                IsTransitive: d.IsTransitive,
                LastSeenScanId: d.LastSeenScanId,
                OpenVulnerabilityCount: hasVuln ? stat.Count : 0,
                MaxSeverity: hasVuln ? stat.MaxSeverity : null,
                Scope: AssessmentRules.Classify(d.IsDev, d.IsTestProject),
                IsExcluded: d.IsExcluded,
                ExcludedBy: d.ExcludedBy,
                Hashes: (d.Hashes ?? []).Select(h =>
                {
                    var (algorithm, content) = AssessmentRules.SplitHash(h);
                    return new PackageHash(algorithm, content);
                }).ToList(),
                Health: ToPackageHealthInfo(d.Ecosystem, d.Health, healthEnabled, now, abandonedAfterDays),
                EffectiveLicense: effectiveLicense,
                EffectiveLicenseSource: effectiveLicenseSource,
                ComponentCount: compCountByPkg.GetValueOrDefault(d.PackageId, 0),
                Score: scoringEnabled ? PackageScoreQuery.ToInfo(d.Score) : null);
        }).ToList();

        return Results.Ok(new PagedResponse<ProjectDependencyItem>(items, totalCount, currentPage, currentPageSize));
    }

    private static async Task<IResult> GetProjectPackageHealthAsync(
        Guid id,
        TrombaDbContext db,
        CancellationToken ct = default)
    {
        var exists = await db.Projects.AsNoTracking().AnyAsync(p => p.Id == id, ct);
        if (!exists)
        {
            return ProjectNotFound(id);
        }

        var (enabled, abandonedAfterDays) = await LoadPackageHealthSettingsAsync(db, ct);
        if (!enabled)
        {
            return Results.Ok(new ProjectPackageHealthSummary(false, 0, 0, 0, 0, 0, 0, 0, null));
        }

        var now = DateTimeOffset.UtcNow;
        var rows = await db.ProjectDependencies
            .AsNoTracking()
            .Where(d => d.ProjectId == id)
            .Select(d => new { d.Package.Ecosystem, d.Package.Health })
            .ToListAsync(ct);

        int deprecated = 0, unlisted = 0, abandoned = 0, typosquat = 0, anySignal = 0, notChecked = 0, notOnPublicRegistry = 0;
        DateTimeOffset? oldestCheckedAt = null;

        foreach (var row in rows)
        {
            if (!PackageHealthRules.IsSupportedEcosystem(row.Ecosystem) || row.Health is null)
            {
                notChecked++;
                continue;
            }

            var health = row.Health;
            if (oldestCheckedAt is null || health.CheckedAt < oldestCheckedAt.Value)
            {
                oldestCheckedAt = health.CheckedAt;
            }

            if (health.RegistryStatus is PackageRegistryStatus.NotFound or PackageRegistryStatus.VersionNotFound)
            {
                notOnPublicRegistry++;
            }

            var signals = PackageHealthRules.Signals(health, now, abandonedAfterDays);
            if (signals.Count == 0)
            {
                continue;
            }

            anySignal++;
            foreach (var signal in signals)
            {
                switch (signal)
                {
                    case PackageHealthSignal.Deprecated: deprecated++; break;
                    case PackageHealthSignal.Unlisted: unlisted++; break;
                    case PackageHealthSignal.Abandoned: abandoned++; break;
                    case PackageHealthSignal.Typosquat: typosquat++; break;
                }
            }
        }

        return Results.Ok(new ProjectPackageHealthSummary(
            Enabled: true,
            Deprecated: deprecated,
            Unlisted: unlisted,
            Abandoned: abandoned,
            Typosquat: typosquat,
            AnySignal: anySignal,
            NotChecked: notChecked,
            NotOnPublicRegistry: notOnPublicRegistry,
            OldestCheckedAt: oldestCheckedAt));
    }

    private static async Task<IResult> GetProjectScansAsync(
        Guid id,
        TrombaDbContext db,
        string? branch = null,
        ScanSource? source = null,
        int? page = null,
        int? pageSize = null,
        CancellationToken ct = default)
    {
        var exists = await db.Projects.AsNoTracking().AnyAsync(p => p.Id == id, ct);
        if (!exists)
        {
            return ProjectNotFound(id);
        }

        var currentPageSize = Math.Clamp(pageSize ?? 20, 1, 100);
        var currentPage = Math.Clamp(page ?? 1, 1, int.MaxValue / currentPageSize);

        var query = db.Scans
            .AsNoTracking()
            .Where(s => s.ProjectId == id);

        if (!string.IsNullOrWhiteSpace(branch))
        {
            var trimmedBranch = branch.Trim();
            query = query.Where(s => s.Branch == trimmedBranch);
        }

        if (source is not null)
        {
            query = query.Where(s => s.Source == source.Value);
        }

        var totalCount = await query.CountAsync(ct);

        var scans = await query
            .OrderByDescending(s => s.ScannedAt)
            .Skip((currentPage - 1) * currentPageSize)
            .Take(currentPageSize)
            .ToListAsync(ct);

        var items = scans.Select(ToScanListItem).ToList();
        return Results.Ok(new PagedResponse<ScanListItem>(items, totalCount, currentPage, currentPageSize));
    }

    private static async Task<IResult> GetProjectFindingsAsync(
        Guid id,
        TrombaDbContext db,
        FindingSeverity? severity = null,
        FindingStatus? status = null,
        FindingType? type = null,
        bool? isKev = null,
        string? search = null,
        string? reachability = null,
        string? scope = null,
        bool? unconfirmed = null,
        string? componentId = null,
        string? solution = null,
        string? nonProduction = null,
        int? page = null,
        int? pageSize = null,
        CancellationToken ct = default)
    {
        var exists = await db.Projects.AsNoTracking().AnyAsync(p => p.Id == id, ct);
        if (!exists)
        {
            return ProjectNotFound(id);
        }

        if (!ReachabilityFilter.TryParse(reachability, out var reachabilityFilter, out var reachabilityError))
        {
            return Results.ValidationProblem(new Dictionary<string, string[]> { ["reachability"] = [reachabilityError!] });
        }

        if (!DependencyScopeFilter.TryParse(scope, out var scopeFilter, out var scopeError))
        {
            return Results.ValidationProblem(new Dictionary<string, string[]> { ["scope"] = [scopeError!] });
        }

        if (!ProjectComponentEndpoints.TryParseComponentIds(componentId, out var componentIds, out var compError))
        {
            return Results.ValidationProblem(new Dictionary<string, string[]> { ["componentId"] = [compError!] });
        }

        if (!ProjectComponentEndpoints.TryParseNonProduction(nonProduction, out var nonProdMode, out var nonProdError))
        {
            return Results.ValidationProblem(new Dictionary<string, string[]> { ["nonProduction"] = [nonProdError!] });
        }

        var currentPageSize = Math.Clamp(pageSize ?? 50, 1, 200);
        var currentPage = Math.Clamp(page ?? 1, 1, int.MaxValue / currentPageSize);

        var query = db.Findings
            .AsNoTracking()
            .Where(f => f.ProjectId == id);

        if (severity is not null)
        {
            query = query.Where(f => f.Severity == severity.Value);
        }

        if (status is not null)
        {
            query = query.Where(f => f.Status == status.Value);
        }

        if (type is not null)
        {
            query = query.Where(f => f.Type == type.Value);
        }

        if (isKev is not null)
        {
            query = query.Where(f => f.IsKev == isKev.Value);
        }

        if (reachabilityFilter is not null)
        {
            query = reachabilityFilter.Apply(query);
        }

        if (scopeFilter is not null)
        {
            query = scopeFilter.Apply(query, db);
        }

        if (unconfirmed is not null)
        {
            query = query.Where(f => f.IsUnconfirmed == unconfirmed.Value);
        }

        if (componentIds is { Length: > 0 })
        {
            query = query.Where(f => f.Components.Any(fc => componentIds.Contains(fc.ComponentId)));
        }

        if (!string.IsNullOrWhiteSpace(solution))
        {
            var sol = solution.Trim();
            query = query.Where(f => f.Components.Any(fc => fc.Component.SolutionPaths.Contains(sol)));
        }

        if (nonProdMode == "exclude")
        {
            query = query.Where(f => !f.IsNonProduction);
        }
        else if (nonProdMode == "only")
        {
            query = query.Where(f => f.IsNonProduction);
        }

        if (!string.IsNullOrWhiteSpace(search))
        {
            var pattern = $"%{EscapeLike(search.Trim())}%";
            query = query.Where(f =>
                EF.Functions.ILike(f.ExternalId, pattern, "\\") ||
                EF.Functions.ILike(f.Package.Name, pattern, "\\"));
        }

        var totalCount = await query.CountAsync(ct);

        var rows = await query
            .InRiskOrder()
            .Skip((currentPage - 1) * currentPageSize)
            .Take(currentPageSize)
            .Select(f => new
            {
                f.Id,
                f.ProjectId,
                f.Project.CriticalityTier,
                f.PackageId,
                f.Package.Ecosystem,
                PackageName = f.Package.Name,
                PackageVersion = f.Package.Version,
                f.Type,
                f.ExternalId,
                f.Severity,
                f.FixedVersion,
                f.EpssScore,
                f.IsKev,
                f.Status,
                f.FirstSeenAt,
                f.LastSeenAt,
                f.WorkItemId,
                f.WorkItemProvider,
                f.WorkItemUrl,
                f.Reachability,
                f.ReachabilityLevel,
                f.ReachabilitySymbols,
                f.ReachabilityEvidence,
                f.ReachabilityReason,
                f.ReachabilitySourceRevision,
                f.ReachabilityAnalyzedAt,
                f.IsUnconfirmed,
                f.IsNonProduction,
                f.Aliases,
                f.SeveritySource
            })
            .ToListAsync(ct);

        var findingIds = rows.Select(f => f.Id).ToArray();
        var policies = await SlaHistory.LoadAsync(db, ct, findingIds);
        var now = DateTimeOffset.UtcNow;
        var scopes = await DependencyScopeLookup.LoadAsync(db, [id], rows.Select(r => r.PackageId).ToArray(), ct);
        var findingComponents = await ProjectComponentEndpoints.LoadFindingComponentsAsync(db, findingIds, ct);
        var suppressions = await FindingSuppressionLookup.LoadAsync(db, [id], now, ct);

        var items = rows.Select(f =>
        {
            var entry = DependencyScopeLookup.Get(scopes, f.ProjectId, f.PackageId);
            var (comps, compCount) = findingComponents.TryGetValue(f.Id, out var cInfo) ? cInfo : ((IReadOnlyList<FindingComponentRef>)[], 0);
            return new FindingListItem(
                f.Id, f.ProjectId, f.PackageId, f.Ecosystem, f.PackageName, f.PackageVersion, f.Type, f.ExternalId,
                f.Severity, f.FixedVersion, f.EpssScore, f.IsKev, f.Status, f.FirstSeenAt, f.LastSeenAt, f.WorkItemId,
                ReachabilityRollup.ToContract(f.Reachability, f.ReachabilityLevel, f.ReachabilitySymbols, f.ReachabilityEvidence, f.ReachabilityReason, f.ReachabilitySourceRevision, f.ReachabilityAnalyzedAt),
                entry.Scope, entry.Excluded, f.IsUnconfirmed,
                Sla: policies.Evaluate(f.Id, f.ProjectId, f.CriticalityTier, f.Severity, f.IsKev, f.Reachability, f.Status, f.FirstSeenAt, now),
                IsNonProduction: f.IsNonProduction,
                WorkItemProvider: f.WorkItemProvider,
                WorkItemUrl: f.WorkItemUrl,
                Components: comps,
                ComponentCount: compCount,
                Suppression: suppressions.Get(f.ProjectId, f.Type, f.ExternalId, f.Aliases, f.Ecosystem, f.PackageName, f.PackageVersion),
                SeveritySource: f.SeveritySource);
        }).ToList();

        return Results.Ok(new PagedResponse<FindingListItem>(items, totalCount, currentPage, currentPageSize));
    }

    private static async Task<IResult> SearchPackagesAsync(
        TrombaDbContext db,
        string? name = null,
        string? version = null,
        string? ecosystem = null,
        bool includeUnused = false,
        string? health = null,
        int? maxScore = null,
        string? sort = null,
        string? purl = null,
        string? origin = null,
        string? vendor = null,
        int? page = null,
        int? pageSize = null,
        CancellationToken ct = default)
    {
        if (ProjectOriginFilter.Validate(origin) is { } originErrors)
        {
            return Results.ValidationProblem(originErrors);
        }

        ParsedPackageUrl? wanted = null;
        if (!string.IsNullOrWhiteSpace(purl) && !PackageUrl.TryParse(purl, out wanted, out _, out _, versionOptional: true))
        {
            return Results.ValidationProblem(new Dictionary<string, string[]>
            {
                ["purl"] = ["Enter a Package URL of npm, NuGet, PyPI, Maven, Go or Cargo, such as pkg:npm/lodash@4.17.21. The version is optional."]
            });
        }

        var scoringEnabled = await PackageScoreRules.IsEnabledAsync(db, ct);
        if (PackageScoreQuery.Validate(maxScore, sort, scoringEnabled) is { } scoreErrors)
        {
            return Results.ValidationProblem(scoreErrors);
        }

        if (!PackageHealthRules.TryParseFilter(health, out var healthSignals, out var healthAny, out var healthError))
        {
            return Results.ValidationProblem(new Dictionary<string, string[]> { ["health"] = [healthError!] });
        }

        var hasHealthFilter = healthAny || healthSignals is not null;
        var hasScoreFilter = maxScore is not null || sort is not null;
        var hasProjectFilter = !string.IsNullOrWhiteSpace(origin) || !string.IsNullOrWhiteSpace(vendor);
        if (string.IsNullOrWhiteSpace(name) && wanted is null && !hasProjectFilter && !hasHealthFilter && !hasScoreFilter)
        {
            return Results.ValidationProblem(new Dictionary<string, string[]>
            {
                ["name"] = ["Query parameter 'name' is required."]
            });
        }

        var (healthEnabled, abandonedAfterDays) = await LoadPackageHealthSettingsAsync(db, ct);
        if (hasHealthFilter && !healthEnabled)
        {
            return Results.ValidationProblem(new Dictionary<string, string[]> { ["health"] = ["Package health is disabled."] });
        }

        var now = DateTimeOffset.UtcNow;
        var currentPageSize = Math.Clamp(pageSize ?? 50, 1, 200);
        var currentPage = Math.Clamp(page ?? 1, 1, int.MaxValue / currentPageSize);

        var query = db.Packages
            .AsNoTracking()
            .Include(p => p.Health)
            .Include(p => p.Score)
            .AsQueryable();

        if (!string.IsNullOrWhiteSpace(name))
        {
            var pattern = $"%{EscapeLike(name.Trim())}%";
            query = query.Where(p => EF.Functions.ILike(p.Name, pattern, "\\"));
        }
        else if (wanted is null)
        {
            includeUnused = false;
        }

        if (wanted is not null)
        {
            var wantedName = wanted.Name.ToLowerInvariant();
            query = query.Where(p => p.Ecosystem == wanted.Ecosystem && p.Name.ToLower() == wantedName);
            if (wanted.Version.Length > 0) query = query.Where(p => p.Version == wanted.Version);
        }

        var projects = db.Projects.OfOrigin(origin, vendor);
        if (hasProjectFilter)
        {
            includeUnused = false;
            query = query.Where(p => p.ProjectDependencies.Any(d => projects.Any(x => x.Id == d.ProjectId)));
        }

        if (!string.IsNullOrWhiteSpace(version))
        {
            var trimmedVersion = version.Trim();
            query = query.Where(p => p.Version == trimmedVersion);
        }

        if (!string.IsNullOrWhiteSpace(ecosystem))
        {
            var normalizedEco = ecosystem.Trim().ToLowerInvariant();
            query = query.Where(p => p.Ecosystem == normalizedEco);
        }

        if (hasHealthFilter)
        {
            query = ApplyPackageHealthFilter(query, healthAny, healthSignals, now.AddDays(-abandonedAfterDays));
        }

        if (maxScore is not null)
        {
            query = query.Where(p => p.Score!.OverallScore <= maxScore);
        }

        if (!includeUnused)
        {
            query = query.Where(p => p.ProjectDependencies.Any());
        }

        var totalCount = await query.CountAsync(ct);

        var byScore = PackageScoreQuery.Key(sort);
        var ordered = byScore is null ? query.OrderBy(p => p.Name) : query.OrderBy(byScore).ThenBy(p => p.Name);
        var packages = await ordered
            .ThenBy(p => p.Version)
            .ThenBy(p => p.Ecosystem)
            .Skip((currentPage - 1) * currentPageSize)
            .Take(currentPageSize)
            .ToListAsync(ct);

        if (packages.Count == 0)
        {
            return Results.Ok(new PagedResponse<PackageSearchResultItem>([], totalCount, currentPage, currentPageSize));
        }

        var packageIds = packages.Select(p => p.Id).ToArray();

        var usages = await db.ProjectDependencies
            .AsNoTracking()
            .Where(d => packageIds.Contains(d.PackageId) && (!hasProjectFilter || projects.Any(x => x.Id == d.ProjectId)))
            .Select(d => new
            {
                d.PackageId,
                Project = new PackageUsageProject(
                    d.Project.Id,
                    d.Project.Slug,
                    d.Project.Name,
                    d.Project.DefaultBranch,
                    d.IsTransitive,
                    d.Project.LastScanAt,
                    d.Project.Origin,
                    d.Project.VendorName)
            })
            .ToListAsync(ct);

        var usagesByPackage = usages
            .GroupBy(u => u.PackageId)
            .ToDictionary(
                g => g.Key,
                g => (IReadOnlyList<PackageUsageProject>)g
                    .Select(x => x.Project)
                    .OrderBy(p => p.ProjectSlug, StringComparer.OrdinalIgnoreCase)
                    .ToList());

        var items = packages.Select(p => new PackageSearchResultItem(
            PackageId: p.Id,
            Ecosystem: p.Ecosystem,
            Name: p.Name,
            Version: p.Version,
            Projects: usagesByPackage.GetValueOrDefault(p.Id, []),
            Health: ToPackageHealthInfo(p.Ecosystem, p.Health, healthEnabled, now, abandonedAfterDays),
            Score: scoringEnabled ? PackageScoreQuery.ToInfo(p.Score) : null)).ToList();

        return Results.Ok(new PagedResponse<PackageSearchResultItem>(items, totalCount, currentPage, currentPageSize));
    }

    private static async Task<(bool Enabled, int AbandonedAfterDays)> LoadPackageHealthSettingsAsync(
        TrombaDbContext db,
        CancellationToken ct)
    {
        var row = await db.PackageHealthSettings.AsNoTracking().FirstOrDefaultAsync(ct);
        return row is null
            ? (PackageHealthRules.DefaultEnabled, PackageHealthRules.DefaultAbandonedAfterDays)
            : (row.Enabled, row.AbandonedAfterDays);
    }

    private static IQueryable<ProjectDependency> ApplyDependencyHealthFilter(
        IQueryable<ProjectDependency> query,
        bool anySignal,
        IReadOnlySet<PackageHealthSignal>? signals,
        DateTimeOffset abandonedCutoff)
    {
        var wantDeprecated = anySignal || (signals?.Contains(PackageHealthSignal.Deprecated) == true);
        var wantUnlisted = anySignal || (signals?.Contains(PackageHealthSignal.Unlisted) == true);
        var wantAbandoned = anySignal || (signals?.Contains(PackageHealthSignal.Abandoned) == true);
        var wantTyposquat = anySignal || (signals?.Contains(PackageHealthSignal.Typosquat) == true);

        return query.Where(d =>
            (d.Package.Ecosystem == "nuget" || d.Package.Ecosystem == "npm")
            && d.Package.Health != null
            && (
                (wantDeprecated && d.Package.Health.RegistryStatus == PackageRegistryStatus.Ok && d.Package.Health.IsDeprecated)
                || (wantUnlisted && d.Package.Health.RegistryStatus == PackageRegistryStatus.Ok && d.Package.Health.IsUnlisted)
                || (wantAbandoned && d.Package.Health.RegistryStatus == PackageRegistryStatus.Ok && d.Package.Health.LatestPublishedAt != null && d.Package.Health.LatestPublishedAt < abandonedCutoff)
                || (wantTyposquat && d.Package.Health.TyposquatOf != null && d.Package.Health.TyposquatOf != "")
            ));
    }

    private static IQueryable<Package> ApplyPackageHealthFilter(
        IQueryable<Package> query,
        bool anySignal,
        IReadOnlySet<PackageHealthSignal>? signals,
        DateTimeOffset abandonedCutoff)
    {
        var wantDeprecated = anySignal || (signals?.Contains(PackageHealthSignal.Deprecated) == true);
        var wantUnlisted = anySignal || (signals?.Contains(PackageHealthSignal.Unlisted) == true);
        var wantAbandoned = anySignal || (signals?.Contains(PackageHealthSignal.Abandoned) == true);
        var wantTyposquat = anySignal || (signals?.Contains(PackageHealthSignal.Typosquat) == true);

        return query.Where(p =>
            (p.Ecosystem == "nuget" || p.Ecosystem == "npm")
            && p.Health != null
            && (
                (wantDeprecated && p.Health.RegistryStatus == PackageRegistryStatus.Ok && p.Health.IsDeprecated)
                || (wantUnlisted && p.Health.RegistryStatus == PackageRegistryStatus.Ok && p.Health.IsUnlisted)
                || (wantAbandoned && p.Health.RegistryStatus == PackageRegistryStatus.Ok && p.Health.LatestPublishedAt != null && p.Health.LatestPublishedAt < abandonedCutoff)
                || (wantTyposquat && p.Health.TyposquatOf != null && p.Health.TyposquatOf != "")
            ));
    }

    private static PackageHealthInfo? ToPackageHealthInfo(
        string ecosystem,
        Infrastructure.Entities.PackageHealth? row,
        bool enabled,
        DateTimeOffset now,
        int abandonedAfterDays)
    {
        if (!enabled || !PackageHealthRules.IsSupportedEcosystem(ecosystem) || row is null)
        {
            return null;
        }

        var isOk = row.RegistryStatus == PackageRegistryStatus.Ok;
        var isAbandoned = PackageHealthRules.IsAbandoned(row, now, abandonedAfterDays);
        var signals = PackageHealthRules.Signals(row, now, abandonedAfterDays);

        return new PackageHealthInfo(
            Signals: signals,
            RegistryStatus: row.RegistryStatus,
            IsDeprecated: isOk && row.IsDeprecated,
            DeprecationMessage: isOk ? row.DeprecationMessage : null,
            DeprecationReasons: isOk ? row.DeprecationReasons : null,
            AlternativePackage: isOk ? row.AlternativePackage : null,
            IsUnlisted: isOk && row.IsUnlisted,
            IsAbandoned: isAbandoned,
            LatestVersion: isOk ? row.LatestVersion : null,
            LatestPublishedAt: isOk ? row.LatestPublishedAt : null,
            TyposquatOf: row.TyposquatOf,
            CheckedAt: row.CheckedAt);
    }

    private static IResult ProjectNotFound(Guid id) =>
        Results.Problem(
            title: "Project not found",
            detail: $"Project '{id}' was not found.",
            statusCode: StatusCodes.Status404NotFound);

    internal static ScanListItem ToScanListItem(Scan scan)
    {
        ScanSummary summary;
        try
        {
            summary = JsonSerializer.Deserialize<ScanSummary>(scan.SummaryJson, ScanIngestionService.SummaryJsonOptions)
                ?? ScanSummary.Empty;
        }
        catch (JsonException)
        {
            summary = ScanSummary.Empty;
        }

        return new ScanListItem(
            Id: scan.Id,
            ProjectId: scan.ProjectId,
            Branch: scan.Branch,
            CommitSha: scan.CommitSha,
            Source: scan.Source,
            ScannedAt: scan.ScannedAt,
            Summary: summary,
            Assessment: ToScanAssessmentInfo(scan),
            Import: ToScanImportInfo(scan));
    }

    private static ScanImportInfo? ToScanImportInfo(Scan scan)
    {
        if (scan.ImportFormat is null || scan.ImportSpecVersion is null || scan.ImportSha256 is null)
        {
            return null;
        }

        return new ScanImportInfo(
            scan.ImportFormat,
            scan.ImportSpecVersion,
            scan.ImportSha256.Trim(),
            scan.ImportFileName,
            scan.ImportGenerator);
    }

    private static ScanAssessmentInfo? ToScanAssessmentInfo(Scan scan)
    {
        if (scan.AssessmentId is null && scan.SourceRevision is null && scan.AssessmentStatus is null && scan.ReportViewKind is null)
        {
            return null;
        }

        return new ScanAssessmentInfo(
            scan.AssessmentId,
            scan.SourceRevision,
            scan.AssessmentStatus,
            scan.ReportViewKind,
            scan.ReportViewTotal,
            scan.ReportViewVisible,
            scan.ReportViewFilters ?? [],
            scan.ReportViewSplitKey,
            AssessmentRules.IsIncomplete(scan.AssessmentStatus, scan.ReportViewKind));
    }

    private static FindingSeverityCounts BuildSeverityCounts(IEnumerable<(FindingSeverity Severity, int Count)> rows)
    {
        int total = 0, critical = 0, high = 0, medium = 0, low = 0, unknown = 0;
        foreach (var (severity, count) in rows)
        {
            total += count;
            switch (severity)
            {
                case FindingSeverity.Critical: critical += count; break;
                case FindingSeverity.High: high += count; break;
                case FindingSeverity.Medium: medium += count; break;
                case FindingSeverity.Low: low += count; break;
                default: unknown += count; break;
            }
        }
        return new FindingSeverityCounts(total, critical, high, medium, low, unknown);
    }

    internal static string EscapeLike(string value) =>
        value.Replace("\\", "\\\\").Replace("%", "\\%").Replace("_", "\\_");
}
