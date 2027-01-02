using System.Text;
using TrombaPortal.Infrastructure.Governance;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Assessments;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Modules.Ingestion.Contracts;
using TrombaPortal.Modules.Ingestion.Services;

namespace TrombaPortal.Modules.Ingestion.Endpoints;

public static class DashboardAndTriageEndpoints
{
    public static IEndpointRouteBuilder MapDashboardAndTriageEndpoints(this IEndpointRouteBuilder endpoints)
    {
        var group = endpoints.MapGroup("/api/v1")
            .WithTags("Dashboard & Triage")
            .RequireAuthorization("RequireDev");

        group.MapGet("/dashboard/overview", GetDashboardOverviewAsync)
            .WithName("GetDashboardOverview")
            .WithSummary("Get organization-wide security posture, health grades, burn-down trend, SLA/MTTR, quick wins, and stale projects.");

        group.MapGet("/findings", GetGlobalFindingsAsync)
            .WithName("GetGlobalFindings")
            .WithSummary("Query the cross-project findings triage inbox with SLA, KEV, EPSS, ticket, and ownership filters.");

        group.MapGet("/findings/{id:guid}", GetFindingAsync)
            .WithName("GetFinding")
            .WithSummary("Get one finding by id, whatever its status and also in an archived project.")
            .Produces<GlobalFindingListItem>()
            .ProducesProblem(StatusCodes.Status404NotFound);

        group.MapGet("/findings/export", ExportGlobalFindingsAsync)
            .WithName("ExportGlobalFindings")
            .WithSummary("Download every finding that matches the triage inbox filters as CSV, in inbox order.")
            .Produces<string>(StatusCodes.Status200OK, "text/csv")
            .ProducesValidationProblem();

        return endpoints;
    }

    private static async Task<Ok<DashboardOverviewResponse>> GetDashboardOverviewAsync(
        [FromQuery] int? days,
        [FromQuery] int? staleDays,
        [FromQuery] Guid? groupId,
        [FromQuery] string? team,
        [FromQuery] ProjectCriticalityTier? tier,
        TrombaDbContext db,
        CancellationToken ct)
    {
        var overview = await BuildOverviewAsync(days, staleDays, groupId, team, tier, db, ct);
        return TypedResults.Ok(overview);
    }

    internal static async Task<DashboardOverviewResponse> BuildOverviewAsync(
        int? days,
        int? staleDays,
        Guid? groupId,
        string? team,
        ProjectCriticalityTier? tier,
        TrombaDbContext db,
        CancellationToken ct,
        Guid? projectId = null,
        bool complete = false)
    {
        // The dashboard shows the start of each list. A report asks for all of it.
        int Cap(int limit) => complete ? int.MaxValue : limit;
        var now = DateTimeOffset.UtcNow;
        var windowDays = days is 30 or 90 or 180 ? days.Value : 30;
        var staleThreshold = Math.Clamp(staleDays ?? 14, 1, 365);

        // 1. Load active (non-archived) projects matching optional scope filters
        var projectsQuery = db.Projects
            .AsNoTracking()
            .Include(p => p.Group)
            .Where(p => !p.IsArchived);

        if (projectId.HasValue)
        {
            projectsQuery = projectsQuery.Where(p => p.Id == projectId.Value);
        }

        if (groupId.HasValue)
        {
            projectsQuery = projectsQuery.Where(p => p.GroupId == groupId.Value);
        }

        if (!string.IsNullOrWhiteSpace(team))
        {
            var teamPattern = $"%{IngestionReadEndpoints.EscapeLike(team.Trim())}%";
            projectsQuery = projectsQuery.Where(p => p.OwnerTeam != null && EF.Functions.ILike(p.OwnerTeam, teamPattern, "\\"));
        }

        if (tier.HasValue)
        {
            projectsQuery = projectsQuery.Where(p => p.CriticalityTier == tier.Value);
        }

        var projects = await projectsQuery.ToListAsync(ct);
        var projectIds = projects.Select(p => p.Id).ToList();
        var projectById = projects.ToDictionary(p => p.Id);

        if (projectIds.Count == 0)
        {
            var emptyCounts = new FindingSeverityCounts(0, 0, 0, 0, 0, 0);
            var emptySla = new SlaMetricsSummary(0, 0, 0, 0, 0, 0, null, null, null, null, null);
            return new DashboardOverviewResponse(
                GeneratedAt: now,
                WindowDays: windowDays,
                StaleDaysThreshold: staleThreshold,
                HealthScore: null,
                HealthGrade: null,
                ActiveProjectsCount: 0,
                TotalDependenciesCount: 0,
                OpenFindings: emptyCounts,
                KevOpenCount: 0,
                FixableOpenCount: 0,
                OverdueSlaCount: 0,
                PendingSuppressionsCount: 0,
                ExpiringSuppressionsCount: 0,
                SlaMetrics: emptySla,
                Trend: BuildTrendPoints([], [], windowDays, now),
                QuickWins: [],
                BlastRadiusHotspots: [],
                StaleProjects: [],
                ByGroup: [],
                ByTeam: [],
                AtRiskProjects: [],
                TopLicenses: []);
        }

        // 2. Load findings for scoped projects (projected leanly)
        var findings = await db.Findings
            .AsNoTracking()
            .Where(f => projectIds.Contains(f.ProjectId))
            .Select(f => new FindingSnapshot(
                f.Id,
                f.ProjectId,
                f.PackageId,
                f.Package.Ecosystem,
                f.Package.Name,
                f.Package.Version,
                f.Type,
                f.ExternalId,
                f.Severity,
                f.FixedVersion,
                f.EpssScore,
                f.IsKev,
                f.Status,
                f.FirstSeenAt,
                f.LastSeenAt,
                f.IsUnconfirmed, f.Reachability, f.IsNonProduction))
            .ToListAsync(ct);

        // 3. Load dependency count & license summary across scoped projects
        var depRows = await db.ProjectDependencies
            .AsNoTracking()
            .Where(d => projectIds.Contains(d.ProjectId))
            .Select(d => new { d.ProjectId, d.PackageId, License = EffectiveLicense.Resolve(d.License, d.Package.License, d.Package.IdentifiedLicense), d.IsDev, d.IsTestProject, d.IsExcluded })
            .ToListAsync(ct);

        var totalDependencies = depRows.Count;

        // Global license policies for decision annotation
        var globalPolicies = await db.LicensePolicies
            .AsNoTracking()
            .Where(lp => lp.ProjectId == null)
            .ToDictionaryAsync(lp => lp.SpdxId, lp => lp.Decision, StringComparer.OrdinalIgnoreCase, ct);

        // Pending & expiring suppressions in scope
        var expiringCutoff = now.AddDays(14);
        var suppressionStats = await db.Suppressions
            .AsNoTracking()
            .Where(s => s.ProjectId == null || projectIds.Contains(s.ProjectId.Value))
            .Select(s => new { s.Status, s.ExpiresAt })
            .ToListAsync(ct);

        var pendingSuppressionsCount = suppressionStats.Count(s => s.Status == SuppressionStatus.Pending);
        var expiringSuppressionsCount = suppressionStats.Count(s =>
            s.Status == SuppressionStatus.Approved && s.ExpiresAt > now && s.ExpiresAt <= expiringCutoff);

        // 4. Compute open findings aggregates & per-project health scores
        // Counted findings govern health score & dashboard KPIs (§3.5.6): non-production findings are skipped unless SlaIncludesNonProduction is on.
        var countedFindings = findings.Where(f =>
            !f.IsNonProduction || projectById[f.ProjectId].SlaIncludesNonProduction).ToList();
        var openFindings = countedFindings.Where(f => f.Status == FindingStatus.Open).ToList();
        var openByProject = openFindings.GroupBy(f => f.ProjectId).ToDictionary(g => g.Key, g => g.ToList());

        var policies = await SlaHistory.LoadAsync(db, ct, findings.Select(f => f.Id).ToArray());
        var tiers = projects.ToDictionary(p => p.Id, p => p.CriticalityTier);
        bool Overdue(FindingSnapshot f) => policies.Evaluate(f.Id, f.ProjectId, tiers[f.ProjectId],
            f.Severity, f.IsKev, f.Reachability, f.Status, f.FirstSeenAt, now)?.Status == SlaStatus.Breached;

        var overdueFindings = findings.Where(f => f.Status != FindingStatus.Resolved && Overdue(f)).ToList();
        var overdueByProject = overdueFindings.CountBy(f => f.ProjectId).ToDictionary();

        var projectsWithData = depRows.Select(d => d.ProjectId)
            .Concat(findings.Where(f => f.Status != FindingStatus.Resolved).Select(f => f.ProjectId)).ToHashSet();
        var projectMetrics = new List<(Project Project, int? Score, string? Grade, FindingSeverityCounts Counts, int KevCount, int OverdueCount)>(projects.Count);

        foreach (var project in projects)
        {
            var projOpen = openByProject.TryGetValue(project.Id, out var list) ? list : [];
            var counts = CountSeverities(projOpen);
            var kevCount = projOpen.Count(f => f.IsKev);
            var nonKevCrit = projOpen.Count(f => !f.IsKev && f.Severity == FindingSeverity.Critical);
            var nonKevHigh = projOpen.Count(f => !f.IsKev && f.Severity == FindingSeverity.High);
            var licenseOpen = projOpen.Count(f => f.Type == FindingType.License);
            var overdueCount = overdueByProject.GetValueOrDefault(project.Id);

            int? score = !projectsWithData.Contains(project.Id) ? null : PostureCalculator.ComputeProjectHealthScore(
                openKev: kevCount,
                openNonKevCritical: nonKevCrit,
                openNonKevHigh: nonKevHigh,
                openMedium: counts.Medium,
                openLow: counts.Low,
                openLicenseViolations: licenseOpen);

            projectMetrics.Add((project, score, PostureCalculator.ScoreToGrade(score), counts, kevCount, overdueCount));
        }

        static int? WeightedScore(IEnumerable<(int? Score, ProjectCriticalityTier Tier)> items) =>
            PostureCalculator.ComputeWeightedScore(items.Where(i => i.Score.HasValue).Select(i => (i.Score!.Value, i.Tier)));

        var orgScore = WeightedScore(projectMetrics.Select(pm => (pm.Score, pm.Project.CriticalityTier)));
        var orgGrade = PostureCalculator.ScoreToGrade(orgScore);
        var orgCounts = CountSeverities(openFindings);
        var kevOpenCount = openFindings.Count(f => f.IsKev);
        var fixableOpenCount = openFindings.Count(f => !string.IsNullOrWhiteSpace(f.FixedVersion));

        // 5. SLA & MTTR metrics
        var windowStart = TrendStart(windowDays, now);
        var resolvedInWindow = await SlaHistory.ResolutionsAsync(db, projectIds.ToArray(), windowStart, now, ct);

        var slaMetrics = new SlaMetricsSummary(
            OverdueTotal: overdueFindings.Count,
            OverdueKev: overdueFindings.Count(f => f.IsKev),
            OverdueCritical: overdueFindings.Count(f => !f.IsKev && f.Severity == FindingSeverity.Critical),
            OverdueHigh: overdueFindings.Count(f => !f.IsKev && f.Severity == FindingSeverity.High),
            OverdueMedium: overdueFindings.Count(f => !f.IsKev && f.Severity == FindingSeverity.Medium),
            ResolvedInWindowCount: resolvedInWindow.Count,
            OverallMttrHours: AverageMttrHours(resolvedInWindow),
            CriticalMttrHours: AverageMttrHours(resolvedInWindow.Where(f => f.Severity == FindingSeverity.Critical)),
            HighMttrHours: AverageMttrHours(resolvedInWindow.Where(f => f.Severity == FindingSeverity.High)),
            MediumMttrHours: AverageMttrHours(resolvedInWindow.Where(f => f.Severity == FindingSeverity.Medium)),
            LowMttrHours: AverageMttrHours(resolvedInWindow.Where(f => f.Severity == FindingSeverity.Low)));

        // 6. Time-series burn-down trend, over the same findings as the counts above
        var trend = BuildTrendPoints(countedFindings, resolvedInWindow, windowDays, now);

        // 7. Quick-Win Remediation Leaderboard (top 10 fixable packages)
        var quickWins = openFindings
            .Where(f => f.Type == FindingType.Vulnerability && !string.IsNullOrWhiteSpace(f.FixedVersion))
            .GroupBy(f => (Ecosystem: f.Ecosystem, PackageName: f.PackageName), new TupleIgnoreCaseComparer())
            .Select(g =>
            {
                var items = g.ToList();
                // The newest fix, prereleases included, because only that version resolves every finding counted here.
                var recommendedVersion = UpgradeCampaignProgress.SortNewestFirst(items.Select(x => x.FixedVersion!))[0];
                var affectedProjects = items
                    .Select(x => projectById[x.ProjectId].Slug)
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .OrderBy(s => s, StringComparer.OrdinalIgnoreCase)
                    .ToList();

                return new QuickWinRemediationItem(
                    Ecosystem: items[0].Ecosystem,
                    PackageName: items[0].PackageName,
                    RecommendedVersion: recommendedVersion,
                    AffectedProjectsCount: affectedProjects.Count,
                    TotalFindingsResolved: items.Count,
                    CriticalResolved: items.Count(x => x.Severity == FindingSeverity.Critical),
                    HighResolved: items.Count(x => x.Severity == FindingSeverity.High),
                    KevResolved: items.Count(x => x.IsKev),
                    SampleProjectSlugs: affectedProjects.Take(Cap(5)).ToList());
            })
            .OrderByDescending(q => q.KevResolved)
            .ThenByDescending(q => q.CriticalResolved * 10 + q.HighResolved * 3 + q.TotalFindingsResolved)
            .ThenByDescending(q => q.AffectedProjectsCount)
            .Take(Cap(10))
            .ToList();

        // 8. Blast-Radius Hotspots (top 10 CVEs / findings affecting the most projects)
        var blastRadius = openFindings
            .GroupBy(f => f.ExternalId, StringComparer.OrdinalIgnoreCase)
            .Select(g =>
            {
                var items = g.ToList();
                var maxSeverity = items.OrderByDescending(x => PostureCalculator.SeverityRank(x.Severity)).First().Severity;
                var affectedProjects = items
                    .Select(x => projectById[x.ProjectId].Slug)
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .OrderBy(s => s, StringComparer.OrdinalIgnoreCase)
                    .ToList();
                var packageNames = items
                    .Select(x => $"{x.Ecosystem}:{x.PackageName}")
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .OrderBy(p => p, StringComparer.OrdinalIgnoreCase)
                    .Take(Cap(4))
                    .ToList();

                return new BlastRadiusHotspotItem(
                    ExternalId: items[0].ExternalId,
                    Type: items[0].Type,
                    Severity: maxSeverity,
                    IsKev: items.Any(x => x.IsKev),
                    MaxEpssScore: items.Max(x => x.EpssScore),
                    AffectedProjectsCount: affectedProjects.Count,
                    OpenFindingCount: items.Count,
                    PackageNames: packageNames,
                    SampleProjectSlugs: affectedProjects.Take(Cap(5)).ToList());
            })
            .OrderByDescending(b => b.IsKev)
            .ThenByDescending(b => b.AffectedProjectsCount)
            .ThenByDescending(b => PostureCalculator.SeverityRank(b.Severity))
            .ThenByDescending(b => b.OpenFindingCount)
            .Take(Cap(10))
            .ToList();

        // 9. Stale / Unscanned Projects Radar
        var staleCutoff = now.AddDays(-staleThreshold);
        var staleProjects = projects
            .Where(p => p.LastScanAt == null || p.LastScanAt.Value < staleCutoff)
            .OrderBy(p => p.LastScanAt ?? DateTimeOffset.MinValue)
            .ThenBy(p => p.CriticalityTier)
            .Take(Cap(15))
            .Select(p => new StaleProjectItem(
                ProjectId: p.Id,
                Slug: p.Slug,
                Name: p.Name,
                CriticalityTier: p.CriticalityTier,
                GroupName: p.Group?.Name,
                OwnerTeam: p.OwnerTeam,
                LastScanAt: p.LastScanAt,
                DaysSinceLastScan: p.LastScanAt.HasValue
                    ? (int)Math.Floor((now - p.LastScanAt.Value).TotalDays)
                    : null))
            .ToList();

        // 10. Posture breakdown by Product Group & Owner Team
        var byGroup = projectMetrics
            .GroupBy(pm => new { pm.Project.GroupId, Name = pm.Project.Group?.Name ?? "Ungrouped" })
            .Select(g =>
            {
                var score = WeightedScore(g.Select(x => (x.Score, x.Project.CriticalityTier)));
                return new PostureBreakdownItem(
                    Id: g.Key.GroupId,
                    Name: g.Key.Name,
                    ProjectCount: g.Count(),
                    HealthScore: score,
                    HealthGrade: PostureCalculator.ScoreToGrade(score),
                    OpenFindings: SumCounts(g.Select(x => x.Counts)),
                    OverdueSlaCount: g.Sum(x => x.OverdueCount));
            })
            .OrderBy(x => x.HealthScore ?? int.MaxValue)
            .ThenByDescending(x => x.OpenFindings.Total)
            .ToList();

        var byTeam = projectMetrics
            .GroupBy(pm => string.IsNullOrWhiteSpace(pm.Project.OwnerTeam) ? "Unassigned" : pm.Project.OwnerTeam.Trim(),
                StringComparer.OrdinalIgnoreCase)
            .Select(g =>
            {
                var score = WeightedScore(g.Select(x => (x.Score, x.Project.CriticalityTier)));
                return new PostureBreakdownItem(
                    Id: null,
                    Name: g.Key,
                    ProjectCount: g.Count(),
                    HealthScore: score,
                    HealthGrade: PostureCalculator.ScoreToGrade(score),
                    OpenFindings: SumCounts(g.Select(x => x.Counts)),
                    OverdueSlaCount: g.Sum(x => x.OverdueCount));
            })
            .OrderBy(x => x.HealthScore ?? int.MaxValue)
            .ThenByDescending(x => x.OpenFindings.Total)
            .ToList();

        // 11. At-risk projects (lowest scores first)
        var atRiskProjects = projectMetrics
            .Where(pm => pm.Score.HasValue)
            .OrderBy(pm => pm.Score)
            .ThenByDescending(pm => pm.KevCount)
            .ThenByDescending(pm => pm.Counts.Critical)
            .ThenByDescending(pm => pm.Counts.High)
            .Take(Cap(10))
            .Select(pm => new AtRiskProjectItem(
                ProjectId: pm.Project.Id,
                Slug: pm.Project.Slug,
                Name: pm.Project.Name,
                CriticalityTier: pm.Project.CriticalityTier,
                GroupName: pm.Project.Group?.Name,
                OwnerTeam: pm.Project.OwnerTeam,
                HealthScore: pm.Score!.Value,
                HealthGrade: pm.Grade!,
                OpenFindings: pm.Counts,
                KevCount: pm.KevCount,
                OverdueSlaCount: pm.OverdueCount,
                LastScanAt: pm.Project.LastScanAt))
            .ToList();

        // 12. Top Licenses across org SBOM + open license violations
        var openLicenseViolationsBySpdx = openFindings
            .Where(f => f.Type == FindingType.License)
            .GroupBy(f => f.ExternalId, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.Count(), StringComparer.OrdinalIgnoreCase);

        var licenseMap = depRows
            .Where(r => !string.IsNullOrWhiteSpace(r.License))
            .GroupBy(r => r.License!.Trim(), StringComparer.OrdinalIgnoreCase)
            .ToDictionary(
                g => g.Key,
                g => (PackageCount: g.Count(), ProjectCount: g.Select(x => x.ProjectId).Distinct().Count()),
                StringComparer.OrdinalIgnoreCase);

        var allSpdx = licenseMap.Keys
            .Union(openLicenseViolationsBySpdx.Keys, StringComparer.OrdinalIgnoreCase)
            .Select(spdx =>
            {
                licenseMap.TryGetValue(spdx, out var stats);
                openLicenseViolationsBySpdx.TryGetValue(spdx, out var violations);
                LicenseDecision? decision = globalPolicies.TryGetValue(spdx, out var d) ? d : null;
                return new OrgLicenseSummaryItem(
                    SpdxId: spdx,
                    PackageCount: stats.PackageCount,
                    ProjectCount: stats.ProjectCount,
                    OpenViolations: violations,
                    GlobalPolicyDecision: decision);
            })
            .OrderByDescending(l => l.OpenViolations)
            .ThenByDescending(l => l.PackageCount)
            .Take(Cap(12))
            .ToList();

        // 13. How far the numbers can be trusted, and where packages are used. Information only: nothing above reads these.
        var unconfirmedByProject = findings
            .Where(f => f.IsUnconfirmed && f.Status != FindingStatus.Resolved)
            .GroupBy(f => f.ProjectId)
            .ToDictionary(g => g.Key, g => g.Count());

        var assessmentHealth = await BuildAssessmentHealthAsync(projects, unconfirmedByProject, Cap(10), db, ct);

        var depScope = depRows.ToDictionary(
            d => (d.ProjectId, d.PackageId),
            d => (AssessmentRules.Classify(d.IsDev, d.IsTestProject), d.IsExcluded));
        var scopeBreakdown = new ScopeBreakdown(
            IngestionReadEndpoints.ToScopeCounts(depRows.Select(d => (d.IsTestProject, d.IsDev == true, d.IsExcluded, 1))),
            IngestionReadEndpoints.ToScopeCounts(openFindings.Select(f =>
            {
                // A finding whose package left the dependency list counts as production: when in doubt, never hide it.
                var known = depScope.TryGetValue((f.ProjectId, f.PackageId), out var entry);
                var scope = known ? entry.Item1 : DependencyScope.Production;
                return (scope == DependencyScope.Test, scope == DependencyScope.Dev, known && entry.IsExcluded, 1);
            })));

        return new DashboardOverviewResponse(
            GeneratedAt: now,
            WindowDays: windowDays,
            StaleDaysThreshold: staleThreshold,
            HealthScore: orgScore,
            HealthGrade: orgGrade,
            ActiveProjectsCount: projects.Count,
            TotalDependenciesCount: totalDependencies,
            OpenFindings: orgCounts,
            KevOpenCount: kevOpenCount,
            FixableOpenCount: fixableOpenCount,
            OverdueSlaCount: overdueFindings.Count,
            PendingSuppressionsCount: pendingSuppressionsCount,
            ExpiringSuppressionsCount: expiringSuppressionsCount,
            SlaMetrics: slaMetrics,
            Trend: trend,
            QuickWins: quickWins,
            BlastRadiusHotspots: blastRadius,
            StaleProjects: staleProjects,
            ByGroup: byGroup,
            ByTeam: byTeam,
            AtRiskProjects: atRiskProjects,
            TopLicenses: allSpdx,
            AssessmentHealth: assessmentHealth,
            Scope: scopeBreakdown,
            NoDataProjectsCount: projectMetrics.Count(pm => !pm.Score.HasValue));
    }

    private static async Task<Results<Ok<PagedResponse<GlobalFindingListItem>>, ValidationProblem>> GetGlobalFindingsAsync(
        [AsParameters] TriageFilter filter,
        [FromQuery] int? page,
        [FromQuery] int? pageSize,
        TrombaDbContext db,
        CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        var currentPageSize = (pageSize ?? 25) <= 0 ? 25 : Math.Min(pageSize ?? 25, 100);
        var currentPage = Math.Clamp(page ?? 1, 1, int.MaxValue / currentPageSize);

        var (query, policies, errors) = await FilterFindingsAsync(filter, db, now, ct);
        if (query is null)
        {
            return TypedResults.ValidationProblem(errors!);
        }

        var totalCount = await query.CountAsync(ct);
        var items = await LoadFindingsAsync(
            db, query.InRiskOrder().Skip((currentPage - 1) * currentPageSize).Take(currentPageSize), policies, now, ct);

        return TypedResults.Ok(new PagedResponse<GlobalFindingListItem>(items, totalCount, currentPage, currentPageSize));
    }

    private static async Task<IResult> GetFindingAsync(Guid id, TrombaDbContext db, CancellationToken ct)
    {
        var found = await LoadFindingsAsync(
            db, db.Findings.AsNoTracking().Where(f => f.Id == id), policies: null, DateTimeOffset.UtcNow, ct);
        return found.Count == 1
            ? TypedResults.Ok(found[0])
            : TypedResults.Problem(
                title: "Finding not found",
                detail: "This finding does not exist. It may have been deleted with its project.",
                statusCode: StatusCodes.Status404NotFound);
    }

    private static async Task<IResult> ExportGlobalFindingsAsync(
        [AsParameters] TriageFilter filter,
        TrombaDbContext db,
        CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        var (query, policies, errors) = await FilterFindingsAsync(filter, db, now, ct);
        if (query is null)
        {
            return TypedResults.ValidationProblem(errors!);
        }

        // Fix the rows first, then load their details in batches: rows carry reachability evidence, too much to hold at once.
        var ids = await query.InRiskOrder().Select(f => f.Id).ToListAsync(ct);
        var csv = new StringBuilder(TriageCsv.Header);
        foreach (var batch in ids.Chunk(1000))
        {
            var rows = (await LoadFindingsAsync(db, db.Findings.AsNoTracking().Where(f => batch.Contains(f.Id)), policies, now, ct))
                .ToDictionary(f => f.Id);
            foreach (var id in batch)
            {
                if (rows.TryGetValue(id, out var row))
                {
                    TriageCsv.AppendRow(csv, row);
                }
            }
        }

        return Results.File(
            Encoding.UTF8.GetBytes(csv.ToString()),
            contentType: "text/csv; charset=utf-8",
            fileDownloadName: $"tromba-findings-triage-{now:yyyy-MM-dd}.csv");
    }

    /// <summary>Applies the triage inbox filters. The query is null when a filter value is not valid.</summary>
    private static async Task<(IQueryable<Finding>? Query, SlaHistory? Policies, Dictionary<string, string[]>? Errors)> FilterFindingsAsync(
        TriageFilter filter, TrombaDbContext db, DateTimeOffset now, CancellationToken ct)
    {
        if (!ReachabilityFilter.TryParse(filter.Reachability, out var reachabilityFilter, out var reachabilityError))
        {
            return (null, null, new Dictionary<string, string[]> { ["reachability"] = [reachabilityError!] });
        }

        if (!DependencyScopeFilter.TryParse(filter.Scope, out var scopeFilter, out var scopeError))
        {
            return (null, null, new Dictionary<string, string[]> { ["scope"] = [scopeError!] });
        }

        if (!ProjectComponentEndpoints.TryParseComponentIds(filter.ComponentId, out var componentIds, out var compError))
        {
            return (null, null, new Dictionary<string, string[]> { ["componentId"] = [compError!] });
        }

        if (!ProjectComponentEndpoints.TryParseNonProduction(filter.NonProduction, out var nonProdMode, out var nonProdError))
        {
            return (null, null, new Dictionary<string, string[]> { ["nonProduction"] = [nonProdError!] });
        }

        if (ProjectOriginFilter.Validate(filter.Origin) is { } originErrors)
        {
            return (null, null, originErrors);
        }

        var query = db.Findings
            .AsNoTracking()
            .Where(f => !f.Project.IsArchived);

        if (!string.IsNullOrWhiteSpace(filter.Origin) || !string.IsNullOrWhiteSpace(filter.Vendor))
        {
            var projects = db.Projects.OfOrigin(filter.Origin, filter.Vendor);
            query = query.Where(f => projects.Any(p => p.Id == f.ProjectId));
        }

        if (filter.Status.HasValue)
        {
            query = query.Where(f => f.Status == filter.Status.Value);
        }

        if (filter.Severity.HasValue)
        {
            query = query.Where(f => f.Severity == filter.Severity.Value);
        }

        if (filter.Type.HasValue)
        {
            query = query.Where(f => f.Type == filter.Type.Value);
        }

        if (filter.IsKev.HasValue)
        {
            query = query.Where(f => f.IsKev == filter.IsKev.Value);
        }

        if (reachabilityFilter is not null)
        {
            query = reachabilityFilter.Apply(query);
        }

        if (scopeFilter is not null)
        {
            query = scopeFilter.Apply(query, db);
        }

        if (filter.Unconfirmed.HasValue)
        {
            query = query.Where(f => f.IsUnconfirmed == filter.Unconfirmed.Value);
        }

        if (componentIds is { Length: > 0 })
        {
            query = query.Where(f => f.Components.Any(fc => componentIds.Contains(fc.ComponentId)));
        }

        if (!string.IsNullOrWhiteSpace(filter.Solution))
        {
            var sol = filter.Solution.Trim();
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

        if (filter.MinEpss.HasValue)
        {
            query = query.Where(f => f.EpssScore != null && f.EpssScore >= filter.MinEpss.Value);
        }

        if (filter.FixableOnly == true)
        {
            query = query.Where(f => f.FixedVersion != null && f.FixedVersion != "");
        }

        if (filter.HasWorkItem == true)
        {
            query = query.Where(f => f.WorkItemId != null && f.WorkItemId != "");
        }
        else if (filter.HasWorkItem == false)
        {
            query = query.Where(f => f.WorkItemId == null || f.WorkItemId == "");
        }

        if (filter.GroupId.HasValue)
        {
            query = query.Where(f => f.Project.GroupId == filter.GroupId.Value);
        }

        if (!string.IsNullOrWhiteSpace(filter.Team))
        {
            var teamPattern = $"%{IngestionReadEndpoints.EscapeLike(filter.Team.Trim())}%";
            query = query.Where(f => f.Project.OwnerTeam != null && EF.Functions.ILike(f.Project.OwnerTeam, teamPattern, "\\"));
        }

        if (filter.Tier.HasValue)
        {
            query = query.Where(f => f.Project.CriticalityTier == filter.Tier.Value);
        }

        if (filter.ProjectId.HasValue)
        {
            query = query.Where(f => f.ProjectId == filter.ProjectId.Value);
        }

        if (!string.IsNullOrWhiteSpace(filter.Search))
        {
            var pattern = $"%{IngestionReadEndpoints.EscapeLike(filter.Search.Trim())}%";
            query = query.Where(f =>
                EF.Functions.ILike(f.ExternalId, pattern, "\\") ||
                EF.Functions.ILike(f.Package.Name, pattern, "\\") ||
                EF.Functions.ILike(f.Project.Name, pattern, "\\") ||
                EF.Functions.ILike(f.Project.Slug, pattern, "\\"));
        }

        SlaHistory? policies = null;
        if (filter.OverdueSlaOnly == true)
        {
            // CLI suppression alone does not suspend an obligation.
            var candidates = await query.Where(f => f.Status != FindingStatus.Resolved)
                .Select(f => new { f.Id, f.ProjectId, f.Project.CriticalityTier, f.Severity, f.IsKev,
                    f.Reachability, f.Status, f.FirstSeenAt }).ToListAsync(ct);
            var overdue = new List<Guid>();
            policies = await SlaHistory.LoadAsync(db, ct, candidates.Select(f => f.Id).ToArray());
            foreach (var f in candidates)
            {
                if (policies.Evaluate(f.Id, f.ProjectId, f.CriticalityTier, f.Severity, f.IsKev,
                    f.Reachability, f.Status, f.FirstSeenAt, now)?.Status == SlaStatus.Breached)
                    overdue.Add(f.Id);
            }
            query = query.Where(f => overdue.Contains(f.Id));
        }

        return (query, policies, null);
    }

    private static async Task<List<GlobalFindingListItem>> LoadFindingsAsync(
        TrombaDbContext db, IQueryable<Finding> query, SlaHistory? policies, DateTimeOffset now, CancellationToken ct)
    {
        var rows = await query
            .Select(f => new
            {
                f.Id,
                f.ProjectId,
                ProjectSlug = f.Project.Slug,
                ProjectName = f.Project.Name,
                ProjectCriticalityTier = f.Project.CriticalityTier,
                ProjectGroupName = f.Project.Group != null ? f.Project.Group.Name : null,
                ProjectOwnerTeam = f.Project.OwnerTeam,
                f.PackageId,
                f.Package.Ecosystem,
                PackageName = f.Package.Name,
                PackageVersion = f.Package.Version,
                PackageLicense = EffectiveLicense.Resolve(null, f.Package.License, f.Package.IdentifiedLicense),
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
                f.SeveritySource,
            })
            .ToListAsync(ct);

        var pageFindingIds = rows.Select(f => f.Id).ToArray();
        policies ??= await SlaHistory.LoadAsync(db, ct, pageFindingIds);
        var scopes = await DependencyScopeLookup.LoadAsync(
            db, rows.Select(r => r.ProjectId).ToArray(), rows.Select(r => r.PackageId).ToArray(), ct);
        var findingComponents = await ProjectComponentEndpoints.LoadFindingComponentsAsync(db, pageFindingIds, ct);
        var suppressions = await FindingSuppressionLookup.LoadAsync(db, rows.Select(r => r.ProjectId), now, ct);

        return rows.Select(r =>
        {
            var scopeEntry = DependencyScopeLookup.Get(scopes, r.ProjectId, r.PackageId);
            var sla = policies.Evaluate(r.Id, r.ProjectId, r.ProjectCriticalityTier, r.Severity, r.IsKev,
                r.Reachability, r.Status, r.FirstSeenAt, now);
            var ageDays = Math.Max(0, (int)Math.Floor((now - r.FirstSeenAt).TotalDays));
            var (comps, compCount) = findingComponents.TryGetValue(r.Id, out var cInfo) ? cInfo : ((IReadOnlyList<FindingComponentRef>)[], 0);

            return new GlobalFindingListItem(
                Id: r.Id,
                ProjectId: r.ProjectId,
                ProjectSlug: r.ProjectSlug,
                ProjectName: r.ProjectName,
                ProjectCriticalityTier: r.ProjectCriticalityTier,
                ProjectGroupName: r.ProjectGroupName,
                ProjectOwnerTeam: r.ProjectOwnerTeam,
                PackageId: r.PackageId,
                Ecosystem: r.Ecosystem,
                PackageName: r.PackageName,
                PackageVersion: r.PackageVersion,
                PackageLicense: r.PackageLicense,
                Type: r.Type,
                ExternalId: r.ExternalId,
                Severity: r.Severity,
                FixedVersion: r.FixedVersion,
                EpssScore: r.EpssScore,
                IsKev: r.IsKev,
                Status: r.Status,
                FirstSeenAt: r.FirstSeenAt,
                LastSeenAt: r.LastSeenAt,
                WorkItemId: r.WorkItemId,
                WorkItemProvider: r.WorkItemProvider,
                WorkItemUrl: r.WorkItemUrl,
                SlaDueAt: sla?.DueAt,
                IsOverdueSla: sla?.Status == SlaStatus.Breached,
                AgeDays: ageDays,
                Reachability: ReachabilityRollup.ToContract(r.Reachability, r.ReachabilityLevel, r.ReachabilitySymbols, r.ReachabilityEvidence, r.ReachabilityReason, r.ReachabilitySourceRevision, r.ReachabilityAnalyzedAt),
                Scope: scopeEntry.Scope,
                IsExcluded: scopeEntry.Excluded,
                IsUnconfirmed: r.IsUnconfirmed,
                Sla: sla,
                IsNonProduction: r.IsNonProduction,
                Components: comps,
                ComponentCount: compCount,
                Suppression: suppressions.Get(r.ProjectId, r.Type, r.ExternalId, r.Aliases, r.Ecosystem, r.PackageName, r.PackageVersion),
                SeveritySource: r.SeveritySource);
        }).ToList();
    }

    /// <summary>
    /// Each project lands in exactly one bucket, worst first: failed, partial, a filtered or split view, complete, or never
    /// reported. A project that can look clean only because the assessment did not look at everything shows up here.
    /// </summary>
    private static async Task<AssessmentHealth> BuildAssessmentHealthAsync(
        IReadOnlyList<Project> projects,
        IReadOnlyDictionary<Guid, int> unconfirmedByProject,
        int limit,
        TrombaDbContext db,
        CancellationToken ct)
    {
        int complete = 0, partial = 0, failed = 0, filtered = 0, notReported = 0;
        var incomplete = new List<(Project Project, int Rank)>();
        foreach (var project in projects)
        {
            var status = project.BaselineAssessmentStatus;
            var view = project.BaselineReportView;
            var viewIncomplete = AssessmentRules.IsIncomplete(null, view);
            if (status == AssessmentStatus.Failed) { failed++; incomplete.Add((project, 0)); }
            else if (status == AssessmentStatus.Partial) { partial++; incomplete.Add((project, 1)); }
            else if (viewIncomplete) { filtered++; incomplete.Add((project, 2)); }
            else if (status == AssessmentStatus.Complete) complete++;
            else notReported++;
        }

        var top = incomplete
            .OrderBy(x => x.Rank)
            .ThenByDescending(x => unconfirmedByProject.GetValueOrDefault(x.Project.Id, 0))
            .ThenBy(x => x.Project.Name, StringComparer.OrdinalIgnoreCase)
            .Take(limit)
            .ToList();

        var scanIds = top.Where(x => x.Project.BaselineScanId is not null).Select(x => x.Project.BaselineScanId!.Value).ToArray();
        var assessedAt = scanIds.Length == 0
            ? new Dictionary<Guid, DateTimeOffset>()
            : await db.Scans.AsNoTracking().Where(sc => scanIds.Contains(sc.Id)).ToDictionaryAsync(sc => sc.Id, sc => sc.ScannedAt, ct);

        var items = top.Select(x => new IncompleteAssessmentItem(
            x.Project.Id,
            x.Project.Slug,
            x.Project.Name,
            x.Project.BaselineAssessmentStatus,
            x.Project.BaselineReportView,
            x.Project.BaselineScanId is { } id && assessedAt.TryGetValue(id, out var at) ? at : null,
            unconfirmedByProject.GetValueOrDefault(x.Project.Id, 0))).ToList();

        return new AssessmentHealth(
            complete, partial, failed, filtered, notReported,
            incomplete.Count,
            unconfirmedByProject.Values.Sum(),
            items);
    }

    private static FindingSeverityCounts CountSeverities(IEnumerable<FindingSnapshot> findings)
    {
        int crit = 0, high = 0, med = 0, low = 0, unk = 0;
        foreach (var f in findings)
        {
            switch (f.Severity)
            {
                case FindingSeverity.Critical: crit++; break;
                case FindingSeverity.High: high++; break;
                case FindingSeverity.Medium: med++; break;
                case FindingSeverity.Low: low++; break;
                default: unk++; break;
            }
        }

        return new FindingSeverityCounts(
            Total: crit + high + med + low + unk,
            Critical: crit,
            High: high,
            Medium: med,
            Low: low,
            Unknown: unk);
    }

    private static FindingSeverityCounts SumCounts(IEnumerable<FindingSeverityCounts> list)
    {
        int crit = 0, high = 0, med = 0, low = 0, unk = 0;
        foreach (var c in list)
        {
            crit += c.Critical;
            high += c.High;
            med += c.Medium;
            low += c.Low;
            unk += c.Unknown;
        }

        return new FindingSeverityCounts(
            Total: crit + high + med + low + unk,
            Critical: crit,
            High: high,
            Medium: med,
            Low: low,
            Unknown: unk);
    }

    private static double? AverageMttrHours(IEnumerable<SlaIssue> resolved)
    {
        var durations = resolved
            .Select(f => Math.Max(0.0, (f.Clock.ResolvedAt!.Value - f.Clock.FirstSeenAt).TotalHours))
            .ToList();

        return durations.Count == 0 ? null : Math.Round(durations.Average(), 1);
    }

    /// <summary>The first UTC day of the window, today included.</summary>
    private static DateTimeOffset TrendStart(int windowDays, DateTimeOffset now) =>
        new(now.UtcDateTime.Date.AddDays(1 - windowDays), TimeSpan.Zero);

    private static IReadOnlyList<BurnDownTrendPoint> BuildTrendPoints(
        IReadOnlyList<FindingSnapshot> findings,
        IReadOnlyList<SlaIssue> resolutions,
        int windowDays,
        DateTimeOffset now)
    {
        var stepDays = windowDays switch
        {
            <= 30 => 1,
            <= 90 => 3,
            _ => 6,
        };

        var todayStart = new DateTimeOffset(now.Year, now.Month, now.Day, 0, 0, 0, TimeSpan.Zero);
        var startDay = TrendStart(windowDays, now);
        var points = new List<BurnDownTrendPoint>();
        var fixes = resolutions.ToDictionary(r => r.FindingId, r => r.Clock.ResolvedAt);

        for (var cursor = startDay; cursor <= todayStart; cursor = cursor.AddDays(stepDays))
        {
            var bucketEnd = cursor.AddDays(stepDays);
            if (bucketEnd > todayStart.AddDays(1))
            {
                bucketEnd = todayStart.AddDays(1);
            }

            int crit = 0, high = 0, med = 0, low = 0, unk = 0;
            var newCount = 0;
            var resolvedCount = resolutions.Count(r => r.Clock.ResolvedAt >= cursor && r.Clock.ResolvedAt < bucketEnd);

            foreach (var f in findings)
            {
                if (f.FirstSeenAt >= cursor && f.FirstSeenAt < bucketEnd)
                {
                    newCount++;
                }

                var wasActiveAtEnd = f.FirstSeenAt < bucketEnd &&
                    (f.Status == FindingStatus.Open ||
                     (f.Status == FindingStatus.Resolved && fixes.GetValueOrDefault(f.Id) >= bucketEnd));

                if (!wasActiveAtEnd)
                {
                    continue;
                }

                switch (f.Severity)
                {
                    case FindingSeverity.Critical: crit++; break;
                    case FindingSeverity.High: high++; break;
                    case FindingSeverity.Medium: med++; break;
                    case FindingSeverity.Low: low++; break;
                    default: unk++; break;
                }
            }

            var labelDate = bucketEnd.AddDays(-1).ToString("yyyy-MM-dd");
            points.Add(new BurnDownTrendPoint(
                Date: labelDate,
                OpenTotal: crit + high + med + low + unk,
                OpenCritical: crit,
                OpenHigh: high,
                OpenMedium: med,
                OpenLow: low,
                NewFindings: newCount,
                ResolvedFindings: resolvedCount));
        }

        return points;
    }

    private sealed record FindingSnapshot(
        Guid Id,
        Guid ProjectId,
        Guid PackageId,
        string Ecosystem,
        string PackageName,
        string PackageVersion,
        FindingType Type,
        string ExternalId,
        FindingSeverity Severity,
        string? FixedVersion,
        decimal? EpssScore,
        bool IsKev,
        FindingStatus Status,
        DateTimeOffset FirstSeenAt,
        DateTimeOffset LastSeenAt,
        bool IsUnconfirmed,
        ReachabilityStatus? Reachability,
        bool IsNonProduction);

    private sealed class TupleIgnoreCaseComparer : IEqualityComparer<(string Ecosystem, string PackageName)>
    {
        public bool Equals((string Ecosystem, string PackageName) x, (string Ecosystem, string PackageName) y) =>
            string.Equals(x.Ecosystem, y.Ecosystem, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(x.PackageName, y.PackageName, StringComparison.OrdinalIgnoreCase);

        public int GetHashCode((string Ecosystem, string PackageName) obj) =>
            HashCode.Combine(
                StringComparer.OrdinalIgnoreCase.GetHashCode(obj.Ecosystem),
                StringComparer.OrdinalIgnoreCase.GetHashCode(obj.PackageName));
    }
}
