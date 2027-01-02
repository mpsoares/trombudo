using TrombaPortal.Modules.Ingestion.Services;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Assessments;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;
using TrombaPortal.Infrastructure.Health;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Modules.Ingestion.Endpoints;

namespace TrombaPortal.Modules.Ingestion.Reporting;

public static class ReportModelBuilder
{
    public static async Task<ReportModel> BuildAsync(
        string reportType,
        ReportScope scope,
        string requestedBy,
        TrombaDbContext db,
        CancellationToken ct,
        string? format = null)
    {
        var now = DateTimeOffset.UtcNow;
        var projectsQuery = db.Projects
            .AsNoTracking()
            .Include(p => p.Group)
            .Where(p => !p.IsArchived);

        if (scope.ProjectId.HasValue)
            projectsQuery = projectsQuery.Where(p => p.Id == scope.ProjectId.Value);
        if (scope.GroupId.HasValue)
            projectsQuery = projectsQuery.Where(p => p.GroupId == scope.GroupId.Value);
        if (scope.Tier.HasValue)
            projectsQuery = projectsQuery.Where(p => p.CriticalityTier == scope.Tier.Value);
        if (!string.IsNullOrWhiteSpace(scope.Team))
        {
            var pattern = $"%{IngestionReadEndpoints.EscapeLike(scope.Team.Trim())}%";
            projectsQuery = projectsQuery.Where(p => p.OwnerTeam != null && EF.Functions.ILike(p.OwnerTeam, pattern, "\\"));
        }

        var projects = await projectsQuery.OrderBy(p => p.Name).ToListAsync(ct);
        var projectIds = projects.Select(p => p.Id).ToList();
        var singleProject = scope.ProjectId.HasValue ? projects.FirstOrDefault() : null;

        Scan? baselineScan = null;
        if (singleProject is not null)
        {
            baselineScan = singleProject.BaselineScanId is { } scanId
                ? await db.Scans.AsNoTracking().FirstOrDefaultAsync(s => s.Id == scanId, ct)
                : await db.Scans.AsNoTracking()
                    .Where(s => s.ProjectId == singleProject.Id)
                    .OrderByDescending(s => s.ScannedAt)
                    .FirstOrDefaultAsync(ct);
        }

        // Scope label & applied filters
        var filters = new Dictionary<string, string>(StringComparer.Ordinal);
        var scopeParts = new List<string>();
        if (singleProject is not null)
        {
            scopeParts.Add($"Project: {singleProject.Name} ({singleProject.Slug})");
            filters["project"] = singleProject.Slug;
        }
        else if (scope.ProjectId.HasValue)
        {
            scopeParts.Add($"Project: {scope.ProjectId.Value}");
            filters["projectId"] = scope.ProjectId.Value.ToString();
        }
        if (scope.GroupId.HasValue)
        {
            var groupName = projects.FirstOrDefault()?.Group?.Name
                ?? await db.ProjectGroups.AsNoTracking().Where(g => g.Id == scope.GroupId.Value).Select(g => g.Name).FirstOrDefaultAsync(ct)
                ?? scope.GroupId.Value.ToString();
            scopeParts.Add($"Group: {groupName}");
            filters["group"] = groupName;
        }
        if (scope.Tier.HasValue)
        {
            scopeParts.Add($"Tier: {scope.Tier.Value}");
            filters["tier"] = scope.Tier.Value.ToString();
        }
        if (!string.IsNullOrWhiteSpace(scope.Team))
        {
            scopeParts.Add($"Team: {scope.Team.Trim()}");
            filters["team"] = scope.Team.Trim();
        }
        if (scope.Status.HasValue) filters["status"] = scope.Status.Value.ToString();
        if (scope.Severity.HasValue) filters["severity"] = scope.Severity.Value.ToString();
        if (scope.IsKev is { } isKev) filters[isKev ? "kevOnly" : "excludeKev"] = "true";
        if (!scope.IncludeDev) filters["includeDev"] = "false";
        if (!scope.IncludeTest) filters["includeTest"] = "false";
        if (!scope.IncludeExcluded) filters["includeExcluded"] = "false";
        if (scope.Days.HasValue) filters["windowDays"] = scope.Days.Value.ToString();

        var scopeLabel = scopeParts.Count == 0 ? "Entire Organization" : string.Join(" · ", scopeParts);
        var title = singleProject is not null
            ? $"{ReportTypes.DisplayName(reportType)} · {singleProject.Name}"
            : $"{ReportTypes.DisplayName(reportType)} · {scopeLabel}";

        // Load dependencies for scoped projects
        var depRows = projectIds.Count == 0
            ? []
            : await db.ProjectDependencies.AsNoTracking()
                .Where(d => projectIds.Contains(d.ProjectId))
                .OrderBy(d => d.Project.Slug)
                .ThenBy(d => d.Package.Ecosystem)
                .ThenBy(d => d.Package.Name)
                .ThenBy(d => d.Package.Version)
                .Select(d => new
                {
                    d.ProjectId,
                    ProjectSlug = d.Project.Slug,
                    d.PackageId,
                    d.Package.Ecosystem,
                    PackageName = d.Package.Name,
                    PackageVersion = d.Package.Version,
                    EffectiveLicense = EffectiveLicense.Resolve(d.License, d.Package.License, d.Package.IdentifiedLicense),
                    ReportedLicense = d.License,
                    PackageLicense = d.Package.License,
                    PackageLicenseSource = d.Package.LicenseSource,
                    d.Package.IdentifiedLicense,
                    d.LicenseSource,
                    d.IsTransitive,
                    d.IsDev,
                    d.IsTestProject,
                    d.IsExcluded,
                    d.Hashes,
                    d.DependencyPath,
                    d.Obligations,
                    d.CurationStatus,
                    d.CurationReviewBy,
                    d.CurationExpires,
                    d.LicenseTextSha256,
                    d.NoticeTextSha256
                })
                .ToListAsync(ct);

        var depByKey = depRows.ToDictionary(d => (d.ProjectId, d.PackageId));

        // Load policies (global + scoped projects)
        var policies = await db.LicensePolicies.AsNoTracking()
            .Where(lp => lp.ProjectId == null || projectIds.Contains(lp.ProjectId.Value))
            .ToListAsync(ct);
        var globalPolicies = policies
            .Where(p => p.ProjectId == null)
            .ToDictionary(p => p.SpdxId, p => p.Decision, StringComparer.OrdinalIgnoreCase);
        var projectPolicies = policies
            .Where(p => p.ProjectId.HasValue)
            .GroupBy(p => p.ProjectId!.Value)
            .ToDictionary(
                g => g.Key,
                g => g.ToDictionary(p => p.SpdxId, p => p.Decision, StringComparer.OrdinalIgnoreCase));

        string ResolvePolicy(Guid projectId, string? license)
        {
            if (string.IsNullOrWhiteSpace(license) || license.Equals("NOASSERTION", StringComparison.OrdinalIgnoreCase))
                return "ReviewRequired";
            if (projectPolicies.TryGetValue(projectId, out var projMap) && projMap.TryGetValue(license, out var pDec))
                return pDec.ToString();
            if (globalPolicies.TryGetValue(license, out var gDec))
                return gDec.ToString();
            return "Unclassified";
        }

        // Load upstream license/notice texts only when building license-compliance reports
        var licenseTexts = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (reportType == ReportTypes.LicenseCompliance && depRows.Count > 0)
        {
            var hashes = depRows
                .SelectMany(d => new[] { d.LicenseTextSha256, d.NoticeTextSha256 })
                .Where(h => !string.IsNullOrWhiteSpace(h))
                .Select(h => h!.Trim().ToLowerInvariant())
                .Distinct()
                .ToList();
            if (hashes.Count > 0)
            {
                licenseTexts = await db.LicenseTexts.AsNoTracking()
                    .Where(t => hashes.Contains(t.Sha256))
                    .ToDictionaryAsync(t => t.Sha256.Trim(), t => t.Content, StringComparer.OrdinalIgnoreCase, ct);
            }
        }

        // Load suppressions (for VEX parity + compliance register)
        var suppressionsQuery = db.Suppressions.AsNoTracking().Include(s => s.Project).AsQueryable();
        if (scope.ProjectId.HasValue || scope.GroupId.HasValue || scope.Tier.HasValue || !string.IsNullOrWhiteSpace(scope.Team))
        {
            suppressionsQuery = suppressionsQuery.Where(s => s.ProjectId == null || projectIds.Contains(s.ProjectId.Value));
        }
        var suppressionEntities = await suppressionsQuery.OrderByDescending(s => s.ExpiresAt).ToListAsync(ct);

        var suppressionItems = suppressionEntities.Select(s => new ReportSuppressionItem(
            s.Id,
            s.Project?.Slug ?? "Global",
            s.TargetType.ToString(),
            s.TargetValue,
            SuppressionTaxonomy.ToVexKind(s.ReasonType),
            s.Justification,
            s.Status.ToString(),
            s.Requester,
            s.ReviewedBy,
            s.ExpiresAt)).ToList();

        var activeApprovedSuppressions = suppressionEntities
            .Where(s => s.Status == SuppressionStatus.Approved && s.ExpiresAt > now)
            .ToList();

        // Only an approval in effect makes a finding an accepted risk; requests and past decisions do not.
        var acceptedRisks = new FindingSuppressionLookup(activeApprovedSuppressions, now);

        // Load findings for scoped projects
        var findingsQuery = db.Findings.AsNoTracking()
            .Where(f => projectIds.Contains(f.ProjectId));
        if (scope.Status.HasValue) findingsQuery = findingsQuery.Where(f => f.Status == scope.Status.Value);
        if (scope.Severity.HasValue) findingsQuery = findingsQuery.Where(f => f.Severity == scope.Severity.Value);
        if (scope.IsKev.HasValue) findingsQuery = findingsQuery.Where(f => f.IsKev == scope.IsKev.Value);

        var findingRows = projectIds.Count == 0
            ? []
            : await findingsQuery
                .OrderByDescending(f => f.IsKev)
                .ThenByDescending(f =>
                    f.Severity == FindingSeverity.Critical ? 5 :
                    f.Severity == FindingSeverity.High ? 4 :
                    f.Severity == FindingSeverity.Medium ? 3 :
                    f.Severity == FindingSeverity.Low ? 2 : 1)
                .ThenBy(f => f.FirstSeenAt)
                .Select(f => new
                {
                    f.Id,
                    f.ProjectId,
                    ProjectSlug = f.Project.Slug,
                    ProjectName = f.Project.Name,
                    ProjectTier = f.Project.CriticalityTier,
                    f.PackageId,
                    f.Package.Ecosystem,
                    PackageName = f.Package.Name,
                    PackageVersion = f.Package.Version,
                    PackageLicense = EffectiveLicense.Resolve(null, f.Package.License, f.Package.IdentifiedLicense),
                    f.Type,
                    f.ExternalId,
                    f.Severity,
                    f.SeveritySource,
                    f.Status,
                    f.Summary,
                    f.CvssScore,
                    f.FixedVersion,
                    f.EpssScore,
                    f.IsKev,
                    f.Reachability,
                    f.ReachabilityLevel,
                    f.ReachabilityEvidence,
                    f.WorkItemId,
                    f.WorkItemProvider,
                    f.WorkItemUrl,
                    f.FirstSeenAt,
                    f.Aliases
                })
                .ToListAsync(ct);

        var isInteractive = string.Equals(format, ReportFormats.InteractiveHtml, StringComparison.OrdinalIgnoreCase);
        var findingIds = findingRows.Select(f => f.Id).ToArray();
        var slaHistory = await SlaHistory.LoadAsync(db, ct, findingIds);
        var componentPaths = reportType == ReportTypes.Technical ? await SarifParts.LoadPathsAsync(db, findingIds, ct) : null;

        // Load rich component details (with per-component dependencyPath) & package health for interactive reports.
        Dictionary<Guid, List<ReportFindingComponentInfo>>? findingComponentDetails = null;
        Dictionary<(Guid ProjectId, Guid PackageId), List<string>>? licenseComponentPaths = null;
        Dictionary<Guid, List<string>>? healthSignalsByPackage = null;
        List<ReportPackageHealthItem>? reportPackageHealth = null;

        if (isInteractive && projectIds.Count > 0)
        {
            if (reportType == ReportTypes.Technical && findingIds.Length > 0)
            {
                var fcRows = await db.FindingComponents.AsNoTracking()
                    .Where(fc => findingIds.Contains(fc.FindingId) && fc.Component.Status == ComponentStatus.Active)
                    .Select(fc => new
                    {
                        fc.FindingId,
                        fc.Finding.PackageId,
                        fc.ComponentId,
                        fc.Component.Path,
                        fc.Component.Name,
                        Classification = fc.Component.EffectiveClassification,
                        fc.IsDirect
                    })
                    .ToListAsync(ct);

                var compIds = fcRows.Select(r => r.ComponentId).Distinct().ToArray();
                var compDepPaths = compIds.Length == 0
                    ? new Dictionary<(Guid ComponentId, Guid PackageId), string[]?>()
                    : (await db.ComponentDependencies.AsNoTracking()
                        .Where(cd => compIds.Contains(cd.ComponentId) && cd.DependencyPath != null)
                        .Select(cd => new { cd.ComponentId, cd.PackageId, cd.DependencyPath })
                        .ToListAsync(ct))
                        .ToDictionary(x => (x.ComponentId, x.PackageId), x => x.DependencyPath);

                findingComponentDetails = fcRows
                    .GroupBy(r => r.FindingId)
                    .ToDictionary(
                        g => g.Key,
                        g => g.OrderBy(r => r.Path, StringComparer.OrdinalIgnoreCase)
                            .Select(r =>
                            {
                                compDepPaths.TryGetValue((r.ComponentId, r.PackageId), out var depPath);
                                return new ReportFindingComponentInfo(
                                    r.Path,
                                    r.Name,
                                    r.Classification.ToString(),
                                    r.IsDirect,
                                    depPath);
                            })
                            .ToList());
            }

            if (reportType == ReportTypes.LicenseCompliance && depRows.Count > 0)
            {
                var cdRows = await db.ComponentDependencies.AsNoTracking()
                    .Where(cd => projectIds.Contains(cd.Component.ProjectId)
                        && cd.Component.Status == ComponentStatus.Active
                        && cd.Component.Path != "")
                    .Select(cd => new { cd.Component.ProjectId, cd.PackageId, cd.Component.Path })
                    .ToListAsync(ct);

                licenseComponentPaths = cdRows
                    .GroupBy(r => (r.ProjectId, r.PackageId))
                    .ToDictionary(
                        g => g.Key,
                        g => g.Select(r => r.Path).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(p => p, StringComparer.OrdinalIgnoreCase).ToList());
            }

            if (reportType == ReportTypes.Technical && depRows.Count > 0)
            {
                var healthSettings = await db.PackageHealthSettings.AsNoTracking().FirstOrDefaultAsync(ct);
                var abandonedDays = healthSettings?.AbandonedAfterDays ?? PackageHealthRules.DefaultAbandonedAfterDays;
                var pkgIds = depRows.Select(d => d.PackageId).Distinct().ToArray();

                var healthRows = !(healthSettings?.Enabled ?? PackageHealthRules.DefaultEnabled) ? [] : await db.PackageHealth.AsNoTracking()
                    .Where(h => pkgIds.Contains(h.PackageId))
                    .ToListAsync(ct);

                healthSignalsByPackage = new Dictionary<Guid, List<string>>();
                var healthByPkg = new Dictionary<Guid, (List<string> Signals, PackageHealth Row)>();
                foreach (var h in healthRows)
                {
                    var sigs = PackageHealthRules.Signals(h, now, abandonedDays).Select(s => s.ToString()).ToList();
                    if (sigs.Count > 0)
                    {
                        healthSignalsByPackage[h.PackageId] = sigs;
                        healthByPkg[h.PackageId] = (sigs, h);
                    }
                }

                if (healthByPkg.Count > 0)
                {
                    reportPackageHealth = depRows
                        .Where(d => healthByPkg.ContainsKey(d.PackageId))
                        .Select(d =>
                        {
                            var (sigs, row) = healthByPkg[d.PackageId];
                            return new ReportPackageHealthItem(
                                d.ProjectSlug,
                                d.Ecosystem,
                                d.PackageName,
                                d.PackageVersion,
                                sigs,
                                row.DeprecationMessage,
                                row.AlternativePackage,
                                row.TyposquatOf,
                                row.LatestPublishedAt);
                        })
                        .ToList();
                }
            }
        }

        var technicalFindings = new List<ReportTechnicalFinding>(findingRows.Count);
        foreach (var f in findingRows)
        {
            depByKey.TryGetValue((f.ProjectId, f.PackageId), out var dep);
            var isDev = dep?.IsDev;
            var isTest = dep?.IsTestProject ?? false;
            var isExcluded = dep?.IsExcluded ?? false;

            if (!scope.IncludeDev && isDev == true) continue;
            if (!scope.IncludeTest && isTest) continue;
            if (!scope.IncludeExcluded && isExcluded) continue;

            var depScope = AssessmentRules.Classify(isDev, isTest);
            var sla = slaHistory.Evaluate(f.Id, f.ProjectId, f.ProjectTier, f.Severity, f.IsKev, f.Reachability, f.Status, f.FirstSeenAt, now);
            var vex = acceptedRisks.Find(f.ProjectId, f.Type, f.ExternalId, f.Aliases, f.Ecosystem, f.PackageName, f.PackageVersion);
            var reachabilityLabel = f.Reachability switch
            {
                ReachabilityStatus.Reachable => "reachable",
                ReachabilityStatus.Unreachable => "unreachable",
                _ => "unknown"
            };

            technicalFindings.Add(new ReportTechnicalFinding(
                f.Id,
                f.ProjectId,
                f.ProjectSlug,
                f.ProjectName,
                f.Ecosystem,
                f.PackageName,
                f.PackageVersion,
                dep?.EffectiveLicense ?? f.PackageLicense,
                f.Type.ToString(),
                f.ExternalId,
                f.Severity.ToString(),
                f.Status.ToString(),
                f.FixedVersion,
                f.EpssScore,
                f.IsKev,
                reachabilityLabel,
                f.ReachabilityLevel?.ToString(),
                isDev,
                isTest,
                isExcluded,
                depScope.ToString(),
                vex is null ? null : SuppressionTaxonomy.ToVexKind(vex.ReasonType),
                vex?.Justification,
                vex?.ExpiresAt,
                sla?.Status.ToString(),
                sla?.DueAt,
                f.WorkItemId,
                f.FirstSeenAt,
                componentPaths?[f.Id].ToList(),
                f.WorkItemProvider,
                f.WorkItemUrl,
                f.Aliases.Length > 0 ? f.Aliases : null,
                f.Summary,
                f.CvssScore,
                f.SeveritySource?.ToString(),
                findingComponentDetails is not null && findingComponentDetails.TryGetValue(f.Id, out var cDetails) ? cDetails : null,
                dep?.DependencyPath,
                healthSignalsByPackage is not null && healthSignalsByPackage.TryGetValue(f.PackageId, out var hSigs) ? hSigs : null,
                f.ReachabilityEvidence is { Length: > 0 } ? f.ReachabilityEvidence : null));
        }

        // License inventory & SBOM items (filtered by scope dependency flags)
        var filteredDeps = depRows.Where(d =>
            (scope.IncludeDev || d.IsDev != true)
            && (scope.IncludeTest || !d.IsTestProject)
            && (scope.IncludeExcluded || !d.IsExcluded)).ToList();

        var licenseItems = filteredDeps.Select(d =>
        {
            var lic = string.IsNullOrWhiteSpace(d.EffectiveLicense) ? "NOASSERTION" : d.EffectiveLicense!;
            var licText = d.LicenseTextSha256 is not null && licenseTexts.TryGetValue(d.LicenseTextSha256.Trim(), out var lt) ? lt : null;
            var notText = d.NoticeTextSha256 is not null && licenseTexts.TryGetValue(d.NoticeTextSha256.Trim(), out var nt) ? nt : null;
            List<string>? licComps = null;
            licenseComponentPaths?.TryGetValue((d.ProjectId, d.PackageId), out licComps);
            return new ReportLicenseItem(
                d.ProjectSlug,
                d.Ecosystem,
                d.PackageName,
                d.PackageVersion,
                lic,
                EffectiveLicense.Source(d.ReportedLicense, d.LicenseSource, d.PackageLicense, d.PackageLicenseSource, d.IdentifiedLicense),
                ResolvePolicy(d.ProjectId, lic),
                d.Obligations ?? LicenseObligations.For(d.EffectiveLicense),
                d.CurationStatus?.ToString(),
                d.CurationReviewBy,
                d.CurationExpires,
                d.IsTransitive,
                AssessmentRules.Classify(d.IsDev, d.IsTestProject).ToString(),
                licText,
                notText,
                licComps);
        }).ToList();

        var sbomItems = filteredDeps.Select(d => new ReportSbomItem(
            d.ProjectSlug,
            d.Ecosystem,
            d.PackageName,
            d.PackageVersion,
            d.EffectiveLicense,
            d.IsTransitive,
            d.IsDev,
            d.IsTestProject,
            d.IsExcluded,
            AssessmentRules.Classify(d.IsDev, d.IsTestProject).ToString(),
            d.Hashes ?? [])).ToList();

        // Executive section (reuses DashboardAndTriageEndpoints.BuildOverviewAsync)
        ReportExecutiveSection? executive = null;
        int? healthScore;
        string? healthGrade;
        int resolvedInWindow;
        double? overallMttrHours;

        if (reportType == ReportTypes.Executive)
        {
            var overview = await DashboardAndTriageEndpoints.BuildOverviewAsync(
                scope.Days, scope.StaleDays, scope.GroupId, scope.Team, scope.Tier, db, ct, scope.ProjectId, complete: true);
            healthScore = overview.HealthScore;
            healthGrade = overview.HealthGrade;
            resolvedInWindow = overview.SlaMetrics.ResolvedInWindowCount;
            overallMttrHours = overview.SlaMetrics.OverallMttrHours;

            var hotspotMeta = isInteractive
                ? findingRows
                    .Where(f => f.Status == FindingStatus.Open && f.Type == FindingType.Vulnerability)
                    .GroupBy(f => f.ExternalId, StringComparer.OrdinalIgnoreCase)
                    .ToDictionary(
                        g => g.Key,
                        g => (
                            Aliases: g.SelectMany(x => x.Aliases).Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
                            Summary: g.Select(x => x.Summary).FirstOrDefault(s => !string.IsNullOrWhiteSpace(s)),
                            MaxCvss: g.Where(x => x.CvssScore.HasValue).Select(x => x.CvssScore!.Value).DefaultIfEmpty(-1m).Max(),
                            Projects: g.Select(x => x.ProjectSlug).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(s => s, StringComparer.OrdinalIgnoreCase).ToList()
                        ),
                        StringComparer.OrdinalIgnoreCase)
                : null;

            executive = new ReportExecutiveSection(
                overview.WindowDays,
                overview.FixableOpenCount,
                overview.Trend.Select(t => new ReportTrendPoint(t.Date, t.OpenTotal, t.NewFindings, t.ResolvedFindings)).ToList(),
                overview.QuickWins.Select(q => new ReportQuickWin(
                    q.Ecosystem, q.PackageName, q.RecommendedVersion, q.AffectedProjectsCount,
                    q.TotalFindingsResolved, q.CriticalResolved, q.KevResolved)).ToList(),
                overview.BlastRadiusHotspots.Select(h =>
                {
                    if (hotspotMeta is not null && hotspotMeta.TryGetValue(h.ExternalId, out var meta))
                    {
                        return new ReportHotspot(
                            h.ExternalId, h.Severity.ToString(), h.IsKev, h.MaxEpssScore,
                            h.AffectedProjectsCount, h.OpenFindingCount, h.PackageNames,
                            meta.Aliases.Count > 0 ? meta.Aliases : null,
                            meta.Summary,
                            meta.MaxCvss >= 0m ? meta.MaxCvss : null,
                            meta.Projects.Count > 0 ? meta.Projects : null);
                    }
                    return new ReportHotspot(
                        h.ExternalId, h.Severity.ToString(), h.IsKev, h.MaxEpssScore,
                        h.AffectedProjectsCount, h.OpenFindingCount, h.PackageNames);
                }).ToList(),
                overview.ByGroup.Select(g => new ReportGroupBreakdown(
                    g.Name, g.ProjectCount, g.HealthScore, g.HealthGrade,
                    g.OpenFindings.Critical, g.OpenFindings.High, g.OverdueSlaCount)).ToList(),
                overview.StaleProjects.Select(s => new ReportStaleProject(
                    s.Slug, s.Name, s.CriticalityTier.ToString(), s.OwnerTeam, s.LastScanAt, s.DaysSinceLastScan)).ToList());
        }
        else
        {
            // Graded from the projects in scope, never from the listed findings: a filter must not improve the grade.
            healthScore = await LoadHealthScoreAsync(projects, depRows.Select(d => d.ProjectId), db, ct);
            healthGrade = PostureCalculator.ScoreToGrade(healthScore);
            resolvedInWindow = 0;
            overallMttrHours = null;
        }

        var openFindings = technicalFindings.Where(f => f.Status == nameof(FindingStatus.Open)).ToList();
        var summary = new ReportSummaryMetrics(
            HealthScore: healthScore,
            HealthGrade: healthGrade,
            ActiveProjects: projects.Count,
            TotalPackages: filteredDeps.Count,
            DirectPackages: filteredDeps.Count(d => !d.IsTransitive),
            TransitivePackages: filteredDeps.Count(d => d.IsTransitive),
            OpenFindings: openFindings.Count,
            CriticalCount: openFindings.Count(f => f.Severity == nameof(FindingSeverity.Critical)),
            HighCount: openFindings.Count(f => f.Severity == nameof(FindingSeverity.High)),
            MediumCount: openFindings.Count(f => f.Severity == nameof(FindingSeverity.Medium)),
            LowCount: openFindings.Count(f => f.Severity == nameof(FindingSeverity.Low)),
            KevCount: openFindings.Count(f => f.IsKev),
            ReachableCount: openFindings.Count(f => f.Reachability == "reachable"),
            UnreachableCount: openFindings.Count(f => f.Reachability == "unreachable"),
            OverdueSlaCount: openFindings.Count(f => f.SlaStatus == nameof(SlaStatus.Breached)),
            ResolvedInWindowCount: resolvedInWindow,
            DeniedLicensesCount: licenseItems.Count(l => l.PolicyDecision == nameof(LicenseDecision.Denied)),
            ReviewLicensesCount: licenseItems.Count(l => l.PolicyDecision == nameof(LicenseDecision.ReviewRequired)),
            ActiveSuppressionsCount: activeApprovedSuppressions.Count,
            OverallMttrHours: overallMttrHours);

        var metadata = new ReportMetadata(
            ReportType: reportType,
            Title: title,
            ScopeLabel: scopeLabel,
            GeneratedAtUtc: now,
            GeneratedBy: requestedBy,
            ProjectId: singleProject?.Id,
            ProjectSlug: singleProject?.Slug,
            ProjectName: singleProject?.Name,
            Branch: baselineScan?.Branch ?? singleProject?.DefaultBranch,
            SourceRevision: baselineScan?.SourceRevision ?? baselineScan?.CommitSha,
            AssessmentId: baselineScan?.AssessmentId,
            AssessmentStatus: (baselineScan?.AssessmentStatus ?? singleProject?.BaselineAssessmentStatus)?.ToString(),
            AppliedFilters: filters);

        return new ReportModel(
            Metadata: metadata,
            Summary: summary,
            Executive: executive,
            TechnicalFindings: technicalFindings,
            LicenseInventory: licenseItems,
            Suppressions: suppressionItems,
            SbomComponents: sbomItems)
        {
            Sbom = ReportFormats.NeedsOneProject(format) && scope.ProjectId is { } projectId
                ? await SbomSource.LoadAsync(db, projectId, scope.IncludeDev, scope.IncludeTest, scope.IncludeExcluded, ct)
                : null,
            Vex = ReportFormats.IsVex(format) && scope.ProjectId is { } vexProjectId
                ? await VexSource.ForProjectAsync(db, vexProjectId, null, includeResolved: false, now, ct)
                : null,
            PackageHealth = reportPackageHealth
        };
    }

    /// <summary>The dashboard's score: open findings that count toward the SLA, per project, then averaged by tier.</summary>
    private static async Task<int?> LoadHealthScoreAsync(
        IReadOnlyList<Project> projects, IEnumerable<Guid> projectsWithPackages, TrombaDbContext db, CancellationToken ct)
    {
        var ids = projects.Select(p => p.Id).ToList();
        var unresolved = await db.Findings.AsNoTracking()
            .Where(f => ids.Contains(f.ProjectId) && f.Status != FindingStatus.Resolved)
            .Select(f => new
            {
                f.ProjectId, f.Severity, f.IsKev, f.Type,
                Counts = f.Status == FindingStatus.Open && (!f.IsNonProduction || f.Project.SlaIncludesNonProduction)
            })
            .ToListAsync(ct);
        var byProject = unresolved.ToLookup(f => f.ProjectId);
        // No package and no unresolved finding means nothing is known about a project, not that everything is fine.
        var known = projectsWithPackages.Concat(unresolved.Select(f => f.ProjectId)).ToHashSet();
        return PostureCalculator.ComputeWeightedScore(projects.Where(p => known.Contains(p.Id)).Select(p => (
            PostureCalculator.Summarize(byProject[p.Id].Where(f => f.Counts).Select(f => (f.Severity, f.IsKev, f.Type))).Score,
            p.CriticalityTier)));
    }
}
