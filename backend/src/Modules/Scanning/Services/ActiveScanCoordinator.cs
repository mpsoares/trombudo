using TrombaPortal.Infrastructure.Governance;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using TrombaPortal.Modules.Integrations.Services;
using TrombaPortal.Infrastructure.Assessments;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;

namespace TrombaPortal.Modules.Scanning.Services;

public sealed class ActiveScanCoordinator(
    TrombaDbContext db,
    JobRunner jobs,
    FeedSyncService feeds,
    AdvisoryAlerts advisoryAlerts,
    IOptions<ScanningOptions> options,
    ILogger<ActiveScanCoordinator> logger, TrombaPortal.Infrastructure.IResourcePolicy? resources = null)
{
    public const long AdvisoryLockKey = AdvisoryLockKeys.ActiveScan;

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    public async Task<ActiveScanRunResponse> RunOnceAsync(CancellationToken ct, TimeSpan? cadence = null, string? trigger = null) =>
        await jobs.RunAsync("ActiveScan", AdvisoryLockKey, cadence, ExecuteLockedAsync, r => r.ProjectsScanned, ct, trigger,
            minimumSpacing: resources?.Limits?.ActiveScanMinutes is int minutes ? TimeSpan.FromMinutes(minutes) : null)
            ?? new ActiveScanRunResponse(false, 0, 0, 0, 0, 0, DateTimeOffset.UtcNow);

    private static string AdvisoryAlertKey(Finding finding) => $"{DomainEventTypes.NewAdvisoryAlert}:{finding.Id:N}:{finding.Severity}";

    private async Task<ActiveScanRunResponse> ExecuteLockedAsync(CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        var opts = options.Value;

        var inventory = db.ProjectDependencies.AsNoTracking().Where(d => !d.Project.IsArchived);
        var packageCount = await inventory.Select(d => d.PackageId).Distinct().CountAsync(ct);
        var batchSize = Math.Clamp(opts.ProjectBatchSize, 1, 200);
        var newFindingsTotal = 0;
        var updatedFindingsTotal = 0;
        var outboxEventsTotal = 0;
        var projectsScanned = 0;
        var knownAdvisories = new Dictionary<Guid, IReadOnlyList<FeedAdvisory>>();
        HashSet<string> knownExploited = [];
        var alertSettings = await db.AdvisoryAlertSettings.AsNoTracking().FirstOrDefaultAsync(ct) ?? new AdvisoryAlertSettings();

        void AddAdvisoryAlert(Project project, Finding finding, Package package)
        {
            db.OutboxMessages.Add(new OutboxMessage
            {
                Id = Guid.NewGuid(),
                EventType = DomainEventTypes.NewAdvisoryAlert,
                DeduplicationKey = AdvisoryAlertKey(finding),
                ProjectId = project.Id,
                PayloadJson = JsonSerializer.Serialize(new
                {
                    ProjectId = project.Id,
                    ProjectSlug = project.Slug,
                    ProjectOrigin = project.Origin,
                    project.VendorName,
                    FindingId = finding.Id,
                    finding.ExternalId,
                    finding.Severity,
                    finding.IsKev,
                    PackageName = package.Name,
                    PackageVersion = package.Version,
                    package.Ecosystem,
                    finding.FixedVersion
                }, JsonOptions),
                CreatedAt = now,
                NextAttemptAt = now
            });
            outboxEventsTotal++;
        }

        Guid? last = null;
        while (true)
        {
            var projects = db.Projects.Where(p => !p.IsArchived && p.Dependencies.Any());
            if (last.HasValue) projects = projects.Where(p => p.Id.CompareTo(last.Value) > 0);
            var ids = await projects.OrderBy(p => p.Id).Take(batchSize).Select(p => p.Id).ToArrayAsync(ct);
            if (ids.Length == 0) break;
            last = ids[^1];
            var dependencies = await inventory.Where(d => ids.Contains(d.ProjectId)).Include(d => d.Package)
                .ToListAsync(ct);
            var packages = dependencies.DistinctBy(d => d.PackageId)
                .Select(d => new FeedPackageQuery(d.PackageId, d.Package.Ecosystem, d.Package.Name, d.Package.Version))
                .ToArray();
            var (osvResults, kevCves, epssScores) = await feeds.LoadAsync(packages, ct);
            foreach (var (packageId, found) in osvResults.Where(r => r.Value.Count > 0)) knownAdvisories[packageId] = found;
            knownExploited = kevCves;

            var routes = await IntegrationRouting.AutomaticRoutesAsync(db, ids, ct);
            var approvals = await ApprovedSuppressions.LoadAsync(db, null, now, ct);
            var depsByProject = dependencies.GroupBy(d => d.ProjectId).ToList();

            foreach (var projectGroup in depsByProject)
            {
                var projectId = projectGroup.Key;
                var project = await db.Projects.FirstOrDefaultAsync(p => p.Id == projectId, ct);
                if (project is null || project.IsArchived) continue;
                var route = routes[projectId];
                var isImportFed = await db.Scans.AnyAsync(s => s.Id == project.BaselineScanId && s.Source == ScanSource.SbomImport, ct);

                projectsScanned++;

                var existingFindings = await db.Findings
                    .Where(f => f.ProjectId == projectId)
                    .ToListAsync(ct);
                var existingByKey = existingFindings.ToDictionary(f => (f.PackageId, f.ExternalId));

                var projectPackageIds = projectGroup.Select(d => d.PackageId).Distinct().ToArray();
                var activeCompDeps = await db.ComponentDependencies
                    .AsNoTracking()
                    .Where(cd => cd.Component.ProjectId == projectId
                        && cd.Component.Status == ComponentStatus.Active
                        && projectPackageIds.Contains(cd.PackageId))
                    .Select(cd => new { cd.PackageId, cd.ComponentId, cd.IsTransitive, cd.Component.EffectiveClassification })
                    .ToListAsync(ct);
                var activeCompDepsByPackage = activeCompDeps
                    .GroupBy(cd => cd.PackageId)
                    .ToDictionary(g => g.Key, g => g.ToList());

                var projectNewFindings = 0;
                var projectResolvedFindings = 0;
                var projectCritical = 0;
                var projectHigh = 0;
                var projectMedium = 0;
                var projectLow = 0;
                var projectUnknown = 0;
                var projectTotalFindings = 0;

                foreach (var dep in projectGroup)
                {
                    if (!osvResults.TryGetValue(dep.PackageId, out var advisories)) continue;

                    FindingStatus StatusOf(Finding f) => approvals.Covers(projectId, f.Type, f.ExternalId, f.Aliases, dep.Package, dep.License)
                        ? FindingStatus.Suppressed : FindingStatus.Open;

                    foreach (var adv in advisories)
                    {
                        // Before records were merged, each was a finding of its own. An accepted risk stays as it is.
                        foreach (var mergedId in isImportFed ? adv.MergedIds : [])
                        {
                            if (existingByKey.TryGetValue((dep.PackageId, mergedId), out var duplicate) && duplicate.Status == FindingStatus.Open)
                            {
                                duplicate.Status = FindingStatus.Resolved;
                                duplicate.IsUnconfirmed = false;
                                projectResolvedFindings++;
                            }
                        }

                        projectTotalFindings++;
                        var cveLookup = adv.CveId ?? adv.ExternalId;
                        var isKev = kevCves.Contains(cveLookup);
                        decimal? newEpss = epssScores.TryGetValue(cveLookup, out var score) ? score : null;
                        var severity = adv.Severity;
                        FindingSeveritySource? severitySource = severity == FindingSeverity.Unknown ? null
                            : adv.IsRatedByNvd ? FindingSeveritySource.Nvd : FindingSeveritySource.Advisory;

                        // Stored with the finding, so that whatever checks the approval later matches the same IDs.
                        var aliases = new[] { adv.CveId, adv.GhsaId }.OfType<string>().Concat(adv.MergedIds)
                            .Where(id => !id.Equals(adv.ExternalId, StringComparison.OrdinalIgnoreCase))
                            .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();

                        var key = (dep.PackageId, adv.ExternalId);
                        if (existingByKey.TryGetValue(key, out var existing))
                        {
                            var previousEpss = existing.EpssScore;
                            var previousSeverity = existing.Severity;
                            // For a CLI-fed project NVD only fills a gap, and keeps what it filled up to date.
                            if (severity != FindingSeverity.Unknown
                                && (isImportFed || !adv.IsRatedByNvd || existing.Severity == FindingSeverity.Unknown
                                    || existing.SeveritySource == FindingSeveritySource.Nvd))
                            {
                                existing.Severity = severity;
                                existing.SeveritySource = severitySource;
                            }
                            // An uploaded value belongs to the CLI. For an imported SBOM the value came from here, so a newer one corrects it.
                            existing.FixedVersion = isImportFed
                                ? adv.FixedVersion ?? existing.FixedVersion
                                : existing.FixedVersion ?? adv.FixedVersion;
                            existing.Summary = isImportFed
                                ? adv.Summary ?? existing.Summary
                                : existing.Summary ?? adv.Summary;
                            existing.CvssScore = isImportFed
                                ? adv.CvssScore ?? existing.CvssScore
                                : existing.CvssScore ?? adv.CvssScore;
                            existing.IsKev = existing.IsKev || isKev;
                            if (newEpss is not null)
                            {
                                existing.EpssScore = newEpss;
                            }
                            existing.LastSeenAt = now;

                            if (existing.Status == FindingStatus.Resolved)
                            {
                                existing.Aliases = existing.Aliases.Union(aliases, StringComparer.OrdinalIgnoreCase).ToArray();
                                existing.Status = StatusOf(existing);
                            }

                            updatedFindingsTotal++;

                            // KEV is left out here: ExploitationSignalRecorder tells about a stored finding that becomes exploited.
                            if (existing.Status == FindingStatus.Open && alertSettings.Includes(project)
                                && alertSettings.Meets(existing.Severity) && !alertSettings.Meets(previousSeverity))
                            {
                                // The severity can go down and up again.
                                var alertKey = AdvisoryAlertKey(existing);
                                if (!await db.OutboxMessages.AnyAsync(m => m.DeduplicationKey == alertKey, ct))
                                    AddAdvisoryAlert(project, existing, dep.Package);
                            }

                            if (newEpss is not null
                                && newEpss.Value >= opts.EpssSpikeFloor
                                && (previousEpss is null || newEpss.Value - previousEpss.Value >= opts.EpssSpikeDelta))
                            {
                                db.OutboxMessages.Add(new OutboxMessage
                                {
                                    Id = Guid.NewGuid(),
                                    EventType = DomainEventTypes.EpssSpike,
                                    DeduplicationKey = $"EpssSpike:{existing.Id:N}:{now.UtcTicks}",
                                    ProjectId = projectId,
                                    PayloadJson = JsonSerializer.Serialize(new
                                    {
                                        Destination = route?.Provider ?? "Portal",
                                        AzureRoute = route?.AzureRoute,
                                        RoutingRevision = route?.Revision,
                                        RepositoryId = route?.RepositoryId,
                                        FindingId = existing.Id,
                                        ProjectId = projectId,
                                        ProjectSlug = project.Slug,
                                        ProjectName = project.Name,
                                        Ecosystem = dep.Package.Ecosystem,
                                        PackageName = dep.Package.Name,
                                        PackageVersion = dep.Package.Version,
                                        ExternalId = existing.ExternalId,
                                        Severity = existing.Severity,
                                        PreviousEpss = previousEpss,
                                        NewEpss = newEpss.Value,
                                        IsKev = existing.IsKev,
                                        FixedVersion = existing.FixedVersion
                                    }, JsonOptions),
                                    CreatedAt = now,
                                    NextAttemptAt = now
                                });
                                outboxEventsTotal++;
                            }
                        }
                        else
                        {
                            var pkgCompLinks = activeCompDepsByPackage.GetValueOrDefault(dep.PackageId);
                            var isNonProduction = pkgCompLinks is { Count: > 0 }
                                && pkgCompLinks.All(c => c.EffectiveClassification != ComponentClassification.Production);
                            var isExcluded = isNonProduction && !project.SlaIncludesNonProduction;

                            var finding = new Finding
                            {
                                Id = Guid.NewGuid(),
                                ProjectId = projectId,
                                PackageId = dep.PackageId,
                                Type = FindingType.Vulnerability,
                                ExternalId = adv.ExternalId,
                                Aliases = aliases,
                                Severity = severity,
                                SeveritySource = severitySource,
                                Summary = adv.Summary,
                                CvssScore = adv.CvssScore,
                                FixedVersion = adv.FixedVersion,
                                EpssScore = newEpss,
                                IsKev = isKev,
                                FirstSeenAt = now,
                                LastSeenAt = now,
                                IsNonProduction = isNonProduction,
                                SlaCountedSince = isExcluded ? null : now
                            };
                            finding.Status = StatusOf(finding);
                            db.Findings.Add(finding);
                            if (pkgCompLinks is { Count: > 0 })
                            {
                                foreach (var compLink in pkgCompLinks)
                                {
                                    db.FindingComponents.Add(new FindingComponent
                                    {
                                        FindingId = finding.Id,
                                        ComponentId = compLink.ComponentId,
                                        IsDirect = !compLink.IsTransitive
                                    });
                                }
                            }
                            existingByKey[key] = finding;
                            newFindingsTotal++;
                            projectNewFindings++;

                            if (finding.Status == FindingStatus.Open && alertSettings.Includes(project) && alertSettings.Meets(finding.Severity, finding.IsKev))
                                AddAdvisoryAlert(project, finding, dep.Package);

                            if (finding.Status == FindingStatus.Open && (finding.Severity == FindingSeverity.Critical || finding.IsKev))
                            {
                                db.OutboxMessages.Add(new OutboxMessage
                                {
                                    Id = Guid.NewGuid(),
                                    EventType = DomainEventTypes.NewCriticalFinding,
                                    DeduplicationKey = ExploitationSignalRecorder.NewFindingKey(finding.Id),
                                    ProjectId = projectId,
                                    PayloadJson = JsonSerializer.Serialize(new
                                    {
                                        Destination = route?.Provider ?? "Portal",
                                        AzureRoute = route?.AzureRoute,
                                        RoutingRevision = route?.Revision,
                                        RepositoryId = route?.RepositoryId,
                                        FindingId = finding.Id,
                                        ProjectId = projectId,
                                        ProjectSlug = project.Slug,
                                        ProjectName = project.Name,
                                        Ecosystem = dep.Package.Ecosystem,
                                        PackageName = dep.Package.Name,
                                        PackageVersion = dep.Package.Version,
                                        ExternalId = finding.ExternalId,
                                        Severity = finding.Severity,
                                        EpssScore = finding.EpssScore,
                                        IsKev = finding.IsKev,
                                        FixedVersion = finding.FixedVersion
                                    }, JsonOptions),
                                    CreatedAt = now,
                                    NextAttemptAt = now
                                });
                                outboxEventsTotal++;
                            }
                        }

                        // The stored severity, which can be known although no feed has it right now.
                        switch (existingByKey[key].Severity)
                        {
                            case FindingSeverity.Critical: projectCritical++; break;
                            case FindingSeverity.High: projectHigh++; break;
                            case FindingSeverity.Medium: projectMedium++; break;
                            case FindingSeverity.Low: projectLow++; break;
                            default: projectUnknown++; break;
                        }
                    }
                }

                var directCount = projectGroup.Count(d => !d.IsTransitive);
                var totalPkgs = projectGroup.Count();

                // Where the packages this run checked are used. Information only: every package is checked the same way, including
                // dev, test and CLI-excluded ones, so a project key cannot exempt a package from this independent re-check.
                int prodPkgs = 0, devPkgs = 0, testPkgs = 0, excludedPkgs = 0;
                foreach (var dep in projectGroup)
                {
                    switch (AssessmentRules.Classify(dep.IsDev, dep.IsTestProject))
                    {
                        case DependencyScope.Test: testPkgs++; break;
                        case DependencyScope.Dev: devPkgs++; break;
                        default: prodPkgs++; break;
                    }

                    if (dep.IsExcluded)
                    {
                        excludedPkgs++;
                    }
                }

                var unconfirmedCount = existingFindings.Count(f => f.IsUnconfirmed && f.Status != FindingStatus.Resolved);

                db.Scans.Add(new Scan
                {
                    Id = Guid.NewGuid(),
                    ProjectId = projectId,
                    Branch = project.DefaultBranch,
                    CommitSha = "active-scan",
                    Source = ScanSource.ActiveScan,
                    ScannedAt = now,
                    // This run checks the inventory of the project's last CLI assessment, so it inherits that assessment's
                    // status: an Active Scan on a partial or failed inventory must not look more complete than its input.
                    AssessmentStatus = project.BaselineAssessmentStatus,
                    ReportViewKind = project.BaselineReportView,
                    SummaryJson = JsonSerializer.Serialize(new
                    {
                        TotalPackages = totalPkgs,
                        DirectPackages = directCount,
                        TransitivePackages = totalPkgs - directCount,
                        TotalFindings = projectTotalFindings,
                        CriticalFindings = projectCritical,
                        HighFindings = projectHigh,
                        MediumFindings = projectMedium,
                        LowFindings = projectLow,
                        UnknownFindings = projectUnknown,
                        VulnerabilityFindings = projectTotalFindings,
                        LicenseFindings = 0,
                        NewFindings = projectNewFindings,
                        ResolvedFindings = projectResolvedFindings,
                        UnconfirmedFindings = unconfirmedCount,
                        ProductionPackages = prodPkgs,
                        DevPackages = devPkgs,
                        TestPackages = testPkgs,
                        ExcludedPackages = excludedPkgs
                    }, JsonOptions)
                });

                project.LastScanAt = now;
            }
            await SlaRecorder.SaveAsync(db, now, ct);
            db.ChangeTracker.Clear();
        }

        outboxEventsTotal += await ExploitationSignalRecorder.RaiseAsync(db, knownExploited, knownAdvisories, now, ct);

        // Enqueue daily reminders for approved suppressions expiring soon.
        var expiryHorizon = now.AddDays(Math.Max(1, opts.SuppressionExpiryNoticeDays));
        var expiringSuppressions = await db.Suppressions
            .AsNoTracking()
            .Include(s => s.Project)
            .Where(s => s.Status == SuppressionStatus.Approved && s.ExpiresAt > now && s.ExpiresAt <= expiryHorizon)
            .ToListAsync(ct);

        if (expiringSuppressions.Count > 0)
        {
            var dateStamp = now.UtcDateTime.ToString("yyyy-MM-dd");
            var candidateKeys = expiringSuppressions
                .Select(s => $"SuppressionExpiringSoon:{s.Id}:{dateStamp}")
                .ToList();

            var alreadyQueued = await db.OutboxMessages
                .AsNoTracking()
                .Where(m => m.DeduplicationKey != null && candidateKeys.Contains(m.DeduplicationKey))
                .Select(m => m.DeduplicationKey!)
                .ToHashSetAsync(ct);

            foreach (var sup in expiringSuppressions)
            {
                var dedupKey = $"SuppressionExpiringSoon:{sup.Id}:{dateStamp}";
                if (alreadyQueued.Contains(dedupKey)) continue;

                db.OutboxMessages.Add(new OutboxMessage
                {
                    Id = Guid.NewGuid(),
                    EventType = DomainEventTypes.SuppressionExpiringSoon,
                    ProjectId = sup.ProjectId,
                    DeduplicationKey = dedupKey,
                    PayloadJson = JsonSerializer.Serialize(new
                    {
                        SuppressionId = sup.Id,
                        sup.ProjectId,
                        ProjectSlug = sup.Project?.Slug,
                        sup.TargetType,
                        sup.TargetValue,
                        sup.ReasonType,
                        sup.ExpiresAt,
                        sup.RequestedBy
                    }, JsonOptions),
                    CreatedAt = now,
                    NextAttemptAt = now
                });
                outboxEventsTotal++;
            }
        }

        await SlaRecorder.SaveAsync(db, now, ct);

        await advisoryAlerts.EnqueueAsync(now, ct);

        // Last, so that a failure here fails the run but loses nothing of the projects.
        var (releasesChecked, releaseEvents) = await ReleaseCheck.RunAsync(db, feeds, now, ct);
        outboxEventsTotal += releaseEvents;

        logger.LogInformation(
            "Active scan completed: {Packages} distinct packages, {Projects} projects, {Releases} releases, {New} new findings, {Updated} updated, {Events} outbox events.",
            packageCount,
            projectsScanned,
            releasesChecked,
            newFindingsTotal,
            updatedFindingsTotal,
            outboxEventsTotal);

        return new ActiveScanRunResponse(
            LockAcquired: true,
            DistinctPackagesEvaluated: packageCount,
            ProjectsScanned: projectsScanned,
            NewFindings: newFindingsTotal,
            UpdatedFindings: updatedFindingsTotal,
            OutboxEventsEnqueued: outboxEventsTotal,
            CompletedAt: DateTimeOffset.UtcNow);
    }
}
