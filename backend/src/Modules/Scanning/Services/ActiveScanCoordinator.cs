using TrombaPortal.Infrastructure.Governance;
using System.Data;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Npgsql;
using TrombaPortal.Infrastructure.Assessments;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;

namespace TrombaPortal.Modules.Scanning.Services;

public sealed class ActiveScanCoordinator(
    TrombaDbContext db,
    IVulnerabilityFeedClient feedClient,
    IOptions<ScanningOptions> options,
    ILogger<ActiveScanCoordinator> logger)
{
    public const long AdvisoryLockKey = 728391045L;

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    public async Task<ActiveScanRunResponse> RunOnceAsync(CancellationToken ct)
    {
        var connectionString = db.Database.GetConnectionString()
            ?? throw new InvalidOperationException("Database connection string is not configured.");

        await using var lockConn = new NpgsqlConnection(connectionString);
        await lockConn.OpenAsync(ct);

        var acquired = await TryAcquireAdvisoryLockAsync(lockConn, ct);
        if (!acquired)
        {
            logger.LogInformation("Active scan skipped because another instance holds PostgreSQL advisory lock {LockKey}.", AdvisoryLockKey);
            return new ActiveScanRunResponse(false, 0, 0, 0, 0, 0, DateTimeOffset.UtcNow);
        }

        try
        {
            return await ExecuteLockedAsync(ct);
        }
        finally
        {
            await ReleaseAdvisoryLockAsync(lockConn);
        }
    }

    private async Task<ActiveScanRunResponse> ExecuteLockedAsync(CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        var opts = options.Value;

        var dependencies = await db.ProjectDependencies
            .AsNoTracking()
            .Include(d => d.Package)
            .Include(d => d.Project)
            .ToListAsync(ct);

        var distinctPackages = dependencies
            .GroupBy(d => d.PackageId)
            .Select(g => g.First().Package)
            .Select(p => new FeedPackageQuery(p.Id, p.Ecosystem, p.Name, p.Version))
            .ToList();

        var newFindingsTotal = 0;
        var updatedFindingsTotal = 0;
        var outboxEventsTotal = 0;
        var projectsScanned = 0;

        if (distinctPackages.Count > 0)
        {
            var osvResults = await feedClient.QueryOsvAsync(distinctPackages, ct);
            var kevCves = await feedClient.FetchKevCvesAsync(ct);

            var cvesToScore = osvResults.Values
                .SelectMany(list => list)
                .Select(a => a.CveId ?? a.ExternalId)
                .Where(id => id.StartsWith("CVE-", StringComparison.OrdinalIgnoreCase))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            var epssScores = await feedClient.FetchEpssScoresAsync(cvesToScore, ct);

            var depsByProject = dependencies.GroupBy(d => d.ProjectId).ToList();

            foreach (var projectGroup in depsByProject)
            {
                var projectId = projectGroup.Key;
                var project = await db.Projects.FirstOrDefaultAsync(p => p.Id == projectId, ct);
                if (project is null) continue;

                projectsScanned++;

                var existingFindings = await db.Findings
                    .Where(f => f.ProjectId == projectId)
                    .ToListAsync(ct);
                var existingByKey = existingFindings.ToDictionary(f => (f.PackageId, f.ExternalId));

                var projectNewFindings = 0;
                var projectCritical = 0;
                var projectHigh = 0;
                var projectMedium = 0;
                var projectLow = 0;
                var projectUnknown = 0;
                var projectTotalFindings = 0;

                foreach (var dep in projectGroup)
                {
                    if (!osvResults.TryGetValue(dep.PackageId, out var advisories)) continue;

                    foreach (var adv in advisories)
                    {
                        projectTotalFindings++;
                        var cveLookup = adv.CveId ?? adv.ExternalId;
                        var isKev = kevCves.Contains(cveLookup);
                        decimal? newEpss = epssScores.TryGetValue(cveLookup, out var score) ? score : null;
                        var severity = adv.Severity;

                        switch (severity)
                        {
                            case FindingSeverity.Critical: projectCritical++; break;
                            case FindingSeverity.High: projectHigh++; break;
                            case FindingSeverity.Medium: projectMedium++; break;
                            case FindingSeverity.Low: projectLow++; break;
                            default: projectUnknown++; break;
                        }

                        var key = (dep.PackageId, adv.ExternalId);
                        if (existingByKey.TryGetValue(key, out var existing))
                        {
                            var previousEpss = existing.EpssScore;
                            existing.Severity = severity != FindingSeverity.Unknown ? severity : existing.Severity;
                            existing.FixedVersion ??= adv.FixedVersion;
                            existing.IsKev = existing.IsKev || isKev;
                            if (newEpss is not null)
                            {
                                existing.EpssScore = newEpss;
                            }
                            existing.LastSeenAt = now;

                            if (existing.Status == FindingStatus.Resolved)
                            {
                                existing.Status = FindingStatus.Open;
                            }

                            updatedFindingsTotal++;

                            if (newEpss is not null
                                && newEpss.Value >= opts.EpssSpikeFloor
                                && (previousEpss is null || newEpss.Value - previousEpss.Value >= opts.EpssSpikeDelta))
                            {
                                db.OutboxMessages.Add(new OutboxMessage
                                {
                                    Id = Guid.NewGuid(),
                                    EventType = DomainEventTypes.EpssSpike,
                                    ProjectId = projectId,
                                    PayloadJson = JsonSerializer.Serialize(new
                                    {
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
                            var finding = new Finding
                            {
                                Id = Guid.NewGuid(),
                                ProjectId = projectId,
                                PackageId = dep.PackageId,
                                Type = FindingType.Vulnerability,
                                ExternalId = adv.ExternalId,
                                Severity = severity,
                                FixedVersion = adv.FixedVersion,
                                EpssScore = newEpss,
                                IsKev = isKev,
                                Status = FindingStatus.Open,
                                FirstSeenAt = now,
                                LastSeenAt = now
                            };
                            db.Findings.Add(finding);
                            existingByKey[key] = finding;
                            newFindingsTotal++;
                            projectNewFindings++;

                            if (finding.Severity == FindingSeverity.Critical || finding.IsKev)
                            {
                                db.OutboxMessages.Add(new OutboxMessage
                                {
                                    Id = Guid.NewGuid(),
                                    EventType = DomainEventTypes.NewCriticalFinding,
                                    ProjectId = projectId,
                                    PayloadJson = JsonSerializer.Serialize(new
                                    {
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
                        ResolvedFindings = 0,
                        UnconfirmedFindings = unconfirmedCount,
                        ProductionPackages = prodPkgs,
                        DevPackages = devPkgs,
                        TestPackages = testPkgs,
                        ExcludedPackages = excludedPkgs
                    }, JsonOptions)
                });

                project.LastScanAt = now;
            }
        }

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

        logger.LogInformation(
            "Active scan completed: {Packages} distinct packages, {Projects} projects, {New} new findings, {Updated} updated, {Events} outbox events.",
            distinctPackages.Count,
            projectsScanned,
            newFindingsTotal,
            updatedFindingsTotal,
            outboxEventsTotal);

        return new ActiveScanRunResponse(
            LockAcquired: true,
            DistinctPackagesEvaluated: distinctPackages.Count,
            ProjectsScanned: projectsScanned,
            NewFindings: newFindingsTotal,
            UpdatedFindings: updatedFindingsTotal,
            OutboxEventsEnqueued: outboxEventsTotal,
            CompletedAt: DateTimeOffset.UtcNow);
    }

    private static async Task<bool> TryAcquireAdvisoryLockAsync(NpgsqlConnection conn, CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT pg_try_advisory_lock(@key)";
        cmd.Parameters.AddWithValue("key", AdvisoryLockKey);
        var result = await cmd.ExecuteScalarAsync(ct);
        return result is true;
    }

    private static async Task ReleaseAdvisoryLockAsync(NpgsqlConnection conn)
    {
        try
        {
            if (conn.State != ConnectionState.Open) return;
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT pg_advisory_unlock(@key)";
            cmd.Parameters.AddWithValue("key", AdvisoryLockKey);
            await cmd.ExecuteScalarAsync(CancellationToken.None);
        }
        catch
        {
            // Session lock is automatically released when the connection closes.
        }
    }
}
