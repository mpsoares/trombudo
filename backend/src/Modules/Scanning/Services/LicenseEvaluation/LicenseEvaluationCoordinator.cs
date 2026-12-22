using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Modules.Integrations.Services;

namespace TrombaPortal.Modules.Scanning.Services.LicenseEvaluation;

public sealed record LicenseEvaluationRunResult(
    bool LockAcquired,
    int ProjectsEvaluated,
    int Created,
    int Reopened,
    int Resolved,
    int Suppressed,
    int FailedProjects,
    DateTimeOffset CompletedAt);

/// <summary>
/// Periodic &amp; event-driven background job (<c>LicenseEvaluation</c>, lock key <c>728391052</c>) that evaluates
/// active import-fed projects (baseline <see cref="ScanSource.SbomImport"/>) against effective portal license
/// policies and active suppressions (plan/specs/sbom-import.md §3.9). CLI-fed projects are never touched.
/// </summary>
public sealed class LicenseEvaluationCoordinator(
    TrombaDbContext db,
    JobRunner jobs,
    IOptions<ScanningOptions> options,
    ILogger<LicenseEvaluationCoordinator> logger)
{
    public const long AdvisoryLockKey = AdvisoryLockKeys.LicenseEvaluation;

    public async Task<LicenseEvaluationRunResult> RunOnceAsync(
        CancellationToken ct,
        TimeSpan? cadence = null,
        string? trigger = null) =>
        await jobs.RunAsync(
            "LicenseEvaluation",
            AdvisoryLockKey,
            cadence,
            ExecuteLockedAsync,
            r => r.ProjectsEvaluated,
            ct,
            trigger)
        ?? new LicenseEvaluationRunResult(false, 0, 0, 0, 0, 0, 0, DateTimeOffset.UtcNow);

    private async Task<LicenseEvaluationRunResult> ExecuteLockedAsync(CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        var batchSize = Math.Clamp(options.Value.LicenseEvaluationProjectBatchSize, 1, 200);

        // Load global rules and global active suppressions once per run.
        var globalPolicies = await db.LicensePolicies
            .AsNoTracking()
            .Where(p => p.ProjectId == null)
            .ToListAsync(ct);

        var globalSuppressions = await db.Suppressions
            .AsNoTracking()
            .Where(s => s.ProjectId == null
                && s.Status == SuppressionStatus.Approved
                && s.ExpiresAt > now
                && (s.TargetType == SuppressionTargetType.License || s.TargetType == SuppressionTargetType.Package))
            .ToListAsync(ct);

        var projectsEvaluated = 0;
        var createdTotal = 0;
        var reopenedTotal = 0;
        var resolvedTotal = 0;
        var suppressedTotal = 0;
        var failedProjects = 0;
        Exception? lastFailure = null;

        Guid? lastId = null;
        while (true)
        {
            var projectQuery =
                from p in db.Projects.AsNoTracking()
                join s in db.Scans.AsNoTracking() on p.BaselineScanId equals s.Id
                where !p.IsArchived && s.Source == ScanSource.SbomImport
                select p.Id;

            if (lastId.HasValue)
            {
                projectQuery = projectQuery.Where(id => id.CompareTo(lastId.Value) > 0);
            }

            var batchIds = await projectQuery
                .OrderBy(id => id)
                .Take(batchSize)
                .ToArrayAsync(ct);

            if (batchIds.Length == 0)
            {
                break;
            }

            lastId = batchIds[^1];

            foreach (var projectId in batchIds)
            {
                ct.ThrowIfCancellationRequested();
                try
                {
                    var counts = await EvaluateProjectAsync(projectId, globalPolicies, globalSuppressions, now, ct);
                    projectsEvaluated++;
                    createdTotal += counts.Created;
                    reopenedTotal += counts.Reopened;
                    resolvedTotal += counts.Resolved;
                    suppressedTotal += counts.Suppressed;
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    failedProjects++;
                    lastFailure = ex;
                    db.ChangeTracker.Clear();
                    logger.LogError(ex, "LicenseEvaluation failed for project {ProjectId}; continuing", projectId);
                }
            }
        }

        if (failedProjects > 0 && projectsEvaluated == 0 && lastFailure is not null)
        {
            throw new InvalidOperationException(
                $"LicenseEvaluation failed for all {failedProjects} import-fed project(s).",
                lastFailure);
        }

        logger.LogInformation(
            "LicenseEvaluation completed: {Projects} project(s), {Created} created, {Reopened} reopened, {Resolved} resolved, {Suppressed} suppressed, {Failed} failed",
            projectsEvaluated, createdTotal, reopenedTotal, resolvedTotal, suppressedTotal, failedProjects);

        return new LicenseEvaluationRunResult(
            LockAcquired: true,
            ProjectsEvaluated: projectsEvaluated,
            Created: createdTotal,
            Reopened: reopenedTotal,
            Resolved: resolvedTotal,
            Suppressed: suppressedTotal,
            FailedProjects: failedProjects,
            CompletedAt: DateTimeOffset.UtcNow);
    }

    private async Task<(int Created, int Reopened, int Resolved, int Suppressed)> EvaluateProjectAsync(
        Guid projectId,
        List<LicensePolicy> globalPolicies,
        List<Suppression> globalSuppressions,
        DateTimeOffset now,
        CancellationToken ct)
    {
        await using var tx = await db.Database.BeginTransactionAsync(ct);

        // Re-verify the project is still active and import-fed inside the transaction.
        var isImportFed = await (
            from p in db.Projects.AsNoTracking()
            join s in db.Scans.AsNoTracking() on p.BaselineScanId equals s.Id
            where p.Id == projectId && !p.IsArchived && s.Source == ScanSource.SbomImport
            select p.Id
        ).AnyAsync(ct);

        if (!isImportFed)
        {
            await tx.RollbackAsync(ct);
            return (0, 0, 0, 0);
        }

        var projectPolicies = await db.LicensePolicies
            .AsNoTracking()
            .Where(p => p.ProjectId == projectId)
            .ToListAsync(ct);

        // Effective rules: global + project, project winning for the same SPDX ID case-insensitively.
        var effectiveRules = new Dictionary<string, LicensePolicy>(StringComparer.OrdinalIgnoreCase);
        foreach (var rule in globalPolicies)
        {
            effectiveRules[rule.SpdxId.Trim()] = rule;
        }
        foreach (var rule in projectPolicies)
        {
            effectiveRules[rule.SpdxId.Trim()] = rule;
        }

        var deniedCanonical = new HashSet<string>(StringComparer.Ordinal);
        var approvedCanonical = new HashSet<string>(StringComparer.Ordinal);
        var reviewRequiredBySpdx = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        foreach (var rule in effectiveRules.Values)
        {
            var spdx = rule.SpdxId.Trim();
            if (spdx.Length == 0) continue;

            switch (rule.Decision)
            {
                case LicenseDecision.Denied:
                    deniedCanonical.Add(LicenseExpressionEvaluator.Canonicalize(spdx));
                    break;
                case LicenseDecision.Approved:
                    approvedCanonical.Add(LicenseExpressionEvaluator.Canonicalize(spdx));
                    break;
                case LicenseDecision.ReviewRequired:
                    reviewRequiredBySpdx[spdx] = spdx;
                    break;
            }
        }

        var projectSuppressions = await db.Suppressions
            .AsNoTracking()
            .Where(s => s.ProjectId == projectId
                && s.Status == SuppressionStatus.Approved
                && s.ExpiresAt > now
                && (s.TargetType == SuppressionTargetType.License || s.TargetType == SuppressionTargetType.Package))
            .ToListAsync(ct);

        var licenseSuppressions = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var packageSuppressions = new List<(string? Ecosystem, string Name, string? Version)>();

        foreach (var sup in globalSuppressions.Concat(projectSuppressions))
        {
            if (sup.TargetType == SuppressionTargetType.License)
            {
                var target = sup.TargetValue.Trim();
                if (target.Length > 0) licenseSuppressions.Add(target);
            }
            else if (sup.TargetType == SuppressionTargetType.Package)
            {
                var parsed = SuppressionRuleEvaluator.ParsePackageTarget(sup.TargetValue);
                if (parsed.Name.Length > 0) packageSuppressions.Add(parsed);
            }
        }

        var dependencies = await db.ProjectDependencies
            .AsNoTracking()
            .Include(d => d.Package)
            .Where(d => d.ProjectId == projectId)
            .ToListAsync(ct);

        var existingLicenseFindings = await db.Findings
            .Where(f => f.ProjectId == projectId && f.Type == FindingType.License)
            .ToListAsync(ct);

        var existingByKey = existingLicenseFindings.ToDictionary(
            f => (f.PackageId, f.ExternalId),
            FindingKeyComparer.Instance);

        var activeViolations = new Dictionary<(Guid PackageId, string ExternalId), (FindingSeverity Severity, bool IsSuppressed)>(
            FindingKeyComparer.Instance);

        foreach (var dep in dependencies)
        {
            var effectiveLicense = !string.IsNullOrWhiteSpace(dep.License)
                ? dep.License
                : dep.Package.License;

            var outcome = LicenseExpressionEvaluator.Evaluate(
                effectiveLicense,
                deniedCanonical,
                approvedCanonical,
                reviewRequiredBySpdx);

            if (!outcome.Violates || string.IsNullOrWhiteSpace(outcome.ExternalId))
            {
                continue;
            }

            var externalId = outcome.ExternalId.Trim();
            if (externalId.Length > 200) externalId = externalId[..200];

            var suppressed = licenseSuppressions.Contains(externalId)
                || MatchesAnyPackageSuppression(packageSuppressions, dep.Package);

            var key = (dep.PackageId, externalId);
            if (!activeViolations.TryGetValue(key, out var existing) || outcome.Severity > existing.Severity)
            {
                activeViolations[key] = (outcome.Severity, suppressed);
            }
        }

        var created = 0;
        var reopened = 0;
        var resolved = 0;
        var suppressedCount = 0;

        foreach (var (key, (severity, isSuppressed)) in activeViolations)
        {
            var targetStatus = isSuppressed ? FindingStatus.Suppressed : FindingStatus.Open;
            if (isSuppressed) suppressedCount++;

            if (existingByKey.TryGetValue(key, out var existing))
            {
                if (existing.Status == FindingStatus.Resolved)
                {
                    existing.Status = targetStatus;
                    reopened++;
                }
                else
                {
                    existing.Status = targetStatus;
                }

                existing.Severity = severity;
                existing.LastSeenAt = now;
                existing.IsUnconfirmed = false;
                existing.SlaCountedSince ??= now;
            }
            else
            {
                db.Findings.Add(new Finding
                {
                    Id = Guid.NewGuid(),
                    ProjectId = projectId,
                    PackageId = key.PackageId,
                    Type = FindingType.License,
                    ExternalId = key.ExternalId,
                    Severity = severity,
                    Status = targetStatus,
                    FirstSeenAt = now,
                    LastSeenAt = now,
                    IsNonProduction = false,
                    SlaCountedSince = now
                });
                created++;
            }
        }

        foreach (var existing in existingLicenseFindings)
        {
            if (activeViolations.ContainsKey((existing.PackageId, existing.ExternalId)))
            {
                continue;
            }

            if (existing.Status != FindingStatus.Resolved)
            {
                existing.Status = FindingStatus.Resolved;
                existing.IsUnconfirmed = false;
                resolved++;
            }
        }

        await SlaRecorder.SaveAsync(db, now, ct, projectId: projectId);
        await tx.CommitAsync(ct);

        return (created, reopened, resolved, suppressedCount);
    }

    private static bool MatchesAnyPackageSuppression(
        List<(string? Ecosystem, string Name, string? Version)> rules,
        Package pkg)
    {
        foreach (var (eco, name, ver) in rules)
        {
            if (eco is not null && !eco.Equals(pkg.Ecosystem, StringComparison.OrdinalIgnoreCase)) continue;
            if (!name.Equals(pkg.Name, StringComparison.OrdinalIgnoreCase)) continue;
            if (ver is not null && !ver.Equals(pkg.Version, StringComparison.OrdinalIgnoreCase)) continue;
            return true;
        }

        return false;
    }

    private sealed class FindingKeyComparer : IEqualityComparer<(Guid PackageId, string ExternalId)>
    {
        public static readonly FindingKeyComparer Instance = new();

        public bool Equals((Guid PackageId, string ExternalId) x, (Guid PackageId, string ExternalId) y) =>
            x.PackageId == y.PackageId && string.Equals(x.ExternalId, y.ExternalId, StringComparison.Ordinal);

        public int GetHashCode((Guid PackageId, string ExternalId) obj) =>
            HashCode.Combine(obj.PackageId, StringComparer.Ordinal.GetHashCode(obj.ExternalId));
    }
}
