using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;

namespace TrombaPortal.Infrastructure.Governance;

/// <summary>
/// The approved suppressions in effect at one moment. The one place that decides whether a finding may be hidden, so that scans,
/// the license evaluation and <see cref="ReopenEndedAsync"/> never disagree.
/// </summary>
public sealed class ApprovedSuppressions
{
    private readonly List<Suppression> approvals;
    private readonly List<LicensePolicy> policies;
    private readonly Dictionary<Guid, ProjectApprovals> byProject = [];

    private ApprovedSuppressions(List<Suppression> approvals, List<LicensePolicy> policies)
    {
        this.approvals = approvals;
        this.policies = policies;
    }

    /// <param name="projectId">Null loads every project's.</param>
    public static async Task<ApprovedSuppressions> LoadAsync(TrombaDbContext db, Guid? projectId, DateTimeOffset now, CancellationToken ct)
    {
        var approvals = await db.Suppressions.AsNoTracking()
            .Where(s => s.Status == SuppressionStatus.Approved && s.ExpiresAt > now
                && (projectId == null || s.ProjectId == null || s.ProjectId == projectId)).ToListAsync(ct);
        var policies = approvals.Any(s => s.TargetType == SuppressionTargetType.License)
            ? await db.LicensePolicies.AsNoTracking()
                .Where(p => projectId == null || p.ProjectId == null || p.ProjectId == projectId).ToListAsync(ct)
            : [];
        return new(approvals, policies);
    }

    /// <summary>
    /// Whether an approval covers the finding: by package, by any ID of the advisory, or by license. A license passes only as a
    /// whole, so accepting one of two denied licenses that both apply covers nothing. A denied package needs a package approval.
    /// </summary>
    /// <param name="license">The license the project's scan reported for the package.</param>
    public bool Covers(Guid projectId, FindingType type, string externalId, IReadOnlyCollection<string> aliases, Package package, string? license)
    {
        if (!byProject.TryGetValue(projectId, out var project))
            byProject[projectId] = project = new(approvals.Where(s => s.ProjectId is null || s.ProjectId == projectId), policies, projectId);

        if (project.Packages[package.Name].Any(t => SuppressionRuleEvaluator.MatchesPackage(t, package.Ecosystem, package.Name, package.Version)))
            return true;
        if (type != FindingType.License)
            return project.Advisories.Contains(externalId) || aliases.Any(project.Advisories.Contains);
        if (project.Licenses.Count == 0 || externalId == PackagePermission.DeniedPackageExternalId) return false;

        var effective = EffectiveLicense.Resolve(license, package.License, package.IdentifiedLicense);
        return !project.RulesWithApprovals.Evaluate(effective).Violates
            && (project.Licenses.Contains(externalId) || project.Rules.Evaluate(effective).Violates);
    }

    /// <summary>
    /// Opens suppressed findings that no approval covers any more. Never suppresses one. Call it after the change that may have
    /// ended an approval is saved, in the same transaction.
    /// </summary>
    /// <param name="projectId">Null checks every project.</param>
    /// <returns>The number of findings opened.</returns>
    public static async Task<int> ReopenEndedAsync(TrombaDbContext db, Guid? projectId, DateTimeOffset now, CancellationToken ct)
    {
        // Findings before approvals: whatever approval hid a finding read here is committed, so the next query sees it.
        var hidden = await db.Findings.AsNoTracking()
            .Where(f => f.Status == FindingStatus.Suppressed && (projectId == null || f.ProjectId == projectId))
            .Select(f => new
            {
                f.Id, f.ProjectId, f.Type, f.ExternalId, f.Aliases, f.Package,
                License = db.ProjectDependencies.Where(d => d.ProjectId == f.ProjectId && d.PackageId == f.PackageId)
                    .Select(d => d.License).FirstOrDefault()
            }).ToListAsync(ct);
        if (hidden.Count == 0) return 0;

        var approved = await LoadAsync(db, projectId, now, ct);
        var ended = hidden.Where(f => !approved.Covers(f.ProjectId, f.Type, f.ExternalId, f.Aliases, f.Package, f.License))
            .Select(f => f.Id).ToArray();
        // Checks the status again, so a finding that a scan resolved meanwhile stays resolved.
        return ended.Length == 0 ? 0 : await db.Findings
            .Where(f => ended.Contains(f.Id) && f.Status == FindingStatus.Suppressed)
            .ExecuteUpdateAsync(f => f.SetProperty(x => x.Status, FindingStatus.Open), ct);
    }

    private sealed class ProjectApprovals
    {
        public HashSet<string> Advisories { get; }
        public HashSet<string> Licenses { get; }
        public ILookup<string, (string? Ecosystem, string Name, string? Version)> Packages { get; }
        public LicenseRuleSet Rules { get; }
        public LicenseRuleSet RulesWithApprovals { get; }

        public ProjectApprovals(IEnumerable<Suppression> approvals, List<LicensePolicy> policies, Guid projectId)
        {
            var byType = approvals.ToLookup(s => s.TargetType, s => s.TargetValue.Trim());
            Advisories = byType[SuppressionTargetType.Cve].Where(id => id.Length > 0).ToHashSet(StringComparer.OrdinalIgnoreCase);
            Licenses = byType[SuppressionTargetType.License].Where(id => id.Length > 0).ToHashSet(StringComparer.OrdinalIgnoreCase);
            Packages = byType[SuppressionTargetType.Package].Select(SuppressionRuleEvaluator.ParsePackageTarget)
                .Where(t => t.Name.Length > 0).ToLookup(t => t.Name, StringComparer.OrdinalIgnoreCase);

            Rules = LicenseRuleSet.Build(policies, projectId);
            RulesWithApprovals = LicenseRuleSet.Build(policies, projectId);
            foreach (var id in Licenses)
            {
                RulesWithApprovals.Denied.Remove(LicenseExpressionEvaluator.Canonicalize(id));
                RulesWithApprovals.Approved.Add(LicenseExpressionEvaluator.Canonicalize(id));
                RulesWithApprovals.ReviewRequired.Remove(id);
            }
        }
    }
}
