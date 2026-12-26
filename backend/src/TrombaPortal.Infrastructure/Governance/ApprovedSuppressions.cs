using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;

namespace TrombaPortal.Infrastructure.Governance;

/// <summary>
/// The approved suppressions in effect at one moment. The one place that decides whether a finding may be hidden, and for how long, so that
/// scans, the license evaluation, the SLA clock and <see cref="ReopenEndedAsync"/> never disagree.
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

    /// <summary>Whether an approval covers the finding. See <see cref="Period"/> for the rule.</summary>
    /// <param name="license">The license the project's scan reported for the package.</param>
    public bool Covers(Guid projectId, FindingType type, string externalId, IReadOnlyCollection<string> aliases, Package package, string? license) =>
        Period(projectId, type, externalId, aliases, package, license) is not null;

    /// <summary>
    /// How long the finding is covered: by package, by any ID of the advisory, or by license. A license passes only as a whole, so
    /// accepting one of two denied licenses that both apply covers nothing. A denied package needs a package approval.
    /// </summary>
    /// <param name="at">Leaves out approvals that were not given yet, or had expired, at this moment. Null takes all that were loaded.</param>
    /// <returns>Null when nothing covers it. <c>Since</c> is null when no approval records its review.</returns>
    public (DateTimeOffset? Since, DateTimeOffset Until)? Period(
        Guid projectId, FindingType type, string externalId, IReadOnlyCollection<string> aliases, Package package, string? license,
        DateTimeOffset? at = null)
    {
        var project = ForProject(projectId);
        bool InEffect(Suppression s) => at is null || (s.ExpiresAt > at && (s.ReviewedAt is null || s.ReviewedAt <= at));

        // Each of these covers the finding by itself.
        var periods = ByPackage(project, package)
            .Concat(type == FindingType.License ? [] : ByAdvisory(project, externalId, aliases))
            .Where(InEffect).Select(s => (Since: s.ReviewedAt, Until: s.ExpiresAt)).ToList();

        if (type == FindingType.License && project.Licenses.Count > 0 && externalId != PackagePermission.DeniedPackageExternalId)
        {
            var effective = EffectiveLicense.Resolve(license, package.License, package.IdentifiedLicense);
            var given = project.Licenses.Where(InEffect).ToList();
            if (project.Passes(effective, externalId, given))
            {
                // Several licenses may need approval together. Then it lasts from the last one given to the first one that ends.
                Suppression Completing(IEnumerable<Suppression> ordered)
                {
                    var taken = new List<Suppression>();
                    return ordered.First(s =>
                    {
                        taken.Add(s);
                        return project.Passes(effective, externalId, taken);
                    });
                }

                periods.Add((Completing(given.OrderBy(s => s.ReviewedAt ?? DateTimeOffset.MinValue)).ReviewedAt,
                    Completing(given.OrderByDescending(s => s.ExpiresAt)).ExpiresAt));
            }
        }

        return periods.Count == 0 ? null : (periods.Min(p => p.Since), periods.Max(p => p.Until));
    }

    /// <summary>An approval that covers the vulnerability, to show why it is suppressed. The one that lasts longest when there are several.</summary>
    public Suppression? FindForVulnerability(Guid projectId, string externalId, IReadOnlyCollection<string> aliases, Package package)
    {
        var project = ForProject(projectId);
        return ByPackage(project, package).Concat(ByAdvisory(project, externalId, aliases)).MaxBy(s => s.ExpiresAt);
    }

    private ProjectApprovals ForProject(Guid projectId)
    {
        if (!byProject.TryGetValue(projectId, out var project))
            byProject[projectId] = project = new(approvals.Where(s => s.ProjectId is null || s.ProjectId == projectId), policies, projectId);
        return project;
    }

    private static IEnumerable<Suppression> ByPackage(ProjectApprovals project, Package package) => project.Packages[package.Name]
        .Where(r => SuppressionRuleEvaluator.MatchesPackage(r.Target, package.Ecosystem, package.Name, package.Version)).Select(r => r.Rule);

    private static IEnumerable<Suppression> ByAdvisory(ProjectApprovals project, string externalId, IReadOnlyCollection<string> aliases) =>
        aliases.Prepend(externalId).SelectMany(id => project.Advisories[id]);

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

    private sealed class ProjectApprovals(IEnumerable<Suppression> approvals, List<LicensePolicy> policies, Guid projectId)
    {
        private readonly LicenseRuleSet rules = LicenseRuleSet.Build(policies, projectId);
        private readonly Dictionary<string, (HashSet<string> Ids, LicenseRuleSet Rules)> withApprovals = new(StringComparer.Ordinal);
        private readonly ILookup<SuppressionTargetType, Suppression> byType = approvals.Where(s => s.TargetValue.Trim().Length > 0).ToLookup(s => s.TargetType);

        private ILookup<string, Suppression>? advisories;
        private ILookup<string, ((string? Ecosystem, string Name, string? Version) Target, Suppression Rule)>? packages;
        private List<Suppression>? licenses;

        public ILookup<string, Suppression> Advisories => advisories ??= byType[SuppressionTargetType.Cve]
            .ToLookup(s => s.TargetValue.Trim(), StringComparer.OrdinalIgnoreCase);
        public ILookup<string, ((string? Ecosystem, string Name, string? Version) Target, Suppression Rule)> Packages => packages ??=
            byType[SuppressionTargetType.Package].Select(s => (Target: SuppressionRuleEvaluator.ParsePackageTarget(s.TargetValue), Rule: s))
                .ToLookup(r => r.Target.Name, StringComparer.OrdinalIgnoreCase);
        public List<Suppression> Licenses => licenses ??= [.. byType[SuppressionTargetType.License]];

        /// <summary>Whether the license passes the policy once these approvals count as approved licenses.</summary>
        public bool Passes(string? license, string externalId, List<Suppression> given)
        {
            if (given.Count == 0) return false;
            var key = string.Join('\n', given.Select(s => s.Id).Order());
            if (!withApprovals.TryGetValue(key, out var approved))
            {
                approved = (given.Select(s => s.TargetValue.Trim()).ToHashSet(StringComparer.OrdinalIgnoreCase), LicenseRuleSet.Build(policies, projectId));
                foreach (var id in approved.Ids)
                {
                    approved.Rules.Denied.Remove(LicenseExpressionEvaluator.Canonicalize(id));
                    approved.Rules.Approved.Add(LicenseExpressionEvaluator.Canonicalize(id));
                    approved.Rules.ReviewRequired.Remove(id);
                }
                withApprovals[key] = approved;
            }

            return !approved.Rules.Evaluate(license).Violates && (approved.Ids.Contains(externalId) || rules.Evaluate(license).Violates);
        }
    }
}
