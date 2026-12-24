using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Infrastructure.Governance;

/// <summary>Whether a package may be used. Only <see cref="Denied"/> gates a build.</summary>
public enum PackagePermissionDecision
{
    Approved = 1,
    Denied = 2,
    Pending = 3
}

public enum PackagePermissionSource
{
    Package = 1,
    License = 2,
    None = 3
}

/// <summary>Whether someone audited the package. An approved license never answers this.</summary>
public enum PackageAuditStatus
{
    Pending = 1,
    Approved = 2,
    Denied = 3
}

public sealed record PackagePermissionResult(
    PackagePermissionDecision Decision,
    PackagePermissionSource DecidedBy,
    PackageAuditStatus AuditStatus,
    PackageDecision? PackageDecision,
    string? LicenseId);

/// <summary>The license policies in force for one project: a project's rule replaces the global one for the same license ID.</summary>
public sealed class LicenseRuleSet
{
    public HashSet<string> Denied { get; } = new(StringComparer.Ordinal);
    public HashSet<string> Approved { get; } = new(StringComparer.Ordinal);
    public Dictionary<string, string> ReviewRequired { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <param name="projectId">Null for the global rules alone.</param>
    public static LicenseRuleSet Build(IEnumerable<LicensePolicy> policies, Guid? projectId)
    {
        var effective = new Dictionary<string, LicenseDecision>(StringComparer.OrdinalIgnoreCase);
        foreach (var rule in policies.Where(p => p.ProjectId is null || p.ProjectId == projectId).OrderBy(p => p.ProjectId is not null))
        {
            var id = rule.SpdxId.Trim();
            if (id.Length > 0) effective[id] = rule.Decision;
        }

        var set = new LicenseRuleSet();
        foreach (var (id, decision) in effective)
        {
            if (decision == LicenseDecision.Denied) set.Denied.Add(LicenseExpressionEvaluator.Canonicalize(id));
            else if (decision == LicenseDecision.Approved) set.Approved.Add(LicenseExpressionEvaluator.Canonicalize(id));
            else set.ReviewRequired[id] = id;
        }

        return set;
    }

    public LicenseEvaluationOutcome Evaluate(string? license) =>
        LicenseExpressionEvaluator.Evaluate(license, Denied, Approved, ReviewRequired);
}

/// <summary>
/// Decides permission and audit status for one package. It covers licenses only: vulnerabilities are gated separately and
/// nothing here reads or changes them (decision <c>PKG-GATE</c>).
/// </summary>
public static class PackagePermission
{
    /// <summary>External ID of the license finding for a package an auditor denied.</summary>
    public const string DeniedPackageExternalId = "package-denied";

    public static PackagePermissionResult Decide(
        string ecosystem, string name, string version, string? license, Guid? projectId,
        IEnumerable<PackageDecision> decisions, LicenseRuleSet licenseRules)
    {
        var decision = FindDecision(ecosystem, name, version, license, projectId, decisions);
        if (decision is not null)
        {
            var denied = decision.Decision == PackageDecisionKind.Denied;
            return new(denied ? PackagePermissionDecision.Denied : PackagePermissionDecision.Approved, PackagePermissionSource.Package,
                denied ? PackageAuditStatus.Denied : PackageAuditStatus.Approved, decision, null);
        }

        var outcome = licenseRules.Evaluate(license);
        if (outcome.Violates)
        {
            return new(outcome.Severity == FindingSeverity.High ? PackagePermissionDecision.Denied : PackagePermissionDecision.Pending,
                PackagePermissionSource.License, PackageAuditStatus.Pending, null, outcome.ExternalId);
        }

        return LicenseExpressionEvaluator.IsApproved(license, licenseRules.Approved)
            ? new(PackagePermissionDecision.Approved, PackagePermissionSource.License, PackageAuditStatus.Pending, null, license!.Trim())
            : new(PackagePermissionDecision.Pending, PackagePermissionSource.None, PackageAuditStatus.Pending, null, null);
    }

    /// <summary>The decision in force: the project's before a global one, and within a scope a denial before an approval.</summary>
    public static PackageDecision? FindDecision(
        string ecosystem, string name, string version, string? license, Guid? projectId, IEnumerable<PackageDecision> decisions) =>
        decisions
            .Where(d => d.RevokedAt is null && (d.ProjectId is null || d.ProjectId == projectId)
                && Selector(d).Matches(ecosystem, name, version)
                && (d.Decision == PackageDecisionKind.Denied || CoversLicense(d, license)))
            .OrderByDescending(d => d.ProjectId is not null)
            .ThenByDescending(d => d.Decision == PackageDecisionKind.Denied)
            .ThenByDescending(d => Selector(d).Specificity)
            .FirstOrDefault();

    /// <summary>How a license is written down when a decision is made.</summary>
    public static string Snapshot(string? license) =>
        EffectiveLicense.IsMissing(license) ? EffectiveLicense.Unknown : license!.Trim();

    public static PackageSelector Selector(PackageDecision d) => new(d.Ecosystem, d.NamePattern, d.VersionPattern);

    private static bool CoversLicense(PackageDecision decision, string? license) =>
        decision.LicensesAtReview.Contains(Snapshot(license), StringComparer.OrdinalIgnoreCase);
}

/// <summary>
/// Finds the decisions that may cover a package without trying every one: reviewing version by version leaves thousands of
/// exact-name decisions, while patterns stay few.
/// </summary>
public sealed class PackageDecisionIndex
{
    private readonly ILookup<(string, string), PackageDecision> _exact;
    private readonly PackageDecision[] _patterns;

    public PackageDecisionIndex(IEnumerable<PackageDecision> decisions)
    {
        var byKind = decisions.ToLookup(d => PackagePermission.Selector(d).IsExactName);
        _exact = byKind[true].ToLookup(d => (d.Ecosystem, PackageSelector.NameKey(d.Ecosystem, d.NamePattern)));
        _patterns = byKind[false].ToArray();
    }

    public IEnumerable<PackageDecision> For(string ecosystem, string name) =>
        _exact[(ecosystem, PackageSelector.NameKey(ecosystem, name))].Concat(_patterns);
}
