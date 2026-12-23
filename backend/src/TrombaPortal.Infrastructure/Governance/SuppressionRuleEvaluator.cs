using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;

namespace TrombaPortal.Infrastructure.Governance;

public enum SuppressionMatchState
{
    /// <summary>At least one current finding matches the rule.</summary>
    Matched = 0,

    /// <summary>
    /// No current finding the portal knows about matches. This is not proof the rule is safe to remove: the portal only sees
    /// the latest default-branch scan of each project, holds one id per finding (a rule written for a GHSA id will not match a
    /// finding stored under its CVE alias), and a rule can still apply to a scan that has not run yet.
    /// </summary>
    Unmatched = 1,

    /// <summary>Rejected rules are not evaluated.</summary>
    NotEvaluated = 2,
}

/// <param name="IsExpired">The rule's expiry has passed.</param>
/// <param name="Match">Whether any current finding matches the rule, expired or not.</param>
/// <param name="MatchedFindings">Current (not resolved) findings that match, in the rule's scope.</param>
/// <param name="GateFindings">Of those, findings that would fail a policy gate: Critical or High severity, or CISA KEV.</param>
/// <param name="OverridesPolicyGate">
/// The rule is in effect (approved and unexpired), or awaiting review, and covers at least one such finding. For a pending
/// rule it means "would override the gate if approved".
/// </param>
public sealed record SuppressionEvaluation(
    bool IsExpired,
    SuppressionMatchState Match,
    int MatchedFindings,
    int GateFindings,
    bool OverridesPolicyGate);

/// <summary>
/// Portal-side status of suppression rules, computed from the findings the portal already stores. The portal does not run
/// the CLI's gate, so "gate" here is a stated approximation of a typical one (<c>--fail-on high</c> plus <c>--fail-on-kev</c>).
/// Information only: nothing in scoring, SLA or alerting reads it.
/// </summary>
public static class SuppressionRuleEvaluator
{
    /// <summary>What counts as a finding a policy gate would normally fail on.</summary>
    public static bool IsGateFinding(FindingSeverity severity, bool isKev) =>
        isKev || severity is FindingSeverity.Critical or FindingSeverity.High;

    public static async Task<Dictionary<Guid, SuppressionEvaluation>> EvaluateAsync(
        TrombaDbContext db,
        IReadOnlyCollection<Suppression> rules,
        DateTimeOffset now,
        CancellationToken ct)
    {
        var result = new Dictionary<Guid, SuppressionEvaluation>(rules.Count);
        var evaluated = rules
            .Where(r => r.Status is SuppressionStatus.Approved or SuppressionStatus.Pending)
            .ToList();

        foreach (var rule in rules.Where(r => !evaluated.Contains(r)))
        {
            result[rule.Id] = new SuppressionEvaluation(rule.ExpiresAt <= now, SuppressionMatchState.NotEvaluated, 0, 0, false);
        }

        if (evaluated.Count == 0)
        {
            return result;
        }

        var cveKeys = Keys(evaluated, SuppressionTargetType.Cve);
        var licenseKeys = Keys(evaluated, SuppressionTargetType.License);
        var packageTargets = evaluated
            .Where(r => r.TargetType == SuppressionTargetType.Package)
            .Select(r => ParsePackageTarget(r.TargetValue))
            .Where(t => t.Name.Length > 0)
            .ToList();
        var packageNames = packageTargets.Select(t => t.Name.ToUpperInvariant()).Distinct().ToList();

        var vulnerabilities = cveKeys.Count == 0
            ? []
            : await Current(db)
                .Where(f => f.Type == FindingType.Vulnerability && cveKeys.Contains(f.ExternalId.ToUpper()))
                .Select(Project)
                .ToListAsync(ct);

        var licenses = licenseKeys.Count == 0
            ? []
            : await Current(db)
                .Where(f => f.Type == FindingType.License && licenseKeys.Contains(f.ExternalId.ToUpper()))
                .Select(Project)
                .ToListAsync(ct);

        var packages = packageNames.Count == 0
            ? []
            : await Current(db)
                .Where(f => packageNames.Contains(f.Package.Name.ToUpper()))
                .Select(Project)
                .ToListAsync(ct);

        foreach (var rule in evaluated)
        {
            var target = rule.TargetValue.Trim();
            IEnumerable<Row> candidates = rule.TargetType switch
            {
                SuppressionTargetType.Cve => vulnerabilities.Where(r => r.ExternalId.Equals(target, StringComparison.OrdinalIgnoreCase)),
                SuppressionTargetType.License => licenses.Where(r => r.ExternalId.Equals(target, StringComparison.OrdinalIgnoreCase)),
                _ => MatchPackage(packages, ParsePackageTarget(target)),
            };

            if (rule.ProjectId is { } projectId)
            {
                candidates = candidates.Where(r => r.ProjectId == projectId);
            }

            var matched = candidates.ToList();
            var gate = matched.Count(r => IsGateFinding(r.Severity, r.IsKev));
            var isExpired = rule.ExpiresAt <= now;
            var inEffect = rule.Status == SuppressionStatus.Pending || !isExpired;
            result[rule.Id] = new SuppressionEvaluation(
                isExpired,
                matched.Count > 0 ? SuppressionMatchState.Matched : SuppressionMatchState.Unmatched,
                matched.Count,
                gate,
                inEffect && gate > 0);
        }

        return result;
    }

    /// <summary>
    /// <c>name</c>, <c>name@version</c>, <c>ecosystem:name</c> or <c>ecosystem:name@version</c>. The version separator is the
    /// last <c>@</c> that is not the first character, so scoped npm names (<c>@scope/pkg</c>) survive.
    /// </summary>
    public static (string? Ecosystem, string Name, string? Version) ParsePackageTarget(string value)
    {
        var text = value.Trim();
        string? ecosystem = null;
        var colon = text.IndexOf(':');
        if (colon > 0 && text[..colon].All(char.IsLetterOrDigit))
        {
            ecosystem = text[..colon];
            text = text[(colon + 1)..];
        }

        string? version = null;
        var at = text.LastIndexOf('@');
        if (at > 0)
        {
            version = text[(at + 1)..];
            text = text[..at];
        }

        return (ecosystem, text.Trim(), string.IsNullOrWhiteSpace(version) ? null : version.Trim());
    }

    private static IEnumerable<Row> MatchPackage(List<Row> rows, (string? Ecosystem, string Name, string? Version) target) =>
        target.Name.Length == 0
            ? []
            : rows.Where(r => MatchesPackage(target, r.Ecosystem, r.PackageName, r.PackageVersion));

    /// <summary>Whether a parsed package target covers this package. A target without an ecosystem or version covers all of them.</summary>
    public static bool MatchesPackage((string? Ecosystem, string Name, string? Version) target, string ecosystem, string name, string version) =>
        name.Equals(target.Name, StringComparison.OrdinalIgnoreCase)
        && (target.Ecosystem is null || ecosystem.Equals(target.Ecosystem, StringComparison.OrdinalIgnoreCase))
        && (target.Version is null || version.Equals(target.Version, StringComparison.OrdinalIgnoreCase));

    private static List<string> Keys(List<Suppression> rules, SuppressionTargetType type) =>
        rules.Where(r => r.TargetType == type)
            .Select(r => r.TargetValue.Trim().ToUpperInvariant())
            .Where(k => k.Length > 0)
            .Distinct()
            .ToList();

    private static IQueryable<Finding> Current(TrombaDbContext db) =>
        db.Findings.AsNoTracking().Where(f => f.Status != FindingStatus.Resolved);

    private static readonly System.Linq.Expressions.Expression<Func<Finding, Row>> Project = f => new Row(
        f.ProjectId, f.ExternalId, f.Severity, f.IsKev, f.Package.Ecosystem, f.Package.Name, f.Package.Version);

    private sealed record Row(
        Guid ProjectId,
        string ExternalId,
        FindingSeverity Severity,
        bool IsKev,
        string Ecosystem,
        string PackageName,
        string PackageVersion);
}
