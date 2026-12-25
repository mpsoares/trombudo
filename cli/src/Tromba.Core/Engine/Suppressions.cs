using System.Globalization;
using Tromba.Config;
using Tromba.Model;

namespace Tromba.Engine;

public sealed record SuppressionOutcome(List<Finding> Active, List<SuppressedFinding> Suppressed, List<ExpiredSuppression> Expired)
{
    public IReadOnlyList<SuppressionDecision> Decisions { get; init; } = [];
}

public sealed record ManagedSuppressionOutcome(
    List<ManagedFinding> Active,
    List<ManagedSuppressedFinding> Suppressed,
    List<ManagedExpiredSuppression> Expired)
{
    public IReadOnlyList<ManagedSuppressionDecision> Decisions { get; init; } = [];
}

/// <summary>Time-bounded suppressions: active through the UTC end of <c>expires</c>; expired rules warn and suppress nothing.</summary>
public static class Suppressions
{
    public static SuppressionOutcome Apply(IReadOnlyList<Finding> findings, IReadOnlyList<SuppressionRule> rules, DateTimeOffset now)
    {
        var today = DateOnly.FromDateTime(now.UtcDateTime);
        var decisions = new List<SuppressionDecision>(rules.Count);
        var active = new List<(SuppressionRule Rule, SuppressionDecision Decision)>();
        var expired = new List<ExpiredSuppression>();
        foreach (var r in rules)
        {
            var exp = r.Expires.Trim();
            var id = r.Id.Trim();
            var pkg = string.IsNullOrWhiteSpace(r.Package) ? null : r.Package.Trim();
            var decision = new SuppressionDecision(id, pkg,
                string.IsNullOrWhiteSpace(r.Kind) ? "risk-accepted" : r.Kind.Trim().ToLowerInvariant(),
                r.Reason.Trim(), string.IsNullOrWhiteSpace(r.Author) ? null : r.Author.Trim(), exp,
                DateOnly.TryParseExact(exp, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var end)
                    ? end.DayNumber - today.DayNumber : null);
            decisions.Add(decision);
            if (decision.Expired)
            {
                expired.Add(new ExpiredSuppression
                {
                    Id = id,
                    Package = pkg,
                    Reason = r.Reason.Trim(),
                    Author = string.IsNullOrWhiteSpace(r.Author) ? null : r.Author.Trim(),
                    Expires = exp,
                    Message = pkg is null
                        ? $"suppression for {id} expired on {exp} and is no longer suppressing findings"
                        : $"suppression for {id} (package {pkg}) expired on {exp} and is no longer suppressing findings",
                });
                continue;
            }

            active.Add((r, decision));
        }

        expired = expired.OrderBy(e => e.Expires, StringComparer.Ordinal).ThenBy(e => e.Id, StringComparer.Ordinal).ThenBy(e => e.Package ?? "", StringComparer.Ordinal).ToList();
        if (active.Count == 0)
        {
            return new SuppressionOutcome([.. findings], [], expired) { Decisions = decisions };
        }

        var kept = new List<Finding>();
        var suppressed = new List<SuppressedFinding>();
        foreach (var f in findings)
        {
            var (rule, applied) = active.FirstOrDefault(r => Matches(r.Rule, f));
            if (rule is null)
            {
                kept.Add(f);
                continue;
            }

            applied.Matches.Add(f);
            suppressed.Add(new SuppressedFinding
            {
                Finding = f,
                RuleId = rule.Id.Trim(),
                Package = string.IsNullOrWhiteSpace(rule.Package) ? null : rule.Package.Trim(),
                Kind = string.IsNullOrWhiteSpace(rule.Kind) ? null : rule.Kind.Trim().ToLowerInvariant(),
                Reason = rule.Reason.Trim(),
                Author = string.IsNullOrWhiteSpace(rule.Author) ? null : rule.Author.Trim(),
                Expires = rule.Expires.Trim(),
            });
        }

        return new SuppressionOutcome(kept, suppressed, expired) { Decisions = decisions };
    }

    /// <summary>
    /// With a portal, only the suppressions approved there hide findings. The repository's own rules are requests: they are listed
    /// with the findings they would hide, which stay active. A rule whose findings an approval already hides is left out.
    /// </summary>
    public static SuppressionOutcome ApplyApproved(
        IReadOnlyList<Finding> findings, IReadOnlyList<SuppressionRule> approved, IReadOnlyList<SuppressionRule> requested, DateTimeOffset now)
    {
        var outcome = Apply(findings, approved, now);
        var waiting = Apply(outcome.Active, requested, now);
        var covered = Apply(outcome.Suppressed.Select(s => s.Finding).ToList(), requested, now);
        return outcome with
        {
            Expired = waiting.Expired,
            Decisions = [.. outcome.Decisions, .. waiting.Decisions.Zip(covered.Decisions)
                .Where(d => d.First.Matches.Count > 0 || d.Second.Matches.Count == 0)
                .Select(d => d.First with { NotApproved = true })],
        };
    }

    /// <summary>id matches advisory id or any alias (case-insensitive); optional package is "name" or "ecosystem:name".</summary>
    internal static bool Matches(SuppressionRule r, Finding f)
    {
        var id = r.Id.Trim();
        if (id.Length == 0)
        {
            return false;
        }

        var wildcardAdvisory = id == "*";
        if (!wildcardAdvisory
            && !string.Equals(f.Advisory.Id, id, StringComparison.OrdinalIgnoreCase)
            && !f.Advisory.Aliases.Any(a => string.Equals(a.Trim(), id, StringComparison.OrdinalIgnoreCase)))
        {
            return false;
        }

        var pkg = r.Package?.Trim() ?? "";
        if (pkg.Length == 0)
        {
            return !wildcardAdvisory;
        }

        // The ecosystem goes first: the "@" of "npm:@scope/lib" starts the name, not a version.
        var colon = pkg.IndexOf(':', StringComparison.Ordinal);
        if (colon > 0)
        {
            if (!string.Equals(f.Package.Ecosystem, pkg[..colon].Trim(), StringComparison.OrdinalIgnoreCase)) return false;
            pkg = pkg[(colon + 1)..].Trim();
        }

        string? requiredVersion = null;
        var atIdx = pkg.LastIndexOf('@');
        if (atIdx > 0)
        {
            requiredVersion = pkg[(atIdx + 1)..].Trim();
            pkg = pkg[..atIdx].Trim();
        }

        if (requiredVersion is { Length: > 0 }
            && !string.Equals(f.Package.ResolvedVersion, requiredVersion, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return string.Equals(f.Package.Name, pkg, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Applies time-bounded managed suppressions (active through the UTC end of <c>expires</c>).
    /// Native package suppressions never suppress managed findings; expired rules warn and suppress nothing.
    /// </summary>
    public static ManagedSuppressionOutcome ApplyManaged(IReadOnlyList<ManagedFinding> findings, IReadOnlyList<ManagedSuppressionRule> rules, DateTimeOffset now)
    {
        var today = DateOnly.FromDateTime(now.UtcDateTime);
        var decisions = new List<ManagedSuppressionDecision>(rules.Count);
        var active = new List<(ManagedSuppressionRule Rule, ManagedSuppressionDecision Decision)>();
        var expired = new List<ManagedExpiredSuppression>();

        foreach (var r in rules)
        {
            var cat = r.Category.Trim().ToLowerInvariant();
            var ruleId = r.Rule.Trim();
            var target = NormalizeManagedTarget(cat, r.Target);
            var resource = string.IsNullOrWhiteSpace(r.Resource) ? null : r.Resource.Trim();
            var pkg = string.IsNullOrWhiteSpace(r.Package) ? null : r.Package.Trim();
            var exp = r.Expires.Trim();
            var kind = string.IsNullOrWhiteSpace(r.Kind) ? "risk-accepted" : r.Kind.Trim().ToLowerInvariant();
            var author = string.IsNullOrWhiteSpace(r.Author) ? null : r.Author.Trim();
            var reason = r.Reason.Trim();

            var daysRemaining = DateOnly.TryParseExact(exp, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var end)
                ? end.DayNumber - today.DayNumber
                : (int?)null;
            var decision = new ManagedSuppressionDecision(cat, ruleId, target, resource, pkg, kind, reason, author, exp, daysRemaining);
            decisions.Add(decision);

            if (decision.Expired)
            {
                expired.Add(new ManagedExpiredSuppression
                {
                    Category = cat,
                    RuleId = ruleId,
                    Target = target,
                    Resource = resource,
                    Package = pkg,
                    Reason = reason,
                    Author = author,
                    Expires = exp,
                    Message = $"managed suppression for trivy/{cat} {ruleId} ({target}) expired on {exp} and is no longer suppressing findings",
                });
                continue;
            }

            active.Add((r, decision));
        }

        expired = expired
            .OrderBy(e => e.Expires, StringComparer.Ordinal)
            .ThenBy(e => e.Category, StringComparer.Ordinal)
            .ThenBy(e => e.RuleId, StringComparer.Ordinal)
            .ThenBy(e => e.Target, StringComparer.Ordinal)
            .ToList();

        if (active.Count == 0)
        {
            return new ManagedSuppressionOutcome([.. findings], [], expired) { Decisions = decisions };
        }

        var kept = new List<ManagedFinding>();
        var suppressed = new List<ManagedSuppressedFinding>();
        foreach (var f in findings)
        {
            var (rule, applied) = active.FirstOrDefault(x => MatchesManaged(x.Rule, f));
            if (rule is null)
            {
                kept.Add(f);
                continue;
            }

            var clone = f.ShallowClone();
            clone.Disposition = ManagedDispositions.Suppressed;
            applied.Matches.Add(clone);
            suppressed.Add(new ManagedSuppressedFinding
            {
                Finding = clone,
                Category = applied.Category,
                RuleId = applied.RuleId,
                Target = applied.Target,
                Resource = applied.Resource,
                Package = applied.Package,
                Kind = string.IsNullOrWhiteSpace(rule.Kind) ? null : applied.Kind,
                Reason = applied.Reason,
                Author = applied.Author,
                Expires = applied.Expires,
            });
        }

        return new ManagedSuppressionOutcome(kept, suppressed, expired) { Decisions = decisions };
    }

    internal static bool MatchesManaged(ManagedSuppressionRule r, ManagedFinding f)
    {
        var cat = r.Category.Trim().ToLowerInvariant();
        if (!string.Equals(f.Category, cat, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var ruleId = r.Rule.Trim();
        if (ruleId.Length == 0 || !string.Equals(f.RuleId, ruleId, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var target = NormalizeManagedTarget(cat, r.Target);
        if (cat == ManagedCategories.Containers)
        {
            if (!string.Equals(f.Target, target, StringComparison.Ordinal)
                && !string.Equals(f.ImageReference, target, StringComparison.Ordinal)
                && !string.Equals(f.ResolvedDigest, target, StringComparison.Ordinal))
            {
                return false;
            }
        }
        else if (!string.Equals(NormalizeManagedTarget(cat, f.Target), target, StringComparison.Ordinal))
        {
            return false;
        }

        if (!string.IsNullOrWhiteSpace(r.Resource)
            && !string.Equals(f.Resource ?? "", r.Resource.Trim(), StringComparison.Ordinal))
        {
            return false;
        }

        if (!string.IsNullOrWhiteSpace(r.Package))
        {
            var pkg = r.Package.Trim();
            var colon = pkg.IndexOf(':', StringComparison.Ordinal);
            if (colon > 0)
            {
                if (!string.Equals(f.PackageType ?? "", pkg[..colon].Trim(), StringComparison.OrdinalIgnoreCase)
                    || !string.Equals(f.PackageName ?? "", pkg[(colon + 1)..].Trim(), StringComparison.Ordinal))
                {
                    return false;
                }
            }
            else if (!string.Equals(f.PackageName ?? "", pkg, StringComparison.Ordinal))
            {
                return false;
            }
        }

        return true;
    }

    internal static string NormalizeManagedTarget(string category, string target)
    {
        var t = target.Trim();
        if (category == ManagedCategories.Containers)
        {
            return t;
        }

        t = t.Replace('\\', '/');
        while (t.StartsWith("./", StringComparison.Ordinal))
        {
            t = t[2..];
        }

        return t;
    }
}
