using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Infrastructure.Governance;

public sealed record LicenseEvaluationOutcome(
    bool Violates,
    FindingSeverity Severity = FindingSeverity.Unknown,
    string? ExternalId = null)
{
    public static readonly LicenseEvaluationOutcome Compliant = new(false);
}

/// <summary>
/// Evaluates SPDX license expressions against effective portal license rules using semantics equivalent
/// to the Tromba CLI's <c>LicensePolicy</c> (plan/specs/sbom-import.md §3.9.2–3.9.5).
/// </summary>
public static class LicenseExpressionEvaluator
{
    public const int MaxDepth = 64;

    public static bool IsUnknownMarker(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return true;
        var clean = raw.Trim();
        return clean.Equals("NOASSERTION", StringComparison.OrdinalIgnoreCase)
            || clean.Equals("NONE", StringComparison.OrdinalIgnoreCase)
            || clean.Equals("UNKNOWN", StringComparison.OrdinalIgnoreCase)
            || clean.Equals("UNLICENSED", StringComparison.OrdinalIgnoreCase)
            || clean.StartsWith("SEE LICENSE", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Canonical SPDX identifier: trimmed, upper-cased; trailing <c>+</c> becomes <c>-OR-LATER</c>;
    /// deprecated bare <c>GPL-</c>/<c>LGPL-</c>/<c>AGPL-n.n</c> becomes <c>-ONLY</c>;
    /// <c> WITH &lt;exception&gt;</c> suffix preserved with upper-cased exception.
    /// </summary>
    public static string Canonicalize(string id)
    {
        var s = id.Trim();
        string? exc = null;
        var withIdx = s.IndexOf(" WITH ", StringComparison.OrdinalIgnoreCase);
        if (withIdx > 0)
        {
            exc = s[(withIdx + 6)..].Trim().ToUpperInvariant();
            s = s[..withIdx].Trim();
        }

        var b = s.ToUpperInvariant();
        if (b.Length > 1 && b[^1] == '+')
        {
            b = b[..^1] + "-OR-LATER";
        }
        else if (IsBareGnu(b))
        {
            b += "-ONLY";
        }

        return exc is null ? b : b + " WITH " + exc;
    }

    public static LicenseEvaluationOutcome Evaluate(
        string? effectiveLicense,
        IReadOnlySet<string> deniedCanonical,
        IReadOnlySet<string> approvedCanonical,
        IReadOnlyDictionary<string, string> reviewRequiredBySpdx)
    {
        if (IsUnknownMarker(effectiveLicense))
        {
            return LicenseEvaluationOutcome.Compliant;
        }

        var trimmed = effectiveLicense!.Trim();

        // 1. Evaluate Denied rules across the SPDX expression tree.
        if (deniedCanonical.Count > 0)
        {
            var denyMatch = EvaluateDeny(trimmed, deniedCanonical, approvedCanonical, depth: 0);
            if (denyMatch is not null)
            {
                return new LicenseEvaluationOutcome(true, FindingSeverity.High, denyMatch);
            }
        }

        // 2. Not denied: whole effective license (trimmed, case-insensitive) matching a ReviewRequired rule.
        if (reviewRequiredBySpdx.TryGetValue(trimmed, out var reviewSpdx))
        {
            return new LicenseEvaluationOutcome(true, FindingSeverity.Medium, reviewSpdx);
        }

        return LicenseEvaluationOutcome.Compliant;
    }

    /// <summary>
    /// True when approved licenses alone satisfy the expression: any branch of an <c>OR</c>, every branch of an <c>AND</c>.
    /// </summary>
    public static bool IsApproved(string? license, IReadOnlySet<string> approvedCanonical) =>
        !IsUnknownMarker(license) && IsApproved(license!, approvedCanonical, depth: 0);

    private static bool IsApproved(string expr, IReadOnlySet<string> approvedCanonical, int depth)
    {
        var (s, stripped) = StripOuterParens(expr.Trim());
        depth += stripped;
        if (depth > MaxDepth || s.Length == 0 || IsUnknownMarker(s)) return false;
        if (SplitTopLevel(s, "OR") is { Count: > 1 } ors) return ors.Any(b => IsApproved(b, approvedCanonical, depth + 1));
        if (SplitTopLevel(s, "AND") is { Count: > 1 } ands) return ands.All(b => IsApproved(b, approvedCanonical, depth + 1));
        return approvedCanonical.Contains(Canonicalize(s));
    }

    private static string? EvaluateDeny(
        string expr,
        IReadOnlySet<string> deniedCanonical,
        IReadOnlySet<string> approvedCanonical,
        int depth)
    {
        if (depth > MaxDepth)
        {
            // Nesting deeper than 64 is treated as unknown (no finding).
            return null;
        }

        var (s, strippedParens) = StripOuterParens(expr.Trim());
        if (depth + strippedParens > MaxDepth || s.Length == 0 || IsUnknownMarker(s))
        {
            return null;
        }

        var nextDepth = depth + strippedParens + 1;

        if (SplitTopLevel(s, "OR") is { Count: > 1 } ors)
        {
            string? firstViolation = null;
            foreach (var branch in ors)
            {
                var v = EvaluateDeny(branch, deniedCanonical, approvedCanonical, nextDepth);
                if (v is null)
                {
                    return null; // OR complies when any branch complies.
                }
                firstViolation ??= v;
            }

            return firstViolation;
        }

        if (SplitTopLevel(s, "AND") is { Count: > 1 } ands)
        {
            foreach (var branch in ands)
            {
                var v = EvaluateDeny(branch, deniedCanonical, approvedCanonical, nextDepth);
                if (v is not null)
                {
                    return v; // AND violates on the first violating branch.
                }
            }

            return null;
        }

        return EvaluateLeaf(s, deniedCanonical, approvedCanonical);
    }

    private static string? EvaluateLeaf(
        string leaf,
        IReadOnlySet<string> deniedCanonical,
        IReadOnlySet<string> approvedCanonical)
    {
        var full = Canonicalize(leaf);
        var withIdx = full.IndexOf(" WITH ", StringComparison.Ordinal);
        var baseId = withIdx > 0 ? full[..withIdx] : full;

        if (deniedCanonical.Contains(full)
            || (withIdx > 0 && !approvedCanonical.Contains(full) && deniedCanonical.Contains(baseId)))
        {
            return leaf.Trim();
        }

        return null;
    }

    internal static (string Value, int Stripped) StripOuterParens(string s)
    {
        var stripped = 0;
        while (s.Length >= 2 && s[0] == '(' && s[^1] == ')')
        {
            var depth = 0;
            for (var i = 0; i < s.Length; i++)
            {
                depth += s[i] == '(' ? 1 : s[i] == ')' ? -1 : 0;
                if (depth == 0 && i < s.Length - 1)
                {
                    return (s, stripped);
                }
            }

            s = s[1..^1].Trim();
            stripped++;
            if (stripped > MaxDepth)
            {
                return (s, stripped);
            }
        }

        return (s, stripped);
    }

    internal static List<string> SplitTopLevel(string s, string op)
    {
        var parts = new List<string>();
        var needle = " " + op + " ";
        var depth = 0;
        var start = 0;

        for (var i = 0; i < s.Length; i++)
        {
            if (s[i] == '(') depth++;
            else if (s[i] == ')' && depth > 0) depth--;

            if (depth == 0 && string.Compare(s, i, needle, 0, needle.Length, StringComparison.OrdinalIgnoreCase) == 0)
            {
                parts.Add(s[start..i].Trim());
                start = i + needle.Length;
                i = start - 1;
            }
        }

        parts.Add(s[start..].Trim());
        return parts;
    }

    private static bool IsBareGnu(string b)
    {
        var dash = b.IndexOf('-', StringComparison.Ordinal);
        if (dash <= 0 || b[..dash] is not ("GPL" or "LGPL" or "AGPL"))
        {
            return false;
        }

        var v = b[(dash + 1)..];
        return v.Length == 3 && char.IsAsciiDigit(v[0]) && v[1] == '.' && char.IsAsciiDigit(v[2]);
    }
}
