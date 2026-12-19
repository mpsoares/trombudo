using System.Globalization;

namespace Tromba.Versioning;

/// <summary>Parsed SemVer 2.0.0 / NuGet 1-to-4-part version.</summary>
public readonly record struct ParsedVersion(int Major, int Minor, int Patch, int Revision, string[] Prerelease, bool Valid)
{
    public bool IsPrerelease => Prerelease.Length > 0;
}

public static class SemVer
{
    private static readonly ParsedVersion InvalidVersion = new(0, 0, 0, 0, [], false);

    /// <summary>Parses "1.2.3", "1.2.3-rc.1", "1.2.3.4", "v1.2.3", OSV's bare "0"; build metadata is ignored.</summary>
    public static ParsedVersion Parse(string? raw)
    {
        var s = (raw ?? "").Trim();
        if (s.StartsWith('v'))
        {
            s = s[1..];
        }

        if (s.Length == 0)
        {
            return InvalidVersion;
        }

        var plus = s.IndexOf('+', StringComparison.Ordinal);
        if (plus >= 0)
        {
            s = s[..plus];
        }

        string[] pre = [];
        var dash = s.IndexOf('-', StringComparison.Ordinal);
        if (dash >= 0)
        {
            var p = s[(dash + 1)..];
            if (p.Length > 0)
            {
                pre = p.Split('.');
            }

            s = s[..dash];
        }

        var parts = s.Split('.');
        if (parts.Length is < 1 or > 4)
        {
            return InvalidVersion;
        }

        Span<int> nums = stackalloc int[4];
        for (var i = 0; i < parts.Length; i++)
        {
            if (!int.TryParse(parts[i], NumberStyles.None, CultureInfo.InvariantCulture, out var n))
            {
                return InvalidVersion;
            }

            nums[i] = n;
        }

        return new ParsedVersion(nums[0], nums[1], nums[2], nums[3], pre, true);
    }

    /// <summary>SemVer precedence when both parse; ordinal string comparison otherwise. Returns -1, 0, 1.</summary>
    public static int Compare(string a, string b)
    {
        var pa = Parse(a);
        var pb = Parse(b);
        if (!pa.Valid || !pb.Valid)
        {
            return Math.Sign(string.CompareOrdinal(a, b));
        }

        return Compare(pa, pb);
    }

    public static int Compare(ParsedVersion a, ParsedVersion b)
    {
        if (a.Major != b.Major) return a.Major.CompareTo(b.Major);
        if (a.Minor != b.Minor) return a.Minor.CompareTo(b.Minor);
        if (a.Patch != b.Patch) return a.Patch.CompareTo(b.Patch);
        if (a.Revision != b.Revision) return a.Revision.CompareTo(b.Revision);

        if (!a.IsPrerelease && !b.IsPrerelease) return 0;
        if (!a.IsPrerelease) return 1;
        if (!b.IsPrerelease) return -1;

        var n = Math.Min(a.Prerelease.Length, b.Prerelease.Length);
        for (var i = 0; i < n; i++)
        {
            var aNum = int.TryParse(a.Prerelease[i], NumberStyles.None, CultureInfo.InvariantCulture, out var ai);
            var bNum = int.TryParse(b.Prerelease[i], NumberStyles.None, CultureInfo.InvariantCulture, out var bi);
            if (aNum && bNum)
            {
                if (ai != bi) return ai.CompareTo(bi);
            }
            else if (aNum)
            {
                return -1;
            }
            else if (bNum)
            {
                return 1;
            }
            else
            {
                var c = string.CompareOrdinal(a.Prerelease[i], b.Prerelease[i]);
                if (c != 0) return Math.Sign(c);
            }
        }

        return a.Prerelease.Length.CompareTo(b.Prerelease.Length);
    }

    /// <summary>
    /// Evaluates a GHSA <c>vulnerable_version_range</c> such as "&gt;= 1.0.0, &lt; 1.2.3", "&lt;= 4.17.20", "= 2.0.0" (all clauses
    /// must hold; a bare version means "="). Empty expression matches; unparseable version or bound does not.
    /// </summary>
    public static bool MatchesGhsaRange(string version, string? rangeExpr)
    {
        var expr = (rangeExpr ?? "").Trim();
        if (expr.Length == 0)
        {
            return true;
        }

        var pv = Parse(version);
        if (!pv.Valid)
        {
            return false;
        }

        foreach (var raw in expr.Split(','))
        {
            var clause = raw.Trim();
            if (clause.Length == 0)
            {
                continue;
            }

            var op = clause.StartsWith(">=", StringComparison.Ordinal) ? ">="
                : clause.StartsWith("<=", StringComparison.Ordinal) ? "<="
                : clause.StartsWith('>') ? ">"
                : clause.StartsWith('<') ? "<"
                : clause.StartsWith('=') ? "=" : "";
            var pt = Parse(clause[op.Length..].Trim());
            if (!pt.Valid)
            {
                return false;
            }

            var cmp = Compare(pv, pt);
            var ok = op switch
            {
                ">=" => cmp >= 0,
                "<=" => cmp <= 0,
                ">" => cmp > 0,
                "<" => cmp < 0,
                _ => cmp == 0,
            };
            if (!ok)
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>"patch" | "minor" | "major" for an upgrade, null when indeterminate or not an upgrade.</summary>
    public static string? ClassifyUpgrade(string installed, string? target)
    {
        if (string.IsNullOrEmpty(target))
        {
            return null;
        }

        var pi = Parse(installed);
        var pt = Parse(target);
        if (!pi.Valid || !pt.Valid || Compare(pt, pi) <= 0)
        {
            return null;
        }

        if (pt.Major > pi.Major) return "major";
        if (pt.Minor > pi.Minor) return "minor";
        return "patch";
    }

    /// <summary>
    /// From SemVer-ascending fixed versions strictly greater than installed: lowest stable in the same major,
    /// else lowest stable in a higher major, else lowest prerelease.
    /// </summary>
    public static string? ChooseRecommendedFix(string installed, IReadOnlyList<string> sortedFixedVersions)
    {
        if (sortedFixedVersions.Count == 0)
        {
            return null;
        }

        var pInst = Parse(installed);
        if (!pInst.Valid)
        {
            return sortedFixedVersions[0];
        }

        string? sameMajor = null, higherMajor = null, prerelease = null;
        foreach (var fv in sortedFixedVersions)
        {
            var pf = Parse(fv);
            if (!pf.Valid || Compare(pf, pInst) <= 0)
            {
                continue;
            }

            if (pf.IsPrerelease)
            {
                prerelease ??= fv;
            }
            else if (pf.Major == pInst.Major)
            {
                sameMajor ??= fv;
            }
            else
            {
                higherMajor ??= fv;
            }
        }

        return sameMajor ?? higherMajor ?? prerelease;
    }
}

public static class NuGetVersion
{
    /// <summary>
    /// Canonicalizes a resolved NuGet version for advisory lookup: strips +build metadata, keeps prerelease, and strips a
    /// trailing ".0" only from 4-part all-numeric versions (1.2.3.0 → 1.2.3; 1.2.3.0-beta.1 → 1.2.3-beta.1; 1.2.3.4 kept).
    /// </summary>
    public static string Normalize(string? raw)
    {
        var v = (raw ?? "").Trim();
        if (v.Length == 0)
        {
            return "";
        }

        var plus = v.IndexOf('+', StringComparison.Ordinal);
        if (plus >= 0)
        {
            v = v[..plus];
        }

        var core = v;
        var pre = "";
        var dash = v.IndexOf('-', StringComparison.Ordinal);
        if (dash >= 0)
        {
            core = v[..dash];
            pre = v[dash..];
        }

        var parts = core.Split('.');
        if (parts.Length == 4 && parts[3] == "0" && parts.All(p => p.Length > 0 && p.All(char.IsAsciiDigit)))
        {
            core = string.Join('.', parts, 0, 3);
        }

        return core + pre;
    }
}
