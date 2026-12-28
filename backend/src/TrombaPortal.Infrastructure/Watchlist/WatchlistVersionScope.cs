using System.Globalization;
using System.Text.RegularExpressions;
using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Infrastructure.Watchlist;

/// <summary>
/// Dot-separated non-negative numeric version with trailing-zero equivalence (16.4 == 16.4.0).
/// </summary>
public sealed class NumericVersion : IComparable<NumericVersion>, IEquatable<NumericVersion>
{
    public IReadOnlyList<int> Segments { get; }
    public string Text { get; }

    public NumericVersion(int[] segments, string? text = null)
    {
        if (segments.Length == 0) throw new ArgumentException("At least one version segment is required.", nameof(segments));
        Segments = segments;
        Text = text ?? string.Join('.', segments);
    }

    public static bool TryParse(string? raw, out NumericVersion? version, int minSegments = 1, int maxSegments = 4)
    {
        version = null;
        if (string.IsNullOrWhiteSpace(raw)) return false;

        var trimmed = raw.Trim();
        if (trimmed.Length > 1 && (trimmed[0] == 'v' || trimmed[0] == 'V'))
        {
            trimmed = trimmed[1..];
        }

        var parts = trimmed.Split('.');
        if (parts.Length < minSegments || parts.Length > maxSegments) return false;

        var segments = new int[parts.Length];
        for (var i = 0; i < parts.Length; i++)
        {
            if (parts[i].Length == 0 || !parts[i].All(char.IsAsciiDigit)) return false;
            if (!int.TryParse(parts[i], NumberStyles.None, CultureInfo.InvariantCulture, out var num) || num < 0)
            {
                return false;
            }
            segments[i] = num;
        }

        version = new NumericVersion(segments, string.Join('.', segments));
        return true;
    }

    public int CompareTo(NumericVersion? other)
    {
        if (other is null) return 1;
        var count = Math.Max(Segments.Count, other.Segments.Count);
        for (var i = 0; i < count; i++)
        {
            var left = i < Segments.Count ? Segments[i] : 0;
            var right = i < other.Segments.Count ? other.Segments[i] : 0;
            var cmp = left.CompareTo(right);
            if (cmp != 0) return cmp;
        }
        return 0;
    }

    public bool Equals(NumericVersion? other) => other is not null && CompareTo(other) == 0;
    public override bool Equals(object? obj) => obj is NumericVersion other && Equals(other);

    public override int GetHashCode()
    {
        var lastNonZero = Segments.Count - 1;
        while (lastNonZero > 0 && Segments[lastNonZero] == 0) lastNonZero--;

        var hash = new HashCode();
        for (var i = 0; i <= lastNonZero; i++) hash.Add(Segments[i]);
        return hash.ToHashCode();
    }

    public override string ToString() => Text;
}

/// <summary>Continuous version interval over <see cref="NumericVersion"/>.</summary>
public sealed record VersionInterval(
    NumericVersion? Lower,
    bool LowerInclusive,
    NumericVersion? Upper,
    bool UpperInclusive)
{
    public static readonly VersionInterval All = new(null, true, null, true);

    public static VersionInterval Exact(NumericVersion version) =>
        new(version, true, version, true);

    public static VersionInterval Branch(int major) =>
        new(new NumericVersion([major]), true, new NumericVersion([major + 1]), false);

    public static VersionInterval Branch(int major, int minor) =>
        new(new NumericVersion([major, minor]), true, new NumericVersion([major, minor + 1]), false);

    public static VersionInterval Branch(int major, int minor, int patch) =>
        new(new NumericVersion([major, minor, patch]), true, new NumericVersion([major, minor, patch + 1]), false);

    public bool IsUnbounded => Lower is null && Upper is null;

    public bool IsValid
    {
        get
        {
            if (Lower is null || Upper is null) return true;
            var cmp = Lower.CompareTo(Upper);
            return cmp < 0 || (cmp == 0 && LowerInclusive && UpperInclusive);
        }
    }

    public bool Intersects(VersionInterval other)
    {
        if (Upper is not null && other.Lower is not null)
        {
            var cmp = Upper.CompareTo(other.Lower);
            if (cmp < 0 || (cmp == 0 && (!UpperInclusive || !other.LowerInclusive)))
            {
                return false;
            }
        }

        if (other.Upper is not null && Lower is not null)
        {
            var cmp = other.Upper.CompareTo(Lower);
            if (cmp < 0 || (cmp == 0 && (!other.UpperInclusive || !LowerInclusive)))
            {
                return false;
            }
        }

        return true;
    }

    public string FormatDisplay()
    {
        if (Lower is null && Upper is null) return "*";
        if (Lower is not null && Upper is not null && Lower.Equals(Upper) && LowerInclusive && UpperInclusive)
        {
            return Lower.ToString();
        }
        if (Lower is not null && Upper is null)
        {
            return $"{(LowerInclusive ? ">=" : ">")} {Lower}";
        }
        if (Lower is null && Upper is not null)
        {
            return $"{(UpperInclusive ? "<=" : "<")} {Upper}";
        }
        return $"{(LowerInclusive ? ">=" : ">")} {Lower}, {(UpperInclusive ? "<=" : "<")} {Upper}";
    }
}

/// <summary>
/// Parsed admin-configured <c>VersionScope</c> on a <see cref="WatchlistRule"/> (plan/specs/watchlist-enrichment.md §3.1).
/// Accepted forms: branch wildcard (<c>16.x</c>, <c>16.4.x</c>), exact 2–4 segment version (<c>16.4</c>, <c>16.4.2</c>),
/// or 1–2 comma-separated comparator bounds (<c>&gt;=16.0, &lt;17.0</c>).
/// </summary>
public sealed partial record WatchlistVersionScope(string Normalized, VersionInterval Interval)
{
    public const int MaxLength = 100;

    public static bool TryParse(string? raw, out WatchlistVersionScope? parsed, out string? error)
    {
        parsed = null;
        error = null;

        if (string.IsNullOrWhiteSpace(raw))
        {
            return true;
        }

        var trimmed = raw.Trim();
        if (trimmed.Length > MaxLength)
        {
            error = $"Version scope must be {MaxLength} characters or fewer.";
            return false;
        }

        // Reject bare single integer ("16") with an actionable message.
        if (BareSingleSegmentRegex().IsMatch(trimmed))
        {
            var digits = trimmed.TrimStart('v', 'V');
            error = $"Use '{digits}.x' for a major version branch, or an exact version like '{digits}.0'.";
            return false;
        }

        // Branch wildcard: 16.x, 16.*, 16.4.x, 16.4.* (optional leading v).
        var wildcard = RuleWildcardRegex().Match(trimmed);
        if (wildcard.Success)
        {
            if (!int.TryParse(wildcard.Groups[1].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var major))
            {
                error = InvalidMessage();
                return false;
            }

            if (wildcard.Groups[2].Success)
            {
                if (!int.TryParse(wildcard.Groups[2].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var minor))
                {
                    error = InvalidMessage();
                    return false;
                }
                parsed = new WatchlistVersionScope($"{major}.{minor}.x", VersionInterval.Branch(major, minor));
                return true;
            }

            parsed = new WatchlistVersionScope($"{major}.x", VersionInterval.Branch(major));
            return true;
        }

        // Exact version: 2 to 4 numeric segments (e.g. 16.4, 16.4.2, 10.0.19045.1).
        if (NumericVersion.TryParse(trimmed, out var exact, minSegments: 2, maxSegments: 4) && exact is not null)
        {
            parsed = new WatchlistVersionScope(exact.Text, VersionInterval.Exact(exact));
            return true;
        }

        // Comparator range: 1 or 2 comma-separated bounds (e.g. >=16.0, <17.0).
        var parts = trimmed.Split(',', StringSplitOptions.TrimEntries);
        if (parts.Length is 1 or 2 && parts.All(p => p.Length > 0))
        {
            NumericVersion? lower = null;
            var lowerInc = false;
            NumericVersion? upper = null;
            var upperInc = false;
            var hasExact = false;
            var normalizedParts = new List<string>(parts.Length);

            foreach (var part in parts)
            {
                var match = RuleComparatorRegex().Match(part);
                if (!match.Success)
                {
                    error = InvalidMessage();
                    return false;
                }

                var op = match.Groups[1].Value;
                if (!NumericVersion.TryParse(match.Groups[2].Value, out var bound, minSegments: 2, maxSegments: 4) || bound is null)
                {
                    error = InvalidMessage();
                    return false;
                }

                switch (op)
                {
                    case "=":
                        if (parts.Length > 1 || hasExact)
                        {
                            error = InvalidMessage();
                            return false;
                        }
                        hasExact = true;
                        lower = bound;
                        lowerInc = true;
                        upper = bound;
                        upperInc = true;
                        normalizedParts.Add($"={bound.Text}");
                        break;
                    case ">":
                    case ">=":
                        if (lower is not null)
                        {
                            error = "Version scope cannot specify two lower bounds.";
                            return false;
                        }
                        lower = bound;
                        lowerInc = op == ">=";
                        normalizedParts.Add($"{op}{bound.Text}");
                        break;
                    case "<":
                    case "<=":
                        if (upper is not null)
                        {
                            error = "Version scope cannot specify two upper bounds.";
                            return false;
                        }
                        upper = bound;
                        upperInc = op == "<=";
                        normalizedParts.Add($"{op}{bound.Text}");
                        break;
                }
            }

            var interval = new VersionInterval(lower, lowerInc, upper, upperInc);
            if (!interval.IsValid)
            {
                error = "Lower version bound must not exceed upper version bound.";
                return false;
            }

            parsed = new WatchlistVersionScope(string.Join(", ", normalizedParts), interval);
            return true;
        }

        error = InvalidMessage();
        return false;
    }

    private static string InvalidMessage() =>
        "Invalid version scope. Use a branch like '16.x', an exact version like '16.4.2', or bounds like '>=16.0, <17.0'.";

    [GeneratedRegex(@"^[vV]?\d+$", RegexOptions.CultureInvariant)]
    private static partial Regex BareSingleSegmentRegex();

    [GeneratedRegex(@"^[vV]?(\d+)(?:\.(\d+))?\.(?:x|X|\*)$", RegexOptions.CultureInvariant)]
    private static partial Regex RuleWildcardRegex();

    [GeneratedRegex(@"^(<=|>=|<|>|=)\s*[vV]?(\d+(?:\.\d+){1,3})$", RegexOptions.CultureInvariant)]
    private static partial Regex RuleComparatorRegex();
}

/// <summary>One extracted vendor/product/affected-version tuple from NVD CPEs or ENISA EUVD.</summary>
public sealed record AffectedVersionEntry(
    WatchlistSource Source,
    string? Vendor,
    string? Product,
    VersionInterval? Range,
    bool IsUnparseableNonPlaceholder,
    string? RawText = null);

/// <summary>Placeholder stripping and upstream NVD CPE / ENISA EUVD version parsing (WL-01 §3.2).</summary>
public static partial class WatchlistMetadata
{
    private static readonly HashSet<string> PlaceholderTokens = new(StringComparer.OrdinalIgnoreCase)
    {
        "n/a", "na", "unknown", "unspecified", "none", "-", "*", "?", "null"
    };

    private static readonly HashSet<string> VersionPlaceholderTokens = new(StringComparer.OrdinalIgnoreCase)
    {
        "n/a", "na", "unknown", "unspecified", "none", "-", "0", "?", "null"
    };

    /// <summary>Returns null for empty values and CNA placeholder tokens (n/a, unknown, unspecified, none, -).</summary>
    public static string? SanitizeLabel(string? raw)
    {
        var trimmed = raw?.Trim();
        if (string.IsNullOrEmpty(trimmed) || PlaceholderTokens.Contains(trimmed))
        {
            return null;
        }
        return trimmed;
    }

    /// <summary>Parses an NVD CPE 2.3 match entry (only call for entries where <c>vulnerable == true</c>).</summary>
    public static AffectedVersionEntry? ParseNvdCpeMatch(
        string? criteria,
        string? versionStartIncluding,
        string? versionStartExcluding,
        string? versionEndIncluding,
        string? versionEndExcluding)
    {
        if (string.IsNullOrWhiteSpace(criteria)) return null;

        var parts = SplitCpe23(criteria.Trim());
        if (parts.Length < 6 || !string.Equals(parts[0], "cpe", StringComparison.OrdinalIgnoreCase) || parts[1] != "2.3")
        {
            return null;
        }

        var vendor = CleanCpeToken(parts[3]);
        var product = CleanCpeToken(parts[4]);
        var cpeVersion = parts[5]?.Trim();

        var hasBounds = !string.IsNullOrWhiteSpace(versionStartIncluding)
            || !string.IsNullOrWhiteSpace(versionStartExcluding)
            || !string.IsNullOrWhiteSpace(versionEndIncluding)
            || !string.IsNullOrWhiteSpace(versionEndExcluding);

        if (hasBounds)
        {
            NumericVersion? lower = null;
            var lowerInc = false;
            NumericVersion? upper = null;
            var upperInc = false;

            if (!string.IsNullOrWhiteSpace(versionStartIncluding))
            {
                if (!NumericVersion.TryParse(versionStartIncluding, out lower, minSegments: 1, maxSegments: 4))
                    return new AffectedVersionEntry(WatchlistSource.Nvd, vendor, product, null, true, versionStartIncluding.Trim());
                lowerInc = true;
            }
            else if (!string.IsNullOrWhiteSpace(versionStartExcluding))
            {
                if (!NumericVersion.TryParse(versionStartExcluding, out lower, minSegments: 1, maxSegments: 4))
                    return new AffectedVersionEntry(WatchlistSource.Nvd, vendor, product, null, true, versionStartExcluding.Trim());
                lowerInc = false;
            }

            if (!string.IsNullOrWhiteSpace(versionEndIncluding))
            {
                if (!NumericVersion.TryParse(versionEndIncluding, out upper, minSegments: 1, maxSegments: 4))
                    return new AffectedVersionEntry(WatchlistSource.Nvd, vendor, product, null, true, versionEndIncluding.Trim());
                upperInc = true;
            }
            else if (!string.IsNullOrWhiteSpace(versionEndExcluding))
            {
                if (!NumericVersion.TryParse(versionEndExcluding, out upper, minSegments: 1, maxSegments: 4))
                    return new AffectedVersionEntry(WatchlistSource.Nvd, vendor, product, null, true, versionEndExcluding.Trim());
                upperInc = false;
            }

            var interval = new VersionInterval(lower, lowerInc, upper, upperInc);
            return interval.IsValid
                ? new AffectedVersionEntry(WatchlistSource.Nvd, vendor, product, interval, false, interval.FormatDisplay())
                : new AffectedVersionEntry(WatchlistSource.Nvd, vendor, product, null, true, $"{versionStartIncluding ?? versionStartExcluding}..{versionEndIncluding ?? versionEndExcluding}");
        }

        if (string.IsNullOrEmpty(cpeVersion) || cpeVersion is "*" or "-")
        {
            return new AffectedVersionEntry(WatchlistSource.Nvd, vendor, product, VersionInterval.All, false, "*");
        }

        if (NumericVersion.TryParse(cpeVersion, out var exact, minSegments: 1, maxSegments: 4) && exact is not null)
        {
            return new AffectedVersionEntry(WatchlistSource.Nvd, vendor, product, VersionInterval.Exact(exact), false, exact.Text);
        }

        return new AffectedVersionEntry(WatchlistSource.Nvd, vendor, product, null, true, cpeVersion);
    }

    /// <summary>Parses an ENISA EUVD <c>product_version</c> string into a structured entry (fail-open on unparseable text).</summary>
    public static AffectedVersionEntry ParseEuvdProductVersion(string? vendor, string? product, string? rawVersion)
    {
        var cleanVendor = SanitizeLabel(vendor);
        var cleanProduct = SanitizeLabel(product);
        var trimmed = rawVersion?.Trim();

        if (string.IsNullOrEmpty(trimmed) || VersionPlaceholderTokens.Contains(trimmed))
        {
            return new AffectedVersionEntry(WatchlistSource.Euvd, cleanVendor, cleanProduct, null, false, null);
        }

        if (trimmed is "*" or "all" || string.Equals(trimmed, "all versions", StringComparison.OrdinalIgnoreCase))
        {
            return new AffectedVersionEntry(WatchlistSource.Euvd, cleanVendor, cleanProduct, VersionInterval.All, false, "*");
        }

        if (TryParseEuvdInterval(trimmed, out var interval) && interval is not null)
        {
            return new AffectedVersionEntry(WatchlistSource.Euvd, cleanVendor, cleanProduct, interval, false, interval.FormatDisplay());
        }

        return new AffectedVersionEntry(WatchlistSource.Euvd, cleanVendor, cleanProduct, null, true, trimmed);
    }

    public static bool TryParseEuvdInterval(string raw, out VersionInterval? interval)
    {
        interval = null;
        var trimmed = raw.Trim();

        // 1. Exact version (1–4 segments)
        if (NumericVersion.TryParse(trimmed, out var exact, minSegments: 1, maxSegments: 4) && exact is not null)
        {
            interval = VersionInterval.Exact(exact);
            return true;
        }

        // 2. Wildcard: 16.x, 16.*, 16.4.x, 16.4.*, 16.4.2.x
        var wild = EuvdWildcardRegex().Match(trimmed);
        if (wild.Success)
        {
            var major = int.Parse(wild.Groups[1].Value, CultureInfo.InvariantCulture);
            if (wild.Groups[3].Success)
            {
                var minor = int.Parse(wild.Groups[2].Value, CultureInfo.InvariantCulture);
                var patch = int.Parse(wild.Groups[3].Value, CultureInfo.InvariantCulture);
                interval = VersionInterval.Branch(major, minor, patch);
                return true;
            }
            if (wild.Groups[2].Success)
            {
                var minor = int.Parse(wild.Groups[2].Value, CultureInfo.InvariantCulture);
                interval = VersionInterval.Branch(major, minor);
                return true;
            }
            interval = VersionInterval.Branch(major);
            return true;
        }

        // 3. Compound comparator bounds separated by comma or whitespace: ">= 15.0, < 16.4" or ">=15.0 <16.4"
        var compound = EuvdTwoComparatorsRegex().Match(trimmed);
        if (compound.Success)
        {
            if (TryBuildTwoComparators(
                compound.Groups[1].Value, compound.Groups[2].Value,
                compound.Groups[3].Value, compound.Groups[4].Value,
                out interval))
            {
                return true;
            }
        }

        // 4. Single comparator: "< 16.4", "<= 16.4", "> 15.0", ">= 15.0", "= 16.4"
        var single = EuvdSingleComparatorRegex().Match(trimmed);
        if (single.Success && NumericVersion.TryParse(single.Groups[2].Value, out var bound, minSegments: 1, maxSegments: 4) && bound is not null)
        {
            interval = single.Groups[1].Value switch
            {
                "<" => new VersionInterval(null, false, bound, false),
                "<=" => new VersionInterval(null, false, bound, true),
                ">" => new VersionInterval(bound, false, null, false),
                ">=" => new VersionInterval(bound, true, null, false),
                "=" => VersionInterval.Exact(bound),
                _ => null
            };
            return interval is not null;
        }

        // 5. CVE 5.0 style "15.0 < 16.4" or "15.0 <= 16.4"
        var implicitLower = EuvdImplicitLowerRegex().Match(trimmed);
        if (implicitLower.Success
            && NumericVersion.TryParse(implicitLower.Groups[1].Value, out var low, minSegments: 1, maxSegments: 4) && low is not null
            && NumericVersion.TryParse(implicitLower.Groups[3].Value, out var high, minSegments: 1, maxSegments: 4) && high is not null)
        {
            var upperInc = implicitLower.Groups[2].Value == "<=";
            var candidate = new VersionInterval(low, true, high, upperInc);
            if (candidate.IsValid)
            {
                interval = candidate;
                return true;
            }
        }

        // 6. Prose bounded range: "15.0 - 15.7", "15.0 through 15.7", "from 15.0 to 15.7", "from 15.0 before 16.4"
        var proseRange = EuvdProseRangeRegex().Match(trimmed);
        if (proseRange.Success
            && NumericVersion.TryParse(proseRange.Groups[1].Value, out var rLow, minSegments: 1, maxSegments: 4) && rLow is not null
            && NumericVersion.TryParse(proseRange.Groups[3].Value, out var rHigh, minSegments: 1, maxSegments: 4) && rHigh is not null)
        {
            var connector = proseRange.Groups[2].Value.Trim();
            var upperInc = !connector.Equals("before", StringComparison.OrdinalIgnoreCase)
                && !connector.Equals("prior to", StringComparison.OrdinalIgnoreCase);
            var candidate = new VersionInterval(rLow, true, rHigh, upperInc);
            if (candidate.IsValid)
            {
                interval = candidate;
                return true;
            }
        }

        // 7. Prose single upper bound: "before 16.4", "prior to 16.4", "all versions prior to 2.4.62", "through 16.4"
        var proseBefore = EuvdProseBeforeRegex().Match(trimmed);
        if (proseBefore.Success && NumericVersion.TryParse(proseBefore.Groups[1].Value, out var bUpper, minSegments: 1, maxSegments: 4) && bUpper is not null)
        {
            interval = new VersionInterval(null, false, bUpper, false);
            return true;
        }

        var proseThrough = EuvdProseThroughRegex().Match(trimmed);
        if (proseThrough.Success && NumericVersion.TryParse(proseThrough.Groups[1].Value, out var tUpper, minSegments: 1, maxSegments: 4) && tUpper is not null)
        {
            interval = new VersionInterval(null, false, tUpper, true);
            return true;
        }

        return false;
    }

    private static bool TryBuildTwoComparators(string op1, string ver1, string op2, string ver2, out VersionInterval? interval)
    {
        interval = null;
        if (!NumericVersion.TryParse(ver1, out var v1, minSegments: 1, maxSegments: 4) || v1 is null) return false;
        if (!NumericVersion.TryParse(ver2, out var v2, minSegments: 1, maxSegments: 4) || v2 is null) return false;

        NumericVersion? lower = null;
        var lowerInc = false;
        NumericVersion? upper = null;
        var upperInc = false;

        foreach (var (op, v) in new[] { (op1, v1), (op2, v2) })
        {
            switch (op)
            {
                case ">":
                case ">=":
                    if (lower is not null) return false;
                    lower = v;
                    lowerInc = op == ">=";
                    break;
                case "<":
                case "<=":
                    if (upper is not null) return false;
                    upper = v;
                    upperInc = op == "<=";
                    break;
                default:
                    return false;
            }
        }

        var candidate = new VersionInterval(lower, lowerInc, upper, upperInc);
        if (!candidate.IsValid) return false;
        interval = candidate;
        return true;
    }

    private static string[] SplitCpe23(string criteria)
    {
        var parts = new List<string>(13);
        var current = new System.Text.StringBuilder();
        var escaped = false;

        foreach (var ch in criteria)
        {
            if (escaped)
            {
                current.Append(ch);
                escaped = false;
                continue;
            }
            if (ch == '\\')
            {
                escaped = true;
                continue;
            }
            if (ch == ':')
            {
                parts.Add(current.ToString());
                current.Clear();
                continue;
            }
            current.Append(ch);
        }

        parts.Add(current.ToString());
        return parts.ToArray();
    }

    private static string? CleanCpeToken(string? token)
    {
        if (string.IsNullOrWhiteSpace(token)) return null;
        var cleaned = token.Trim().Replace('_', ' ');
        return SanitizeLabel(cleaned);
    }

    [GeneratedRegex(@"^[vV]?(\d+)(?:\.(\d+))?(?:\.(\d+))?\.(?:x|X|\*)$", RegexOptions.CultureInvariant)]
    private static partial Regex EuvdWildcardRegex();

    [GeneratedRegex(@"^(<=|>=|<|>)\s*[vV]?(\d+(?:\.\d+){0,3})(?:\s*,\s*|\s+)(<=|>=|<|>)\s*[vV]?(\d+(?:\.\d+){0,3})$", RegexOptions.CultureInvariant)]
    private static partial Regex EuvdTwoComparatorsRegex();

    [GeneratedRegex(@"^(<=|>=|<|>|=)\s*[vV]?(\d+(?:\.\d+){0,3})$", RegexOptions.CultureInvariant)]
    private static partial Regex EuvdSingleComparatorRegex();

    [GeneratedRegex(@"^[vV]?(\d+(?:\.\d+){0,3})\s*(<=|<)\s*[vV]?(\d+(?:\.\d+){0,3})$", RegexOptions.CultureInvariant)]
    private static partial Regex EuvdImplicitLowerRegex();

    [GeneratedRegex(@"^(?:from\s+)?[vV]?(\d+(?:\.\d+){0,3})\s*(?:(-|through|to|before|prior to))\s*[vV]?(\d+(?:\.\d+){0,3})$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex EuvdProseRangeRegex();

    [GeneratedRegex(@"^(?:all\s+versions\s+)?(?:before|prior\s+to|earlier\s+than|below)\s+[vV]?(\d+(?:\.\d+){0,3})$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex EuvdProseBeforeRegex();

    [GeneratedRegex(@"^(?:all\s+versions\s+)?(?:through|up\s+to(?:\s+and\s+including)?)\s+[vV]?(\d+(?:\.\d+){0,3})$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex EuvdProseThroughRegex();
}
