using System.Text.RegularExpressions;
using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Infrastructure.Watchlist;

/// <summary>An advisory from one or more feeds, merged before it is matched against watchlist rules.</summary>
public sealed record AdvisoryCandidate(
    string ExternalId,
    IReadOnlyList<string> Aliases,
    string Title,
    string? Summary,
    string? Vendor,
    string? Product,
    FindingSeverity Severity,
    decimal? CvssScore,
    bool IsKev,
    DateTimeOffset? PublishedAt,
    DateTimeOffset? ExploitedSince,
    IReadOnlyList<string> Sources,
    string? AffectedVersions = null,
    IReadOnlyList<AffectedVersionEntry>? AffectedEntries = null)
{
    public string SearchText => $"{Vendor} {Product} {Title} {Summary}";
}

/// <summary>A watchlist rule that matched an advisory, together with its version-scope evaluation verdict.</summary>
public sealed record WatchlistMatchResult(WatchlistRule Rule, SystemAdvisoryVersionMatch VersionMatch);

public static class WatchlistMatcher
{
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(250);
    public const int AgeWindowDays = 30;

    /// <summary>Lower-cases and collapses whitespace so "  Microsoft   IIS " equals "microsoft iis".</summary>
    public static string NormalizeKeyword(string? keyword) =>
        string.Join(' ', (keyword ?? string.Empty).Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            .ToLowerInvariant();

    /// <summary>
    /// True when every word of the keyword appears in the text as a whole word, ignoring case.
    /// Whole words keep a short keyword such as "iis" from matching "this" or "ceiling".
    /// </summary>
    public static bool TextMatches(string? keyword, string? text)
    {
        var normalized = NormalizeKeyword(keyword);
        if (normalized.Length == 0 || string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        foreach (var word in normalized.Split(' '))
        {
            var pattern = $@"(?<![\p{{L}}\p{{N}}]){Regex.Escape(word)}(?![\p{{L}}\p{{N}}])";
            if (!Regex.IsMatch(text, pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeout))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Whether an enabled rule wants this advisory. Every word of the keyword must appear as a whole word in
    /// vendor, product, title or summary (never in IDs). Optional vendor/product refinements match structured
    /// fields when present (fail-open when absent). Exploited advisories pass MinSeverity; unrated non-exploited
    /// advisories never match; optional VersionScope drops provably out-of-scope advisories while failing open
    /// as Unconfirmed when version data is missing or unparseable; advisories must be published or known
    /// exploited no earlier than 30 days before StartedAt.
    /// </summary>
    public static bool Matches(WatchlistRule rule, AdvisoryCandidate candidate) =>
        Evaluate(rule, candidate, out _);

    public static bool Evaluate(WatchlistRule rule, AdvisoryCandidate candidate, out SystemAdvisoryVersionMatch versionMatch)
    {
        versionMatch = SystemAdvisoryVersionMatch.NotScoped;

        if (!rule.IsEnabled)
        {
            return false;
        }

        if (!TextMatches(rule.Keyword, candidate.SearchText))
        {
            return false;
        }

        if (!string.IsNullOrWhiteSpace(rule.Vendor))
        {
            var structuredVendor = WatchlistMetadata.SanitizeLabel(candidate.Vendor);
            if (structuredVendor is not null && !TextMatches(rule.Vendor, structuredVendor))
            {
                return false;
            }
        }

        if (!string.IsNullOrWhiteSpace(rule.Product))
        {
            var structuredProduct = WatchlistMetadata.SanitizeLabel(candidate.Product);
            if (structuredProduct is not null && !TextMatches(rule.Product, structuredProduct))
            {
                return false;
            }
        }

        if (rule.RequireKev && !candidate.IsKev)
        {
            return false;
        }

        if (!candidate.IsKev)
        {
            if (candidate.Severity == FindingSeverity.Unknown || candidate.Severity < rule.MinSeverity)
            {
                return false;
            }
        }

        var cutoff = rule.StartedAt.AddDays(-AgeWindowDays);
        var recentPublished = candidate.PublishedAt.HasValue && candidate.PublishedAt.Value >= cutoff;
        var recentExploited = candidate.ExploitedSince.HasValue && candidate.ExploitedSince.Value >= cutoff;
        if (!recentPublished && !recentExploited)
        {
            return false;
        }

        return EvaluateVersionScope(rule, candidate, out versionMatch);
    }

    /// <summary>
    /// Evaluates <see cref="WatchlistRule.VersionScope"/> against extracted NVD/EUVD affected version entries.
    /// Prefers NVD CPE bounds over EUVD. Drops only when authoritative ranges exist and none intersect the scope.
    /// </summary>
    public static bool EvaluateVersionScope(
        WatchlistRule rule,
        AdvisoryCandidate candidate,
        out SystemAdvisoryVersionMatch versionMatch)
    {
        if (string.IsNullOrWhiteSpace(rule.VersionScope))
        {
            versionMatch = SystemAdvisoryVersionMatch.NotScoped;
            return true;
        }

        if (!WatchlistVersionScope.TryParse(rule.VersionScope, out var scope, out _) || scope is null)
        {
            versionMatch = SystemAdvisoryVersionMatch.Unconfirmed;
            return true;
        }

        var entries = candidate.AffectedEntries;
        if (entries is null || entries.Count == 0)
        {
            versionMatch = SystemAdvisoryVersionMatch.Unconfirmed;
            return true;
        }

        var nvdEntries = ScopeEntries(entries.Where(e => e.Source == WatchlistSource.Nvd).ToList(), rule);
        var euvdEntries = ScopeEntries(entries.Where(e => e.Source != WatchlistSource.Nvd).ToList(), rule);

        IReadOnlyList<AffectedVersionEntry> selected;
        if (nvdEntries.Any(e => e.Range is not null || e.IsUnparseableNonPlaceholder))
        {
            selected = nvdEntries;
        }
        else if (euvdEntries.Any(e => e.Range is not null || e.IsUnparseableNonPlaceholder))
        {
            selected = euvdEntries;
        }
        else
        {
            versionMatch = SystemAdvisoryVersionMatch.Unconfirmed;
            return true;
        }

        var parsedRanges = selected
            .Where(e => e.Range is not null)
            .Select(e => e.Range!)
            .ToList();

        if (parsedRanges.Any(r => r.Intersects(scope.Interval)))
        {
            versionMatch = SystemAdvisoryVersionMatch.Confirmed;
            return true;
        }

        if (parsedRanges.Count == 0 || selected.Any(e => e.IsUnparseableNonPlaceholder))
        {
            versionMatch = SystemAdvisoryVersionMatch.Unconfirmed;
            return true;
        }

        versionMatch = SystemAdvisoryVersionMatch.NotScoped;
        return false;
    }

    private static List<AffectedVersionEntry> ScopeEntries(List<AffectedVersionEntry> entries, WatchlistRule rule)
    {
        if (entries.Count == 0 || (string.IsNullOrWhiteSpace(rule.Vendor) && string.IsNullOrWhiteSpace(rule.Product)))
        {
            return entries;
        }

        var matched = entries.Where(e =>
            (string.IsNullOrWhiteSpace(rule.Vendor) || (e.Vendor is not null && TextMatches(rule.Vendor, e.Vendor)))
            && (string.IsNullOrWhiteSpace(rule.Product) || (e.Product is not null && TextMatches(rule.Product, e.Product))))
            .ToList();

        return matched.Count > 0 ? matched : entries;
    }

    /// <summary>All matching rules with their version-match verdicts, oldest first.</summary>
    public static IReadOnlyList<WatchlistMatchResult> EvaluateMatches(IEnumerable<WatchlistRule> rules, AdvisoryCandidate candidate)
    {
        var matches = new List<WatchlistMatchResult>();
        foreach (var rule in rules.OrderBy(r => r.CreatedAt).ThenBy(r => r.Id))
        {
            if (Evaluate(rule, candidate, out var versionMatch))
            {
                matches.Add(new WatchlistMatchResult(rule, versionMatch));
            }
        }
        return matches;
    }

    /// <summary>All matching rules, oldest first, so the result does not depend on query order.</summary>
    public static IReadOnlyList<WatchlistRule> AllMatches(IEnumerable<WatchlistRule> rules, AdvisoryCandidate candidate) =>
        EvaluateMatches(rules, candidate).Select(m => m.Rule).ToList();

    /// <summary>The first matching rule, oldest first, so the result does not depend on query order.</summary>
    public static WatchlistRule? FirstMatch(IEnumerable<WatchlistRule> rules, AdvisoryCandidate candidate) =>
        AllMatches(rules, candidate).FirstOrDefault();

    /// <summary>The oldest matching rule that asks for an Azure DevOps work item, if any.</summary>
    public static WatchlistRule? FirstWorkItemRule(IEnumerable<WatchlistRule> rules, AdvisoryCandidate candidate) =>
        AllMatches(rules, candidate).FirstOrDefault(r => r.CreateWorkItem);
}

public static class SystemAdvisoryIds
{
    /// <summary>Returns the canonical id for a CVE, GHSA, or EUVD identifier, or null when the value is none of them.</summary>
    public static string? Normalize(string? value)
    {
        var id = value?.Trim();
        if (string.IsNullOrEmpty(id))
        {
            return null;
        }

        if (Regex.IsMatch(id, @"^CVE-\d{4}-\d{4,}$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant))
        {
            return id.ToUpperInvariant();
        }

        // GitHub ids are "GHSA-" in capitals followed by three lower-case groups.
        var ghsa = Regex.Match(id, @"^GHSA-([a-z0-9]{4})-([a-z0-9]{4})-([a-z0-9]{4})$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        if (ghsa.Success)
        {
            string Part(int group) => ghsa.Groups[group].Value.ToLowerInvariant();
            return $"GHSA-{Part(1)}-{Part(2)}-{Part(3)}";
        }

        if (Regex.IsMatch(id, @"^EUVD-\d{4}-\d{4,}$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant))
        {
            return id.ToUpperInvariant();
        }

        return null;
    }

    public static bool IsCve(string? id) =>
        id is not null && id.StartsWith("CVE-", StringComparison.Ordinal);

    public static bool IsGhsa(string? id) =>
        id is not null && id.StartsWith("GHSA-", StringComparison.Ordinal);

    public static bool IsEuvd(string? id) =>
        id is not null && id.StartsWith("EUVD-", StringComparison.Ordinal);

    /// <summary>Canonical display priority: CVE (0) &lt; GHSA (1) &lt; EUVD (2) &lt; other (3).</summary>
    public static int Rank(string id) =>
        IsCve(id) ? 0 : IsGhsa(id) ? 1 : IsEuvd(id) ? 2 : 3;

    public static string ChooseCanonical(IEnumerable<string> normalizedIds) =>
        normalizedIds.OrderBy(Rank).ThenBy(x => x, StringComparer.Ordinal).First();

    /// <summary>Public page for an advisory, or null when the id has no well-known home.</summary>
    public static string? ReferenceUrl(string externalId) =>
        externalId.StartsWith("CVE-", StringComparison.Ordinal) ? $"https://nvd.nist.gov/vuln/detail/{externalId}"
        : externalId.StartsWith("GHSA-", StringComparison.Ordinal) ? $"https://github.com/advisories/{externalId}"
        : externalId.StartsWith("EUVD-", StringComparison.Ordinal) ? $"https://euvd.enisa.europa.eu/vulnerability/{externalId}"
        : null;

    public static string? ReferenceSourceName(string externalId) =>
        externalId.StartsWith("CVE-", StringComparison.Ordinal) ? "NVD"
        : externalId.StartsWith("GHSA-", StringComparison.Ordinal) ? "GitHub"
        : externalId.StartsWith("EUVD-", StringComparison.Ordinal) ? "EUVD"
        : null;
}

public static class WatchlistTags
{
    public const int MaxTags = 10;
    public const int MaxTagLength = 50;

    /// <summary>
    /// Splits a comma- or semicolon-separated list into clean tags. Azure DevOps separates tags with a
    /// semicolon, so a semicolon inside a tag would silently become two tags.
    /// </summary>
    public static IReadOnlyList<string> Parse(string? raw) =>
        (raw ?? string.Empty)
            .Split([',', ';', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
}
