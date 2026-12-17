using System.Text.RegularExpressions;
using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Infrastructure.Watchlist;

/// <summary>An advisory from a feed, merged across sources, before it is matched against watchlist rules.</summary>
/// <param name="FeedKeywords">
/// Normalized keywords whose NVD query returned this advisory. The feed already did the keyword matching
/// for those, so they count as a hit without re-checking the text.
/// </param>
public sealed record AdvisoryCandidate(
    string ExternalId,
    string Title,
    string? Summary,
    string? Vendor,
    string? Product,
    FindingSeverity Severity,
    decimal? CvssScore,
    bool IsKev,
    DateTimeOffset? PublishedAt,
    string Source,
    IReadOnlySet<string> FeedKeywords)
{
    public string SearchText => $"{Vendor} {Product} {Title} {Summary}";
}

public static class WatchlistMatcher
{
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(250);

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
    /// Whether an enabled rule wants this advisory. CISA KEV entries carry no score and are known to be exploited,
    /// so they pass MinSeverity; RequireKev narrows the rule to KEV entries only.
    /// </summary>
    public static bool Matches(WatchlistRule rule, AdvisoryCandidate candidate)
    {
        if (!rule.IsEnabled)
        {
            return false;
        }

        var keywordHit = candidate.FeedKeywords.Contains(NormalizeKeyword(rule.Keyword))
            || TextMatches(rule.Keyword, candidate.SearchText);
        if (!keywordHit)
        {
            return false;
        }

        if (rule.RequireKev && !candidate.IsKev)
        {
            return false;
        }

        return candidate.IsKev || candidate.Severity >= rule.MinSeverity;
    }

    /// <summary>The first matching rule, oldest first, so the result does not depend on query order.</summary>
    public static WatchlistRule? FirstMatch(IEnumerable<WatchlistRule> rules, AdvisoryCandidate candidate) =>
        rules.OrderBy(r => r.CreatedAt).ThenBy(r => r.Id).FirstOrDefault(r => Matches(r, candidate));
}

public static class SystemAdvisoryIds
{
    /// <summary>Returns the canonical id for a CVE or GHSA, or null when the value is neither.</summary>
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
        string Part(int group) => ghsa.Groups[group].Value.ToLowerInvariant();
        return ghsa.Success ? $"GHSA-{Part(1)}-{Part(2)}-{Part(3)}" : null;
    }

    /// <summary>Public page for an advisory, or null when the id has no well-known home.</summary>
    public static string? ReferenceUrl(string externalId) =>
        externalId.StartsWith("CVE-", StringComparison.Ordinal) ? $"https://nvd.nist.gov/vuln/detail/{externalId}"
        : externalId.StartsWith("GHSA-", StringComparison.Ordinal) ? $"https://github.com/advisories/{externalId}"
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
