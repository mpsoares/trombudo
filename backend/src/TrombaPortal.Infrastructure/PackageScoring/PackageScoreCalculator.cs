using System.Globalization;
using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Infrastructure.PackageScoring;

/// <param name="IsMalware">The package itself is malicious (an OSV <c>MAL-</c> advisory).</param>
public sealed record KnownVulnerability(FindingSeverity Severity, bool IsKev, bool IsMalware);

/// <summary>Everything public that is known about one package version. Null means not known, which never lowers a score.</summary>
public sealed record PublicPackageFacts
{
    /// <summary>A public registry knows the package. Without that, its quality cannot be judged.</summary>
    public bool IsPublic { get; init; }
    public bool HasLicense { get; init; }
    public bool? HasSourceRepo { get; init; }
    public bool IsDeprecated { get; init; }
    public bool IsUnlisted { get; init; }
    public string? TyposquatOf { get; init; }
    public DateTimeOffset? LatestPublishedAt { get; init; }
    public int ReleasesInTwoYears { get; init; }
    public long? MonthlyDownloads { get; init; }
    public int? Stars { get; init; }
    public int? Forks { get; init; }
    /// <summary>OpenSSF Scorecard checks by name, 0 to 10. A check without a result is left out.</summary>
    public IReadOnlyDictionary<string, int> Checks { get; init; } = new Dictionary<string, int>();
}

/// <summary>Why each pillar has its score, one line for each reason.</summary>
/// <param name="ScorecardSecurity">The Scorecard part of the security score, kept so that new vulnerabilities need no new lookup.</param>
public sealed record PackageScoreFactors(
    IReadOnlyList<string> Security, IReadOnlyList<string> Activity, IReadOnlyList<string> Popularity, IReadOnlyList<string> Quality, int? ScorecardSecurity);

/// <summary>The formulas of <c>plan/specs/sbom-vex-generation.md</c>, section 3.5. Every score is from 0 to 100, or null without data.</summary>
public static class PackageScoreCalculator
{
    private static readonly string[] SecurityChecks = ["Vulnerabilities", "Dangerous-Workflow", "Token-Permissions", "Binary-Artifacts", "Signed-Releases", "Security-Policy"];
    private static readonly string[] EngineeringChecks = ["Code-Review", "CI-Tests", "Pinned-Dependencies", "Packaging", "License"];

    public static int? ScorecardSecurity(PublicPackageFacts facts) => Average(facts, SecurityChecks);

    public static (int Score, IReadOnlyList<string> Factors) Security(IReadOnlyCollection<KnownVulnerability> vulnerabilities, int? scorecardSecurity)
    {
        if (vulnerabilities.Any(v => v.IsMalware)) return (0, ["Known malware: 0"]);

        var factors = new List<string>();
        var score = 100;
        void Deduct(string name, int points, int cap, Func<KnownVulnerability, bool> matches)
        {
            if (vulnerabilities.Count(matches) is not (> 0 and var count)) return;
            var deduction = Math.Min(cap, count * points);
            score -= deduction;
            factors.Add($"{count} {name}: -{deduction}");
        }
        // An exploited one counts once, whatever its severity is.
        Deduct("known exploited (KEV)", 40, 80, v => v.IsKev);
        Deduct("critical", 30, 60, v => !v.IsKev && v.Severity == FindingSeverity.Critical);
        Deduct("high", 15, 45, v => !v.IsKev && v.Severity == FindingSeverity.High);
        Deduct("medium", 5, 20, v => !v.IsKev && v.Severity == FindingSeverity.Medium);
        Deduct("low", 2, 10, v => !v.IsKev && v.Severity == FindingSeverity.Low);
        if (vulnerabilities.Count(v => !v.IsKev && v.Severity == FindingSeverity.Unknown) is > 0 and var unrated) factors.Add($"{unrated} without a severity: not counted");
        if (factors.Count == 0) factors.Add("No known vulnerabilities");

        score = Math.Max(0, score);
        return (Blend(score, 70, scorecardSecurity, "Scorecard security checks", factors), factors);
    }

    public static (int? Score, IReadOnlyList<string> Factors) Activity(PublicPackageFacts facts, int abandonedAfterDays, DateTimeOffset now)
    {
        int? maintained = facts.Checks.TryGetValue("Maintained", out var check) ? check * 10 : null;
        if (facts.LatestPublishedAt is not { } published)
            return maintained is { } only ? (only, [$"Scorecard maintained: {only}"]) : (null, []);

        var days = (now - published).TotalDays;
        var abandoned = days > abandonedAfterDays;
        var recency = abandoned ? 15 : days switch { <= 90 => 100, <= 180 => 85, <= 365 => 70, _ => 45 };
        var factors = new List<string> { string.Create(CultureInfo.InvariantCulture, $"Newest release {published.UtcDateTime:yyyy-MM-dd}: {recency}") };
        if (facts.ReleasesInTwoYears >= 2 && recency < 100)
        {
            recency = Math.Min(100, recency + 10);
            factors.Add($"{facts.ReleasesInTwoYears} releases in two years: +10");
        }
        var score = Blend(recency, 60, maintained, "Scorecard maintained", factors);
        if (!abandoned || score <= 20) return (score, factors);
        factors.Add($"No release in {abandonedAfterDays} days: 20 at most");
        return (20, factors);
    }

    public static (int? Score, IReadOnlyList<string> Factors) Popularity(PublicPackageFacts facts)
    {
        var factors = new List<string>();
        int? downloads = facts.MonthlyDownloads is { } monthly ? Logarithmic(monthly, 6.0) : null;
        int? adoption = facts.Stars is null && facts.Forks is null ? null : Logarithmic((facts.Stars ?? 0) + (2L * (facts.Forks ?? 0)), 4.5);
        if (downloads is not null) factors.Add(string.Create(CultureInfo.InvariantCulture, $"{facts.MonthlyDownloads:N0} downloads a month: {downloads}"));
        if (adoption is not null) factors.Add(string.Create(CultureInfo.InvariantCulture, $"{facts.Stars ?? 0:N0} stars, {facts.Forks ?? 0:N0} forks: {adoption}"));
        return (downloads is { } d && adoption is { } a ? Round((0.6 * d) + (0.4 * a)) : downloads ?? adoption, factors);
    }

    public static (int? Score, IReadOnlyList<string> Factors) Quality(PublicPackageFacts facts)
    {
        if (!facts.IsPublic) return (null, []);
        var factors = new List<string> { "Public package: 80" };
        var score = 80;
        void Deduct(bool applies, string why, int points)
        {
            if (!applies) return;
            score -= points;
            factors.Add($"{why}: -{points}");
        }
        Deduct(!facts.HasLicense, "No known license", 15);
        Deduct(facts.HasSourceRepo == false, "No link to the source code", 10);
        Deduct(facts.IsDeprecated, "Deprecated", 35);
        Deduct(facts.IsUnlisted, "Unlisted", 30);
        Deduct(!string.IsNullOrWhiteSpace(facts.TyposquatOf), $"Name is close to {facts.TyposquatOf}", 50);
        return (Blend(Math.Max(0, score), 50, Average(facts, EngineeringChecks), "Scorecard engineering checks", factors), factors);
    }

    /// <summary>The weighted average of the pillars that have a score.</summary>
    public static int? Overall(int? security, int? activity, int? popularity, int? quality)
    {
        (int? Score, double Weight)[] pillars = [(security, 0.40), (quality, 0.25), (activity, 0.20), (popularity, 0.15)];
        var known = pillars.Where(p => p.Score is not null).ToList();
        return known.Count == 0 ? null : Round(known.Sum(p => p.Score!.Value * p.Weight) / known.Sum(p => p.Weight));
    }

    private static int Blend(int own, int ownPercent, int? scorecard, string name, List<string> factors)
    {
        if (scorecard is not { } other) return own;
        factors.Add($"{name}: {other} ({100 - ownPercent}% of the score)");
        return Round(((own * ownPercent) + (other * (100 - ownPercent))) / 100.0);
    }

    private static int? Average(PublicPackageFacts facts, string[] names)
    {
        var found = names.Where(facts.Checks.ContainsKey).Select(n => facts.Checks[n]).ToList();
        return found.Count == 0 ? null : Round(found.Average() * 10);
    }

    private static int Logarithmic(long value, double full) => Round(Math.Log10(Math.Max(1, value)) / full * 100);

    private static int Round(double value) => Math.Clamp((int)Math.Round(value, MidpointRounding.AwayFromZero), 0, 100);
}
