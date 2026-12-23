using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Infrastructure.Governance;

/// <summary>The one answer to "which license does this package have". Queries use it as the SQL function <c>effective_license</c>.</summary>
public static class EffectiveLicense
{
    public const string Unknown = "UNKNOWN";
    public const string RuleSource = "portal-rule";

    /// <summary>
    /// Nothing was declared. <c>UNLICENSED</c> and <c>SEE LICENSE IN ...</c> are declarations, so a rule does not replace them.
    /// </summary>
    public static bool IsMissing(string? license) =>
        license?.Trim().ToUpperInvariant() is null or "" or Unknown or "NOASSERTION" or "NONE";

    /// <summary>What the project's scan reported, else what is known of the package, else what an identification rule says.</summary>
    public static string? Resolve(string? dependency, string? package, string? identified) =>
        !IsMissing(dependency) ? dependency
        : !IsMissing(package) ? package
        : !string.IsNullOrWhiteSpace(identified) ? identified
        : !string.IsNullOrWhiteSpace(dependency) ? dependency
        : !string.IsNullOrWhiteSpace(package) ? package
        : null;

    /// <summary>Where the license <see cref="Resolve"/> picks came from; <see cref="RuleSource"/> for an identification rule.</summary>
    public static string? Source(string? dependency, string? dependencySource, string? package, string? packageSource, string? identified) =>
        !IsMissing(dependency) ? dependencySource
        : !IsMissing(package) ? packageSource
        : !string.IsNullOrWhiteSpace(identified) ? RuleSource
        : !string.IsNullOrWhiteSpace(dependency) ? dependencySource
        : packageSource;

    public static LicenseIdentificationRule? Identify(
        IEnumerable<LicenseIdentificationRule> rules, string ecosystem, string name, string version) =>
        rules.Select(r => (Rule: r, Selector: new PackageSelector(r.Ecosystem, r.NamePattern, r.VersionPattern)))
            .Where(r => r.Selector.Matches(ecosystem, name, version))
            .OrderByDescending(r => r.Selector.Specificity)
            .Select(r => r.Rule)
            .FirstOrDefault();
}
