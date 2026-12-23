using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Infrastructure.Governance;

/// <summary>The one answer to "which license does this package have". Queries use it as the SQL function <c>effective_license</c>.</summary>
public static class EffectiveLicense
{
    public const string Unknown = "UNKNOWN";
    public const string RuleSource = "portal-rule";
    public const string RegistrySource = "registry";

    /// <summary>
    /// Nothing was declared. <c>UNLICENSED</c> and <c>SEE LICENSE IN ...</c> are declarations, so a rule does not replace them.
    /// </summary>
    public static bool IsMissing(string? license) =>
        license?.Trim().ToUpperInvariant() is null or "" or Unknown or "NOASSERTION" or "NONE";

    /// <summary>
    /// What the project's own scan reported, else what an identification rule says, else what is known of the package. The last
    /// can come from another project, so it does not beat an auditor's rule. A license from the package registry does, and
    /// <see cref="IdentifiedBy"/> leaves such packages without an identified license.
    /// </summary>
    public static string? Resolve(string? dependency, string? package, string? identified) =>
        !IsMissing(dependency) ? dependency
        : !string.IsNullOrWhiteSpace(identified) ? identified
        : !IsMissing(package) ? package
        : !string.IsNullOrWhiteSpace(dependency) ? dependency
        : !string.IsNullOrWhiteSpace(package) ? package
        : null;

    /// <summary>Where the license <see cref="Resolve"/> picks came from; <see cref="RuleSource"/> for an identification rule.</summary>
    public static string? Source(string? dependency, string? dependencySource, string? package, string? packageSource, string? identified) =>
        !IsMissing(dependency) ? dependencySource
        : !string.IsNullOrWhiteSpace(identified) ? RuleSource
        : !IsMissing(package) ? packageSource
        : !string.IsNullOrWhiteSpace(dependency) ? dependencySource
        : packageSource;

    public static bool IsFromRegistry(string? license, string? source) => source == RegistrySource && !IsMissing(license);

    /// <summary>The rule that applies to a package, given the license and source already known for it.</summary>
    public static LicenseIdentificationRule? IdentifiedBy(IEnumerable<LicenseIdentificationRule> rules, string ecosystem, string name,
        string version, string? knownLicense, string? knownSource) =>
        IsFromRegistry(knownLicense, knownSource) ? null : Identify(rules, ecosystem, name, version);

    public static LicenseIdentificationRule? Identify(
        IEnumerable<LicenseIdentificationRule> rules, string ecosystem, string name, string version) =>
        rules.Select(r => (Rule: r, Selector: new PackageSelector(r.Ecosystem, r.NamePattern, r.VersionPattern)))
            .Where(r => r.Selector.Matches(ecosystem, name, version))
            .OrderByDescending(r => r.Selector.Specificity)
            .Select(r => r.Rule)
            .FirstOrDefault();
}
