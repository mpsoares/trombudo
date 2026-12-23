namespace TrombaPortal.Infrastructure.Governance;

/// <summary>
/// Which packages a rule covers. Matching equals the CLI's <c>licenses.yaml</c>: <c>*</c> and <c>?</c> after a literal prefix,
/// NuGet names ignore case and npm names do not, and a version is exact or a numeric prefix ending in <c>.*</c>.
/// </summary>
public readonly record struct PackageSelector(string Ecosystem, string NamePattern, string? VersionPattern)
{
    private static readonly char[] Wildcards = ['*', '?'];

    public bool IsExactName => NamePattern.IndexOfAny(Wildcards) < 0;
    public bool IsExactVersion => VersionPattern is not null && !VersionPattern.EndsWith(".*", StringComparison.Ordinal);

    /// <summary>Sorts the most specific selector last: exact name, exact version, longer version prefix, longer pattern.</summary>
    public (bool, bool, int, int, string) Specificity =>
        (IsExactName, IsExactVersion, VersionPattern?.Length ?? 0, NamePattern.Length, NamePattern);

    /// <summary>Case is kept as typed; <see cref="NameKey"/> is what to compare.</summary>
    public static PackageSelector Parse(string? ecosystem, string? name, string? version) =>
        new(ecosystem?.Trim().ToLowerInvariant() ?? "", name?.Trim() ?? "", string.IsNullOrWhiteSpace(version) ? null : version.Trim());

    /// <summary>The name or pattern as the ecosystem compares it: NuGet ignores case, npm does not.</summary>
    public static string NameKey(string ecosystem, string name) =>
        ecosystem.Equals("nuget", StringComparison.OrdinalIgnoreCase) ? name.ToLowerInvariant() : name;

    /// <summary>Equal for two selectors that cover the same packages.</summary>
    public (string, string, string?) Key => (Ecosystem, NameKey(Ecosystem, NamePattern), VersionPattern);

    public Dictionary<string, string[]> Validate()
    {
        var errors = new Dictionary<string, string[]>();
        if (Ecosystem is not ("nuget" or "npm"))
            errors["ecosystem"] = ["Choose nuget or npm."];
        if (NamePattern.Length > 300 || NamePattern.Any(c => char.IsWhiteSpace(c) || char.IsControl(c))
            || !NamePattern.TakeWhile(c => c is not ('*' or '?')).Any(char.IsAsciiLetterOrDigit))
            errors["namePattern"] = ["Enter a package name, or a pattern that starts with part of a name, such as DevExpress.*"];
        if (VersionPattern is { } version && (version.Length > 150 || version.Any(char.IsWhiteSpace)
            || (IsExactVersion ? version.IndexOfAny(Wildcards) >= 0
                : version[..^2].Split('.').Any(p => p.Length == 0 || !p.All(char.IsAsciiDigit)))))
            errors["versionPattern"] = ["Enter an exact version, or numbers ending in .* such as 24.1.*"];
        return errors;
    }

    public bool Matches(string ecosystem, string name, string version)
    {
        if (!Ecosystem.Equals(ecosystem, StringComparison.OrdinalIgnoreCase)) return false;
        if (VersionPattern is { } v && !(IsExactVersion ? version == v : version.StartsWith(v[..^1], StringComparison.Ordinal)))
            return false;
        return MatchesWildcard(NameKey(Ecosystem, NamePattern), NameKey(Ecosystem, name));
    }

    private static bool MatchesWildcard(string pattern, string text)
    {
        int p = 0, t = 0, star = -1, mark = 0;
        while (t < text.Length)
        {
            if (p < pattern.Length && pattern[p] == '*')
            {
                star = p++;
                mark = t;
            }
            else if (p < pattern.Length && (pattern[p] == '?' || pattern[p] == text[t]))
            {
                p++;
                t++;
            }
            else if (star >= 0)
            {
                p = star + 1;
                t = ++mark;
            }
            else
            {
                return false;
            }
        }

        while (p < pattern.Length && pattern[p] == '*') p++;
        return p == pattern.Length;
    }
}
