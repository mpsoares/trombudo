using Tromba.Model;
using Tromba.Text;

namespace Tromba.Config;

/// <summary>A reviewed metadata replacement. It never grants a policy exemption.</summary>
public sealed record LicenseOverride(string Package, string License, string Reason, string? Version = null,
    string When = "unknown-only", string? Author = null, string? Reference = null, string? ReviewBy = null,
    string? Expires = null, string? Catalog = null)
{
    internal bool IsExact => Package.IndexOfAny(['*', '?']) < 0;
    internal bool Pinned => Version is not null && !Version.EndsWith(".*", StringComparison.Ordinal);

    internal static void ValidatePath(string file)
    {
        if (string.IsNullOrWhiteSpace(file) || file.Contains(':', StringComparison.Ordinal)
            || file.Split('/', '\\').Any(s => s is ".." or "" || s.TrimEnd() == ".."))
            throw new ConfigException("licenses.overrides_file must be a local path relative to the config directory");
    }

    internal static string CatalogPath(string config, string file)
    {
        ValidatePath(file);
        var current = Path.GetDirectoryName(Path.GetFullPath(config))!;
        foreach (var segment in file.Split('/', '\\'))
        {
            if (segment == ".") continue;
            current = Path.Combine(current, segment);
            if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                throw new ConfigException("catalog path cannot traverse links");
        }
        return current;
    }

    public void Validate(int index)
    {
        ConfigException Error(string msg) => new($"licenses.overrides[{index}]: {msg}");
        var parts = Package.Split(':');
        if (parts.Length != 2 || parts[0].ToLowerInvariant() is not ("npm" or "nuget")
            || !parts[1].TakeWhile(c => c is not ('*' or '?')).Any(char.IsAsciiLetterOrDigit)
            || parts[1].Any(c => char.IsWhiteSpace(c) || char.IsControl(c)))
            throw Error("package must be nuget:<pattern> or npm:<pattern> with a literal prefix or name");
        if (string.IsNullOrWhiteSpace(Reason)) throw Error("reason is required");
        if (License.Length == 0 || !char.IsAsciiLetterOrDigit(License[0])
            || License.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('.' or '-' or '+'))
            || Engine.LicenseTiers.IsUnknownMarker(License)
            || License.ToUpperInvariant() is "NONE" or "NOASSERTION" or "LICENSEREF-" or "OR" or "AND" or "WITH")
            throw Error("license must be a single license ID or LicenseRef");
        if (Version is { } version && (version.Length == 0 || version.Any(char.IsWhiteSpace)
            || (Pinned ? version.IndexOfAny(['*', '?']) >= 0
                : version[..^2].Split('.').Any(p => p.Length == 0 || !p.All(char.IsAsciiDigit)))))
            throw Error("version must be exact or a numeric prefix ending in .*");
        if (When is not ("unknown-only" or "always")) throw Error("when must be unknown-only or always");
        if (When == "always" && (!IsExact || !Pinned || string.IsNullOrWhiteSpace(Reference) || string.IsNullOrWhiteSpace(Author)))
            throw Error("always requires an exact package, exact version, author and verification reference");
        if (ReviewBy is not null && !RepoConfig.IsDate(ReviewBy)) throw Error("review_by must use YYYY-MM-DD");
        if (Expires is not null && !RepoConfig.IsDate(Expires)) throw Error("expires must use YYYY-MM-DD");
    }

    internal bool Matches(string ecosystem, string name, string version)
    {
        var colon = Package.IndexOf(':', StringComparison.Ordinal);
        return colon > 0 && Package[..colon].Equals(ecosystem, StringComparison.OrdinalIgnoreCase)
            && Glob.MatchPackage(Package[(colon + 1)..], name, Ecosystems.IsCaseInsensitive(ecosystem))
            && (Version is null || (Pinned ? version.Equals(Version, StringComparison.Ordinal)
                : version.StartsWith(Version[..^1], StringComparison.Ordinal)));
    }
}
