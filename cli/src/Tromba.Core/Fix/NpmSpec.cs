using System.Text.RegularExpressions;
using Tromba.Versioning;

namespace Tromba.Fix;

/// <summary>Rewrites a package.json dependency spec to require at least a target version, keeping its shape.</summary>
public static class NpmSpec
{
    private static readonly Regex Simple = new(@"^(\^|~|=|>=)?v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.\-]+)?(?:\+[0-9A-Za-z.\-]+)?)$", RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    /// <summary>
    /// "^1.2.3" → "^T", "~1.2.3" → "~T", "1.2.3" → "T", "&gt;=1.2.3" → "&gt;=T", "npm:pkg@^1.2.3" → "npm:pkg@^T". Null for
    /// anything else (ranges with spaces or ||, x-ranges, tags, git/file/workspace/link specs): those are left to a human.
    /// </summary>
    public static string? Rewrite(string spec, string target)
    {
        var s = spec.Trim();
        if (s.StartsWith("npm:", StringComparison.Ordinal))
        {
            var at = s.LastIndexOf('@');
            if (at <= 4 || (s[4] == '@' && at == 4))
            {
                return null;
            }

            var inner = Rewrite(s[(at + 1)..], target);
            return inner is null ? null : s[..(at + 1)] + inner;
        }

        var m = Simple.Match(s);
        return m.Success ? m.Groups[1].Value + target : null;
    }

    /// <summary>The version a simple spec names (after any prefix / npm: alias), or null.</summary>
    public static string? FloorVersion(string spec)
    {
        var s = spec.Trim();
        if (s.StartsWith("npm:", StringComparison.Ordinal))
        {
            var at = s.LastIndexOf('@');
            return at <= 4 ? null : FloorVersion(s[(at + 1)..]);
        }

        var m = Simple.Match(s);
        return m.Success ? m.Groups[2].Value : null;
    }

    public static bool AtLeast(string? version, string target) => version is not null && SemVer.Parse(version).Valid && SemVer.Compare(version, target) >= 0;
}
