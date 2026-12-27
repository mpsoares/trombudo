using System.Text.Json;
using System.Text.RegularExpressions;
using NuGet.Versioning;

namespace TrombaPortal.Modules.Scanning.Services;

/// <summary>
/// Picks the fixed version for one installed package from the <c>affected</c> list of an OSV advisory. A list can cover
/// several packages and several release lines, each with its own fix. Without a clear answer there is no fixed version.
/// </summary>
internal static partial class OsvFixedVersion
{
    public static string? Select(JsonElement advisory, string osvEcosystem, string name, string installed)
    {
        var entries = Items(advisory, "affected").Where(a => IsPackage(a, osvEcosystem, name))
            .Select(a => (Fixes: Fixes(a), Listed: Items(a, "versions").Any(v => v.GetString() == installed)))
            .ToList();
        var fixes = entries.SelectMany(e => e.Fixes).Distinct().ToList();

        if (Parse(osvEcosystem, installed) is { } current)
        {
            var parsed = fixes.Select(f => (Text: f, Version: Parse(osvEcosystem, f))).ToList();
            if (parsed.All(f => f.Version is not null))
                return parsed.Where(f => f.Version! > current).OrderBy(f => f.Version).Select(f => f.Text).FirstOrDefault();
        }

        // The versions cannot be compared safely, but OSV may list the installed one under its release line.
        var listed = entries.Where(e => e.Listed).SelectMany(e => e.Fixes).Distinct().ToList();
        return listed.Count == 1 ? listed[0] : null;
    }

    private static bool IsPackage(JsonElement affected, string osvEcosystem, string name) =>
        affected.TryGetProperty("package", out var package)
        && package.TryGetProperty("ecosystem", out var ecosystem) && ecosystem.GetString() == osvEcosystem
        && package.TryGetProperty("name", out var other) && other.GetString() is { } otherName
        && NameKey(osvEcosystem, otherName) == NameKey(osvEcosystem, name);

    private static string NameKey(string osvEcosystem, string name) => osvEcosystem switch
    {
        "NuGet" => name.ToLowerInvariant(),
        "PyPI" => PyPiSeparators().Replace(name.ToLowerInvariant(), "-"),
        _ => name
    };

    /// <summary>The fixed versions of one entry. The ones in a GIT range are commits.</summary>
    private static List<string> Fixes(JsonElement affected) =>
        Items(affected, "ranges")
            .Where(r => !(r.TryGetProperty("type", out var type) && type.GetString() == "GIT"))
            .SelectMany(r => Items(r, "events"))
            .Select(e => e.TryGetProperty("fixed", out var fix) ? fix.GetString() : null)
            .OfType<string>().Where(f => f.Length > 0).ToList();

    /// <summary>Python and Maven order suffixes by rules of their own, so only plain numbers are compared for them.</summary>
    private static NuGetVersion? Parse(string osvEcosystem, string version) =>
        (osvEcosystem is not ("PyPI" or "Maven") || PlainNumbers().IsMatch(version))
        && NuGetVersion.TryParse(version, out var parsed) ? parsed : null;

    private static IEnumerable<JsonElement> Items(JsonElement parent, string property) =>
        parent.TryGetProperty(property, out var list) && list.ValueKind == JsonValueKind.Array ? list.EnumerateArray() : [];

    [GeneratedRegex("[-_.]+")]
    private static partial Regex PyPiSeparators();

    [GeneratedRegex(@"\A[0-9]+(\.[0-9]+)*\z")]
    private static partial Regex PlainNumbers();
}
