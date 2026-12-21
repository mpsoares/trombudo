using System.Text.Json;

namespace TrombaPortal.Modules.Scanning.Services.PackageHealth;

/// <summary>
/// Offline typosquat matcher backed by the embedded popular-packages.json list (plan/specs/package-health.md §3.5).
/// </summary>
public sealed class TyposquatMatcher
{
    private const string ResourceName = "TrombaPortal.Modules.Scanning.Services.PackageHealth.popular-packages.json";

    private readonly string[] _nugetOrdered;
    private readonly HashSet<string> _nugetExact;
    private readonly string[] _npmOrdered;
    private readonly HashSet<string> _npmExact;

    public TyposquatMatcher()
        : this(LoadEmbedded())
    {
    }

    internal TyposquatMatcher(IReadOnlyList<string> nuget, IReadOnlyList<string> npm)
    {
        _nugetOrdered = nuget.Distinct(StringComparer.Ordinal).OrderBy(x => x, StringComparer.Ordinal).ToArray();
        _nugetExact = new HashSet<string>(_nugetOrdered, StringComparer.OrdinalIgnoreCase);
        _npmOrdered = npm.Distinct(StringComparer.Ordinal).OrderBy(x => x, StringComparer.Ordinal).ToArray();
        _npmExact = new HashSet<string>(_npmOrdered, StringComparer.Ordinal);
    }

    private TyposquatMatcher(PopularList list)
        : this(list.NuGet, list.Npm)
    {
    }

    public string? Match(string ecosystem, string name)
    {
        if (string.IsNullOrWhiteSpace(ecosystem) || string.IsNullOrWhiteSpace(name))
        {
            return null;
        }

        var isNuGet = ecosystem.Equals("nuget", StringComparison.OrdinalIgnoreCase);
        var isNpm = ecosystem.Equals("npm", StringComparison.OrdinalIgnoreCase);
        if (!isNuGet && !isNpm)
        {
            return null;
        }

        var exact = isNuGet ? _nugetExact : _npmExact;
        if (exact.Contains(name))
        {
            return null;
        }

        var ordered = isNuGet ? _nugetOrdered : _npmOrdered;
        var foldedName = Fold(name);
        var compareName = isNuGet ? name.ToLowerInvariant() : name;
        var nameIsScoped = isNpm && name.StartsWith('@');
        var nameEndsWithDigit = char.IsAsciiDigit(name[^1]);

        string? oneEditMatch = null;
        foreach (var popular in ordered)
        {
            if (isNpm && nameIsScoped != popular.StartsWith('@'))
            {
                continue;
            }

            if (Fold(popular) == foldedName)
            {
                return popular;
            }

            if (oneEditMatch is null
                && !nameEndsWithDigit
                && !char.IsAsciiDigit(popular[^1])
                && name.Length >= 5
                && popular.Length >= 5
                && Math.Abs(name.Length - popular.Length) <= 1)
            {
                var comparePopular = isNuGet ? popular.ToLowerInvariant() : popular;
                if (IsOneDamerauLevenshteinEdit(compareName, comparePopular))
                {
                    oneEditMatch = popular;
                }
            }
        }

        return oneEditMatch;
    }

    private static string Fold(string value)
    {
        Span<char> buffer = value.Length <= 256 ? stackalloc char[value.Length] : new char[value.Length];
        var len = 0;
        foreach (var ch in value)
        {
            if (ch is '-' or '_' or '.')
            {
                continue;
            }

            buffer[len++] = char.ToLowerInvariant(ch);
        }

        return new string(buffer[..len]);
    }

    internal static bool IsOneDamerauLevenshteinEdit(string a, string b)
    {
        if (string.Equals(a, b, StringComparison.Ordinal))
        {
            return false;
        }

        if (a.Length == b.Length)
        {
            var firstDiff = -1;
            var secondDiff = -1;
            for (var i = 0; i < a.Length; i++)
            {
                if (a[i] == b[i])
                {
                    continue;
                }

                if (firstDiff < 0)
                {
                    firstDiff = i;
                }
                else if (secondDiff < 0)
                {
                    secondDiff = i;
                }
                else
                {
                    return false;
                }
            }

            if (secondDiff < 0)
            {
                return firstDiff >= 0;
            }

            return secondDiff == firstDiff + 1
                && a[firstDiff] == b[secondDiff]
                && a[secondDiff] == b[firstDiff];
        }

        var (shorter, longer) = a.Length < b.Length ? (a, b) : (b, a);
        if (longer.Length - shorter.Length != 1)
        {
            return false;
        }

        var idx = 0;
        while (idx < shorter.Length && shorter[idx] == longer[idx])
        {
            idx++;
        }

        return shorter.AsSpan(idx).SequenceEqual(longer.AsSpan(idx + 1));
    }

    private static PopularList LoadEmbedded()
    {
        using var stream = typeof(TyposquatMatcher).Assembly.GetManifestResourceStream(ResourceName)
            ?? throw new InvalidOperationException($"Embedded resource '{ResourceName}' was not found.");
        var parsed = JsonSerializer.Deserialize<PopularList>(stream, new JsonSerializerOptions
        {
            PropertyNameCaseInsensitive = true
        }) ?? throw new InvalidOperationException("Failed to deserialize popular-packages.json.");
        return parsed;
    }

    private sealed class PopularList
    {
        public List<string> NuGet { get; set; } = [];
        public List<string> Npm { get; set; } = [];
    }
}
