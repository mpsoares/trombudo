using Tromba.Model;

namespace Tromba.Health;

/// <summary>
/// Offline typosquat heuristic against an embedded list of widely used package names (<see cref="PopularPackages"/>).
/// A name that is not itself popular is flagged when it (a) equals a popular name after folding case and the separators
/// <c>- _ .</c>, (b) is one Damerau-Levenshtein edit (insert / delete / substitute / adjacent swap) from a popular name of
/// length ≥ 5. Scope imitation (<c>@x/react</c>) is not flagged: legitimate framework bindings make it too noisy.
/// Precision over recall: the list is small and curated, and the rule is deliberately narrow.
/// </summary>
public static class Typosquat
{
    public static string? Match(string ecosystem, string name)
    {
        var popular = ecosystem == Ecosystems.NuGet ? PopularPackages.NuGet : PopularPackages.Npm;
        var cmp = ecosystem == Ecosystems.NuGet ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        if (popular.Contains(name, cmp))
        {
            return null;
        }

        var folded = Fold(name);
        string? best = null;
        foreach (var p in popular.Order(StringComparer.Ordinal))
        {
            if (Fold(p) == folded)
            {
                return p;
            }

            if (best is null && p.Length >= 5 && name.Length >= 5 && Math.Abs(p.Length - name.Length) <= 1
                && OneEdit(ecosystem == Ecosystems.NuGet ? name.ToLowerInvariant() : name, ecosystem == Ecosystems.NuGet ? p.ToLowerInvariant() : p))
            {
                best = p;
            }
        }

        // A one-edit neighbour that only differs by a trailing digit or version-like suffix is common and legitimate.
        if (best is not null && (char.IsAsciiDigit(name[^1]) || char.IsAsciiDigit(best[^1])))
        {
            return null;
        }

        return best;
    }

    private static string Fold(string s) => new([.. s.ToLowerInvariant().Where(c => c is not ('-' or '_' or '.'))]);

    /// <summary>Exactly one Damerau-Levenshtein (optimal string alignment) edit.</summary>
    internal static bool OneEdit(string a, string b)
    {
        if (a == b)
        {
            return false;
        }

        if (a.Length == b.Length)
        {
            var diffs = new List<int>();
            for (var i = 0; i < a.Length && diffs.Count <= 2; i++)
            {
                if (a[i] != b[i])
                {
                    diffs.Add(i);
                }
            }

            return diffs.Count == 1 || (diffs.Count == 2 && diffs[1] == diffs[0] + 1 && a[diffs[0]] == b[diffs[1]] && a[diffs[1]] == b[diffs[0]]);
        }

        var (s, l) = a.Length < b.Length ? (a, b) : (b, a);
        if (l.Length - s.Length != 1)
        {
            return false;
        }

        var x = 0;
        while (x < s.Length && s[x] == l[x])
        {
            x++;
        }

        return s.AsSpan(x).SequenceEqual(l.AsSpan(x + 1));
    }
}
