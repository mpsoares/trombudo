namespace Tromba.Text;

/// <summary>Cross-platform path (<c>*</c>, <c>?</c>, <c>**</c>) and package-name wildcard matching.</summary>
public static class Glob
{
    /// <summary>Normalizes separators to '/', collapses '.'/'..' segments and strips a leading "./"; "." becomes "".</summary>
    public static string NormalizePath(string p)
    {
        var n = p.Replace('\\', '/');
        var rooted = n.StartsWith('/');
        var stack = new List<string>();
        foreach (var seg in n.Split('/'))
        {
            if (seg.Length == 0 || seg == ".")
            {
                continue;
            }

            if (seg == ".." && stack.Count > 0 && stack[^1] != "..")
            {
                stack.RemoveAt(stack.Count - 1);
                continue;
            }

            stack.Add(seg);
        }

        var joined = string.Join('/', stack);
        return rooted ? "/" + joined : joined;
    }

    public static bool MatchPath(string pattern, string relPath)
    {
        var p = NormalizePath(pattern);
        var s = NormalizePath(relPath);
        if (p.Length == 0)
        {
            return false;
        }

        var pSegs = p.Split('/');
        var sSegs = s.Length == 0 ? [] : s.Split('/');
        var memo = new Dictionary<(int, int), bool>();
        return MatchSegments(pSegs, sSegs, 0, 0, memo);
    }

    /// <summary>Matches a path or any of its ancestor directories (so "legacy" excludes "legacy/app.csproj"). Returns the matching pattern or null.</summary>
    public static string? MatchPathOrAncestor(IEnumerable<string> patterns, string relPath)
    {
        var norm = NormalizePath(relPath);
        foreach (var pat in patterns)
        {
            if (MatchPath(pat, norm))
            {
                return pat;
            }

            var dir = norm;
            while (true)
            {
                var idx = dir.LastIndexOf('/');
                if (idx < 0)
                {
                    break;
                }

                dir = dir[..idx];
                if (MatchPath(pat, dir))
                {
                    return pat;
                }
            }
        }

        return null;
    }

    public static bool MatchPackage(string pattern, string name, bool caseInsensitive)
    {
        if (caseInsensitive)
        {
            pattern = pattern.ToLowerInvariant();
            name = name.ToLowerInvariant();
        }

        return MatchWildcard(pattern, name);
    }

    private static bool MatchSegments(string[] p, string[] s, int pi, int si, Dictionary<(int, int), bool> memo)
    {
        if (pi == p.Length)
        {
            return si == s.Length;
        }

        if (memo.TryGetValue((pi, si), out var cached))
        {
            return cached;
        }

        bool res;
        if (p[pi] == "**")
        {
            res = MatchSegments(p, s, pi + 1, si, memo) || (si < s.Length && MatchSegments(p, s, pi, si + 1, memo));
        }
        else
        {
            res = si < s.Length && MatchWildcard(p[pi], s[si]) && MatchSegments(p, s, pi + 1, si + 1, memo);
        }

        memo[(pi, si)] = res;
        return res;
    }

    /// <summary>Iterative single-segment wildcard match supporting '*' and '?'.</summary>
    public static bool MatchWildcard(string pattern, string str)
    {
        int pi = 0, si = 0, star = -1, mark = 0;
        while (si < str.Length)
        {
            if (pi < pattern.Length && (pattern[pi] == '?' || pattern[pi] == str[si]))
            {
                pi++;
                si++;
            }
            else if (pi < pattern.Length && pattern[pi] == '*')
            {
                star = pi++;
                mark = si;
            }
            else if (star != -1)
            {
                pi = star + 1;
                si = ++mark;
            }
            else
            {
                return false;
            }
        }

        while (pi < pattern.Length && pattern[pi] == '*')
        {
            pi++;
        }

        return pi == pattern.Length;
    }
}
