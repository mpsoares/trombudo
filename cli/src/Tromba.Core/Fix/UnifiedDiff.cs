using System.Globalization;
using System.Text;

namespace Tromba.Fix;

/// <summary>Minimal unified diff (LCS over lines, 3 lines of context) for reviewing planned edits.</summary>
public static class UnifiedDiff
{
    private const int Context = 3;
    private const int MaxCells = 25_000_000;

    public static string Create(string path, string before, string after)
    {
        var a = Split(before);
        var b = Split(after);

        // Trim the common prefix/suffix first: edits are local, so the LCS table stays small.
        var pre = 0;
        while (pre < a.Length && pre < b.Length && a[pre] == b[pre]) pre++;
        var suf = 0;
        while (suf < a.Length - pre && suf < b.Length - pre && a[^(suf + 1)] == b[^(suf + 1)]) suf++;

        var ops = new List<(char Op, string Line)>();
        for (var i = 0; i < pre; i++) ops.Add((' ', a[i]));
        var am = a[pre..(a.Length - suf)];
        var bm = b[pre..(b.Length - suf)];
        if ((long)am.Length * bm.Length > MaxCells)
        {
            ops.AddRange(am.Select(l => ('-', l)));
            ops.AddRange(bm.Select(l => ('+', l)));
        }
        else
        {
            ops.AddRange(Lcs(am, bm));
        }

        for (var i = a.Length - suf; i < a.Length; i++) ops.Add((' ', a[i]));

        var sb = new StringBuilder();
        sb.Append("--- a/").Append(path).Append('\n');
        sb.Append("+++ b/").Append(path).Append('\n');
        var idx = 0;
        while (idx < ops.Count)
        {
            var firstChange = ops.FindIndex(idx, o => o.Op != ' ');
            if (firstChange < 0) break;
            var start = Math.Max(idx, firstChange - Context);
            var end = firstChange;
            var lastChange = firstChange;
            while (end < ops.Count)
            {
                if (ops[end].Op != ' ') lastChange = end;
                else if (end - lastChange > Context * 2) break;
                end++;
            }

            end = Math.Min(ops.Count, lastChange + Context + 1);
            int aStart = 1, bStart = 1;
            for (var i = 0; i < start; i++)
            {
                if (ops[i].Op != '+') aStart++;
                if (ops[i].Op != '-') bStart++;
            }

            var hunk = ops.GetRange(start, end - start);
            var aLen = hunk.Count(o => o.Op != '+');
            var bLen = hunk.Count(o => o.Op != '-');
            sb.Append(CultureInfo.InvariantCulture, $"@@ -{aStart},{aLen} +{bStart},{bLen} @@\n");
            foreach (var (op, line) in hunk) sb.Append(op).Append(line).Append('\n');
            idx = end;
        }

        return sb.ToString();
    }

    private static string[] Split(string s)
    {
        var lines = s.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        return lines.Length > 1 && lines[^1].Length == 0 ? lines[..^1] : lines;
    }

    private static List<(char, string)> Lcs(string[] a, string[] b)
    {
        var dp = new int[a.Length + 1, b.Length + 1];
        for (var i = a.Length - 1; i >= 0; i--)
            for (var j = b.Length - 1; j >= 0; j--)
                dp[i, j] = a[i] == b[j] ? dp[i + 1, j + 1] + 1 : Math.Max(dp[i + 1, j], dp[i, j + 1]);

        var ops = new List<(char, string)>();
        int x = 0, y = 0;
        while (x < a.Length && y < b.Length)
        {
            if (a[x] == b[y]) { ops.Add((' ', a[x])); x++; y++; }
            else if (dp[x + 1, y] >= dp[x, y + 1]) ops.Add(('-', a[x++]));
            else ops.Add(('+', b[y++]));
        }

        while (x < a.Length) ops.Add(('-', a[x++]));
        while (y < b.Length) ops.Add(('+', b[y++]));
        return ops;
    }
}
