using System.Text;
using System.Text.RegularExpressions;

namespace Tromba.Render;

/// <summary>Neutralizes untrusted advisory/path text for terminal output.</summary>
public static partial class TerminalText
{
    // CSI (ESC [ ... final), OSC (ESC ] ... BEL | ESC \), other two-byte ESC sequences, and 8-bit CSI/OSC introducers.
    [GeneratedRegex(@"\x1B\[[0-?]*[ -/]*[@-~]|\x1B\][^\x07\x1B]*(\x07|\x1B\\)?|\x1B[@-Z\\-_]|[\u009B\u009D][^\u0007]*", RegexOptions.CultureInvariant)]
    private static partial Regex EscapeSequences();

    public static string Sanitize(string? s) => Clean(s, code: false);

    /// <summary>One read-only code line. Retain the diff prefix and indentation, never terminal control codes.</summary>
    public static string SanitizeCodeLine(string? s) => Clean(s, code: true);

    private static string Clean(string? s, bool code)
    {
        if (string.IsNullOrEmpty(s))
        {
            return "";
        }

        var stripped = EscapeSequences().Replace(s, "");
        var sb = new StringBuilder(stripped.Length);
        foreach (var c in stripped)
        {
            if (code && c == '\t') sb.Append("    ");
            else if (c is '\n' or '\r' or '\t')
            {
                sb.Append(' ');
            }
            else if (!char.IsControl(c))
            {
                sb.Append(c);
            }
        }

        return code ? sb.ToString() : sb.ToString().Trim();
    }

    [GeneratedRegex(@"\x1B\[[0-9;]*m", RegexOptions.CultureInvariant)]
    private static partial Regex Sgr();

    public static string Truncate(string s, int width)
    {
        if (width <= 0 || s.Length <= width) return s;
        return width <= 1 ? s[..width] : s[..(width - 1)] + "…";
    }

    /// <summary>Display width in columns: SGR colour codes (the only escapes the renderer emits) count as zero.</summary>
    public static int VisibleLength(string s) => s.IndexOf('\u001b', StringComparison.Ordinal) < 0 ? s.Length : Sgr().Replace(s, "").Length;

    /// <summary>
    /// Word-wraps <paramref name="s"/> to <paramref name="width"/> visible columns (0 = no wrapping). Continuation lines get a
    /// hanging indent: aligned after a leading "Label: " (labels up to 16 chars) or, failing that, two columns past the line's own
    /// leading spaces. Words longer than the available width are hard-broken. Colour codes never count toward the width.
    /// </summary>
    public static IReadOnlyList<string> Wrap(string s, int width)
    {
        if (width <= 0 || VisibleLength(s) <= width)
        {
            return [s];
        }

        var plain = Sgr().Replace(s, "");
        var lead = plain.Length - plain.TrimStart(' ').Length;
        var indent = lead + 2;
        var colon = plain.IndexOf(": ", lead, StringComparison.Ordinal);
        if (colon > lead && colon - lead <= 16 && plain.AsSpan(lead, colon - lead).IndexOfAnyExcept("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz -") < 0)
        {
            indent = colon + 2;
            while (indent < plain.Length && plain[indent] == ' ') indent++;
        }

        indent = Math.Min(indent, width / 2);
        var pad = new string(' ', indent);
        var lines = new List<string>();
        var cur = new StringBuilder(s[..LeadingRaw(s, lead)]);
        var curLen = lead;
        var first = true;
        foreach (var word in s[LeadingRaw(s, lead)..].Split(' '))
        {
            var w = word;
            var wl = VisibleLength(w);
            var atStart = curLen == (first ? lead : indent);
            if (!atStart && curLen + 1 + wl > width)
            {
                lines.Add(cur.ToString().TrimEnd());
                cur.Clear().Append(pad);
                curLen = indent;
                first = false;
                atStart = true;
            }

            if (!atStart)
            {
                cur.Append(' ');
                curLen++;
            }

            // Hard-break an over-long word (only plain text; a coloured token is never longer than a line in practice).
            while (curLen + wl > width && wl == w.Length && width - curLen > 0)
            {
                var take = width - curLen;
                lines.Add(cur.Append(w[..take]).ToString());
                w = w[take..];
                wl = w.Length;
                cur.Clear().Append(pad);
                curLen = indent;
                first = false;
            }

            cur.Append(w);
            curLen += wl;
        }

        lines.Add(cur.ToString().TrimEnd());
        return lines;
    }

    /// <summary>Raw index just past the first <paramref name="lead"/> visible leading spaces (colour codes before them are kept).</summary>
    private static int LeadingRaw(string s, int lead)
    {
        var i = 0;
        for (var seen = 0; i < s.Length && seen < lead; i++)
        {
            if (s[i] == ' ') seen++;
        }

        return i;
    }

    /// <summary>
    /// Fits table columns into <paramref name="budget"/> columns (0 = unlimited) by shrinking the shrinkable columns, widest first,
    /// never below their minimum. Returns the widths unchanged when they already fit.
    /// </summary>
    public static int[] FitColumns(int[] natural, int budget, int gap, params (int Index, int Min)[] shrinkable)
    {
        var w = (int[])natural.Clone();
        if (budget <= 0)
        {
            return w;
        }

        var total = w.Sum() + gap * (w.Length - 1);
        while (total > budget)
        {
            var best = -1;
            foreach (var (i, min) in shrinkable)
            {
                if (i < w.Length && w[i] > min && (best < 0 || w[i] > w[best])) best = i;
            }

            if (best < 0) break;
            w[best]--;
            total--;
        }

        return w;
    }
}
