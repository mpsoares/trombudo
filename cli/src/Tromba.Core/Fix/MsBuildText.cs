using System.Text.RegularExpressions;
using Tromba.Versioning;

namespace Tromba.Fix;

/// <summary>Where a version string lives in an MSBuild file: the absolute character span of the value.</summary>
public sealed record VersionSlot(int Start, int Length, string Value, string Kind);

/// <summary>
/// Text-preserving MSBuild edits: elements are located with bounded regexes (matches inside XML comments are ignored) and
/// only the version span or one inserted line changes, so formatting, comments and attribute order survive.
/// </summary>
public static class MsBuildText
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(1);
    private const RegexOptions Opts = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;

    /// <summary>A literal version that can be bumped in place (no range, float or property).</summary>
    public static bool IsLiteralVersion(string v) =>
        v.Length > 0 && SemVer.Parse(v).Valid && v.IndexOfAny(['[', ']', '(', ')', ',', '*', ' ', '$']) < 0;

    /// <summary><c>$(Name)</c> → Name; otherwise null.</summary>
    public static string? PropertyReference(string v)
    {
        var m = Regex.Match(v.Trim(), @"^\$\(([A-Za-z_][A-Za-z0-9_.\-]*)\)$", RegexOptions.CultureInvariant, Timeout);
        return m.Success ? m.Groups[1].Value : null;
    }

    /// <summary>First <c>&lt;element Include|Update="name"&gt;</c> start tag outside comments.</summary>
    public static Match? Tag(string text, string element, string name)
    {
        var re = new Regex($@"<{element}\s[^>]*?\b(?:Include|Update)\s*=\s*""\s*{Regex.Escape(name)}\s*""[^>]*>", Opts, Timeout);
        for (var m = re.Match(text); m.Success; m = m.NextMatch())
        {
            if (!InComment(text, m.Index))
            {
                return m;
            }
        }

        return null;
    }

    /// <summary>The version of an item: VersionOverride wins over Version; attribute or child element.</summary>
    public static VersionSlot? ItemVersion(string text, Match tag, string element)
    {
        foreach (var attr in new[] { "VersionOverride", "Version" })
        {
            var a = Regex.Match(tag.Value, $@"\b{attr}\s*=\s*""([^""]*)""", Opts, Timeout);
            if (a.Success)
            {
                return new VersionSlot(tag.Index + a.Groups[1].Index, a.Groups[1].Length, a.Groups[1].Value, attr);
            }
        }

        if (tag.Value.EndsWith("/>", StringComparison.Ordinal))
        {
            return null;
        }

        var close = text.IndexOf($"</{element}", tag.Index + tag.Length, StringComparison.OrdinalIgnoreCase);
        if (close < 0)
        {
            return null;
        }

        var body = text[(tag.Index + tag.Length)..close];
        foreach (var child in new[] { "VersionOverride", "Version" })
        {
            var c = Regex.Match(body, $@"<{child}\s*>([^<]*)</{child}\s*>", Opts, Timeout);
            if (c.Success)
            {
                return new VersionSlot(tag.Index + tag.Length + c.Groups[1].Index, c.Groups[1].Length, c.Groups[1].Value, child);
            }
        }

        return null;
    }

    /// <summary>Every unconditional-or-not definition <c>&lt;Name&gt;value&lt;/Name&gt;</c> outside comments.</summary>
    public static List<VersionSlot> PropertyDefinitions(string text, string name)
    {
        var list = new List<VersionSlot>();
        var re = new Regex($@"<{Regex.Escape(name)}(?:\s[^>]*)?>([^<]*)</{Regex.Escape(name)}\s*>", RegexOptions.CultureInvariant, Timeout);
        for (var m = re.Match(text); m.Success; m = m.NextMatch())
        {
            if (!InComment(text, m.Index))
            {
                list.Add(new VersionSlot(m.Groups[1].Index, m.Groups[1].Length, m.Groups[1].Value, "property " + name));
            }
        }

        return list;
    }

    public static string SetSlot(string text, VersionSlot slot, string value) => TextOps.Splice(text, slot.Start, slot.Length, value);

    /// <summary>
    /// Inserts <paramref name="itemXml"/> next to the existing <paramref name="element"/> items, alphabetically by Include
    /// when the file is sorted, otherwise after the last one; a new ItemGroup before <c>&lt;/Project&gt;</c> when none exist.
    /// </summary>
    public static string InsertItem(string text, string element, string name, string itemXml)
    {
        var nl = text.Contains("\r\n", StringComparison.Ordinal) ? "\r\n" : "\n";
        var re = new Regex($@"<{element}\s[^>]*?\bInclude\s*=\s*""([^""]+)""[^>]*>", Opts, Timeout);
        var items = new List<(int Start, int End, string Include)>();
        for (var m = re.Match(text); m.Success; m = m.NextMatch())
        {
            if (InComment(text, m.Index))
            {
                continue;
            }

            var end = m.Index + m.Length;
            if (!m.Value.EndsWith("/>", StringComparison.Ordinal))
            {
                var close = text.IndexOf($"</{element}", end, StringComparison.OrdinalIgnoreCase);
                var gt = close < 0 ? -1 : text.IndexOf('>', close);
                if (gt > 0)
                {
                    end = gt + 1;
                }
            }

            items.Add((m.Index, end, m.Groups[1].Value.Trim()));
        }

        if (items.Count > 0)
        {
            var sorted = items.Zip(items.Skip(1)).All(p => string.Compare(p.First.Include, p.Second.Include, StringComparison.OrdinalIgnoreCase) <= 0);
            if (sorted && items.FirstOrDefault(i => string.Compare(i.Include, name, StringComparison.OrdinalIgnoreCase) > 0) is { Include: not null } next
                && TextOps.StartsLine(text, next.Start))
            {
                var ls = TextOps.LineStart(text, next.Start);
                return TextOps.Splice(text, ls, 0, TextOps.IndentAt(text, next.Start) + itemXml + nl);
            }

            var last = items[^1];
            var le = TextOps.LineEnd(text, last.End);
            if (!string.IsNullOrWhiteSpace(text[last.End..le]))
            {
                // Compact layout (<ItemGroup><X .../></ItemGroup> on one line): stay inside the same ItemGroup.
                return TextOps.Splice(text, last.End, 0, itemXml);
            }

            return TextOps.Splice(text, le, 0, nl + TextOps.IndentAt(text, last.Start) + itemXml);
        }

        var unit = IndentUnit(text);
        return InsertBeforeProjectEnd(text, $"{unit}<ItemGroup>{nl}{unit}{unit}{itemXml}{nl}{unit}</ItemGroup>{nl}");
    }

    /// <summary>Sets an existing property, or adds it to the first attribute-less PropertyGroup (a new one when none).</summary>
    public static string SetOrAddProperty(string text, string name, string value)
    {
        var defs = PropertyDefinitions(text, name);
        if (defs.Count > 0)
        {
            return SetSlot(text, defs[0], value);
        }

        var nl = text.Contains("\r\n", StringComparison.Ordinal) ? "\r\n" : "\n";
        var unit = IndentUnit(text);
        var pg = new Regex(@"<PropertyGroup\s*>", Opts, Timeout);
        for (var m = pg.Match(text); m.Success; m = m.NextMatch())
        {
            if (InComment(text, m.Index))
            {
                continue;
            }

            var tagEnd = m.Index + m.Length;
            var le = TextOps.LineEnd(text, tagEnd);
            if (!string.IsNullOrWhiteSpace(text[tagEnd..le]))
            {
                return TextOps.Splice(text, tagEnd, 0, $"<{name}>{value}</{name}>");
            }

            return TextOps.Splice(text, le, 0, $"{nl}{TextOps.IndentAt(text, m.Index) + unit}<{name}>{value}</{name}>");
        }

        return InsertBeforeProjectEnd(text, $"{unit}<PropertyGroup>{nl}{unit}{unit}<{name}>{value}</{name}>{nl}{unit}</PropertyGroup>{nl}");
    }

    /// <summary>Indentation of the first indented element line; two spaces by default.</summary>
    public static string IndentUnit(string text)
    {
        var m = Regex.Match(text, @"^([ \t]+)<", RegexOptions.Multiline | RegexOptions.CultureInvariant, Timeout);
        return m.Success ? m.Groups[1].Value : "  ";
    }

    private static string InsertBeforeProjectEnd(string text, string block)
    {
        var end = text.LastIndexOf("</Project>", StringComparison.OrdinalIgnoreCase);
        if (end < 0)
        {
            throw new FixFileException("no </Project> element");
        }

        if (TextOps.StartsLine(text, end))
        {
            return TextOps.Splice(text, TextOps.LineStart(text, end), 0, block);
        }

        var nl = text.Contains("\r\n", StringComparison.Ordinal) ? "\r\n" : "\n";
        return TextOps.Splice(text, end, 0, nl + block);
    }

    public static bool InComment(string text, int index)
    {
        var open = text.LastIndexOf("<!--", index, StringComparison.Ordinal);
        if (open < 0)
        {
            return false;
        }

        var close = text.IndexOf("-->", open + 4, StringComparison.Ordinal);
        return close < 0 || close > index;
    }
}
