using System.Globalization;
using System.Text;

namespace Tromba.Config;

/// <summary>YAML syntax error or unsupported construct. <see cref="Line"/> is 1-based.</summary>
public sealed class YamlException : Exception
{
    public YamlException()
    {
    }

    public YamlException(string message) : base(message)
    {
    }

    public YamlException(string message, Exception inner) : base(message, inner)
    {
    }

    public YamlException(int line, string message) : base($"line {line}: {message}") => Line = line;

    public int Line { get; }
}

public abstract class YamlNode
{
    /// <summary>0-based physical line where the node starts.</summary>
    public int Line { get; init; }

    /// <summary>0-based physical line where the node's last content sits (block collections span lines).</summary>
    public int EndLine { get; set; }

    /// <summary>0-based column of the node's first character.</summary>
    public int Column { get; init; }
}

public sealed class YamlScalar : YamlNode
{
    /// <summary>Decoded value; null for an explicit or implicit YAML null.</summary>
    public string? Value { get; init; }

    public bool Quoted { get; init; }

    /// <summary>Physical column range [Column, EndColumn) of the raw scalar text on <see cref="YamlNode.Line"/>.</summary>
    public int EndColumn { get; init; }
}

public sealed class YamlSequence : YamlNode
{
    public List<YamlNode> Items { get; } = [];

    public bool Flow { get; init; }
}

public sealed class YamlMapping : YamlNode
{
    public List<KeyValuePair<YamlScalar, YamlNode>> Entries { get; } = [];

    public bool Flow { get; init; }

    public YamlNode? this[string key] => Entries.FirstOrDefault(e => string.Equals(e.Key.Value, key, StringComparison.Ordinal)).Value;
}

/// <summary>
/// Dependency-free parser for the YAML subset used by configuration files: block mappings and sequences, single-line flow
/// collections, plain/single/double-quoted scalars and comments. Anchors, aliases, tags, block scalars, multi-line flow
/// collections and multiple documents are rejected with a line-numbered error rather than misread.
/// </summary>
public static class YamlParser
{
    private sealed record Ln(int Index, int Indent, string Text);

    public static YamlNode? Parse(string text)
    {
        var raw = SplitLines(text);
        var lines = new List<Ln>();
        var docStarted = false;
        for (var i = 0; i < raw.Count; i++)
        {
            var line = raw[i];
            var indent = 0;
            while (indent < line.Length && line[indent] == ' ')
            {
                indent++;
            }

            if (indent < line.Length && line[indent] == '\t')
            {
                throw new YamlException(i + 1, "tab characters are not allowed in indentation");
            }

            var content = StripComment(line, i)[indent..].TrimEnd();
            if (content.Length == 0)
            {
                continue;
            }

            if (indent == 0 && (content == "---" || content.StartsWith("--- ", StringComparison.Ordinal)))
            {
                if (docStarted || lines.Count > 0)
                {
                    throw new YamlException(i + 1, "multiple YAML documents are not supported");
                }

                docStarted = true;
                if (content.Length > 3)
                {
                    throw new YamlException(i + 1, "content after document marker is not supported");
                }

                continue;
            }

            if (indent == 0 && content == "...")
            {
                for (var j = i + 1; j < raw.Count; j++)
                {
                    if (StripComment(raw[j], j).Trim().Length > 0)
                    {
                        throw new YamlException(j + 1, "content after document end marker is not supported");
                    }
                }

                break;
            }

            if (content.StartsWith('%'))
            {
                throw new YamlException(i + 1, "YAML directives are not supported");
            }

            lines.Add(new Ln(i, indent, content));
        }

        if (lines.Count == 0)
        {
            return null;
        }

        var pos = 0;
        var node = ParseBlock(lines, ref pos, lines[0].Indent);
        if (pos < lines.Count)
        {
            throw new YamlException(lines[pos].Index + 1, "unexpected content (check indentation)");
        }

        return node;
    }

    internal static List<string> SplitLines(string text)
    {
        var list = new List<string>(text.Split('\n'));
        for (var i = 0; i < list.Count; i++)
        {
            if (list[i].EndsWith('\r'))
            {
                list[i] = list[i][..^1];
            }
        }

        if (list.Count > 0 && list[^1].Length == 0)
        {
            list.RemoveAt(list.Count - 1);
        }

        return list;
    }

    /// <summary>Removes a trailing comment (a '#' at line start or after whitespace, outside quotes).</summary>
    internal static string StripComment(string line, int index)
    {
        var inSingle = false;
        var inDouble = false;
        for (var i = 0; i < line.Length; i++)
        {
            var c = line[i];
            if (inDouble)
            {
                if (c == '\\')
                {
                    i++;
                }
                else if (c == '"')
                {
                    inDouble = false;
                }
            }
            else if (inSingle)
            {
                if (c == '\'')
                {
                    if (i + 1 < line.Length && line[i + 1] == '\'')
                    {
                        i++;
                    }
                    else
                    {
                        inSingle = false;
                    }
                }
            }
            else if (c == '#' && (i == 0 || line[i - 1] is ' ' or '\t'))
            {
                return line[..i];
            }
            else if (c == '"' && StartsToken(line, i))
            {
                inDouble = true;
            }
            else if (c == '\'' && StartsToken(line, i))
            {
                inSingle = true;
            }
        }

        if (inDouble || inSingle)
        {
            throw new YamlException(index + 1, "unterminated quoted string");
        }

        return line;
    }

    /// <summary>A quote opens a quoted scalar only at token start (after indentation, "- ", ": ", "[", "{" or ",").</summary>
    private static bool StartsToken(string line, int i)
    {
        var j = i - 1;
        while (j >= 0 && line[j] == ' ')
        {
            j--;
        }

        return j < 0 || line[j] is '-' or ':' or '[' or '{' or ',' or '?';
    }

    private static YamlNode ParseBlock(List<Ln> lines, ref int pos, int indent)
    {
        var first = lines[pos];
        if (first.Indent != indent)
        {
            throw new YamlException(first.Index + 1, "unexpected indentation");
        }

        return IsSeqItem(first.Text) ? ParseSequence(lines, ref pos, indent) : ParseMapping(lines, ref pos, indent);
    }

    private static bool IsSeqItem(string text) => text == "-" || text.StartsWith("- ", StringComparison.Ordinal);

    private static YamlSequence ParseSequence(List<Ln> lines, ref int pos, int indent)
    {
        var seq = new YamlSequence { Line = lines[pos].Index, Column = indent };
        while (pos < lines.Count && lines[pos].Indent == indent && IsSeqItem(lines[pos].Text))
        {
            var ln = lines[pos];
            var rest = ln.Text.Length > 1 ? ln.Text[1..].TrimStart() : "";
            var restCol = indent + (ln.Text.Length - rest.Length);
            YamlNode item;
            if (rest.Length == 0)
            {
                pos++;
                item = pos < lines.Count && lines[pos].Indent > indent
                    ? ParseBlock(lines, ref pos, lines[pos].Indent)
                    : new YamlScalar { Line = ln.Index, EndLine = ln.Index, Column = restCol, EndColumn = restCol };
            }
            else if (IsSeqItem(rest) || FindMappingColon(rest, ln.Index) >= 0)
            {
                // "- key: value" / "- - x": the remainder is a nested block whose indentation is its column.
                lines[pos] = new Ln(ln.Index, restCol, rest);
                item = ParseBlock(lines, ref pos, restCol);
            }
            else
            {
                item = ParseInline(rest, ln.Index, restCol);
                pos++;
            }

            seq.Items.Add(item);
            seq.EndLine = item.EndLine;
        }

        if (pos < lines.Count && lines[pos].Indent > indent)
        {
            throw new YamlException(lines[pos].Index + 1, "unexpected indentation");
        }

        return seq;
    }

    private static YamlMapping ParseMapping(List<Ln> lines, ref int pos, int indent)
    {
        var map = new YamlMapping { Line = lines[pos].Index, Column = indent };
        var seen = new HashSet<string>(StringComparer.Ordinal);
        while (pos < lines.Count && lines[pos].Indent == indent && !IsSeqItem(lines[pos].Text))
        {
            var ln = lines[pos];
            var colon = FindMappingColon(ln.Text, ln.Index);
            if (colon < 0)
            {
                throw new YamlException(ln.Index + 1, $"expected \"key: value\", found \"{Shorten(ln.Text)}\"");
            }

            var keyText = ln.Text[..colon].TrimEnd();
            if (keyText.StartsWith('?'))
            {
                throw new YamlException(ln.Index + 1, "complex mapping keys are not supported");
            }

            var key = ParseScalar(keyText, ln.Index, indent);
            if (key.Value is null || key.Value.Length == 0)
            {
                throw new YamlException(ln.Index + 1, "empty mapping key");
            }

            if (!seen.Add(key.Value))
            {
                throw new YamlException(ln.Index + 1, $"duplicate key \"{key.Value}\"");
            }

            var rest = ln.Text[(colon + 1)..].TrimStart();
            var restCol = indent + (ln.Text.Length - rest.Length);
            YamlNode value;
            pos++;
            if (rest.Length > 0)
            {
                value = ParseInline(rest, ln.Index, restCol);
            }
            else if (pos < lines.Count && lines[pos].Indent > indent)
            {
                value = ParseBlock(lines, ref pos, lines[pos].Indent);
            }
            else if (pos < lines.Count && lines[pos].Indent == indent && IsSeqItem(lines[pos].Text))
            {
                // Compact form: a sequence may sit at the same indentation as its parent key.
                value = ParseSequence(lines, ref pos, indent);
            }
            else
            {
                value = new YamlScalar { Line = ln.Index, EndLine = ln.Index, Column = restCol, EndColumn = restCol };
            }

            map.Entries.Add(new(key, value));
            map.EndLine = Math.Max(ln.Index, value.EndLine);
        }

        if (pos < lines.Count && lines[pos].Indent > indent)
        {
            throw new YamlException(lines[pos].Index + 1, "unexpected indentation");
        }

        return map;
    }

    /// <summary>Index of the ':' that separates key and value (followed by space or end), outside quotes and flow brackets.</summary>
    private static int FindMappingColon(string text, int lineIndex)
    {
        if (text.Length > 0 && text[0] is '[' or '{')
        {
            return -1;
        }

        if (text.Length > 0 && text[0] is '"' or '\'')
        {
            var end = QuotedEnd(text, 0, lineIndex);
            var j = end;
            while (j < text.Length && text[j] == ' ')
            {
                j++;
            }

            return j < text.Length && text[j] == ':' && (j + 1 == text.Length || text[j + 1] == ' ') ? j : -1;
        }

        for (var i = 0; i < text.Length; i++)
        {
            if (text[i] == ':' && (i + 1 == text.Length || text[i + 1] == ' '))
            {
                return i;
            }
        }

        return -1;
    }

    private static YamlNode ParseInline(string text, int lineIndex, int col)
    {
        if (text[0] is '[' or '{')
        {
            var p = 0;
            var node = ParseFlow(text, ref p, lineIndex, col);
            SkipSpaces(text, ref p);
            if (p != text.Length)
            {
                throw new YamlException(lineIndex + 1, "unexpected content after flow collection");
            }

            return node;
        }

        if (text[0] is '|' or '>')
        {
            throw new YamlException(lineIndex + 1, "block scalars (| or >) are not supported; use a quoted string");
        }

        return ParseScalar(text, lineIndex, col);
    }

    private static YamlNode ParseFlow(string text, ref int p, int lineIndex, int col)
    {
        var open = text[p];
        var close = open == '[' ? ']' : '}';
        var startCol = col + p;
        p++;
        YamlNode result = open == '['
            ? new YamlSequence { Line = lineIndex, EndLine = lineIndex, Column = startCol, Flow = true }
            : new YamlMapping { Line = lineIndex, EndLine = lineIndex, Column = startCol, Flow = true };
        SkipSpaces(text, ref p);
        if (p < text.Length && text[p] == close)
        {
            p++;
            return result;
        }

        while (true)
        {
            SkipSpaces(text, ref p);
            if (p >= text.Length)
            {
                throw new YamlException(lineIndex + 1, "unterminated flow collection (multi-line flow collections are not supported)");
            }

            if (open == '[')
            {
                ((YamlSequence)result).Items.Add(FlowItem(text, ref p, lineIndex, col, ",]"));
            }
            else
            {
                var key = FlowItem(text, ref p, lineIndex, col, ":,}") as YamlScalar
                          ?? throw new YamlException(lineIndex + 1, "flow mapping keys must be scalars");
                SkipSpaces(text, ref p);
                if (p >= text.Length || text[p] != ':')
                {
                    throw new YamlException(lineIndex + 1, "expected ':' in flow mapping");
                }

                p++;
                SkipSpaces(text, ref p);
                ((YamlMapping)result).Entries.Add(new(key, FlowItem(text, ref p, lineIndex, col, ",}")));
            }

            SkipSpaces(text, ref p);
            if (p < text.Length && text[p] == ',')
            {
                p++;
                continue;
            }

            if (p < text.Length && text[p] == close)
            {
                p++;
                return result;
            }

            throw new YamlException(lineIndex + 1, $"expected ',' or '{close}' in flow collection");
        }
    }

    private static YamlNode FlowItem(string text, ref int p, int lineIndex, int col, string stops)
    {
        if (text[p] is '[' or '{')
        {
            return ParseFlow(text, ref p, lineIndex, col);
        }

        var start = p;
        if (text[p] is '"' or '\'')
        {
            p = QuotedEnd(text, p, lineIndex);
        }
        else
        {
            while (p < text.Length && !stops.Contains(text[p], StringComparison.Ordinal))
            {
                p++;
            }
        }

        return ParseScalar(text[start..p].Trim(), lineIndex, col + start);
    }

    private static void SkipSpaces(string s, ref int p)
    {
        while (p < s.Length && s[p] == ' ')
        {
            p++;
        }
    }

    /// <summary>Index just past the closing quote of the quoted scalar starting at <paramref name="start"/>.</summary>
    private static int QuotedEnd(string s, int start, int lineIndex)
    {
        var q = s[start];
        for (var i = start + 1; i < s.Length; i++)
        {
            if (q == '"' && s[i] == '\\')
            {
                i++;
            }
            else if (s[i] == q)
            {
                if (q == '\'' && i + 1 < s.Length && s[i + 1] == '\'')
                {
                    i++;
                    continue;
                }

                return i + 1;
            }
        }

        throw new YamlException(lineIndex + 1, "unterminated quoted string");
    }

    private static YamlScalar ParseScalar(string text, int lineIndex, int col)
    {
        var end = col + text.Length;
        if (text.Length == 0)
        {
            return new YamlScalar { Line = lineIndex, EndLine = lineIndex, Column = col, EndColumn = end };
        }

        var c0 = text[0];
        if (c0 is '"' or '\'')
        {
            var close = QuotedEnd(text, 0, lineIndex);
            if (close != text.Length)
            {
                throw new YamlException(lineIndex + 1, "unexpected content after quoted string");
            }

            var inner = text[1..^1];
            var value = c0 == '\'' ? inner.Replace("''", "'", StringComparison.Ordinal) : Unescape(inner, lineIndex);
            return new YamlScalar { Line = lineIndex, EndLine = lineIndex, Column = col, EndColumn = end, Value = value, Quoted = true };
        }

        if (c0 is '&' or '*' or '!')
        {
            throw new YamlException(lineIndex + 1, $"YAML {(c0 == '!' ? "tags" : c0 == '&' ? "anchors" : "aliases")} are not supported");
        }

        if (c0 is '@' or '`')
        {
            throw new YamlException(lineIndex + 1, $"plain scalars cannot start with '{c0}'; quote the value");
        }

        if (c0 is '|' or '>')
        {
            throw new YamlException(lineIndex + 1, "block scalars (| or >) are not supported; use a quoted string");
        }

        var isNull = text is "~" or "null" or "Null" or "NULL";
        return new YamlScalar { Line = lineIndex, EndLine = lineIndex, Column = col, EndColumn = end, Value = isNull ? null : text };
    }

    private static string Unescape(string s, int lineIndex)
    {
        var sb = new StringBuilder(s.Length);
        for (var i = 0; i < s.Length; i++)
        {
            if (s[i] != '\\')
            {
                sb.Append(s[i]);
                continue;
            }

            if (++i >= s.Length)
            {
                throw new YamlException(lineIndex + 1, "invalid escape at end of string");
            }

            switch (s[i])
            {
                case '"': sb.Append('"'); break;
                case '\\': sb.Append('\\'); break;
                case '/': sb.Append('/'); break;
                case 'n': sb.Append('\n'); break;
                case 't': sb.Append('\t'); break;
                case 'r': sb.Append('\r'); break;
                case '0': sb.Append('\0'); break;
                case ' ': sb.Append(' '); break;
                case 'u':
                    if (s.Length - i - 1 < 4 || !int.TryParse(s.AsSpan(i + 1, 4), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var cp))
                    {
                        throw new YamlException(lineIndex + 1, "invalid \\u escape (expected 4 hex digits)");
                    }

                    sb.Append((char)cp);
                    i += 4;
                    break;
                default:
                    throw new YamlException(lineIndex + 1, $"unsupported escape \\{s[i]}");
            }
        }

        return sb.ToString();
    }

    private static string Shorten(string s) => s.Length > 40 ? s[..40] + "..." : s;

    /// <summary>Render a string as a YAML scalar, quoting only when a plain scalar would be misread.</summary>
    public static string FormatScalar(string value)
    {
        if (value.Length > 0 && IsSafePlain(value))
        {
            return value;
        }

        var sb = new StringBuilder("\"");
        foreach (var c in value)
        {
            sb.Append(c switch
            {
                '"' => "\\\"",
                '\\' => "\\\\",
                '\n' => "\\n",
                '\t' => "\\t",
                '\r' => "\\r",
                _ when c < 0x20 => "\\u" + ((int)c).ToString("x4", CultureInfo.InvariantCulture),
                _ => c.ToString(),
            });
        }

        return sb.Append('"').ToString();
    }

    private static bool IsSafePlain(string v)
    {
        if (v != v.Trim() || "-?:,[]{}#&*!|>'\"%@`".Contains(v[0], StringComparison.Ordinal))
        {
            return false;
        }

        if (v.Contains(": ", StringComparison.Ordinal) || v.Contains(" #", StringComparison.Ordinal) || v.EndsWith(':') || v.Any(char.IsControl))
        {
            return false;
        }

        // Values a YAML 1.1/1.2 reader could type as null, bool or number must stay strings.
        var lower = v.ToLowerInvariant();
        if (lower is "~" or "null" or "true" or "false" or "yes" or "no" or "on" or "off" or "y" or "n")
        {
            return false;
        }

        return !double.TryParse(v, NumberStyles.Float, CultureInfo.InvariantCulture, out _) && !v.StartsWith("0x", StringComparison.OrdinalIgnoreCase);
    }
}
