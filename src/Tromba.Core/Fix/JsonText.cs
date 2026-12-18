using System.Globalization;
using System.Text;
using System.Text.Json;

namespace Tromba.Fix;

/// <summary>
/// Span-preserving JSON editing for package.json: a strict parse records the character span of every value, and edits
/// replace one string value or insert one member using the file's own indentation and newline, so key order, spacing and
/// unrelated content are untouched.
/// </summary>
public static class JsonText
{
    public abstract class Node
    {
        public int Start { get; init; }
        public int End { get; set; }
    }

    public sealed class Obj : Node
    {
        public List<Member> Members { get; } = [];
        public Member? Get(string key) => Members.FirstOrDefault(m => m.Key == key);
    }

    public sealed class Str : Node
    {
        public required string Value { get; init; }
    }

    public sealed class Other : Node;

    public sealed record Member(string Key, int KeyStart, Node Value);

    /// <summary>Parses strict JSON (validated by System.Text.Json first); throws <see cref="FixFileException"/> when invalid.</summary>
    public static Obj Parse(string text)
    {
        try
        {
            using var _ = JsonDocument.Parse(text, new JsonDocumentOptions { AllowTrailingCommas = false, CommentHandling = JsonCommentHandling.Disallow });
        }
        catch (JsonException ex)
        {
            throw new FixFileException($"invalid JSON: {ex.Message}");
        }

        var p = new Parser(text);
        p.Ws();
        return p.Value() as Obj ?? throw new FixFileException("top-level JSON value is not an object");
    }

    /// <summary>The object at <paramref name="path"/>; null when a level is missing; throws when a level is not an object.</summary>
    public static Obj? Find(Obj root, IReadOnlyList<string> path)
    {
        var cur = root;
        foreach (var key in path)
        {
            var m = cur.Get(key);
            if (m is null)
            {
                return null;
            }

            cur = m.Value as Obj ?? throw new FixFileException($"\"{key}\" is not an object");
        }

        return cur;
    }

    /// <summary>Replaces the string value of an existing member.</summary>
    public static string ReplaceString(string text, Str node, string value) => TextOps.Splice(text, node.Start, node.End - node.Start, Quote(value));

    /// <summary>
    /// Sets <c>path.key = value</c> (a string): replaces an existing string, otherwise inserts the member, creating missing
    /// objects along the path. Throws when an existing member is not a string.
    /// </summary>
    public static string SetString(string text, IReadOnlyList<string> path, string key, string value)
    {
        var root = Parse(text);
        var cur = root;
        var depth = 0;
        for (; depth < path.Count; depth++)
        {
            var m = cur.Get(path[depth]);
            if (m is null)
            {
                break;
            }

            cur = m.Value as Obj ?? throw new FixFileException($"\"{path[depth]}\" is not an object");
        }

        if (depth == path.Count && cur.Get(key) is { } existing)
        {
            return existing.Value is Str s ? ReplaceString(text, s, value) : throw new FixFileException($"\"{key}\" is not a string");
        }

        var unit = IndentUnit(text, root);
        var nl = text.Contains("\r\n", StringComparison.Ordinal) ? "\r\n" : "\n";
        var remaining = path.Skip(depth).ToList();
        var memberKey = remaining.Count > 0 ? remaining[0] : key;
        var memberIndent = MemberIndent(text, cur, unit);
        var rendered = Render(remaining.Skip(1).ToList(), key, value, memberIndent, unit, nl, remaining.Count > 0);
        return Insert(text, cur, memberKey, rendered, memberIndent, unit, nl);
    }

    private static string Render(List<string> path, string key, string value, string indent, string unit, string nl, bool nested)
    {
        if (!nested)
        {
            return Quote(value);
        }

        var inner = indent + unit;
        var body = path.Count == 0
            ? $"{Quote(key)}: {Quote(value)}"
            : $"{Quote(path[0])}: {Render(path.Skip(1).ToList(), key, value, inner, unit, nl, true)}";
        return $"{{{nl}{inner}{body}{nl}{indent}}}";
    }

    private static string Insert(string text, Obj obj, string key, string renderedValue, string memberIndent, string unit, string nl)
    {
        if (obj.Members.Count == 0)
        {
            var closeIndent = TextOps.IndentAt(text, obj.Start);
            return TextOps.Splice(text, obj.Start + 1, obj.End - 1 - (obj.Start + 1), $"{nl}{memberIndent}{Quote(key)}: {renderedValue}{nl}{closeIndent}");
        }

        var last = obj.Members[^1];
        var compact = !text.AsSpan(obj.Start, obj.Members[0].KeyStart - obj.Start).Contains('\n');
        var insertion = compact ? $", {Quote(key)}: {renderedValue}" : $",{nl}{memberIndent}{Quote(key)}: {renderedValue}";
        return TextOps.Splice(text, last.Value.End, 0, insertion);
    }

    private static string MemberIndent(string text, Obj obj, string unit) =>
        obj.Members.Count > 0 ? TextOps.IndentAt(text, obj.Members[0].KeyStart) : TextOps.IndentAt(text, obj.Start) + unit;

    private static string IndentUnit(string text, Obj root)
    {
        if (root.Members.Count > 0 && text.AsSpan(root.Start, root.Members[0].KeyStart - root.Start).Contains('\n'))
        {
            var ind = TextOps.IndentAt(text, root.Members[0].KeyStart);
            var rootInd = TextOps.IndentAt(text, root.Start);
            if (ind.Length > rootInd.Length)
            {
                return ind[rootInd.Length..];
            }
        }

        return "  ";
    }

    public static string Quote(string s)
    {
        var sb = new StringBuilder(s.Length + 2).Append('"');
        foreach (var c in s)
        {
            switch (c)
            {
                case '"': sb.Append("\\\""); break;
                case '\\': sb.Append("\\\\"); break;
                case '\n': sb.Append("\\n"); break;
                case '\r': sb.Append("\\r"); break;
                case '\t': sb.Append("\\t"); break;
                default:
                    if (c < 0x20) sb.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                    else sb.Append(c);
                    break;
            }
        }

        return sb.Append('"').ToString();
    }

    private sealed class Parser(string s)
    {
        private int _i;

        public void Ws()
        {
            while (_i < s.Length && s[_i] is ' ' or '\t' or '\r' or '\n')
            {
                _i++;
            }
        }

        public Node Value()
        {
            var start = _i;
            switch (s[_i])
            {
                case '{':
                {
                    var o = new Obj { Start = start };
                    _i++;
                    Ws();
                    if (s[_i] == '}')
                    {
                        _i++;
                        o.End = _i;
                        return o;
                    }

                    while (true)
                    {
                        Ws();
                        var keyStart = _i;
                        var key = ReadString();
                        Ws();
                        _i++; // ':'
                        Ws();
                        var v = Value();
                        o.Members.Add(new Member(key, keyStart, v));
                        Ws();
                        if (s[_i] == ',')
                        {
                            _i++;
                            continue;
                        }

                        _i++; // '}'
                        o.End = _i;
                        return o;
                    }
                }
                case '[':
                {
                    _i++;
                    Ws();
                    if (s[_i] == ']')
                    {
                        _i++;
                        return new Other { Start = start, End = _i };
                    }

                    while (true)
                    {
                        Ws();
                        Value();
                        Ws();
                        if (s[_i++] == ']')
                        {
                            return new Other { Start = start, End = _i };
                        }
                    }
                }
                case '"':
                {
                    var v = ReadString();
                    return new Str { Start = start, End = _i, Value = v };
                }
                default:
                    while (_i < s.Length && s[_i] is not (',' or '}' or ']' or ' ' or '\t' or '\r' or '\n'))
                    {
                        _i++;
                    }

                    return new Other { Start = start, End = _i };
            }
        }

        private string ReadString()
        {
            var sb = new StringBuilder();
            _i++; // opening quote
            while (s[_i] != '"')
            {
                if (s[_i] == '\\')
                {
                    var e = s[_i + 1];
                    _i += 2;
                    switch (e)
                    {
                        case 'n': sb.Append('\n'); break;
                        case 'r': sb.Append('\r'); break;
                        case 't': sb.Append('\t'); break;
                        case 'b': sb.Append('\b'); break;
                        case 'f': sb.Append('\f'); break;
                        case 'u':
                            sb.Append((char)int.Parse(s.AsSpan(_i, 4), NumberStyles.HexNumber, CultureInfo.InvariantCulture));
                            _i += 4;
                            break;
                        default: sb.Append(e); break;
                    }
                }
                else
                {
                    sb.Append(s[_i++]);
                }
            }

            _i++; // closing quote
            return sb.ToString();
        }
    }
}
