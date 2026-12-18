using System.Globalization;
using Tromba.IO;

namespace Tromba.Config;

/// <summary>
/// Comment-preserving, line-level edits of a repository config. Only the lines that hold the changed value are rewritten;
/// every other line (comments, blank lines, unrelated keys, ordering) is kept byte-for-byte. The result is re-parsed and
/// validated before it is written atomically.
/// </summary>
public sealed class YamlEditor
{
    private readonly List<string> _lines;
    private readonly string _newline;

    private YamlEditor(List<string> lines, string newline)
    {
        _lines = lines;
        _newline = newline;
    }

    public static YamlEditor FromText(string text) =>
        new(YamlParser.SplitLines(text), text.Contains("\r\n", StringComparison.Ordinal) ? "\r\n" : "\n");

    public static YamlEditor Load(string path) =>
        File.Exists(path)
            ? FromText(new System.Text.UTF8Encoding(false, true).GetString(FileUtil.ReadStripped(path).Span))
            : FromText(RepoConfig.SchemaHeader + "\n# tromba repository configuration\n# CLI flags always override settings defined here.\n");

    public static YamlEditor LoadCompanion(string path, string kind) => File.Exists(path) ? Load(path)
        : FromText($"# yaml-language-server: $schema=https://raw.githubusercontent.com/mpsoares/tromba/main/schemas/{kind}.v1.schema.json\n");

    private void Write(string path)
    {
        var folder = Path.GetDirectoryName(Path.GetFullPath(path))!;
        RepoConfig.CheckFolder(folder);
        if (Path.GetFileName(folder) == ".tromba") Directory.CreateDirectory(folder);
        AtomicFile.WriteText(path, ToString());
    }

    public RepoConfig SaveSuppressions(string path)
    {
        var cfg = RepoConfig.ParseSuppressions(ToString());
        Write(path);
        return cfg;
    }

    public void SaveCatalog(string path)
    {
        new RepoConfig().ApplyCatalog(ToString(), Path.GetFileName(path));
        Write(path);
    }

    public override string ToString() => string.Join(_newline, _lines) + _newline;

    /// <summary>Validate the edited document and write it atomically (UTF-8, no BOM).</summary>
    public RepoConfig Save(string path)
    {
        var text = ToString();
        var cfg = RepoConfig.ParseFile(text, path);
        Write(path);
        return cfg;
    }

    /// <summary>Set a scalar (string, bool, int, double) or string list at a key path such as ["policy", "fail_on"].</summary>
    public YamlEditor Set(IReadOnlyList<string> keyPath, object value)
    {
        if (keyPath.Count == 0)
        {
            throw new ArgumentException("key path must not be empty", nameof(keyPath));
        }

        var root = YamlParser.Parse(ToString());
        if (root is not (null or YamlMapping or YamlScalar { Value: null }))
        {
            throw new ConfigException("config document root must be a mapping");
        }

        var parent = root as YamlMapping;
        var parentIndent = 0;
        var depth = 0;
        for (; depth < keyPath.Count - 1; depth++)
        {
            if (parent?[keyPath[depth]] is not { } child)
            {
                break;
            }

            if (child is YamlScalar { Value: null } empty)
            {
                // "filters:" with no value: write the nested keys under it.
                var keyEntry = parent.Entries.First(e => e.Key.Value == keyPath[depth]).Key;
                ReplaceInline(empty.Line, empty.Column, "");
                Insert(empty.Line + 1, Render(keyPath.Skip(depth + 1).ToList(), value, keyEntry.Column + 2));
                return this;
            }

            if (child is not YamlMapping { Flow: false } m)
            {
                throw new ConfigException($"cannot edit \"{string.Join('.', keyPath.Take(depth + 1))}\": not a block mapping");
            }

            parentIndent = m.Column;
            parent = m;
        }

        if (depth < keyPath.Count - 1)
        {
            AppendToMapping(parent, depth == 0 ? 0 : parentIndent, Render(keyPath.Skip(depth).ToList(), value, depth == 0 ? 0 : parentIndent));
            return this;
        }

        var key = keyPath[^1];
        var entry = parent?.Entries.FirstOrDefault(e => e.Key.Value == key);
        if (entry?.Key is not { } k)
        {
            AppendToMapping(parent, parent?.Column ?? 0, Render([key], value, parent?.Column ?? 0));
            return this;
        }

        var existing = entry.Value.Value;
        var single = value is string || value is not IEnumerable<string>;
        if (existing.Line == k.Line && existing is not YamlMapping { Flow: false } and not YamlSequence { Flow: false })
        {
            if (single)
            {
                ReplaceInline(k.Line, existing.Column, FormatValue(value));
            }
            else
            {
                ReplaceInline(k.Line, existing.Column, "");
                Insert(k.Line + 1, ListLines((IEnumerable<string>)value, k.Column + 2));
            }

            return this;
        }

        // Block value on following lines: replace those lines, keep the key line (and its trailing comment).
        RemoveRange(k.Line + 1, existing.EndLine);
        if (single)
        {
            ReplaceInline(k.Line, KeyValueColumn(k), FormatValue(value));
        }
        else
        {
            var indent = existing is YamlSequence s ? s.Column : k.Column + 2;
            Insert(k.Line + 1, ListLines((IEnumerable<string>)value, indent));
        }

        return this;
    }

    public YamlEditor AppendLicenseOverride(LicenseOverride rule, bool catalog = false)
    {
        rule.Validate(0);
        var root = YamlParser.Parse(ToString()) as YamlMapping;
        if (root?.Flow == true) throw new ConfigException("config must be a block mapping");
        if (catalog ? root?["overrides"] is null : root?["licenses"] is not YamlMapping { Flow: false } licenses || licenses["overrides"] is null)
        {
            Set(catalog ? ["overrides"] : ["licenses", "overrides"], Array.Empty<string>());
            root = YamlParser.Parse(ToString()) as YamlMapping;
        }

        var map = catalog ? root! : (YamlMapping)root!["licenses"]!;
        var key = map.Entries.First(e => e.Key.Value == "overrides").Key;
        int line, indent;
        switch (map["overrides"])
        {
            case YamlSequence { Flow: false } seq:
                line = seq.EndLine + 1;
                indent = seq.Column;
                break;
            case YamlScalar { Value: null } or YamlSequence { Flow: true, Items.Count: 0 }:
                ReplaceInline(key.Line, KeyValueColumn(key), "");
                line = key.Line + 1;
                indent = key.Column + 2;
                break;
            default:
                throw new ConfigException("licenses.overrides must be a block list to append to it");
        }
        var pad = new string(' ', indent);
        var entries = new List<string> { $"{pad}- package: {YamlParser.FormatScalar(rule.Package)}" };
        void Add(string name, string? value)
        {
            if (!string.IsNullOrEmpty(value)) entries.Add($"{pad}  {name}: {YamlParser.FormatScalar(value)}");
        }
        Add("version", rule.Version);
        Add("license", rule.License);
        Add("when", rule.When);
        Add("reason", rule.Reason);
        Add("author", rule.Author);
        Add("reference", rule.Reference);
        Add("review_by", rule.ReviewBy);
        Add("expires", rule.Expires);
        Insert(line, entries);
        return this;
    }

    /// <summary>Append a suppression rule to <c>suppressions</c>, creating the list when absent.</summary>
    public YamlEditor AppendSuppression(SuppressionRule rule)
    {
        var id = rule.Id.Trim();
        var reason = rule.Reason.Trim();
        var expires = rule.Expires.Trim();
        if (id.Length == 0)
        {
            throw new ConfigException("suppression id is required");
        }

        if (reason.Length == 0)
        {
            throw new ConfigException("suppression reason is required");
        }

        if (!RepoConfig.IsDate(expires))
        {
            throw new ConfigException($"suppression expires \"{rule.Expires}\" must use YYYY-MM-DD format");
        }

        List<string> Item(int dash)
        {
            var pad = new string(' ', dash);
            var inner = new string(' ', dash + 2);
            var lines = new List<string> { $"{pad}- id: {YamlParser.FormatScalar(id)}" };
            if (!string.IsNullOrWhiteSpace(rule.Package)) lines.Add($"{inner}package: {YamlParser.FormatScalar(rule.Package.Trim())}");
            lines.Add($"{inner}reason: {YamlParser.FormatScalar(reason)}");
            if (!string.IsNullOrWhiteSpace(rule.Author)) lines.Add($"{inner}author: {YamlParser.FormatScalar(rule.Author.Trim())}");
            lines.Add($"{inner}expires: \"{expires}\"");
            return lines;
        }

        var root = YamlParser.Parse(ToString()) as YamlMapping;
        var entry = root?.Entries.FirstOrDefault(e => e.Key.Value == "suppressions");
        switch (entry?.Value)
        {
            case null:
                AppendToMapping(root, 0, ["suppressions:", .. Item(2)]);
                break;
            case YamlSequence { Flow: false } seq:
                Insert(seq.EndLine + 1, Item(seq.Column));
                break;
            case YamlScalar { Value: null } or YamlSequence { Flow: true, Items.Count: 0 }:
            {
                var k = entry.Value.Key;
                ReplaceInline(k.Line, KeyValueColumn(k), "");
                Insert(k.Line + 1, Item(k.Column + 2));
                break;
            }

            default:
                throw new ConfigException("suppressions must be a block list to append to it");
        }

        return this;
    }

    /// <summary>Column just after "key:" on the key's line.</summary>
    private int KeyValueColumn(YamlScalar key)
    {
        var line = _lines[key.Line];
        var i = key.EndColumn;
        while (i < line.Length && line[i] != ':')
        {
            i++;
        }

        return Math.Min(i + 1, line.Length);
    }

    /// <summary>Replace the inline value starting at <paramref name="col"/> up to the trailing comment, keeping the comment.</summary>
    private void ReplaceInline(int lineIndex, int col, string newValue)
    {
        var line = _lines[lineIndex];
        var contentEnd = YamlParser.StripComment(line, lineIndex).TrimEnd().Length;
        col = Math.Min(col, line.Length);
        var head = line[..col].TrimEnd();
        var tail = line[Math.Max(contentEnd, col)..];
        var sep = newValue.Length == 0 ? "" : " ";
        _lines[lineIndex] = head + sep + newValue + (tail.TrimStart().StartsWith('#') ? " " + tail.TrimStart() : tail.TrimEnd());
    }

    private void Insert(int at, IEnumerable<string> lines) => _lines.InsertRange(Math.Min(at, _lines.Count), lines);

    private void RemoveRange(int from, int toInclusive)
    {
        if (toInclusive >= from)
        {
            _lines.RemoveRange(from, toInclusive - from + 1);
        }
    }

    /// <summary>Insert new entry lines right after the last content line of <paramref name="map"/> (or at end of file).</summary>
    private void AppendToMapping(YamlMapping? map, int indent, List<string> lines)
    {
        if (map is null || map.Entries.Count == 0)
        {
            while (_lines.Count > 0 && _lines[^1].Trim().Length == 0)
            {
                _lines.RemoveAt(_lines.Count - 1);
            }

            _lines.AddRange(lines);
            return;
        }

        _ = indent;
        Insert(map.EndLine + 1, lines);
    }

    private static List<string> Render(IReadOnlyList<string> keys, object value, int indent)
    {
        var lines = new List<string>();
        for (var i = 0; i < keys.Count - 1; i++)
        {
            lines.Add(new string(' ', indent + (2 * i)) + YamlParser.FormatScalar(keys[i]) + ":");
        }

        var lastIndent = indent + (2 * (keys.Count - 1));
        var pad = new string(' ', lastIndent);
        if (value is not string && value is IEnumerable<string> list)
        {
            lines.Add(pad + YamlParser.FormatScalar(keys[^1]) + ":");
            lines.AddRange(ListLines(list, lastIndent + 2));
        }
        else
        {
            lines.Add(pad + YamlParser.FormatScalar(keys[^1]) + ": " + FormatValue(value));
        }

        return lines;
    }

    private static IEnumerable<string> ListLines(IEnumerable<string> items, int indent) =>
        items.Select(i => new string(' ', indent) + "- " + YamlParser.FormatScalar(i));

    private static string FormatValue(object value) => value switch
    {
        bool b => b ? "true" : "false",
        int n => n.ToString(CultureInfo.InvariantCulture),
        long n => n.ToString(CultureInfo.InvariantCulture),
        double d => d.ToString("R", CultureInfo.InvariantCulture),
        string s => YamlParser.FormatScalar(s),
        IEnumerable<string> l => "[" + string.Join(", ", l.Select(YamlParser.FormatScalar)) + "]",
        _ => throw new ArgumentException($"unsupported YAML value type {value.GetType().Name}", nameof(value)),
    };
}
