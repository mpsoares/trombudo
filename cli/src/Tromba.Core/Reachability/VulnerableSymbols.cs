using System.Text;
using System.Text.Json;
using Tromba.Inventory;

namespace Tromba.Reachability;

/// <summary>Raised for an unreadable or malformed --reachability-symbols file (exit 2, fail fast).</summary>
public sealed class ReachabilitySymbolsException(string message, Exception? inner = null) : Exception(message, inner);

/// <summary>A user-supplied symbol entry: advisory id (or alias) → symbols, optionally scoped to one package.</summary>
public sealed record UserSymbolEntry(string AdvisoryId, string? Package, IReadOnlyList<string> Symbols);

/// <summary>Extraction, normalization and matching of vulnerable-symbol data.</summary>
public static class VulnerableSymbols
{
    private const int MaxSymbols = 256;
    private const int MaxSymbolLength = 512;

    /// <summary>
    /// OSV <c>affected[]</c>: <c>ecosystem_specific</c> / <c>database_specific</c> may carry
    /// <c>imports[].{path,symbols}</c> (Go vulndb shape), <c>affected_functions</c> (PyPA shape) or
    /// <c>vulnerable_functions</c> (GHSA shape). Any of them is accepted; an import entry without symbols
    /// contributes its path (module granularity).
    /// </summary>
    public static IReadOnlyList<string> FromOsvAffected(JsonElement ecosystemSpecific, JsonElement databaseSpecific)
    {
        var list = new List<string>();
        foreach (var e in new[] { ecosystemSpecific, databaseSpecific })
        {
            if (e.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            list.AddRange(JsonUtil.StringArray(e, "affected_functions"));
            list.AddRange(JsonUtil.StringArray(e, "vulnerable_functions"));
            if (e.TryGetProperty("imports", out var imports) && imports.ValueKind == JsonValueKind.Array)
            {
                foreach (var imp in imports.EnumerateArray())
                {
                    if (imp.ValueKind != JsonValueKind.Object)
                    {
                        continue;
                    }

                    var syms = JsonUtil.StringArray(imp, "symbols").ToList();
                    if (syms.Count > 0)
                    {
                        list.AddRange(syms);
                    }
                    else if (JsonUtil.Str(imp, "path").Trim() is { Length: > 0 } path)
                    {
                        list.Add(path);
                    }
                }
            }
        }

        return Normalize(list);
    }

    /// <summary>Trim, drop empty/oversized, de-duplicate, ordinal sort, cap.</summary>
    public static IReadOnlyList<string> Normalize(IEnumerable<string> raw)
    {
        var set = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var r in raw)
        {
            var s = r.Trim();
            if (s.Length == 0 || s.Length > MaxSymbolLength || s.Any(char.IsControl))
            {
                continue;
            }

            set.Add(s);
            if (set.Count >= MaxSymbols)
            {
                break;
            }
        }

        return set.Count == 0 ? [] : [.. set];
    }

    /// <summary>
    /// Load a user symbol map. Shape: a JSON object keyed by advisory id or alias; each value is either an
    /// array of symbols or <c>{ "package": "name", "symbols": [ ... ] }</c>. Keys starting with '$' are metadata.
    /// </summary>
    public static List<UserSymbolEntry> LoadUserFile(string path)
    {
        string text;
        try
        {
            text = File.ReadAllText(path, Encoding.UTF8);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            throw new ReachabilitySymbolsException($"cannot read reachability symbols file \"{path}\": {ex.Message}", ex);
        }

        return Parse(text, $"reachability symbols file \"{path}\"").Entries;
    }

    /// <summary>
    /// Built-in curated .NET symbol map (embedded <c>dotnet-vulnerable-symbols.json</c>, same shape as a user file).
    /// Callers may only use it to raise a verdict to reachable, never to lower one.
    /// </summary>
    public static (string Version, IReadOnlyList<UserSymbolEntry> Entries) BuiltInDotNet => BuiltIn.Value;

    private static readonly Lazy<(string, IReadOnlyList<UserSymbolEntry>)> BuiltIn = new(() =>
    {
        using var stream = typeof(VulnerableSymbols).Assembly.GetManifestResourceStream("Tromba.Reachability.dotnet-vulnerable-symbols.json")
            ?? throw new InvalidOperationException("built-in symbol map is not embedded");
        using var reader = new StreamReader(stream, Encoding.UTF8);
        var (version, entries) = Parse(reader.ReadToEnd(), "built-in symbol map");
        return (version ?? "", entries);
    });

    private static (string? Version, List<UserSymbolEntry> Entries) Parse(string text, string label)
    {
        try
        {
            using var doc = JsonDocument.Parse(text, JsonUtil.DocOptions);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                throw new ReachabilitySymbolsException($"{label}: expected a JSON object keyed by advisory id");
            }

            string? version = null;
            var result = new List<UserSymbolEntry>();
            foreach (var p in doc.RootElement.EnumerateObject())
            {
                var id = p.Name.Trim();
                if (id.Length == 0)
                {
                    throw new ReachabilitySymbolsException($"{label}: empty advisory id");
                }

                if (id.StartsWith('$'))
                {
                    version = id == "$version" && p.Value.ValueKind == JsonValueKind.String ? p.Value.GetString() : version;
                    continue;
                }

                switch (p.Value.ValueKind)
                {
                    case JsonValueKind.Array:
                        result.Add(new UserSymbolEntry(id, null, Normalize(StringItems(p.Value, label, id))));
                        break;
                    case JsonValueKind.Object:
                        string? pkg = null;
                        if (p.Value.TryGetProperty("package", out var pv))
                        {
                            pkg = pv.ValueKind == JsonValueKind.String ? pv.GetString()?.Trim() : throw new ReachabilitySymbolsException($"{label}: \"{id}\".package must be a string");
                        }

                        if (!p.Value.TryGetProperty("symbols", out var sv) || sv.ValueKind != JsonValueKind.Array)
                        {
                            throw new ReachabilitySymbolsException($"{label}: \"{id}\".symbols must be an array of strings");
                        }

                        result.Add(new UserSymbolEntry(id, string.IsNullOrEmpty(pkg) ? null : pkg, Normalize(StringItems(sv, label, id))));
                        break;
                    default:
                        throw new ReachabilitySymbolsException($"{label}: \"{id}\" must be an array of symbols or an object with \"symbols\"");
                }
            }

            return (version, result);
        }
        catch (JsonException ex)
        {
            throw new ReachabilitySymbolsException($"malformed {label}: {ex.Message}", ex);
        }
    }

    private static IEnumerable<string> StringItems(JsonElement arr, string label, string id)
    {
        foreach (var item in arr.EnumerateArray())
        {
            yield return item.ValueKind == JsonValueKind.String
                ? item.GetString() ?? ""
                : throw new ReachabilitySymbolsException($"{label}: \"{id}\" symbols must be strings");
        }
    }

    /// <summary>
    /// .NET symbol canonical form: "Namespace.Type.Member" with nested-type separators ('+', '/'), member
    /// separators ("::", '#', ':'), parameter lists and generic arguments/arity removed.
    /// </summary>
    public static string CanonicalDotNet(string symbol)
    {
        var sb = new StringBuilder(symbol.Length);
        var depthAngle = 0;
        var depthParen = 0;
        for (var i = 0; i < symbol.Length; i++)
        {
            var c = symbol[i];
            switch (c)
            {
                case '<' or '[' when i > 0: depthAngle++; continue;
                case '>' or ']' when depthAngle > 0: depthAngle--; continue;
                case '(': depthParen++; continue;
                case ')' when depthParen > 0: depthParen--; continue;
            }

            if (depthAngle > 0 || depthParen > 0)
            {
                continue;
            }

            if (c == '`')
            {
                while (i + 1 < symbol.Length && char.IsAsciiDigit(symbol[i + 1]))
                {
                    i++;
                }

                continue;
            }

            if (c is '+' or '/' or '#' or ':')
            {
                if (sb.Length > 0 && sb[^1] != '.')
                {
                    sb.Append('.');
                }

                continue;
            }

            if (!char.IsWhiteSpace(c))
            {
                sb.Append(c);
            }
        }

        return sb.ToString().Trim('.');
    }

    /// <summary>
    /// True when a reached member key ("Ns.Type.Member", canonical) satisfies a canonical symbol: exact,
    /// dot-boundary suffix ("Type.Member" / "Member"), a type symbol whose members are reached, or a
    /// property/event symbol matched by its accessor (get_/set_/add_/remove_).
    /// </summary>
    public static bool MatchesDotNet(string memberKey, string canonicalSymbol)
    {
        if (canonicalSymbol.Length == 0)
        {
            return false;
        }

        foreach (var key in AccessorVariants(memberKey))
        {
            if (string.Equals(key, canonicalSymbol, StringComparison.Ordinal)
                || (key.Length > canonicalSymbol.Length && key.EndsWith(canonicalSymbol, StringComparison.Ordinal) && key[key.Length - canonicalSymbol.Length - 1] == '.')
                || (canonicalSymbol.Contains('.', StringComparison.Ordinal) && key.StartsWith(canonicalSymbol + ".", StringComparison.Ordinal)))
            {
                return true;
            }
        }

        return false;
    }

    private static IEnumerable<string> AccessorVariants(string memberKey)
    {
        yield return memberKey;
        var dot = memberKey.LastIndexOf('.');
        var member = dot >= 0 ? memberKey[(dot + 1)..] : memberKey;
        foreach (var prefix in (string[])["get_", "set_", "add_", "remove_"])
        {
            if (member.StartsWith(prefix, StringComparison.Ordinal) && member.Length > prefix.Length)
            {
                yield return (dot >= 0 ? memberKey[..(dot + 1)] : "") + member[prefix.Length..];
            }
        }

        if (member is ".ctor" or ".cctor" && dot > 0)
        {
            yield return memberKey[..dot]; // a constructor call reaches the type itself
        }
    }

    /// <summary>
    /// npm symbol → the export name a consumer would touch, relative to the package: strips the package (or
    /// alias) prefix, "module.exports."/"exports.", a "_." lodash-style binding, and a subpath. Returns
    /// (subpath, firstMember): "lodash/template" → ("template", null); "lodash.template" → (null, "template");
    /// "Router.prototype.handle" → (null, "Router").
    /// </summary>
    public static (string? Subpath, string? Member) CanonicalNpm(string symbol, string packageName)
    {
        var s = symbol.Trim();
        var paren = s.IndexOf('(', StringComparison.Ordinal);
        if (paren >= 0)
        {
            s = s[..paren];
        }

        string? subpath = null;
        if (s.StartsWith(packageName + "/", StringComparison.Ordinal))
        {
            var rest = System.Text.RegularExpressions.Regex.Replace(s[(packageName.Length + 1)..], @"\.[mc]?js(?=$|[:#.])", "", System.Text.RegularExpressions.RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));
            var sep = rest.IndexOfAny(['.', ':', '#']);
            subpath = TrimExt(sep >= 0 ? rest[..sep] : rest);
            s = sep >= 0 ? rest[(sep + 1)..] : "";
        }
        else if (s.StartsWith(packageName, StringComparison.Ordinal) && s.Length > packageName.Length && s[packageName.Length] is '.' or ':' or '#')
        {
            s = s[(packageName.Length + 1)..];
        }

        foreach (var prefix in (string[])["module.exports.", "exports.", "default.", "_."])
        {
            if (s.StartsWith(prefix, StringComparison.Ordinal))
            {
                s = s[prefix.Length..];
            }
        }

        s = s.Replace("::", ".", StringComparison.Ordinal).Replace('#', '.');
        var first = s.Split('.', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).FirstOrDefault();
        return (subpath, string.IsNullOrEmpty(first) ? null : first);
    }

    private static string TrimExt(string p)
    {
        foreach (var ext in (string[])[".js", ".mjs", ".cjs"])
        {
            if (p.EndsWith(ext, StringComparison.Ordinal))
            {
                return p[..^ext.Length];
            }
        }

        return p.TrimEnd('/');
    }
}
