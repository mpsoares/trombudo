using System.Text;
using System.Text.Json;
using Tromba.IO;
using Tromba.Model;

namespace Tromba.Inventory;

/// <summary>
/// yarn.lock parser for both Yarn classic (v1, custom <c>key "value"</c> syntax) and Yarn Berry (v2+, YAML with
/// <c>__metadata</c>). Both are indentation-structured: entry headers (comma-separated descriptors) at column 0, fields at
/// indent 2, dependency maps at indent 4. The lockfile carries no direct/dev information, so direct dependencies come from
/// the root package.json and its workspaces (<c>workspaces</c> globs); dev/optional classification is derived by reachability.
/// </summary>
public static class YarnLockParser
{
    private sealed class Block
    {
        public int Line;
        public List<string> Descriptors { get; } = [];
        public Dictionary<string, string> Fields { get; } = new(StringComparer.Ordinal);
        public Dictionary<string, string> Dependencies { get; } = new(StringComparer.Ordinal);
        public Dictionary<string, string> OptionalDependencies { get; } = new(StringComparer.Ordinal);
        /// <summary>Berry <c>dependenciesMeta: { name: { optional: true } }</c>.</summary>
        public HashSet<string> OptionalMeta { get; } = new(StringComparer.Ordinal);
    }

    public static InventoryParseResult Parse(string lockPath, string? packageJsonPath, string projectDisplayPath, string inventoryDisplayPath)
    {
        var (content, hash) = FileUtil.ReadWithHash(lockPath);
        var text = Encoding.UTF8.GetString(content.Span);
        var res = new InventoryParseResult
        {
            InventoryFile = new InventoryFile { Path = inventoryDisplayPath, Sha256 = hash, Kind = "yarn.lock", Ecosystem = Ecosystems.Npm },
        };

        var blocks = ParseBlocks(text, inventoryDisplayPath, out var berry);
        var builder = new NpmGraphBuilder(projectDisplayPath, inventoryDisplayPath);

        // Descriptor -> canonical package key (null = internal/unresolvable origin).
        var byDescriptor = new Dictionary<string, string?>(StringComparer.Ordinal);
        var workspaceDeps = new Dictionary<string, Block>(StringComparer.Ordinal);
        var blockKeys = new List<(Block B, string Key)>();
        foreach (var b in blocks)
        {
            var (name, version, alias, reason, workspace) = Resolve(b, berry);
            if (workspace is not null)
            {
                workspaceDeps[workspace] = b;
                foreach (var d in b.Descriptors)
                {
                    byDescriptor[d] = null;
                }

                continue;
            }

            if (reason is not null || name is null || version is null)
            {
                var rawSpec = b.Fields.GetValueOrDefault(berry ? "resolution" : "resolved") ?? SplitDescriptor(b.Descriptors[0]).Range;
                if (reason is not null)
                {
                    builder.AddUnresolved(name ?? SplitDescriptor(b.Descriptors[0]).Name, rawSpec, reason);
                }

                foreach (var d in b.Descriptors)
                {
                    byDescriptor[d] = null;
                }

                continue;
            }

            var p = builder.GetOrAdd(name, version);
            if (alias is not null)
            {
                p.Alias ??= alias;
            }

            var blockHashes = PackageHashes.Merge(
                PackageHashes.FromSri(b.Fields.GetValueOrDefault("integrity")),
                PackageHashes.FromResolvedUrlFragment(b.Fields.GetValueOrDefault("resolved")));
            if (blockHashes is not null)
            {
                p.Hashes = PackageHashes.Merge(p.Hashes, blockHashes);
            }

            foreach (var d in b.Descriptors)
            {
                byDescriptor[d] = p.Key;
            }

            blockKeys.Add((b, p.Key));
        }

        string? Lookup(string name, string range)
        {
            var exact = name + "@" + range;
            if (byDescriptor.TryGetValue(exact, out var k))
            {
                return k;
            }

            if (berry && !range.Contains(':', StringComparison.Ordinal) && byDescriptor.TryGetValue(name + "@npm:" + range, out k))
            {
                return k;
            }

            return null;
        }

        foreach (var (b, key) in blockKeys)
        {
            var p = builder.GetOrAdd(key[..key.LastIndexOf('@')], key[(key.LastIndexOf('@') + 1)..]);
            foreach (var (n, r) in b.Dependencies)
            {
                if (Lookup(n, r) is { } ck)
                {
                    (b.OptionalMeta.Contains(n) ? p.OptionalDeps : p.Deps).Add(ck);
                }
            }

            foreach (var (n, r) in b.OptionalDependencies)
            {
                if (Lookup(n, r) is { } ck)
                {
                    p.OptionalDeps.Add(ck);
                }
            }
        }

        // Direct dependencies: root manifest + workspace member manifests.
        var projectDir = Path.GetDirectoryName(Path.GetFullPath(lockPath))!;
        var manifests = new SortedDictionary<string, string>(StringComparer.Ordinal);
        if (!string.IsNullOrEmpty(packageJsonPath) && File.Exists(packageJsonPath))
        {
            manifests["."] = packageJsonPath;
            foreach (var ws in WorkspaceManifests.Expand(packageJsonPath))
            {
                manifests[FileUtil.ToSlash(Path.GetRelativePath(projectDir, Path.GetDirectoryName(ws)!))] = ws;
            }
        }

        foreach (var ws in workspaceDeps.Keys)
        {
            var dir = Path.GetFullPath(Path.Combine(projectDir, ws));
            var m = Path.Combine(dir, "package.json");
            var ctx = ws is "." or "" ? "." : FileUtil.ToSlash(ws).TrimEnd('/');
            if (!manifests.ContainsKey(ctx) && File.Exists(m))
            {
                manifests[ctx] = m;
            }
        }

        builder.AddContext(".");
        foreach (var (ctx, manifest) in manifests)
        {
            if (ctx != ".")
            {
                res.WorkspaceDirs.Add(Path.GetFullPath(Path.Combine(projectDir, ctx)));
            }

            foreach (var (name, spec, kind) in WorkspaceManifests.ReadDirect(manifest))
            {
                if (spec.StartsWith("workspace:", StringComparison.Ordinal) || spec.StartsWith("link:", StringComparison.Ordinal) || spec.StartsWith("portal:", StringComparison.Ordinal))
                {
                    continue;
                }

                var key = Lookup(name, spec);
                if (key is null && !byDescriptor.ContainsKey(name + "@" + spec))
                {
                    // Berry stores the root workspace's dependencies with their normalized protocol; try the workspace entry's map.
                    if (workspaceDeps.TryGetValue(ctx, out var wb) && wb.Dependencies.TryGetValue(name, out var r))
                    {
                        key = Lookup(name, r);
                    }
                }

                if (key is not null || byDescriptor.ContainsKey(name + "@" + spec))
                {
                    builder.AddDirect(ctx, new NpmGraphBuilder.Direct(name, key, spec, kind));
                }
            }
        }

        builder.Build(res, FileUtil.BaseName(projectDisplayPath), projectDir);
        return res;
    }

    private static (string? Name, string? Version, string? Alias, string? Reason, string? Workspace) Resolve(Block b, bool berry)
    {
        var (descName, descRange) = SplitDescriptor(b.Descriptors[0]);
        var version = b.Fields.GetValueOrDefault("version")?.Trim() ?? "";
        if (berry)
        {
            var resolution = b.Fields.GetValueOrDefault("resolution")?.Trim() ?? "";
            var (rName, rRef) = SplitDescriptor(resolution);
            if (rName.Length == 0)
            {
                return (descName, null, null, "missing resolution in yarn.lock; skipped advisory query", null);
            }

            var colon = rRef.IndexOf(':', StringComparison.Ordinal);
            var protocol = colon > 0 ? rRef[..colon] : "";
            switch (protocol)
            {
                case "workspace":
                    return (null, null, null, null, rRef[(colon + 1)..]);
                case "link" or "portal":
                    return (null, null, null, null, null);
                case "patch":
                {
                    // patch:<name>@npm%3A<version>#... — the patched package is the underlying npm release.
                    var inner = Uri.UnescapeDataString(rRef[(colon + 1)..].Split('#')[0]);
                    var (iName, iRef) = SplitDescriptor(inner);
                    if (iRef.StartsWith("npm:", StringComparison.Ordinal) && iName.Length > 0)
                    {
                        return (iName, iRef[4..], null, null, null);
                    }

                    return (rName, null, null, "patched dependency with non-registry base; skipped advisory query", null);
                }

                case "npm":
                    var alias = !string.Equals(descName, rName, StringComparison.Ordinal) ? descName : null;
                    var v = rRef[(colon + 1)..];
                    return v.Length == 0 ? (rName, null, null, "missing resolved version in yarn.lock; skipped advisory query", null) : (rName, v, alias, null, null);
                case "git" or "git+ssh" or "git+https" or "github":
                    return (rName, null, null, "ambiguous git dependency origin; skipped advisory query", null);
                case "file":
                    return (rName, null, null, "ambiguous file: dependency origin; skipped advisory query", null);
                case "http" or "https":
                    return (rName, null, null, "ambiguous direct HTTP(S) tarball dependency origin; skipped advisory query", null);
                default:
                    return (rName, null, null, $"unsupported yarn resolution protocol '{protocol}'; skipped advisory query", null);
            }
        }

        // Classic.
        var resolved = b.Fields.GetValueOrDefault("resolved")?.Trim() ?? "";
        static bool Starts(string s, params string[] prefixes) => prefixes.Any(p => s.StartsWith(p, StringComparison.OrdinalIgnoreCase));
        if (Starts(descRange, "link:", "portal:", "workspace:"))
        {
            return (null, null, null, null, null);
        }

        if (Starts(resolved, "git+", "git://", "github:") || Starts(descRange, "git+", "git://", "github:") || descRange.Contains(".git#", StringComparison.Ordinal))
        {
            return (descName, null, null, "ambiguous git dependency origin; skipped advisory query", null);
        }

        if (Starts(resolved, "file:") || Starts(descRange, "file:"))
        {
            return (descName, null, null, "ambiguous file: dependency origin; skipped advisory query", null);
        }

        if (Starts(descRange, "http://", "https://"))
        {
            return (descName, null, null, "ambiguous direct HTTP(S) tarball dependency origin; skipped advisory query", null);
        }

        if (version.Length == 0)
        {
            return (descName, null, null, "missing resolved version in yarn.lock; skipped advisory query", null);
        }

        if (descRange.StartsWith("npm:", StringComparison.Ordinal))
        {
            var (aName, _) = SplitDescriptor(descRange[4..]);
            if (aName.Length > 0 && !string.Equals(aName, descName, StringComparison.Ordinal))
            {
                return (aName, version, descName, null, null);
            }
        }

        return (descName, version, null, null, null);
    }

    /// <summary>"name@range" (scoped names keep their leading '@'). Range may itself contain '@' (npm aliases).</summary>
    internal static (string Name, string Range) SplitDescriptor(string descriptor)
    {
        var at = descriptor.IndexOf('@', descriptor.StartsWith('@') ? 1 : 0);
        return at <= 0 ? (descriptor, "") : (descriptor[..at], descriptor[(at + 1)..]);
    }

    private static List<Block> ParseBlocks(string text, string display, out bool berry)
    {
        var lines = text.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        berry = lines.Any(l => l.StartsWith("__metadata:", StringComparison.Ordinal));
        var blocks = new List<Block>();
        Block? cur = null;
        Dictionary<string, string>? section = null;
        var inMeta = false;
        string? metaKey = null;
        for (var i = 0; i < lines.Length; i++)
        {
            var raw = lines[i].TrimEnd();
            if (raw.Length == 0 || raw.TrimStart().StartsWith('#'))
            {
                continue;
            }

            var indent = raw.Length - raw.TrimStart(' ').Length;
            var body = raw.Trim();
            if (indent == 0)
            {
                section = null;
                if (!body.EndsWith(':'))
                {
                    throw new InvalidDataException($"malformed yarn.lock ({display}): line {i + 1}: expected an entry header ending with ':'");
                }

                var header = body[..^1];
                if (header == "__metadata")
                {
                    cur = null;
                    continue;
                }

                cur = new Block { Line = i + 1 };
                foreach (var d in SplitHeader(header))
                {
                    if (d.Length > 0)
                    {
                        cur.Descriptors.Add(d);
                    }
                }

                if (cur.Descriptors.Count == 0)
                {
                    throw new InvalidDataException($"malformed yarn.lock ({display}): line {i + 1}: empty entry header");
                }

                blocks.Add(cur);
                continue;
            }

            if (cur is null)
            {
                continue; // __metadata body
            }

            var (key, value) = SplitField(body);
            if (indent <= 2)
            {
                section = null;
                inMeta = key == "dependenciesMeta" && value.Length == 0;
                metaKey = null;
                if (value.Length == 0 && body.EndsWith(':'))
                {
                    section = key switch
                    {
                        "dependencies" => cur.Dependencies,
                        "optionalDependencies" => cur.OptionalDependencies,
                        _ => null,
                    };
                    continue;
                }

                cur.Fields[key] = value;
            }
            else if (section is not null && indent <= 4)
            {
                section[key] = value;
            }
            else if (inMeta && indent <= 4)
            {
                metaKey = key;
            }
            else if (inMeta && metaKey is not null && key == "optional" && value == "true")
            {
                cur.OptionalMeta.Add(metaKey);
            }
        }

        return blocks;
    }

    /// <summary>Header descriptors: comma-separated, each optionally double-quoted; Berry quotes the whole list once.</summary>
    private static IEnumerable<string> SplitHeader(string header)
    {
        var h = header.Trim();
        if (h.Length >= 2 && h[0] == '"' && h[^1] == '"' && h.IndexOf('"', 1) == h.Length - 1)
        {
            h = h[1..^1];
        }

        foreach (var part in h.Split(','))
        {
            yield return Unquote(part.Trim());
        }
    }

    /// <summary>Classic "key value" or Berry "key: value"; key and value may be double/single-quoted.</summary>
    private static (string Key, string Value) SplitField(string body)
    {
        string key;
        int pos;
        if (body.Length > 0 && body[0] is '"' or '\'')
        {
            var q = body[0];
            var end = body.IndexOf(q, 1);
            if (end < 0)
            {
                return (body, "");
            }

            key = body[1..end];
            pos = end + 1;
        }
        else
        {
            pos = 0;
            while (pos < body.Length && body[pos] != ' ' && !(body[pos] == ':' && (pos + 1 == body.Length || body[pos + 1] == ' ')))
            {
                pos++;
            }

            key = body[..pos];
        }

        if (pos < body.Length && body[pos] == ':')
        {
            pos++;
        }

        return (key, Unquote(body[pos..].Trim()));
    }

    private static string Unquote(string s) =>
        s.Length >= 2 && ((s[0] == '"' && s[^1] == '"') || (s[0] == '\'' && s[^1] == '\'')) ? s[1..^1] : s;
}

/// <summary>package.json direct dependency extraction and npm/yarn <c>workspaces</c> glob expansion.</summary>
internal static class WorkspaceManifests
{
    public static IEnumerable<(string Name, string Spec, NpmGraphBuilder.DepKind Kind)> ReadDirect(string manifestPath)
    {
        var list = new List<(string, string, NpmGraphBuilder.DepKind)>();
        try
        {
            using var doc = JsonDocument.Parse(FileUtil.ReadStripped(manifestPath), JsonUtil.DocOptions);
            foreach (var (section, kind) in new[] { ("dependencies", NpmGraphBuilder.DepKind.Prod), ("optionalDependencies", NpmGraphBuilder.DepKind.Optional), ("devDependencies", NpmGraphBuilder.DepKind.Dev) })
            {
                foreach (var (n, s) in JsonUtil.StringMap(doc.RootElement, section))
                {
                    list.Add((n, s, kind));
                }
            }
        }
        catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException)
        {
            // Manifest is advisory: an unreadable one yields no direct dependencies (packages stay transitive).
        }

        return list;
    }

    /// <summary>Member package.json paths for <c>workspaces: [..]</c> or <c>workspaces: { packages: [..] }</c>. Supports
    /// literal segments, <c>*</c> (one directory) and <c>**</c> (any depth ≤ 6); <c>node_modules</c> is never entered.</summary>
    public static List<string> Expand(string rootManifest)
    {
        var patterns = new List<string>();
        try
        {
            using var doc = JsonDocument.Parse(FileUtil.ReadStripped(rootManifest), JsonUtil.DocOptions);
            if (doc.RootElement.ValueKind == JsonValueKind.Object && doc.RootElement.TryGetProperty("workspaces", out var ws))
            {
                patterns.AddRange(ws.ValueKind == JsonValueKind.Array ? JsonUtil.StringArray(doc.RootElement, "workspaces") : JsonUtil.StringArray(ws, "packages"));
            }
        }
        catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException)
        {
            return [];
        }

        var root = Path.GetDirectoryName(Path.GetFullPath(rootManifest))!;
        var found = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var pat in patterns)
        {
            var p = FileUtil.ToSlash(pat.Trim()).TrimStart('.', '/');
            if (p.Length == 0 || pat.TrimStart().StartsWith('!'))
            {
                continue;
            }

            foreach (var dir in Match(root, p.Split('/', StringSplitOptions.RemoveEmptyEntries), 0))
            {
                var m = Path.Combine(dir, "package.json");
                if (File.Exists(m) && !string.Equals(Path.GetFullPath(m), Path.GetFullPath(rootManifest), StringComparison.Ordinal))
                {
                    found.Add(m);
                }
            }
        }

        return [.. found];
    }

    private static IEnumerable<string> Match(string dir, string[] segs, int depth)
    {
        if (segs.Length == 0)
        {
            yield return dir;
            yield break;
        }

        if (depth > 6)
        {
            yield break;
        }

        var head = segs[0];
        var rest = segs[1..];
        if (head == "**")
        {
            foreach (var d in Match(dir, rest, depth))
            {
                yield return d;
            }

            foreach (var sub in SubDirs(dir))
            {
                foreach (var d in Match(sub, segs, depth + 1))
                {
                    yield return d;
                }
            }
        }
        else if (head.Contains('*', StringComparison.Ordinal))
        {
            foreach (var sub in SubDirs(dir))
            {
                if (Tromba.Text.Glob.MatchWildcard(head, Path.GetFileName(sub)))
                {
                    foreach (var d in Match(sub, rest, depth + 1))
                    {
                        yield return d;
                    }
                }
            }
        }
        else
        {
            var next = Path.Combine(dir, head);
            if (Directory.Exists(next))
            {
                foreach (var d in Match(next, rest, depth + 1))
                {
                    yield return d;
                }
            }
        }
    }

    private static IEnumerable<string> SubDirs(string dir)
    {
        try
        {
            return Directory.GetDirectories(dir)
                .Where(d => !string.Equals(Path.GetFileName(d), "node_modules", StringComparison.OrdinalIgnoreCase) && (File.GetAttributes(d) & FileAttributes.ReparsePoint) == 0)
                .Order(StringComparer.Ordinal).ToList();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return [];
        }
    }
}
