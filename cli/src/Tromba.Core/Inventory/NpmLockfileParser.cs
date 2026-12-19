using System.Text.Json;
using Tromba.IO;
using Tromba.Model;

namespace Tromba.Inventory;

/// <summary>lockfileVersion 1 or unknown: classified as unsupported coverage, not a failure.</summary>
public sealed class UnsupportedLockfileException(string message) : Exception(message);

public static class NpmLockfileParser
{
    private sealed class Entry
    {
        public string Name = "";
        public string Version = "";
        public string Resolved = "";
        public string Integrity = "";
        public bool Link;
        public bool Dev;
        public bool Optional;
        public bool DevOptional;
        public string? License;
        public Dictionary<string, string> Dependencies = new(StringComparer.Ordinal);
        public Dictionary<string, string> DevDependencies = new(StringComparer.Ordinal);
        public Dictionary<string, string> OptionalDependencies = new(StringComparer.Ordinal);
        public Dictionary<string, string> PeerDependencies = new(StringComparer.Ordinal);
    }

    private sealed class DirectInfo
    {
        public bool InProd;
        public string RawSpec = "";
    }

    public static InventoryParseResult Parse(string lockPath, string? packageJsonPath, string projectDisplayPath, string inventoryDisplayPath, string kind)
    {
        var (content, hash) = FileUtil.ReadWithHash(lockPath);
        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(content, JsonUtil.DocOptions);
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException($"malformed {kind} ({inventoryDisplayPath}): {ex.Message}", ex);
        }

        var res = new InventoryParseResult
        {
            InventoryFile = new InventoryFile { Path = inventoryDisplayPath, Sha256 = hash, Kind = kind, Ecosystem = Ecosystems.Npm },
        };

        Dictionary<string, Entry> pkgs;
        using (doc)
        {
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                throw new InvalidDataException($"malformed {kind} ({inventoryDisplayPath}): root is not an object");
            }

            var lockVersion = JsonUtil.Int(root, "lockfileVersion") ?? 0;
            if (lockVersion is not (2 or 3))
            {
                throw new UnsupportedLockfileException(
                    $"unsupported npm lockfile version: lockfileVersion {lockVersion} in {inventoryDisplayPath} (only versions 2 and 3 are supported)");
            }

            if (!JsonUtil.TryObject(root, "packages", out var packages))
            {
                throw new InvalidDataException($"invalid {kind} ({inventoryDisplayPath}): missing 'packages' map");
            }

            pkgs = new Dictionary<string, Entry>(StringComparer.Ordinal);
            foreach (var p in packages.EnumerateObject())
            {
                if (p.Value.ValueKind != JsonValueKind.Object)
                {
                    throw new InvalidDataException($"malformed {kind} ({inventoryDisplayPath}): package entry '{p.Name}' is not an object");
                }

                pkgs[p.Name] = new Entry
                {
                    Name = JsonUtil.Str(p.Value, "name"),
                    Version = JsonUtil.Str(p.Value, "version"),
                    Resolved = JsonUtil.Str(p.Value, "resolved"),
                    Integrity = JsonUtil.Str(p.Value, "integrity"),
                    Link = JsonUtil.Bool(p.Value, "link"),
                    Dev = JsonUtil.Bool(p.Value, "dev"),
                    Optional = JsonUtil.Bool(p.Value, "optional"),
                    DevOptional = JsonUtil.Bool(p.Value, "devOptional"),
                    License = NpmLicense(p.Value),
                    Dependencies = JsonUtil.StringMap(p.Value, "dependencies"),
                    DevDependencies = JsonUtil.StringMap(p.Value, "devDependencies"),
                    OptionalDependencies = JsonUtil.StringMap(p.Value, "optionalDependencies"),
                    PeerDependencies = JsonUtil.StringMap(p.Value, "peerDependencies"),
                };
            }
        }

        var directByCtx = new Dictionary<string, Dictionary<string, DirectInfo>>(StringComparer.Ordinal);
        void Merge(string ctx, Dictionary<string, string> deps, bool prod)
        {
            if (deps.Count == 0)
            {
                return;
            }

            if (!directByCtx.TryGetValue(ctx, out var map))
            {
                directByCtx[ctx] = map = new Dictionary<string, DirectInfo>(StringComparer.Ordinal);
            }

            foreach (var (name, spec) in deps)
            {
                if (!map.TryGetValue(name, out var info))
                {
                    map[name] = info = new DirectInfo();
                }

                if (info.RawSpec.Length == 0)
                {
                    info.RawSpec = spec;
                }

                info.InProd |= prod;
            }
        }

        void MergeManifest(string ctx, string path)
        {
            try
            {
                using var mdoc = JsonDocument.Parse(FileUtil.ReadStripped(path), JsonUtil.DocOptions);
                Merge(ctx, JsonUtil.StringMap(mdoc.RootElement, "dependencies"), prod: true);
                Merge(ctx, JsonUtil.StringMap(mdoc.RootElement, "devDependencies"), prod: false);
                Merge(ctx, JsonUtil.StringMap(mdoc.RootElement, "optionalDependencies"), prod: false);
            }
            catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException)
            {
                // Companion manifest is advisory only (raw specs, direct classification); the lockfile is authoritative.
            }
        }

        void MergeEntry(string ctx, Entry e)
        {
            Merge(ctx, e.Dependencies, prod: true);
            Merge(ctx, e.DevDependencies, prod: false);
            Merge(ctx, e.OptionalDependencies, prod: false);
        }

        if (!string.IsNullOrEmpty(packageJsonPath) && File.Exists(packageJsonPath))
        {
            MergeManifest(".", packageJsonPath);
        }

        if (pkgs.TryGetValue("", out var rootEntry))
        {
            MergeEntry(".", rootEntry);
        }

        var projectDir = Path.GetDirectoryName(Path.GetFullPath(lockPath))!;
        var keys = pkgs.Keys.Order(StringComparer.Ordinal).ToList();
        var wsSet = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var k in keys)
        {
            if (k.Length == 0 || k.Contains("node_modules/", StringComparison.Ordinal) || pkgs[k].Link)
            {
                continue;
            }

            var ws = FileUtil.ToSlash(k).TrimEnd('/');
            wsSet.Add(ws);
            res.WorkspaceDirs.Add(Path.GetFullPath(Path.Combine(projectDir, ws)));
            MergeEntry(ws, pkgs[k]);
            var wsManifest = Path.Combine(projectDir, ws, "package.json");
            if (File.Exists(wsManifest))
            {
                MergeManifest(ws, wsManifest);
            }
        }

        var wsContexts = wsSet.ToList();
        var rootLabel = FileUtil.BaseName(projectDisplayPath);

        string CanonicalName(string key, Entry e)
        {
            var (_, inst, _) = ParseKey(key);
            return e.Name.Trim().Length > 0 ? e.Name.Trim() : inst;
        }

        string NodeLabel(string k)
        {
            if (k.Length == 0)
            {
                return rootLabel;
            }

            if (!k.Contains("node_modules/", StringComparison.Ordinal))
            {
                return FileUtil.ToSlash(k).TrimEnd('/');
            }

            var e = pkgs[k];
            var v = e.Version.Trim();
            var n = CanonicalName(k, e);
            return v.Length > 0 ? $"{n}@{v}" : n;
        }

        List<string> ChildDepNames(string k)
        {
            var set = new HashSet<string>(StringComparer.Ordinal);
            if (pkgs.TryGetValue(k, out var e))
            {
                set.UnionWith(e.Dependencies.Keys);
                set.UnionWith(e.DevDependencies.Keys);
                set.UnionWith(e.OptionalDependencies.Keys);
                set.UnionWith(e.PeerDependencies.Keys);
            }

            if (!k.Contains("node_modules/", StringComparison.Ordinal))
            {
                var ctxKey = k.Length == 0 ? "." : FileUtil.ToSlash(k).TrimEnd('/');
                if (directByCtx.TryGetValue(ctxKey, out var d))
                {
                    set.UnionWith(d.Keys);
                }
            }

            return set.Where(s => s.Trim().Length > 0).Order(StringComparer.Ordinal).ToList();
        }

        // Shortest chains: BFS seeded with root "" and each workspace (sorted) at depth 0.
        var paths = new Dictionary<string, List<string>>(StringComparer.Ordinal) { [""] = [rootLabel] };
        var queue = new Queue<string>();
        queue.Enqueue("");
        foreach (var ws in wsContexts)
        {
            if (paths.TryAdd(ws, [ws]))
            {
                queue.Enqueue(ws);
            }
        }

        while (queue.Count > 0)
        {
            var cur = queue.Dequeue();
            var curPath = paths[cur];
            foreach (var dep in ChildDepNames(cur))
            {
                var child = ResolveChildKey(cur, dep, pkgs);
                if (child is null || paths.ContainsKey(child))
                {
                    continue;
                }

                paths[child] = [.. curPath, NodeLabel(child)];
                queue.Enqueue(child);
            }
        }

        var validNodes = new Dictionary<string, GraphNode>(StringComparer.Ordinal);
        foreach (var k in keys)
        {
            if (k.Length == 0)
            {
                continue;
            }

            var entry = pkgs[k];
            if (entry.Link || !k.Contains("node_modules/", StringComparison.Ordinal))
            {
                continue; // workspace links and workspace folders are internal graph nodes
            }

            var (wsCtx, installed, nested) = ParseKey(k);
            if (installed.Length == 0)
            {
                continue;
            }

            var canonical = installed;
            string? alias = null;
            var declared = entry.Name.Trim();
            if (declared.Length > 0 && !string.Equals(declared, installed, StringComparison.Ordinal))
            {
                canonical = declared;
                alias = installed;
            }

            var childDeps = new SortedSet<string>(StringComparer.Ordinal);
            foreach (var dep in ChildDepNames(k))
            {
                var ck = ResolveChildKey(k, dep, pkgs);
                if (ck is null || !ck.Contains("node_modules/", StringComparison.Ordinal) || !pkgs.TryGetValue(ck, out var ce) || ce.Link || ce.Version.Trim().Length == 0)
                {
                    continue;
                }

                var cn = CanonicalName(ck, ce);
                if (cn.Length > 0)
                {
                    childDeps.Add($"{cn}@{ce.Version.Trim()}");
                }
            }

            List<string>? resolvedDeps = childDeps.Count > 0 ? [.. childDeps] : null;

            var matchedContexts = new List<string>();
            var matchedSpec = "";
            if (!nested)
            {
                if (wsCtx != ".")
                {
                    if (directByCtx.TryGetValue(wsCtx, out var m) && m.TryGetValue(installed, out var di))
                    {
                        matchedContexts.Add(wsCtx);
                        matchedSpec = di.RawSpec;
                    }
                }
                else
                {
                    if (directByCtx.TryGetValue(".", out var m) && m.TryGetValue(installed, out var di))
                    {
                        matchedContexts.Add(".");
                        matchedSpec = di.RawSpec;
                    }

                    foreach (var w in wsContexts)
                    {
                        // A workspace-local install shadows the hoisted copy for this declaration.
                        if (directByCtx.TryGetValue(w, out var wm) && wm.TryGetValue(installed, out var wdi)
                            && ResolveChildKey(w, installed, pkgs) == k)
                        {
                            matchedContexts.Add(w);
                            if (matchedSpec.Length == 0)
                            {
                                matchedSpec = wdi.RawSpec;
                            }
                        }
                    }
                }
            }

            var (reason, rawSpec) = DetectAmbiguousOrigin(entry, matchedSpec);
            if (reason is not null)
            {
                res.Unresolved.Add(new UnresolvedItem
                {
                    ProjectPath = projectDisplayPath, InventoryPath = inventoryDisplayPath, Ecosystem = Ecosystems.Npm,
                    Name = canonical, RawSpec = rawSpec, Reason = reason,
                });
                continue;
            }

            // Lockfile flags already account for every install path; devOptional = optional but not dev-only.
            var isDev = entry.Dev;
            var isOptional = entry.Optional || entry.DevOptional;
            var version = entry.Version.Trim();
            var childKeys = new SortedSet<string>(StringComparer.Ordinal);
            foreach (var dep in ChildDepNames(k))
            {
                var ck = ResolveChildKey(k, dep, pkgs);
                if (ck is not null && pkgs.TryGetValue(ck, out var ce) && !ce.Link && ck != k)
                {
                    if (!ck.Contains("node_modules/", StringComparison.Ordinal) || ce.Version.Trim().Length > 0)
                    {
                        childKeys.Add(ck);
                    }
                }
            }

            validNodes[k] = new GraphNode(k, canonical, version, alias, false, isDev, isOptional, [.. childKeys]);

            var hashes = PackageHashes.FromSri(entry.Integrity);
            var exactDir = Path.GetFullPath(Path.Combine(projectDir, k.Replace('/', Path.DirectorySeparatorChar)));
            var hoistedDir = Path.GetFullPath(Path.Combine(projectDir, "node_modules", canonical.Replace('/', Path.DirectorySeparatorChar)));
            List<string> pkgDirs = string.Equals(exactDir, hoistedDir, StringComparison.Ordinal) ? [exactDir] : [exactDir, hoistedDir];
            if (matchedContexts.Count > 0)
            {
                foreach (var ctx in matchedContexts)
                {
                    var prod = directByCtx[ctx].TryGetValue(installed, out var di) && di.InProd;
                    res.Occurrences.Add(new PackageOccurrence
                    {
                        Ecosystem = Ecosystems.Npm, Name = canonical, ResolvedVersion = version, LocalAlias = alias,
                        ProjectPath = projectDisplayPath, Context = ctx, InventoryPath = inventoryDisplayPath,
                        DependencyContext = DependencyRelationships.Direct,
                        IsDev = !prod && isDev, IsOptional = !prod && isOptional,
                        Dependencies = resolvedDeps,
                        RawLicense = entry.License,
                        PackageDirCandidates = pkgDirs,
                        Hashes = hashes,
                    });
                }
            }
            else
            {
                res.Occurrences.Add(new PackageOccurrence
                {
                    Ecosystem = Ecosystems.Npm, Name = canonical, ResolvedVersion = version, LocalAlias = alias,
                    ProjectPath = projectDisplayPath, Context = wsCtx, InventoryPath = inventoryDisplayPath,
                    DependencyContext = DependencyRelationships.Transitive,
                    IsDev = isDev, IsOptional = isOptional,
                    DependencyPath = paths.TryGetValue(k, out var p) ? [.. p] : null,
                    Dependencies = resolvedDeps,
                    RawLicense = entry.License,
                    PackageDirCandidates = pkgDirs,
                    Hashes = hashes,
                });
            }
        }

        // Export one ContextGraph per workspace context (root "." + each workspace) for `tromba why` and TUI.
        var graphRoots = new List<(string Ctx, string Key, string Label)> { (".", "", rootLabel) };
        foreach (var ws in wsContexts)
        {
            graphRoots.Add((ws, ws, ws));
        }

        var reachedNpm = new HashSet<string>(StringComparer.Ordinal);
        ContextGraph? npmRootGraph = null;
        foreach (var (ctx, startKey, label) in graphRoots)
        {
            var g = new ContextGraph
            {
                Ecosystem = Ecosystems.Npm,
                ProjectPath = projectDisplayPath,
                Context = ctx,
                InventoryPath = inventoryDisplayPath,
                RootLabel = label,
            };

            List<string> ResolvedChildrenOf(string parentKey)
            {
                var kids = new SortedSet<string>(StringComparer.Ordinal);
                foreach (var dep in ChildDepNames(parentKey))
                {
                    var ck = ResolveChildKey(parentKey, dep, pkgs);
                    if (ck is null || ck == parentKey)
                    {
                        continue;
                    }

                    if (validNodes.ContainsKey(ck) || (ck.Length > 0 && !ck.Contains("node_modules/", StringComparison.Ordinal) && pkgs.TryGetValue(ck, out var we) && !we.Link))
                    {
                        kids.Add(ck);
                    }
                }

                return [.. kids];
            }

            var directKids = ResolvedChildrenOf(startKey);
            g.Roots.AddRange(directKids);
            var bfs = new Queue<string>(directKids);
            var visited = new HashSet<string>(directKids, StringComparer.Ordinal);
            while (bfs.Count > 0)
            {
                var cur = bfs.Dequeue();
                if (validNodes.TryGetValue(cur, out var gn))
                {
                    reachedNpm.Add(cur);
                    var filtered = gn.Children.Where(c => validNodes.ContainsKey(c) || (c.Length > 0 && !c.Contains("node_modules/", StringComparison.Ordinal) && pkgs.ContainsKey(c))).ToList();
                    g.Nodes[cur] = gn with { Children = filtered };
                    foreach (var c in filtered)
                    {
                        if (visited.Add(c)) bfs.Enqueue(c);
                    }
                }
                else if (cur.Length > 0 && !cur.Contains("node_modules/", StringComparison.Ordinal) && pkgs.ContainsKey(cur))
                {
                    var wsName = FileUtil.ToSlash(cur).TrimEnd('/');
                    var wsKids = ResolvedChildrenOf(cur);
                    g.Nodes[cur] = new GraphNode(cur, wsName, "", null, true, null, null, wsKids);
                    foreach (var c in wsKids)
                    {
                        if (visited.Add(c)) bfs.Enqueue(c);
                    }
                }
            }

            if (ctx == ".")
            {
                npmRootGraph = g;
            }

            res.Graphs.Add(g);
        }

        if (npmRootGraph is not null)
        {
            foreach (var (k, gn) in validNodes.OrderBy(kv => kv.Key, StringComparer.Ordinal))
            {
                if (!reachedNpm.Contains(k))
                {
                    var filtered = gn.Children.Where(validNodes.ContainsKey).ToList();
                    npmRootGraph.Nodes[k] = gn with { Children = filtered };
                }
            }
        }

        return res;
    }

    /// <summary>Workspace prefix ("." for root), installed name (incl. @scope/pkg), and whether nested under another package.</summary>
    internal static (string WsCtx, string InstalledName, bool Nested) ParseKey(string key)
    {
        const string marker = "node_modules/";
        var first = key.IndexOf(marker, StringComparison.Ordinal);
        if (first < 0)
        {
            return (".", "", false);
        }

        var prefix = key[..first].TrimEnd('/');
        var last = key.LastIndexOf(marker, StringComparison.Ordinal);
        return (prefix.Length == 0 ? "." : prefix, key[(last + marker.Length)..].Trim('/'), last != first);
    }

    /// <summary>Node resolution: walk up node_modules from parent; follow link entries up to 4 hops.</summary>
    private static string? ResolveChildKey(string parentKey, string depName, Dictionary<string, Entry> pkgs)
    {
        var cur = FileUtil.ToSlash(parentKey).TrimEnd('/');
        while (true)
        {
            var candidate = cur.Length == 0 ? "node_modules/" + depName : cur + "/node_modules/" + depName;
            if (pkgs.TryGetValue(candidate, out var entry))
            {
                var resolved = candidate;
                for (var hops = 0; hops < 4 && entry.Link && entry.Resolved.Trim().Length > 0; hops++)
                {
                    var target = FileUtil.ToSlash(entry.Resolved.Trim()).TrimEnd('/');
                    if (!pkgs.TryGetValue(target, out var next))
                    {
                        break;
                    }

                    resolved = target;
                    entry = next;
                }

                return resolved;
            }

            if (cur.Length == 0)
            {
                return null;
            }

            var idx = cur.LastIndexOf("/node_modules/", StringComparison.Ordinal);
            if (idx >= 0)
            {
                cur = cur[..idx];
            }
            else if (cur.StartsWith("node_modules/", StringComparison.Ordinal))
            {
                cur = "";
            }
            else
            {
                var slash = cur.LastIndexOf('/');
                cur = slash >= 0 ? cur[..slash] : "";
            }
        }
    }

    private static (string? Reason, string? RawSpec) DetectAmbiguousOrigin(Entry e, string manifestSpec)
    {
        var resolved = e.Resolved.Trim();
        var ver = e.Version.Trim();
        var spec = manifestSpec.Trim();
        static bool Starts(string s, params string[] prefixes) => prefixes.Any(p => s.StartsWith(p, StringComparison.OrdinalIgnoreCase));
        static string? First(params string[] v) => v.FirstOrDefault(x => x.Length > 0);

        if (Starts(resolved, "git+", "git://", "github:") || Starts(ver, "git+", "git://", "github:") || Starts(spec, "git+", "git://", "github:"))
        {
            return ("ambiguous git dependency origin; skipped advisory query", First(resolved, spec, ver));
        }

        if (Starts(resolved, "file:") || Starts(ver, "file:") || Starts(spec, "file:"))
        {
            return ("ambiguous file: dependency origin; skipped advisory query", First(resolved, spec, ver));
        }

        if (Starts(ver, "http://", "https://") || Starts(spec, "http://", "https://"))
        {
            return ("ambiguous direct HTTP(S) tarball dependency origin; skipped advisory query", First(spec, resolved, ver));
        }

        if (ver.Length == 0)
        {
            return ("missing resolved version in npm lockfile; skipped advisory query", First(resolved, spec));
        }

        return (null, null);
    }

    /// <summary>"license": "MIT" or the legacy {"type": "MIT"} form.</summary>
    private static string? NpmLicense(System.Text.Json.JsonElement e)
    {
        if (e.ValueKind != System.Text.Json.JsonValueKind.Object || !e.TryGetProperty("license", out var l))
        {
            return null;
        }

        var v = l.ValueKind switch
        {
            System.Text.Json.JsonValueKind.String => l.GetString(),
            System.Text.Json.JsonValueKind.Object => JsonUtil.Str(l, "type"),
            _ => null,
        };
        return string.IsNullOrWhiteSpace(v) ? null : Engine.LocalPackageMetadataReader.NormalizeLegacyLicense(v);
    }
}
