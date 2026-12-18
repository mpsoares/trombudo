using Tromba.Model;

namespace Tromba.Inventory;

/// <summary>
/// Shared occurrence builder for lockfiles that resolve to a flat <c>name@version</c> package graph (pnpm-lock.yaml, yarn.lock).
/// Parsers register packages (with resolved child keys) and per-context direct dependencies; the builder derives dev/optional
/// classification from reachability, shortest deterministic introduction chains and one occurrence per (package, context) for
/// direct dependencies, or one transitive occurrence per package otherwise.
/// </summary>
internal sealed class NpmGraphBuilder(string projectDisplayPath, string inventoryDisplayPath)
{
    internal enum DepKind
    {
        Prod,
        Dev,
        Optional,
    }

    internal sealed class Package
    {
        public required string Key { get; init; }
        public required string Name { get; init; }
        public required string Version { get; init; }
        public string? Alias { get; set; }
        public List<ComponentHash>? Hashes { get; set; }
        public SortedSet<string> Deps { get; } = new(StringComparer.Ordinal);
        public SortedSet<string> OptionalDeps { get; } = new(StringComparer.Ordinal);
    }

    internal sealed record Direct(string Name, string? Key, string RawSpec, DepKind Kind);

    private readonly Dictionary<string, Package> _packages = new(StringComparer.Ordinal);
    private readonly SortedDictionary<string, List<Direct>> _directs = new(StringComparer.Ordinal);
    private readonly List<UnresolvedItem> _unresolved = [];

    public static string KeyOf(string name, string version) => name + "@" + version;

    public Package GetOrAdd(string name, string version)
    {
        var key = KeyOf(name, version);
        if (!_packages.TryGetValue(key, out var p))
        {
            _packages[key] = p = new Package { Key = key, Name = name, Version = version };
        }

        return p;
    }

    public bool Contains(string key) => _packages.ContainsKey(key);

    public void AddContext(string ctx)
    {
        if (!_directs.ContainsKey(ctx))
        {
            _directs[ctx] = [];
        }
    }

    public void AddDirect(string ctx, Direct d)
    {
        AddContext(ctx);
        var list = _directs[ctx];
        var existing = list.FindIndex(x => string.Equals(x.Name, d.Name, StringComparison.Ordinal));
        if (existing < 0)
        {
            list.Add(d);
        }
        else if (d.Kind == DepKind.Prod && list[existing].Kind != DepKind.Prod)
        {
            list[existing] = d with { Key = d.Key ?? list[existing].Key };
        }
    }

    public void AddUnresolved(string name, string? rawSpec, string reason)
    {
        if (_unresolved.Any(u => string.Equals(u.Name, name, StringComparison.Ordinal) && string.Equals(u.RawSpec, rawSpec, StringComparison.Ordinal)))
        {
            return;
        }

        _unresolved.Add(new UnresolvedItem
        {
            ProjectPath = projectDisplayPath, InventoryPath = inventoryDisplayPath, Ecosystem = Ecosystems.Npm, Name = name, RawSpec = rawSpec, Reason = reason,
        });
    }

    public void Build(InventoryParseResult res, string rootLabel, string? projectDir = null)
    {
        res.Unresolved.AddRange(_unresolved);

        var pnpmStore = IndexPnpmStore(projectDir);
        var yarnCache = IndexYarnCache(projectDir);
        var parentsByKey = new Dictionary<string, SortedSet<string>>(StringComparer.Ordinal);
        foreach (var pkg in _packages.Values)
        {
            foreach (var dep in pkg.Deps.Concat(pkg.OptionalDeps))
            {
                if (!parentsByKey.TryGetValue(dep, out var set))
                {
                    parentsByKey[dep] = set = new SortedSet<string>(StringComparer.Ordinal);
                }

                set.Add(pkg.Name);
            }
        }

        List<string>? LocalDirs(Package p, string ctx)
        {
            if (string.IsNullOrEmpty(projectDir))
            {
                return null;
            }

            var list = new List<string>();
            void AddPath(string path)
            {
                if (!list.Contains(path, StringComparer.Ordinal))
                {
                    list.Add(path);
                }
            }

            void AddNodeModules(string baseDir, string pkgName) =>
                AddPath(Path.GetFullPath(Path.Combine(baseDir, "node_modules", pkgName.Replace('/', Path.DirectorySeparatorChar))));

            if (ctx is not ("" or "."))
            {
                var wsDir = Path.Combine(projectDir, ctx.Replace('/', Path.DirectorySeparatorChar));
                if (!string.IsNullOrEmpty(p.Alias)) AddNodeModules(wsDir, p.Alias);
                AddNodeModules(wsDir, p.Name);
            }

            if (!string.IsNullOrEmpty(p.Alias)) AddNodeModules(projectDir, p.Alias);
            AddNodeModules(projectDir, p.Name);

            if (pnpmStore.TryGetValue((p.Name, p.Version), out var pnpmDirs))
            {
                foreach (var d in pnpmDirs) AddPath(d);
            }

            if (parentsByKey.TryGetValue(p.Key, out var parents))
            {
                foreach (var parentName in parents.Take(6))
                {
                    var nested = Path.GetFullPath(Path.Combine(
                        projectDir,
                        "node_modules",
                        parentName.Replace('/', Path.DirectorySeparatorChar),
                        "node_modules",
                        p.Name.Replace('/', Path.DirectorySeparatorChar)));
                    AddPath(nested);
                }
            }

            if (yarnCache.TryGetValue((p.Name, p.Version), out var zips))
            {
                foreach (var z in zips) AddPath(z);
            }

            return list;
        }

        // Reachability: required-prod (prod edges only from prod roots), any-prod (incl. optional), any (incl. dev roots).
        var requiredProd = Reach(_directs.Values.SelectMany(l => l).Where(d => d.Kind == DepKind.Prod).Select(d => d.Key), followOptional: false);
        var anyProd = Reach(_directs.Values.SelectMany(l => l).Where(d => d.Kind != DepKind.Dev).Select(d => d.Key), followOptional: true);
        var required = Reach(_directs.Values.SelectMany(l => l).Where(d => d.Kind != DepKind.Optional).Select(d => d.Key), followOptional: false);

        // Shortest chains: BFS seeded per context (ordinal), direct children in name order.
        var paths = new Dictionary<string, (string Ctx, List<string> Path)>(StringComparer.Ordinal);
        var queue = new Queue<string>();
        foreach (var (ctx, directs) in _directs)
        {
            var label = ctx == "." ? rootLabel : ctx;
            foreach (var d in directs.OrderBy(d => d.Name, StringComparer.Ordinal))
            {
                if (d.Key is null || paths.ContainsKey(d.Key) || !_packages.TryGetValue(d.Key, out var p))
                {
                    continue;
                }

                paths[d.Key] = (ctx, [label, Label(p)]);
                queue.Enqueue(d.Key);
            }
        }

        while (queue.Count > 0)
        {
            var cur = queue.Dequeue();
            var (ctx, curPath) = paths[cur];
            foreach (var dep in _packages[cur].Deps.Concat(_packages[cur].OptionalDeps).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal))
            {
                if (paths.ContainsKey(dep) || !_packages.TryGetValue(dep, out var child))
                {
                    continue;
                }

                paths[dep] = (ctx, [.. curPath, Label(child)]);
                queue.Enqueue(dep);
            }
        }

        var directByKey = new Dictionary<string, List<(string Ctx, Direct D)>>(StringComparer.Ordinal);
        foreach (var (ctx, directs) in _directs)
        {
            foreach (var d in directs)
            {
                if (d.Key is null)
                {
                    continue;
                }

                if (!directByKey.TryGetValue(d.Key, out var l))
                {
                    directByKey[d.Key] = l = [];
                }

                l.Add((ctx, d));
            }
        }

        foreach (var p in _packages.Values.OrderBy(p => p.Key, StringComparer.Ordinal))
        {
            var children = p.Deps.Concat(p.OptionalDeps).Distinct(StringComparer.Ordinal).Where(_packages.ContainsKey)
                .Select(k => KeyOf(_packages[k].Name, _packages[k].Version)).Order(StringComparer.Ordinal).ToList();
            List<string>? resolvedDeps = children.Count > 0 ? children : null;
            var isDev = !anyProd.Contains(p.Key);
            // npm semantics: optional = reachable only through optional edges (prod side judged on prod roots, dev side on all).
            var isOptional = isDev ? !required.Contains(p.Key) : !requiredProd.Contains(p.Key);

            if (directByKey.TryGetValue(p.Key, out var directs))
            {
                foreach (var (ctx, d) in directs)
                {
                    res.Occurrences.Add(new PackageOccurrence
                    {
                        Ecosystem = Ecosystems.Npm, Name = p.Name, ResolvedVersion = p.Version, LocalAlias = d.Name == p.Name ? null : d.Name,
                        ProjectPath = projectDisplayPath, Context = ctx, InventoryPath = inventoryDisplayPath,
                        DependencyContext = DependencyRelationships.Direct,
                        IsDev = d.Kind != DepKind.Prod && isDev,
                        IsOptional = d.Kind != DepKind.Prod && (isOptional || (d.Kind == DepKind.Optional && !requiredProd.Contains(p.Key))) && !(d.Kind == DepKind.Dev && required.Contains(p.Key)),
                        Dependencies = resolvedDeps,
                        PackageDirCandidates = LocalDirs(p, ctx),
                        Hashes = p.Hashes,
                    });
                }

                continue;
            }

            var hasPath = paths.TryGetValue(p.Key, out var chain);
            res.Occurrences.Add(new PackageOccurrence
            {
                Ecosystem = Ecosystems.Npm, Name = p.Name, ResolvedVersion = p.Version, LocalAlias = p.Alias,
                ProjectPath = projectDisplayPath, Context = hasPath ? chain.Ctx : ".", InventoryPath = inventoryDisplayPath,
                DependencyContext = DependencyRelationships.Transitive,
                IsDev = isDev, IsOptional = isOptional,
                DependencyPath = hasPath ? [.. chain.Path] : null,
                Dependencies = resolvedDeps,
                PackageDirCandidates = LocalDirs(p, hasPath ? chain.Ctx : "."),
                Hashes = p.Hashes,
            });
        }

        // Export one full ContextGraph per workspace context for `tromba why` and TUI dependency-path exploration.
        var reachedAnywhere = new HashSet<string>(StringComparer.Ordinal);
        ContextGraph? rootGraph = null;
        foreach (var (ctx, directs) in _directs)
        {
            var roots = directs.Where(d => d.Key is not null && _packages.ContainsKey(d.Key))
                .Select(d => d.Key!)
                .Distinct(StringComparer.Ordinal)
                .Order(StringComparer.Ordinal)
                .ToList();
            var reachable = Reach(roots, followOptional: true);
            reachedAnywhere.UnionWith(reachable);
            var g = new ContextGraph
            {
                Ecosystem = Ecosystems.Npm,
                ProjectPath = projectDisplayPath,
                Context = ctx,
                InventoryPath = inventoryDisplayPath,
                RootLabel = ctx == "." ? rootLabel : ctx,
            };
            g.Roots.AddRange(roots);
            foreach (var key in reachable.Order(StringComparer.Ordinal))
            {
                var p = _packages[key];
                var dev = !anyProd.Contains(p.Key);
                var opt = dev ? !required.Contains(p.Key) : !requiredProd.Contains(p.Key);
                var kids = p.Deps.Concat(p.OptionalDeps).Distinct(StringComparer.Ordinal).Where(_packages.ContainsKey).Order(StringComparer.Ordinal).ToList();
                g.Nodes[p.Key] = new GraphNode(p.Key, p.Name, p.Version, p.Alias, false, dev, opt, kids);
            }

            if (ctx == ".")
            {
                rootGraph = g;
            }

            res.Graphs.Add(g);
        }

        // Include any unreached lockfile packages on the root graph so `why` still finds them (reporting 0 root paths).
        if (rootGraph is not null)
        {
            foreach (var p in _packages.Values.OrderBy(x => x.Key, StringComparer.Ordinal))
            {
                if (reachedAnywhere.Contains(p.Key))
                {
                    continue;
                }

                var dev = !anyProd.Contains(p.Key);
                var opt = dev ? !required.Contains(p.Key) : !requiredProd.Contains(p.Key);
                var kids = p.Deps.Concat(p.OptionalDeps).Distinct(StringComparer.Ordinal).Where(_packages.ContainsKey).Order(StringComparer.Ordinal).ToList();
                rootGraph.Nodes[p.Key] = new GraphNode(p.Key, p.Name, p.Version, p.Alias, false, dev, opt, kids);
            }
        }
    }

    private static string Label(Package p) => $"{p.Name}@{p.Version}";

    private HashSet<string> Reach(IEnumerable<string?> seeds, bool followOptional)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var stack = new Stack<string>();
        foreach (var s in seeds)
        {
            if (s is not null && _packages.ContainsKey(s) && seen.Add(s))
            {
                stack.Push(s);
            }
        }

        while (stack.Count > 0)
        {
            var p = _packages[stack.Pop()];
            var next = followOptional ? p.Deps.Concat(p.OptionalDeps) : p.Deps;
            foreach (var d in next)
            {
                if (_packages.ContainsKey(d) && seen.Add(d))
                {
                    stack.Push(d);
                }
            }
        }

        return seen;
    }

    /// <summary>
    /// Indexes <c>node_modules/.pnpm/&lt;pkg&gt;@&lt;ver&gt;[_peers]/node_modules/&lt;pkg&gt;</c> once per lockfile so transitive
    /// pnpm packages resolve locally without network calls.
    /// </summary>
    internal static Dictionary<(string Name, string Version), List<string>> IndexPnpmStore(string? projectDir)
    {
        var map = new Dictionary<(string, string), List<string>>();
        if (string.IsNullOrEmpty(projectDir))
        {
            return map;
        }

        var pnpmDir = Path.Combine(projectDir, "node_modules", ".pnpm");
        if (!Directory.Exists(pnpmDir))
        {
            return map;
        }

        string[] entries;
        try
        {
            entries = Directory.GetDirectories(pnpmDir);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return map;
        }

        Array.Sort(entries, StringComparer.Ordinal);
        foreach (var entry in entries)
        {
            var folder = Path.GetFileName(entry);
            if (string.IsNullOrEmpty(folder) || folder == "node_modules")
            {
                continue;
            }

            var at = folder.IndexOf('@', 1);
            if (at <= 0 || at == folder.Length - 1)
            {
                continue;
            }

            var rawName = folder[..at];
            var pkgName = rawName.StartsWith('@') ? rawName.Replace('+', '/') : rawName;
            var verPart = folder[(at + 1)..];
            var sep = verPart.IndexOfAny(['_', '(']);
            var ver = sep > 0 ? verPart[..sep] : verPart;
            if (pkgName.Length == 0 || ver.Length == 0)
            {
                continue;
            }

            var pkgDir = Path.GetFullPath(Path.Combine(entry, "node_modules", pkgName.Replace('/', Path.DirectorySeparatorChar)));
            var key = (pkgName, ver);
            if (!map.TryGetValue(key, out var list))
            {
                map[key] = list = [];
            }

            list.Add(pkgDir);
        }

        return map;
    }

    /// <summary>
    /// Indexes Yarn Berry PnP archives in <c>.yarn/cache/&lt;pkg&gt;-npm-&lt;ver&gt;-*.zip</c> (searching up to the repo root).
    /// </summary>
    internal static Dictionary<(string Name, string Version), List<string>> IndexYarnCache(string? projectDir)
    {
        var map = new Dictionary<(string, string), List<string>>();
        if (string.IsNullOrEmpty(projectDir))
        {
            return map;
        }

        string? cacheDir = null;
        var cur = Path.GetFullPath(projectDir);
        for (var depth = 0; depth < 6 && cur is not null; depth++)
        {
            var candidate = Path.Combine(cur, ".yarn", "cache");
            if (Directory.Exists(candidate))
            {
                cacheDir = candidate;
                break;
            }

            if (Directory.Exists(Path.Combine(cur, ".git")) || File.Exists(Path.Combine(cur, ".git")))
            {
                break;
            }

            var parent = Path.GetDirectoryName(cur);
            if (parent == cur) break;
            cur = parent;
        }

        if (cacheDir is null)
        {
            return map;
        }

        string[] files;
        try
        {
            files = Directory.GetFiles(cacheDir, "*.zip");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return map;
        }

        Array.Sort(files, StringComparer.Ordinal);
        foreach (var zip in files)
        {
            var name = Path.GetFileNameWithoutExtension(zip);
            const string marker = "-npm-";
            var idx = name.IndexOf(marker, StringComparison.Ordinal);
            if (idx <= 0)
            {
                continue;
            }

            var encodedPkg = name[..idx];
            var rest = name[(idx + marker.Length)..];
            // Yarn Berry format: <pkg>-npm-<version>-<10-hex-hash>-<checksum>.zip
            var ver = ExtractYarnZipVersion(rest);
            if (ver is null)
            {
                continue;
            }

            // Scoped packages encode "@scope/pkg" as "@scope-pkg": split at the first '-' after '@'.
            string pkgName;
            if (encodedPkg.StartsWith('@'))
            {
                var dash = encodedPkg.IndexOf('-', 1);
                if (dash <= 1 || dash == encodedPkg.Length - 1) continue;
                pkgName = encodedPkg[..dash] + "/" + encodedPkg[(dash + 1)..];
            }
            else
            {
                pkgName = encodedPkg;
            }

            var key = (pkgName, ver);
            if (!map.TryGetValue(key, out var list))
            {
                map[key] = list = [];
            }

            list.Add(Path.GetFullPath(zip));
        }

        return map;
    }

    /// <summary>Extracts the semver prefix before Yarn Berry's <c>-&lt;hexhash&gt;-&lt;checksum&gt;</c> suffix.</summary>
    internal static string? ExtractYarnZipVersion(string rest)
    {
        // Strip trailing checksum/hash segments from the right (hex segments of length >= 6 or "10c0"/"8" cache markers).
        var parts = rest.Split('-');
        if (parts.Length < 2)
        {
            return null;
        }

        var end = parts.Length;
        // Yarn Berry appends 2 segments: -<10-hex-locator-hash>-<2-to-8-hex-checksum> (or 1 hash segment).
        while (end > 1 && IsHexSegment(parts[end - 1]) && parts[end - 1].Length is >= 2 and <= 16)
        {
            end--;
            if (parts.Length - end == 2)
            {
                break;
            }
        }

        var ver = string.Join('-', parts[..end]);
        return ver.Length > 0 && char.IsAsciiDigit(ver[0]) ? ver : null;
    }

    private static bool IsHexSegment(string s)
    {
        if (s.Length == 0) return false;
        foreach (var c in s)
        {
            if (!char.IsAsciiHexDigit(c)) return false;
        }

        return true;
    }
}
