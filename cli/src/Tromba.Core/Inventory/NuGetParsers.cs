using System.Text.Json;
using Tromba.IO;
using Tromba.Model;
using Tromba.Versioning;

namespace Tromba.Inventory;

public sealed class InventoryParseResult
{
    public required InventoryFile InventoryFile { get; init; }
    public List<PackageOccurrence> Occurrences { get; } = [];
    public List<UnresolvedItem> Unresolved { get; } = [];
    public List<string> WorkspaceDirs { get; } = [];
    public List<ContextGraph> Graphs { get; } = [];
}

public static class ProjectAssetsParser
{
    public static InventoryParseResult Parse(string assetsPath, string projectDisplayPath, string inventoryDisplayPath)
    {
        var (content, hash) = FileUtil.ReadWithHash(assetsPath);
        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(content, JsonUtil.DocOptions);
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException($"malformed project.assets.json ({inventoryDisplayPath}): {ex.Message}", ex);
        }

        using (doc)
        {
            var root = doc.RootElement;
            if (!JsonUtil.TryObject(root, "targets", out var targets))
            {
                throw new InvalidDataException($"invalid project.assets.json ({inventoryDisplayPath}): missing 'targets' section");
            }

            var res = new InventoryParseResult
            {
                InventoryFile = new InventoryFile { Path = inventoryDisplayPath, Sha256 = hash, Kind = "project.assets.json", Ecosystem = Ecosystems.NuGet },
            };

            var libraryTypes = new Dictionary<string, string>(StringComparer.Ordinal);
            var libraryPaths = new Dictionary<string, string>(StringComparer.Ordinal);
            var libraryHashes = new Dictionary<string, List<ComponentHash>>(StringComparer.Ordinal);
            foreach (var lib in JsonUtil.ObjectProps(root, "libraries"))
            {
                libraryTypes[lib.Name] = JsonUtil.Str(lib.Value, "type").Trim().ToLowerInvariant();
                libraryPaths[lib.Name] = JsonUtil.Str(lib.Value, "path").Trim();
                if (PackageHashes.FromNuGetSha512(JsonUtil.Str(lib.Value, "sha512")) is { } h)
                {
                    libraryHashes[lib.Name] = h;
                }
            }

            var packageFolders = JsonUtil.ObjectProps(root, "packageFolders").Select(f => f.Name.Trim()).Where(f => f.Length > 0).Order(StringComparer.Ordinal).ToList();
            List<string> Nuspecs(string pkKey, string name, string version)
            {
                var rel = libraryPaths.GetValueOrDefault(pkKey, "");
                if (rel.Length == 0)
                {
                    rel = name.ToLowerInvariant() + "/" + version.ToLowerInvariant();
                }

                rel = rel.Replace('\\', '/');
                return packageFolders.Select(f => Path.Combine(f, rel.Replace('/', Path.DirectorySeparatorChar), name.ToLowerInvariant() + ".nuspec")).ToList();
            }

            // Runtime (fallback: compile) assets of a target entry, resolved under every package folder. "_._" placeholders
            // mean "nothing for this TFM", so an entry with only placeholders yields an empty list (build-only package).
            List<string>? Assemblies(string pkKey, string name, string version, JsonElement entry)
            {
                if (packageFolders.Count == 0)
                {
                    return null;
                }

                var keys = JsonUtil.ObjectProps(entry, "runtime").Select(p => p.Name).ToList();
                if (keys.Count == 0)
                {
                    keys = JsonUtil.ObjectProps(entry, "compile").Select(p => p.Name).ToList();
                }

                var rel = libraryPaths.GetValueOrDefault(pkKey, "");
                if (rel.Length == 0)
                {
                    rel = name.ToLowerInvariant() + "/" + version.ToLowerInvariant();
                }

                rel = rel.Replace('\\', '/');
                return keys
                    .Where(k => k.EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
                    .SelectMany(k => packageFolders.Select(f => Path.Combine(f, (rel + "/" + k).Replace('/', Path.DirectorySeparatorChar))))
                    .ToList();
            }

            // TFM aliases (".NETCoreApp,Version=v8.0" -> "net8.0") and direct dependency sets keyed by lower-cased TFM key/alias.
            var aliases = new Dictionary<string, string>(StringComparer.Ordinal);
            var directByTfm = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
            void AddDirect(string tfmKey, string pkgId)
            {
                if (pkgId.Length == 0)
                {
                    return;
                }

                var k = tfmKey.ToLowerInvariant();
                if (!directByTfm.TryGetValue(k, out var set))
                {
                    directByTfm[k] = set = new HashSet<string>(StringComparer.Ordinal);
                }

                set.Add(pkgId.ToLowerInvariant());
            }

            if (JsonUtil.TryObject(root, "project", out var project))
            {
                foreach (var fw in JsonUtil.ObjectProps(project, "frameworks"))
                {
                    var alias = JsonUtil.Str(fw.Value, "targetAlias").Trim();
                    if (alias.Length > 0)
                    {
                        aliases[fw.Name] = alias;
                    }
                    else
                    {
                        alias = fw.Name;
                    }

                    // Older assets files key targets/dependency groups by the verbose moniker (".NETCoreApp,Version=v8.0").
                    if (TargetFrameworks.ToVerbose(fw.Name) is { } verbose)
                    {
                        aliases.TryAdd(verbose, alias);
                    }

                    foreach (var dep in JsonUtil.ObjectProps(fw.Value, "dependencies"))
                    {
                        AddDirect(fw.Name, dep.Name);
                        if (alias.Length > 0)
                        {
                            AddDirect(alias, dep.Name);
                        }
                    }
                }
            }

            foreach (var grp in JsonUtil.ObjectProps(root, "projectFileDependencyGroups"))
            {
                aliases.TryGetValue(grp.Name, out var alias);
                if (grp.Value.ValueKind != JsonValueKind.Array)
                {
                    continue;
                }

                foreach (var entry in grp.Value.EnumerateArray())
                {
                    var name = entry.ValueKind == JsonValueKind.String
                        ? (entry.GetString() ?? "").Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? ""
                        : "";
                    AddDirect(grp.Name, name);
                    if (!string.IsNullOrEmpty(alias))
                    {
                        AddDirect(alias, name);
                    }
                }
            }

            bool IsDirect(string lowerName, params string?[] keys)
            {
                foreach (var k in keys)
                {
                    if (!string.IsNullOrEmpty(k) && directByTfm.TryGetValue(k.ToLowerInvariant(), out var s) && s.Contains(lowerName))
                    {
                        return true;
                    }
                }

                return directByTfm.TryGetValue("", out var any) && any.Contains(lowerName);
            }

            var rootLabel = FileUtil.BaseName(projectDisplayPath);

            foreach (var target in targets.EnumerateObject().OrderBy(t => t.Name, StringComparer.Ordinal))
            {
                if (target.Value.ValueKind != JsonValueKind.Object)
                {
                    throw new InvalidDataException($"malformed project.assets.json ({inventoryDisplayPath}): target '{target.Name}' is not an object");
                }

                var targetKey = target.Name;
                var displayContext = NormalizeTargetContext(targetKey, aliases);
                var slash = targetKey.IndexOf('/', StringComparison.Ordinal);
                var baseTfm = slash >= 0 ? targetKey[..slash] : targetKey;
                aliases.TryGetValue(baseTfm, out var baseAlias);

                var entries = target.Value.EnumerateObject().OrderBy(p => p.Name, StringComparer.Ordinal).ToList();

                string ItemType(JsonProperty p)
                {
                    var t = JsonUtil.Str(p.Value, "type").Trim().ToLowerInvariant();
                    return t.Length == 0 ? libraryTypes.GetValueOrDefault(p.Name, "") : t;
                }

                var graph = new DependencyGraph();
                foreach (var p in entries)
                {
                    var type = ItemType(p);
                    if (type.Length > 0 && type != "package" && type != "project")
                    {
                        continue;
                    }

                    var si = p.Name.IndexOf('/', StringComparison.Ordinal);
                    if (si <= 0 || si == p.Name.Length - 1)
                    {
                        continue;
                    }

                    var name = p.Name[..si];
                    var deps = JsonUtil.ObjectProps(p.Value, "dependencies")
                        .Select(d => d.Name.Trim().ToLowerInvariant())
                        .Where(d => d.Length > 0)
                        .Order(StringComparer.Ordinal)
                        .ToList();
                    graph.Add(new DependencyGraph.Node(name.ToLowerInvariant(), name, NuGetVersion.Normalize(p.Name[(si + 1)..]), type == "project", deps));
                }

                var seeds = graph.Nodes
                    .Where(n => IsDirect(n.Key, targetKey, baseTfm, baseAlias, displayContext) || (n.IsProject && graph.InDegree(n.Key) == 0))
                    .Select(n => n.Key)
                    .ToList();
                var paths = graph.ShortestPaths(rootLabel, seeds);
                res.Graphs.Add(graph.ToContextGraph(Ecosystems.NuGet, projectDisplayPath, displayContext, inventoryDisplayPath, rootLabel, seeds));

                foreach (var p in entries)
                {
                    var type = ItemType(p);
                    if (type == "project" || (type.Length > 0 && type != "package"))
                    {
                        continue; // ProjectReference edges are internal; other library types are not packages.
                    }

                    var si = p.Name.IndexOf('/', StringComparison.Ordinal);
                    if (si <= 0 || si == p.Name.Length - 1)
                    {
                        res.Unresolved.Add(new UnresolvedItem
                        {
                            ProjectPath = projectDisplayPath, InventoryPath = inventoryDisplayPath, Ecosystem = Ecosystems.NuGet,
                            Name = p.Name, RawSpec = p.Name, Reason = "missing resolved version in project.assets.json target entry",
                        });
                        continue;
                    }

                    var name = p.Name[..si];
                    var version = NuGetVersion.Normalize(p.Name[(si + 1)..]);
                    if (version.Length == 0)
                    {
                        res.Unresolved.Add(new UnresolvedItem
                        {
                            ProjectPath = projectDisplayPath, InventoryPath = inventoryDisplayPath, Ecosystem = Ecosystems.NuGet,
                            Name = name, RawSpec = p.Name, Reason = "empty resolved version in project.assets.json",
                        });
                        continue;
                    }

                    var lower = name.ToLowerInvariant();
                    var direct = IsDirect(lower, targetKey, baseTfm, baseAlias, displayContext);
                    res.Occurrences.Add(new PackageOccurrence
                    {
                        Ecosystem = Ecosystems.NuGet,
                        Name = name,
                        ResolvedVersion = version,
                        ProjectPath = projectDisplayPath,
                        Context = displayContext,
                        InventoryPath = inventoryDisplayPath,
                        DependencyContext = direct ? DependencyRelationships.Direct : DependencyRelationships.Transitive,
                        DependencyPath = !direct && paths.TryGetValue(lower, out var path) ? [.. path] : null,
                        Dependencies = graph.ResolvedChildren(lower),
                        NuspecCandidates = packageFolders.Count > 0 ? Nuspecs(p.Name, name, version) : null,
                        AssemblyCandidates = Assemblies(p.Name, name, version, p.Value),
                        Hashes = libraryHashes.GetValueOrDefault(p.Name),
                    });
                }
            }

            return res;
        }
    }

    internal static string NormalizeTargetContextForTests(string targetKey, Dictionary<string, string> aliases) => NormalizeTargetContext(targetKey, aliases);

    private static string NormalizeTargetContext(string targetKey, Dictionary<string, string> aliases)
    {
        var slash = targetKey.IndexOf('/', StringComparison.Ordinal);
        if (slash >= 0)
        {
            var b = targetKey[..slash];
            return aliases.TryGetValue(b, out var a) && a.Length > 0 ? $"{a}/{targetKey[(slash + 1)..]}" : targetKey;
        }

        return aliases.TryGetValue(targetKey, out var alias) && alias.Length > 0 ? alias : targetKey;
    }
}

public static class PackagesLockParser
{
    public static InventoryParseResult Parse(string lockPath, string projectDisplayPath, string inventoryDisplayPath)
    {
        var (content, hash) = FileUtil.ReadWithHash(lockPath);
        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(content, JsonUtil.DocOptions);
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException($"malformed packages.lock.json ({inventoryDisplayPath}): {ex.Message}", ex);
        }

        using (doc)
        {
            if (!JsonUtil.TryObject(doc.RootElement, "dependencies", out var deps))
            {
                throw new InvalidDataException($"invalid packages.lock.json ({inventoryDisplayPath}): missing 'dependencies' section");
            }

            var res = new InventoryParseResult
            {
                InventoryFile = new InventoryFile { Path = inventoryDisplayPath, Sha256 = hash, Kind = "packages.lock.json", Ecosystem = Ecosystems.NuGet },
            };
            var rootLabel = FileUtil.BaseName(projectDisplayPath);
            var globalFolders = Engine.NuGetGlobalPackages.ResolveFolders();

            foreach (var tfm in deps.EnumerateObject().OrderBy(t => t.Name, StringComparer.Ordinal))
            {
                if (tfm.Value.ValueKind != JsonValueKind.Object)
                {
                    throw new InvalidDataException($"malformed packages.lock.json ({inventoryDisplayPath}): framework '{tfm.Name}' is not an object");
                }

                var entries = tfm.Value.EnumerateObject().OrderBy(p => p.Name, StringComparer.Ordinal).ToList();
                var graph = new DependencyGraph();
                var directKeys = new List<string>();
                foreach (var e in entries)
                {
                    var key = e.Name.ToLowerInvariant();
                    var type = JsonUtil.Str(e.Value, "type").Trim().ToLowerInvariant();
                    var children = JsonUtil.ObjectProps(e.Value, "dependencies")
                        .Select(d => d.Name.Trim().ToLowerInvariant()).Where(d => d.Length > 0).Order(StringComparer.Ordinal).ToList();
                    graph.Add(new DependencyGraph.Node(key, e.Name, NuGetVersion.Normalize(JsonUtil.Str(e.Value, "resolved")), type == "project", children));
                    if (type == "direct")
                    {
                        directKeys.Add(key);
                    }
                }

                var seeds = directKeys.Concat(graph.Nodes.Where(n => n.IsProject && graph.InDegree(n.Key) == 0).Select(n => n.Key)).ToList();
                var paths = graph.ShortestPaths(rootLabel, seeds);
                res.Graphs.Add(graph.ToContextGraph(Ecosystems.NuGet, projectDisplayPath, tfm.Name, inventoryDisplayPath, rootLabel, seeds));

                foreach (var e in entries)
                {
                    var type = JsonUtil.Str(e.Value, "type").Trim().ToLowerInvariant();
                    if (type == "project")
                    {
                        continue;
                    }

                    var version = NuGetVersion.Normalize(JsonUtil.Str(e.Value, "resolved"));
                    if (version.Length == 0)
                    {
                        res.Unresolved.Add(new UnresolvedItem
                        {
                            ProjectPath = projectDisplayPath, InventoryPath = inventoryDisplayPath, Ecosystem = Ecosystems.NuGet,
                            Name = e.Name, RawSpec = NullIfEmpty(JsonUtil.Str(e.Value, "requested")), Reason = "missing resolved version in packages.lock.json",
                        });
                        continue;
                    }

                    var rel = type switch
                    {
                        "direct" => DependencyRelationships.Direct,
                        "transitive" or "centraltransitive" => DependencyRelationships.Transitive,
                        _ => DependencyRelationships.Unknown,
                    };
                    var lower = e.Name.ToLowerInvariant();
                    res.Occurrences.Add(new PackageOccurrence
                    {
                        Ecosystem = Ecosystems.NuGet,
                        Name = e.Name,
                        ResolvedVersion = version,
                        ProjectPath = projectDisplayPath,
                        Context = tfm.Name,
                        InventoryPath = inventoryDisplayPath,
                        DependencyContext = rel,
                        DependencyPath = rel == DependencyRelationships.Transitive && paths.TryGetValue(lower, out var path) ? [.. path] : null,
                        Dependencies = graph.ResolvedChildren(lower),
                        Hashes = PackageHashes.FromNuGetSha512(JsonUtil.Str(e.Value, "contentHash")),
                        NuspecCandidates = globalFolders.Count > 0
                            ? globalFolders.Select(f => Path.Combine(f, lower, version.ToLowerInvariant(), lower + ".nuspec")).ToList()
                            : null,
                    });
                }
            }

            return res;
        }
    }

    private static string? NullIfEmpty(string s) => s.Length == 0 ? null : s;
}
