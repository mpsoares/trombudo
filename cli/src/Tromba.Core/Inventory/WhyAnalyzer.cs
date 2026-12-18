using Tromba.Model;
using Tromba.Text;
using Tromba.Versioning;

namespace Tromba.Inventory;

/// <summary>Parsed <c>tromba why</c> package query: optional <c>ecosystem:</c> prefix, package name/glob, optional <c>@version</c>.</summary>
public sealed record WhyQuery(string Raw, string? Ecosystem, string PackagePattern, string? Version)
{
    /// <summary>Parses <c>[nuget:|npm:]&lt;name-or-glob&gt;[@&lt;version&gt;]</c>. Returns null when empty or malformed.</summary>
    public static WhyQuery? Parse(string raw, string? ecosystemFlag = null)
    {
        var s = raw.Trim();
        if (s.Length == 0)
        {
            return null;
        }

        string? eco = null;
        var colon = s.IndexOf(':', StringComparison.Ordinal);
        if (colon > 0)
        {
            var prefix = s[..colon].Trim().ToLowerInvariant();
            eco = prefix switch { "nuget" => Ecosystems.NuGet, "npm" => Ecosystems.Npm, _ => null };
            if (eco is not null)
            {
                s = s[(colon + 1)..].Trim();
                if (s.Length == 0)
                {
                    return null;
                }
            }
        }

        if (ecosystemFlag is "nuget" or "npm")
        {
            var flagEco = ecosystemFlag == "nuget" ? Ecosystems.NuGet : Ecosystems.Npm;
            if (eco is not null && eco != flagEco)
            {
                return null;
            }

            eco = flagEco;
        }

        string? version = null;
        // For scoped npm packages ("@scope/name@1.2.3"), only split on an '@' after index 0 (and after any '/').
        var minAt = s.StartsWith('@') ? Math.Max(1, s.IndexOf('/', StringComparison.Ordinal) + 1) : 1;
        var at = minAt < s.Length ? s.LastIndexOf('@') : -1;
        if (at >= minAt)
        {
            var ver = s[(at + 1)..].Trim();
            var pkg = s[..at].Trim();
            if (pkg.Length == 0 || ver.Length == 0)
            {
                return null;
            }

            s = pkg;
            version = ver;
        }

        return new WhyQuery(raw.Trim(), eco, s, version);
    }

    public bool MatchesNode(string ecosystem, GraphNode node)
    {
        if (node.IsProject)
        {
            return false;
        }

        if (Ecosystem is not null && !string.Equals(Ecosystem, ecosystem, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var ci = Ecosystems.IsCaseInsensitive(ecosystem);
        var nameMatch = Glob.MatchPackage(PackagePattern, node.Name, ci)
            || (!string.IsNullOrEmpty(node.LocalAlias) && Glob.MatchPackage(PackagePattern, node.LocalAlias, ci));
        if (!nameMatch)
        {
            return false;
        }

        if (Version is null)
        {
            return true;
        }

        if (ecosystem == Ecosystems.NuGet)
        {
            return string.Equals(NuGetVersion.Normalize(node.ResolvedVersion), NuGetVersion.Normalize(Version), StringComparison.OrdinalIgnoreCase);
        }

        return string.Equals(node.ResolvedVersion, Version, StringComparison.Ordinal);
    }
}

public sealed class WhyOptions
{
    public const int DefaultMaxPaths = 50;
    public const int HardMaxPaths = 500;
    public const int DefaultMaxDepth = 20;

    /// <summary>Max paths enumerated per (project, context). 0 uses <see cref="HardMaxPaths"/>.</summary>
    public int MaxPaths { get; init; } = DefaultMaxPaths;
    public int MaxDepth { get; init; } = DefaultMaxDepth;
    public bool ProdOnly { get; init; }
    public bool ExcludeTestProjects { get; init; }
}

/// <summary>One direct dependency (or ProjectReference) that introduces the target package in a project/context.</summary>
public sealed record WhyIntroducer(string Label, bool IsDirectTarget, bool IsProjectReference, int PathCount);

/// <summary>Node in a prefix-merged forward dependency tree from project root down to the target package.</summary>
public sealed class WhyTreeNode
{
    public required string Label { get; init; }
    public bool IsTarget { get; set; }
    public bool IsProject { get; set; }
    public bool? IsDev { get; set; }
    public bool? IsOptional { get; set; }
    public List<WhyTreeNode> Children { get; } = [];
}

/// <summary>All introduction paths for one package version inside one (ProjectPath, Context, InventoryPath).</summary>
public sealed class WhyContextResult
{
    public required string ProjectPath { get; init; }
    public required string Context { get; init; }
    public required string InventoryPath { get; init; }
    public required string RootLabel { get; init; }
    public bool IsTestProject { get; init; }
    public bool IsDirect { get; init; }
    public bool? IsDev { get; init; }
    public bool? IsOptional { get; init; }
    public string? LocalAlias { get; init; }
    /// <summary>Every simple path [RootLabel, ..., TargetLabel], ordered shortest-first then lexicographically.</summary>
    public List<List<string>> Paths { get; init; } = [];
    public bool Truncated { get; init; }
    public bool DepthLimited { get; init; }
    public List<WhyIntroducer> Introducers { get; init; } = [];
    public WhyTreeNode? Tree { get; init; }
}

/// <summary>Aggregated dependency explanation for one resolved (Ecosystem, Name, ResolvedVersion).</summary>
public sealed class WhyPackageResult
{
    public required string Ecosystem { get; init; }
    public required string Name { get; init; }
    public required string ResolvedVersion { get; init; }
    public List<WhyContextResult> Contexts { get; } = [];
    public int ProjectCount => Contexts.Select(c => c.ProjectPath).Distinct(StringComparer.Ordinal).Count();
    public int TotalPaths => Contexts.Sum(c => c.Paths.Count);
    public bool AnyTruncated => Contexts.Any(c => c.Truncated);
    public List<string> DirectIntroducers => Contexts
        .SelectMany(c => c.Introducers.Select(i => i.Label))
        .Distinct(StringComparer.Ordinal)
        .Order(StringComparer.Ordinal)
        .ToList();
}

public sealed class WhyReport
{
    public required WhyQuery Query { get; init; }
    public List<WhyPackageResult> Packages { get; } = [];
    public bool Found => Packages.Count > 0;
}

/// <summary>
/// Deterministic, cycle-safe enumeration of every simple dependency path introducing a package across
/// all discovered <see cref="ContextGraph"/> instances (NuGet assets/lock/packages.config, npm/pnpm/yarn).
/// </summary>
public static class WhyAnalyzer
{
    public static WhyReport Analyze(IReadOnlyList<ContextGraph> graphs, WhyQuery query, WhyOptions? options = null)
    {
        var opts = options ?? new WhyOptions();
        var maxPaths = opts.MaxPaths <= 0 ? WhyOptions.HardMaxPaths : Math.Min(opts.MaxPaths, WhyOptions.HardMaxPaths);
        var maxDepth = Math.Clamp(opts.MaxDepth, 1, 64);

        var report = new WhyReport { Query = query };
        var byPackage = new Dictionary<(string Eco, string NameKey, string Ver), WhyPackageResult>();

        foreach (var g in graphs)
        {
            if (opts.ExcludeTestProjects && g.IsTestProject)
            {
                continue;
            }

            // Group matched node keys inside this graph by resolved (Name, Version) (npm nested node_modules can have
            // multiple graph keys for the same package@version).
            var matched = g.Nodes.Values
                .Where(n => query.MatchesNode(g.Ecosystem, n))
                .Where(n => !(opts.ProdOnly && n.IsDev == true))
                .GroupBy(n => (NameKey: Ecosystems.IsCaseInsensitive(g.Ecosystem) ? n.Name.ToLowerInvariant() : n.Name, Ver: n.ResolvedVersion))
                .OrderBy(grp => grp.Key.NameKey, StringComparer.Ordinal)
                .ThenBy(grp => grp.Key.Ver, StringComparer.Ordinal)
                .ToList();

            if (matched.Count == 0)
            {
                continue;
            }

            var reverse = BuildReverseIndex(g);
            foreach (var grp in matched)
            {
                var nodes = grp.OrderBy(n => n.Key, StringComparer.Ordinal).ToList();
                var rep = nodes[0];
                var targetKeys = new HashSet<string>(nodes.Select(n => n.Key), StringComparer.Ordinal);
                var (paths, truncated, depthLimited) = EnumeratePaths(g, reverse, targetKeys, maxPaths, maxDepth);

                var isDirect = nodes.Any(n => g.Roots.Contains(n.Key, StringComparer.Ordinal));
                bool? isDev = nodes.Any(n => n.IsDev.HasValue) ? nodes.All(n => n.IsDev == true) : null;
                bool? isOpt = nodes.Any(n => n.IsOptional.HasValue) ? nodes.All(n => n.IsOptional == true) : null;
                var alias = nodes.Select(n => n.LocalAlias).FirstOrDefault(a => !string.IsNullOrEmpty(a));

                var introducers = BuildIntroducers(g, paths, targetKeys);
                var tree = paths.Count > 0 ? BuildTree(g, paths) : null;

                var pkgKey = (g.Ecosystem, grp.Key.NameKey, grp.Key.Ver);
                if (!byPackage.TryGetValue(pkgKey, out var pkg))
                {
                    byPackage[pkgKey] = pkg = new WhyPackageResult
                    {
                        Ecosystem = g.Ecosystem,
                        Name = rep.Name,
                        ResolvedVersion = rep.ResolvedVersion,
                    };
                }

                pkg.Contexts.Add(new WhyContextResult
                {
                    ProjectPath = g.ProjectPath,
                    Context = g.Context,
                    InventoryPath = g.InventoryPath,
                    RootLabel = g.RootLabel,
                    IsTestProject = g.IsTestProject,
                    IsDirect = isDirect,
                    IsDev = isDev,
                    IsOptional = isOpt,
                    LocalAlias = alias,
                    Paths = paths,
                    Truncated = truncated,
                    DepthLimited = depthLimited,
                    Introducers = introducers,
                    Tree = tree,
                });
            }
        }

        foreach (var pkg in byPackage.Values
                     .OrderBy(p => p.Ecosystem, StringComparer.Ordinal)
                     .ThenBy(p => p.Name, StringComparer.OrdinalIgnoreCase)
                     .ThenBy(p => p.Name, StringComparer.Ordinal)
                     .ThenBy(p => p.ResolvedVersion, Comparer<string>.Create(SemVer.Compare)))
        {
            pkg.Contexts.Sort((a, b) =>
            {
                var c = string.CompareOrdinal(a.ProjectPath, b.ProjectPath);
                if (c != 0) return c;
                c = string.CompareOrdinal(a.Context, b.Context);
                return c != 0 ? c : string.CompareOrdinal(a.InventoryPath, b.InventoryPath);
            });
            report.Packages.Add(pkg);
        }

        return report;
    }

    /// <summary>
    /// Fallback graph builder when only <see cref="PackageOccurrence"/> records are available (e.g. synthetic test doubles).
    /// </summary>
    public static List<ContextGraph> BuildGraphsFromOccurrences(IReadOnlyList<PackageOccurrence> occurrences)
    {
        var graphs = new List<ContextGraph>();
        foreach (var grp in occurrences
                     .GroupBy(o => (o.Ecosystem, o.ProjectPath, o.Context, o.InventoryPath))
                     .OrderBy(g => g.Key.ProjectPath, StringComparer.Ordinal)
                     .ThenBy(g => g.Key.Context, StringComparer.Ordinal))
        {
            var occs = grp.ToList();
            var rootLabel = occs.Select(o => o.DependencyPath?.FirstOrDefault()).FirstOrDefault(s => !string.IsNullOrEmpty(s))
                ?? (grp.Key.Context is not ("" or ".") && grp.Key.Ecosystem == Ecosystems.Npm ? grp.Key.Context : IO.FileUtil.BaseName(grp.Key.ProjectPath));
            var g = new ContextGraph
            {
                Ecosystem = grp.Key.Ecosystem,
                ProjectPath = grp.Key.ProjectPath,
                Context = grp.Key.Context,
                InventoryPath = grp.Key.InventoryPath,
                RootLabel = rootLabel,
                IsTestProject = occs.Any(o => o.IsTestProject),
            };

            string NodeKey(string name, string ver) =>
                (Ecosystems.IsCaseInsensitive(grp.Key.Ecosystem) ? name.ToLowerInvariant() : name) + "@" + ver;

            foreach (var o in occs)
            {
                var key = NodeKey(o.Name, o.ResolvedVersion);
                var children = new SortedSet<string>(StringComparer.Ordinal);
                foreach (var d in o.Dependencies ?? [])
                {
                    var at = d.LastIndexOf('@');
                    if (at > 0 && at < d.Length - 1)
                    {
                        children.Add(NodeKey(d[..at], d[(at + 1)..]));
                    }
                }

                if (!g.Nodes.ContainsKey(key))
                {
                    g.Nodes[key] = new GraphNode(key, o.Name, o.ResolvedVersion, o.LocalAlias, false, o.IsDev, o.IsOptional, [.. children]);
                }

                if (o.DependencyContext == DependencyRelationships.Direct && !g.Roots.Contains(key, StringComparer.Ordinal))
                {
                    g.Roots.Add(key);
                }
            }

            g.Roots.Sort(StringComparer.Ordinal);
            graphs.Add(g);
        }

        return graphs;
    }

    private static Dictionary<string, List<string>> BuildReverseIndex(ContextGraph g)
    {
        var rev = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        foreach (var (k, node) in g.Nodes)
        {
            foreach (var c in node.Children)
            {
                if (!rev.TryGetValue(c, out var list))
                {
                    rev[c] = list = [];
                }

                list.Add(k);
            }
        }

        return rev;
    }

    /// <summary>
    /// Shortest-first BFS over simple paths restricted to nodes that can reach <paramref name="targetKeys"/>.
    /// Deterministic order: shortest length first, ties broken by ordinal key/label order.
    /// </summary>
    private static (List<List<string>> Paths, bool Truncated, bool DepthLimited) EnumeratePaths(
        ContextGraph g, Dictionary<string, List<string>> reverse, HashSet<string> targetKeys, int maxPaths, int maxDepth)
    {
        // Reverse BFS to keep only nodes that actually have a directed path to one of targetKeys.
        var canReach = new HashSet<string>(targetKeys, StringComparer.Ordinal);
        var revQueue = new Queue<string>(targetKeys);
        while (revQueue.Count > 0)
        {
            var cur = revQueue.Dequeue();
            if (!reverse.TryGetValue(cur, out var parents))
            {
                continue;
            }

            foreach (var p in parents)
            {
                if (canReach.Add(p))
                {
                    revQueue.Enqueue(p);
                }
            }
        }

        var results = new List<List<string>>();
        var seenLabels = new HashSet<string>(StringComparer.Ordinal);
        var truncated = false;
        var depthLimited = false;

        var queue = new Queue<List<string>>();
        foreach (var rootKey in g.Roots.OrderBy(k => g.Nodes.TryGetValue(k, out var n) ? n.Label : k, StringComparer.Ordinal).ThenBy(k => k, StringComparer.Ordinal))
        {
            if (canReach.Contains(rootKey) && g.Nodes.ContainsKey(rootKey))
            {
                queue.Enqueue([rootKey]);
            }
        }

        // Guard total queue expansions so adversarial dense graphs stay instantaneous.
        const int maxExpansions = 50_000;
        var expansions = 0;

        while (queue.Count > 0)
        {
            if (++expansions > maxExpansions)
            {
                truncated = true;
                break;
            }

            var pathKeys = queue.Dequeue();
            var lastKey = pathKeys[^1];

            if (targetKeys.Contains(lastKey))
            {
                var labels = new List<string>(pathKeys.Count + 1) { g.RootLabel };
                foreach (var k in pathKeys)
                {
                    labels.Add(g.Nodes[k].Label);
                }

                var sig = string.Join('\0', labels);
                if (seenLabels.Add(sig))
                {
                    if (results.Count >= maxPaths)
                    {
                        truncated = true;
                        break;
                    }

                    results.Add(labels);
                }

                // Do not walk *past* a target node to reach itself again.
                continue;
            }

            if (pathKeys.Count >= maxDepth)
            {
                depthLimited = true;
                continue;
            }

            var node = g.Nodes[lastKey];
            foreach (var childKey in node.Children
                         .Where(c => canReach.Contains(c) && g.Nodes.ContainsKey(c))
                         .OrderBy(c => g.Nodes[c].Label, StringComparer.Ordinal)
                         .ThenBy(c => c, StringComparer.Ordinal))
            {
                if (pathKeys.Contains(childKey, StringComparer.Ordinal))
                {
                    continue; // simple path only (cycle-safe)
                }

                queue.Enqueue([.. pathKeys, childKey]);
            }
        }

        return (results, truncated, depthLimited);
    }

    private static List<WhyIntroducer> BuildIntroducers(ContextGraph g, List<List<string>> paths, HashSet<string> targetKeys)
    {
        var labelMeta = new Dictionary<string, (bool IsProject, bool IsTarget)>(StringComparer.Ordinal);
        foreach (var k in g.Roots)
        {
            if (g.Nodes.TryGetValue(k, out var n))
            {
                labelMeta[n.Label] = (n.IsProject, targetKeys.Contains(k));
            }
        }

        var counts = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var p in paths)
        {
            if (p.Count >= 2)
            {
                counts[p[1]] = counts.GetValueOrDefault(p[1]) + 1;
            }
        }

        return counts
            .Select(kv =>
            {
                var (isProj, isTarget) = labelMeta.GetValueOrDefault(kv.Key, (false, false));
                return new WhyIntroducer(kv.Key, isTarget, isProj, kv.Value);
            })
            .OrderByDescending(i => i.IsDirectTarget)
            .ThenByDescending(i => i.PathCount)
            .ThenBy(i => i.Label, StringComparer.Ordinal)
            .ToList();
    }

    private static WhyTreeNode BuildTree(ContextGraph g, List<List<string>> paths)
    {
        var metaByLabel = new Dictionary<string, GraphNode>(StringComparer.Ordinal);
        foreach (var n in g.Nodes.Values)
        {
            metaByLabel.TryAdd(n.Label, n);
        }

        var root = new WhyTreeNode { Label = g.RootLabel, IsProject = true };
        foreach (var path in paths)
        {
            var cur = root;
            for (var i = 1; i < path.Count; i++)
            {
                var label = path[i];
                var isLeaf = i == path.Count - 1;
                var child = cur.Children.FirstOrDefault(c => string.Equals(c.Label, label, StringComparison.Ordinal));
                if (child is null)
                {
                    metaByLabel.TryGetValue(label, out var meta);
                    child = new WhyTreeNode
                    {
                        Label = label,
                        IsTarget = isLeaf,
                        IsProject = meta?.IsProject == true,
                        IsDev = meta?.IsDev,
                        IsOptional = meta?.IsOptional,
                    };
                    cur.Children.Add(child);
                }
                else if (isLeaf)
                {
                    child.IsTarget = true;
                }

                cur = child;
            }
        }

        SortTree(root);
        return root;
    }

    private static void SortTree(WhyTreeNode node)
    {
        node.Children.Sort((a, b) =>
        {
            var c = b.IsTarget.CompareTo(a.IsTarget);
            return c != 0 ? c : string.CompareOrdinal(a.Label, b.Label);
        });
        foreach (var ch in node.Children)
        {
            SortTree(ch);
        }
    }
}
