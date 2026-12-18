namespace Tromba.Inventory;

/// <summary>
/// Per-context dependency graph keyed by case-folded package id, with deterministic cycle-safe BFS producing the shortest
/// introduction chain (root -> direct@ver -> ... -> pkg@ver). Ties break by ordinal order of seed and child ids.
/// </summary>
internal sealed class DependencyGraph
{
    internal sealed record Node(string Key, string Name, string ResolvedVersion, bool IsProject, IReadOnlyList<string> Deps);

    private readonly Dictionary<string, Node> _nodes = new(StringComparer.Ordinal);
    private readonly Dictionary<string, int> _inDegree = new(StringComparer.Ordinal);

    public void Add(Node node)
    {
        _nodes[node.Key] = node;
        foreach (var d in node.Deps)
        {
            _inDegree[d] = _inDegree.GetValueOrDefault(d) + 1;
        }
    }

    public bool TryGet(string key, out Node node) => _nodes.TryGetValue(key, out node!);

    public IEnumerable<Node> Nodes => _nodes.Values;

    public int InDegree(string key) => _inDegree.GetValueOrDefault(key);

    public static string Label(Node n) => n.IsProject || n.ResolvedVersion.Length == 0 ? n.Name : $"{n.Name}@{n.ResolvedVersion}";

    public Dictionary<string, List<string>> ShortestPaths(string rootLabel, IEnumerable<string> seeds)
    {
        var paths = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        var queue = new Queue<string>();
        foreach (var s in seeds.Order(StringComparer.Ordinal))
        {
            if (paths.ContainsKey(s) || !_nodes.TryGetValue(s, out var n))
            {
                continue;
            }

            paths[s] = [rootLabel, Label(n)];
            queue.Enqueue(s);
        }

        while (queue.Count > 0)
        {
            var cur = queue.Dequeue();
            var curPath = paths[cur];
            foreach (var dep in _nodes[cur].Deps)
            {
                if (paths.ContainsKey(dep) || !_nodes.TryGetValue(dep, out var child))
                {
                    continue;
                }

                paths[dep] = [.. curPath, Label(child)];
                queue.Enqueue(dep);
            }
        }

        return paths;
    }

    /// <summary>Resolved external children as "Name@version" (projects and unresolved excluded), in dependency-key order.</summary>
    public List<string>? ResolvedChildren(string key)
    {
        if (!_nodes.TryGetValue(key, out var node) || node.Deps.Count == 0)
        {
            return null;
        }

        var list = new List<string>();
        foreach (var d in node.Deps)
        {
            if (_nodes.TryGetValue(d, out var c) && !c.IsProject && c.ResolvedVersion.Length > 0)
            {
                list.Add($"{c.Name}@{c.ResolvedVersion}");
            }
        }

        return list.Count > 0 ? list : null;
    }

    public ContextGraph ToContextGraph(string ecosystem, string projectPath, string context, string inventoryPath, string rootLabel, IEnumerable<string> seeds)
    {
        var g = new ContextGraph
        {
            Ecosystem = ecosystem,
            ProjectPath = projectPath,
            Context = context,
            InventoryPath = inventoryPath,
            RootLabel = rootLabel,
        };
        foreach (var s in seeds.Where(_nodes.ContainsKey).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal))
        {
            g.Roots.Add(s);
        }

        foreach (var (k, n) in _nodes)
        {
            var children = n.Deps.Where(_nodes.ContainsKey).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
            g.Nodes[k] = new GraphNode(k, n.Name, n.ResolvedVersion, null, n.IsProject, null, null, children);
        }

        return g;
    }
}
