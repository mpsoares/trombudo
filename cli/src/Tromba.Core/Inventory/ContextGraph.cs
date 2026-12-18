namespace Tromba.Inventory;

/// <summary>A single node inside a <see cref="ContextGraph"/> (external package or internal project/workspace hop).</summary>
public sealed record GraphNode(
    string Key,
    string Name,
    string ResolvedVersion,
    string? LocalAlias,
    bool IsProject,
    bool? IsDev,
    bool? IsOptional,
    IReadOnlyList<string> Children)
{
    public string Label => IsProject || ResolvedVersion.Length == 0 ? Name : $"{Name}@{ResolvedVersion}";
}

/// <summary>
/// Full resolved dependency graph for one <c>(ProjectPath, Context, InventoryPath)</c> scope, including internal
/// ProjectReference / workspace hops. Enables <c>tromba why</c> and the interactive TUI dependency-path explorer
/// to enumerate every introduction path rather than only the single shortest BFS chain.
/// </summary>
public sealed class ContextGraph
{
    public required string Ecosystem { get; init; }
    public required string ProjectPath { get; init; }
    public required string Context { get; init; }
    public required string InventoryPath { get; init; }
    public required string RootLabel { get; init; }
    public bool IsTestProject { get; set; }
    /// <summary>Direct child node keys from the root (unique, deterministic order).</summary>
    public List<string> Roots { get; } = [];
    /// <summary>Node key -> node metadata and resolved outgoing child keys.</summary>
    public Dictionary<string, GraphNode> Nodes { get; } = new(StringComparer.Ordinal);
}
