namespace TrombaPortal.Infrastructure.Entities;

public sealed class ProjectComponent
{
    public Guid Id { get; set; }
    public Guid ProjectId { get; set; }
    /// <summary>Repository-relative manifest path with '/' separators; empty string only for <see cref="ComponentKind.Unattributed"/>.</summary>
    public string Path { get; set; } = string.Empty;
    public ComponentKind Kind { get; set; }
    public string? Ecosystem { get; set; }
    public string Name { get; set; } = string.Empty;
    public string[] SolutionPaths { get; set; } = [];
    public string? WorkspaceRoot { get; set; }

    public ComponentClassification SuggestedClassification { get; set; } = ComponentClassification.Production;
    public string? SuggestedReason { get; set; }
    public ComponentClassification? ClassificationOverride { get; set; }
    public string? OverrideReason { get; set; }
    public string? OverriddenBy { get; set; }
    public DateTimeOffset? OverriddenAt { get; set; }
    public ComponentClassification EffectiveClassification { get; set; } = ComponentClassification.Production;

    public ComponentStatus Status { get; set; } = ComponentStatus.Active;
    public DateTimeOffset FirstSeenAt { get; set; }
    public DateTimeOffset LastSeenAt { get; set; }
    public Guid? LastBaselineScanId { get; set; }
    public DateTimeOffset? LastBaselineScanAt { get; set; }

    public Project Project { get; set; } = null!;
    public Scan? LastBaselineScan { get; set; }
    public ICollection<ComponentDependency> Dependencies { get; set; } = [];
    public ICollection<FindingComponent> FindingLinks { get; set; } = [];

    public void RecomputeEffectiveClassification() =>
        EffectiveClassification = ClassificationOverride ?? SuggestedClassification;
}

public sealed class ComponentDependency
{
    public Guid ComponentId { get; set; }
    public Guid PackageId { get; set; }
    public bool IsTransitive { get; set; }
    public bool? IsDev { get; set; }
    /// <summary>Shortest transitive introduction chain from this component manifest to this package, when available.</summary>
    public string[]? DependencyPath { get; set; }
    public Guid LastSeenScanId { get; set; }

    public ProjectComponent Component { get; set; } = null!;
    public Package Package { get; set; } = null!;
    public Scan LastSeenScan { get; set; } = null!;
}

public sealed class FindingComponent
{
    public Guid FindingId { get; set; }
    public Guid ComponentId { get; set; }
    public bool IsDirect { get; set; }

    public Finding Finding { get; set; } = null!;
    public ProjectComponent Component { get; set; } = null!;
}
