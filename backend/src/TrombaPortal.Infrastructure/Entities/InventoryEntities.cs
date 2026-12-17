namespace TrombaPortal.Infrastructure.Entities;

public sealed class ProjectGroup
{
    public Guid Id { get; set; }
    public string Slug { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string? Description { get; set; }
    public DateTimeOffset CreatedAt { get; set; }

    public ICollection<Project> Projects { get; set; } = [];
}

public sealed class Project
{
    public Guid Id { get; set; }
    public string Slug { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string DefaultBranch { get; set; } = "main";
    public string? RepositoryUrl { get; set; }
    public Guid? GroupId { get; set; }
    public string? OwnerTeam { get; set; }
    public string? OwnerEmail { get; set; }
    public ProjectCriticalityTier CriticalityTier { get; set; } = ProjectCriticalityTier.Tier2;
    public string TagsJson { get; set; } = "[]";
    public bool IsArchived { get; set; }
    public DateTimeOffset? ArchivedAt { get; set; }
    public DateTimeOffset? LastScanAt { get; set; }
    public DateTimeOffset CreatedAt { get; set; }

    public ProjectGroup? Group { get; set; }
    public ICollection<Scan> Scans { get; set; } = [];
    public ICollection<ProjectDependency> Dependencies { get; set; } = [];
    public ICollection<Finding> Findings { get; set; } = [];
}

public sealed class Scan
{
    public Guid Id { get; set; }
    public Guid ProjectId { get; set; }
    public string Branch { get; set; } = string.Empty;
    public string CommitSha { get; set; } = string.Empty;
    public ScanSource Source { get; set; }
    public DateTimeOffset ScannedAt { get; set; }
    public string SummaryJson { get; set; } = "{}";

    public Project Project { get; set; } = null!;
}

public sealed class Package
{
    public Guid Id { get; set; }
    public string Ecosystem { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string Version { get; set; } = string.Empty;
    public string? License { get; set; }

    public ICollection<ProjectDependency> ProjectDependencies { get; set; } = [];
    public ICollection<Finding> Findings { get; set; } = [];
}

public sealed class ProjectDependency
{
    public Guid ProjectId { get; set; }
    public Guid PackageId { get; set; }
    public bool IsTransitive { get; set; }
    public Guid LastSeenScanId { get; set; }

    public Project Project { get; set; } = null!;
    public Package Package { get; set; } = null!;
    public Scan LastSeenScan { get; set; } = null!;
}

public sealed class Finding
{
    public Guid Id { get; set; }
    public Guid ProjectId { get; set; }
    public Guid PackageId { get; set; }
    public FindingType Type { get; set; }
    public string ExternalId { get; set; } = string.Empty;
    public FindingSeverity Severity { get; set; }
    public string? FixedVersion { get; set; }
    public decimal? EpssScore { get; set; }
    public bool IsKev { get; set; }
    public FindingStatus Status { get; set; }
    public DateTimeOffset FirstSeenAt { get; set; }
    public DateTimeOffset LastSeenAt { get; set; }
    public string? WorkItemId { get; set; }

    // Static reachability from the latest default-branch scan. Information only: severity, SLA, health score,
    // alerts and policy never read it, and a KEV finding is never treated as lower risk because of it.
    public ReachabilityStatus? Reachability { get; set; }
    public ReachabilityLevel? ReachabilityLevel { get; set; }
    public string[]? ReachabilitySymbols { get; set; }
    /// <summary>Human-readable evidence from the CLI, for example the call chain from first-party code.</summary>
    public string[]? ReachabilityEvidence { get; set; }
    public string? ReachabilityReason { get; set; }

    public Project Project { get; set; } = null!;
    public Package Package { get; set; } = null!;
}
