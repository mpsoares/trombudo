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

    /// <summary>SHA-256 of the normalized upstream LICENSE text, in <c>license_texts</c>. Kept when a later scan sends none.</summary>
    public string? LicenseTextSha256 { get; set; }
    /// <summary>SHA-256 of the normalized upstream NOTICE text, in <c>license_texts</c>.</summary>
    public string? NoticeTextSha256 { get; set; }

    public ICollection<ProjectDependency> ProjectDependencies { get; set; } = [];
    public ICollection<Finding> Findings { get; set; } = [];
}

public sealed class ProjectDependency
{
    public Guid ProjectId { get; set; }
    public Guid PackageId { get; set; }
    public bool IsTransitive { get; set; }
    public Guid LastSeenScanId { get; set; }

    // License compliance evidence from the latest default-branch scan of this project. It replaces the previous scan's evidence,
    // so a curation rule that was removed or fixed cannot keep showing. Information only: no score, SLA, alert or policy reads it.

    /// <summary>The license the scan reported for this project (after curation). <see cref="Package.License"/> is shared by every project.</summary>
    public string? License { get; set; }
    /// <summary>Where the CLI found the license metadata, for example lockfile, nuspec, node_modules, license-file, registry or config.</summary>
    public string? LicenseSource { get; set; }
    /// <summary>Canonical compliance obligations, for example attribution or disclose-source. Null when the scan sent none.</summary>
    public string[]? Obligations { get; set; }

    public LicenseCurationStatus? CurationStatus { get; set; }
    public string? CurationDetectedLicense { get; set; }
    public string? CurationDetectedSource { get; set; }
    /// <summary>The rule's package selector, for example <c>nuget:DevExpress.*</c>, or the competing rules for a conflict.</summary>
    public string? CurationRule { get; set; }
    public string? CurationRuleVersion { get; set; }
    public string? CurationCatalog { get; set; }
    public string? CurationReplacement { get; set; }
    /// <summary><c>unknown-only</c> or <c>always</c>.</summary>
    public string? CurationWhen { get; set; }
    /// <summary>Reviewer notes. May hold internal text; the third-party notices report never includes them.</summary>
    public string? CurationReason { get; set; }
    public string? CurationAuthor { get; set; }
    public string? CurationReference { get; set; }
    /// <summary>Inclusive UTC calendar date. Once it passes the CLI stops applying the rule.</summary>
    public DateOnly? CurationReviewBy { get; set; }
    /// <summary>Inclusive UTC calendar date. Once it passes the CLI stops applying the rule.</summary>
    public DateOnly? CurationExpires { get; set; }

    public Project Project { get; set; } = null!;
    public Package Package { get; set; } = null!;
    public Scan LastSeenScan { get; set; } = null!;
}

/// <summary>
/// Upstream LICENSE or NOTICE text, stored once per distinct content. The key is the SHA-256 of the text after line endings
/// are normalized, computed by the portal and never taken from the client.
/// </summary>
public sealed class LicenseText
{
    public string Sha256 { get; set; } = string.Empty;
    public string Content { get; set; } = string.Empty;
    public int SizeBytes { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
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
