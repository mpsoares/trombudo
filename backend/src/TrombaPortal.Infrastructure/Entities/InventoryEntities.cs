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

/// <summary>Who makes the software of a project.</summary>
public enum ProjectOrigin
{
    FirstParty,
    /// <summary>A vendor makes it and supplies the SBOM.</summary>
    ThirdParty
}

public sealed class Project
{
    public Guid Id { get; set; }
    public string Slug { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string DefaultBranch { get; set; } = "main";

    /// <summary>
    /// Branches whose scans may move this project's baseline (its dependency list, findings and assessment). Set in project setup;
    /// a client never changes it. <see cref="DefaultBranch"/> is always protected, whether or not it is listed here.
    /// </summary>
    public string[] ProtectedBranches { get; set; } = [];

    public string? RepositoryUrl { get; set; }
    public Guid? GroupId { get; set; }
    public string? OwnerTeam { get; set; }
    public string? OwnerEmail { get; set; }
    public ProjectOrigin Origin { get; set; }
    public string? VendorName { get; set; }
    /// <summary>Never part of an exported SBOM or VEX document.</summary>
    public string? VendorContactEmail { get; set; }
    public string? VendorProductVersion { get; set; }
    public ProjectCriticalityTier CriticalityTier { get; set; } = ProjectCriticalityTier.Tier2;
    public string TagsJson { get; set; } = "[]";
    public bool SlaIncludesNonProduction { get; set; }
    public bool IsArchived { get; set; }
    public DateTimeOffset? ArchivedAt { get; set; }
    public DateTimeOffset? LastScanAt { get; set; }
    public DateTimeOffset CreatedAt { get; set; }

    // What the assessment behind the current baseline (the latest default-branch scan) said about itself. Null when the CLI did
    // not report one, which is different from Complete. Information plus one guard: while it is incomplete, findings that a scan
    // did not list are held open instead of resolved.
    public AssessmentStatus? BaselineAssessmentStatus { get; set; }
    /// <summary><c>full</c>, <c>filtered</c> or <c>split</c>.</summary>
    public string? BaselineReportView { get; set; }
    public Guid? BaselineScanId { get; set; }

    public ProjectGroup? Group { get; set; }
    public ICollection<Scan> Scans { get; set; } = [];
    public ICollection<ProjectDependency> Dependencies { get; set; } = [];
    public ICollection<Finding> Findings { get; set; } = [];
    public ICollection<ProjectComponent> Components { get; set; } = [];

    /// <summary>The default branch first, then the other protected branches, without duplicates.</summary>
    public string[] EffectiveProtectedBranches() =>
        [DefaultBranch, .. ProtectedBranches.Where(b => !string.Equals(b, DefaultBranch, StringComparison.Ordinal))];

    public bool IsProtectedBranch(string branch) =>
        string.Equals(branch, DefaultBranch, StringComparison.Ordinal) || Array.IndexOf(ProtectedBranches, branch) >= 0;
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

    // Assessment metadata from the CLI report (metadata.assessmentId, sourceRevision, reportView, and the top-level
    // assessmentStatus). All null for scans from older clients and for Active Scanning, which copies its inventory's status.
    public string? AssessmentId { get; set; }
    public string? SourceRevision { get; set; }
    public AssessmentStatus? AssessmentStatus { get; set; }
    /// <summary><c>full</c>, <c>filtered</c> or <c>split</c>.</summary>
    public string? ReportViewKind { get; set; }
    public int? ReportViewTotal { get; set; }
    public int? ReportViewVisible { get; set; }
    public string[]? ReportViewFilters { get; set; }
    public string? ReportViewSplitKey { get; set; }
    /// <summary>Repository-relative scan target root; null for legacy scans without component payloads.</summary>
    public string? ScanRoot { get; set; }
    public int? ComponentCount { get; set; }

    // Provenance for scans created by SBOM import (ScanSource.SbomImport); all null for CLI and active scans.
    public string? ImportFormat { get; set; }
    public string? ImportSpecVersion { get; set; }
    public string? ImportSha256 { get; set; }
    public string? ImportFileName { get; set; }
    public string? ImportGenerator { get; set; }

    public Project Project { get; set; } = null!;
}

/// <summary>
/// What one uploaded scan found, kept so scans can be compared later: <see cref="Finding"/> holds only the current state of the
/// protected branches. One row per scan, apart from <see cref="Scan"/> so reading scans does not load it. A scan without a row
/// has no list (older scans, Active Scanning, SBOM imports), which is not the same as an empty one.
/// </summary>
public sealed class ScanFindingList
{
    public Guid ScanId { get; set; }
    public string FindingsJson { get; set; } = "[]";
}

public sealed class Package
{
    public Guid Id { get; set; }
    public string Ecosystem { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string Version { get; set; } = string.Empty;
    public string? License { get; set; }
    /// <summary>Set to <c>registry</c> when <see cref="License"/> was filled by PackageHealthSync; null when supplied by CLI/SBOM ingest.</summary>
    public string? LicenseSource { get; set; }
    /// <summary>
    /// The license a <see cref="LicenseIdentificationRule"/> assigns to this package. Kept next to <see cref="License"/>, never over
    /// it: it counts only while no license is known (<see cref="Governance.EffectiveLicense"/>).
    /// </summary>
    public string? IdentifiedLicense { get; set; }
    public Guid? IdentificationRuleId { get; set; }

    public ICollection<ProjectDependency> ProjectDependencies { get; set; } = [];
    public ICollection<Finding> Findings { get; set; } = [];
    public PackageHealth? Health { get; set; }
    public PackageScore? Score { get; set; }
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

    // Where and how the package is used, from the latest default-branch scan. Information only: the health score, SLA, alerts and
    // policy never read these. Scope is derived by AssessmentRules.Classify, so an unclassified package is Production.
    /// <summary>True for build-time only packages. Null when the CLI could not tell.</summary>
    public bool? IsDev { get; set; }
    /// <summary>True when every use of the package is in a test project.</summary>
    public bool IsTestProject { get; set; }
    /// <summary>True when the team excluded the package in the CLI. Active Scanning still checks it.</summary>
    public bool IsExcluded { get; set; }
    /// <summary>The CLI exclude pattern that matched.</summary>
    public string? ExcludedBy { get; set; }
    /// <summary>Integrity digests read from the lockfile, as <c>SHA-512:hex</c>. Stored per project, never on the shared package.</summary>
    public string[]? Hashes { get; set; }
    /// <summary>Shortest transitive introduction chain from manifest/subject root to this package, when available.</summary>
    public string[]? DependencyPath { get; set; }

    /// <summary>Canonical compliance obligations, for example attribution or disclose-source. Null when the scan sent none.</summary>
    public string[]? Obligations { get; set; }

    /// <summary>
    /// SHA-256 of the upstream LICENSE text this project's scan uploaded, in <c>license_texts</c>. It lives here and not on
    /// <see cref="Package"/> on purpose: <c>packages</c> is shared by every project, so a pointer there would let one project's
    /// API key change the text another project's third-party notices report prints.
    /// </summary>
    public string? LicenseTextSha256 { get; set; }
    /// <summary>SHA-256 of the upstream NOTICE text this project's scan uploaded, in <c>license_texts</c>.</summary>
    public string? NoticeTextSha256 { get; set; }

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
    /// <summary>Null for a license finding, for one without a severity, and for a severity from before this was recorded.</summary>
    public FindingSeveritySource? SeveritySource { get; set; }
    /// <summary>Short advisory description (max 500 chars), populated from CLI upload or OSV/NVD hydration.</summary>
    public string? Summary { get; set; }
    /// <summary>Numeric CVSS base score (0.0–10.0), populated from CLI upload or OSV/NVD hydration.</summary>
    public decimal? CvssScore { get; set; }
    public string? FixedVersion { get; set; }
    public decimal? EpssScore { get; set; }
    public bool IsKev { get; set; }
    public FindingStatus Status { get; set; }
    public DateTimeOffset FirstSeenAt { get; set; }
    public DateTimeOffset LastSeenAt { get; set; }
    public string? WorkItemId { get; set; }
    public string? WorkItemProvider { get; set; }
    public long? WorkItemRepositoryId { get; set; }
    /// <summary>Null when the original destination of an older ticket is not known.</summary>
    public string? WorkItemUrl { get; set; }
    /// <summary>The advisory's other IDs, from the latest scan that listed this finding. An approved suppression may name any of them.</summary>
    public string[] Aliases { get; set; } = [];

    // Only an explicit non-KEV SLA rule may use the static reachability verdict.
    public ReachabilityStatus? Reachability { get; set; }
    public ReachabilityLevel? ReachabilityLevel { get; set; }
    public string[]? ReachabilitySymbols { get; set; }
    /// <summary>Human-readable evidence from the CLI, for example the call chain from first-party code.</summary>
    public string[]? ReachabilityEvidence { get; set; }
    public string? ReachabilityReason { get; set; }
    /// <summary>The commit the verdict was reached on. A later scan of a different commit that brings no verdict clears the verdict.</summary>
    public string? ReachabilitySourceRevision { get; set; }
    public DateTimeOffset? ReachabilityAnalyzedAt { get; set; }

    /// <summary>
    /// True while the latest default-branch assessment was incomplete and did not list this finding. It is held open rather than
    /// resolved because that scan could not show it was fixed. Cleared when a scan lists it again or a complete scan resolves it.
    /// </summary>
    public bool IsUnconfirmed { get; set; }
    /// <summary>True when the finding has at least one active component link and every linked component is Test or DevOnly.</summary>
    public bool IsNonProduction { get; set; }
    /// <summary>Timestamp when the finding started counting toward SLA (set on creation or excluded → counted transition).</summary>
    public DateTimeOffset? SlaCountedSince { get; set; }

    public Project Project { get; set; } = null!;
    public Package Package { get; set; } = null!;
    public ICollection<FindingComponent> Components { get; set; } = [];
}
