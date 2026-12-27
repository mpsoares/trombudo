namespace TrombaPortal.Infrastructure.Entities;

public enum ScanSource
{
    CI = 0,
    ActiveScan = 1,
    SbomImport = 2
}

public enum FindingType
{
    Vulnerability = 0,
    License = 1
}

public enum FindingSeverity
{
    Unknown = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4
}

/// <summary>Who rated a finding.</summary>
public enum FindingSeveritySource
{
    /// <summary>An uploaded report.</summary>
    Report = 0,
    /// <summary>OSV or a GitHub advisory.</summary>
    Advisory = 1,
    Nvd = 2
}

public enum FindingStatus
{
    Open = 0,
    Suppressed = 1,
    Resolved = 2
}

/// <summary>
/// Static reachability verdict from the Tromba CLI. Declared in rollup order, so a higher value wins when one
/// finding has several locations. A finding that was never analysed has no verdict at all (null), which is not the same as Unknown.
/// </summary>
public enum ReachabilityStatus
{
    Unreachable = 1,
    Unknown = 2,
    PackageReachable = 3,
    Reachable = 4
}

/// <summary>How precisely a verdict was reached: down to the vulnerable symbol, or only that the package is used.</summary>
public enum ReachabilityLevel
{
    Package = 0,
    Symbol = 1
}

/// <summary>
/// What the Tromba CLI decided when a license curation rule (an override in <c>.tromba/config.yaml</c> or a catalog) met a package.
/// <c>Curated</c>: the rule filled in a missing or unknown license. <c>Preserved</c>: the package's own declaration already
/// matched the rule. <c>Conflict</c>: two rules of equal priority disagreed, or the declared license differs from the rule, so
/// the detected license was kept. <c>Overdue</c> and <c>Expired</c>: the rule's review date or expiry had passed at scan time,
/// so it was not applied.
/// </summary>
public enum LicenseCurationStatus
{
    Curated = 0,
    Preserved = 1,
    Conflict = 2,
    Overdue = 3,
    Expired = 4
}

/// <summary>
/// How completely a Tromba CLI assessment covered its target. <c>Partial</c>: something could not be assessed (a project that
/// would not resolve, an advisory source that was down). <c>Failed</c>: the assessment could not be trusted at all. Neither is
/// "no findings".
/// </summary>
public enum AssessmentStatus
{
    Complete = 0,
    Partial = 1,
    Failed = 2
}

/// <summary>Where a dependency is used. A test project wins over dev-only; anything the CLI did not classify is Production.</summary>
public enum DependencyScope
{
    Production = 0,
    Dev = 1,
    Test = 2
}

public enum LicenseDecision
{
    Approved = 0,
    ReviewRequired = 1,
    Denied = 2
}

// No member is 0, so a request that leaves the decision out can never pass as one.
public enum PackageDecisionKind
{
    Approved = 1,
    Denied = 2
}

/// <summary>What an identified license commits the company to. Information for reviewers; it never decides anything.</summary>
public enum LicenseCategory
{
    Proprietary = 1,
    Permissive = 2,
    WeakCopyleft = 3,
    StrongCopyleft = 4
}

public enum SuppressionTargetType
{
    Cve = 0,
    Package = 1,
    License = 2
}

public enum SuppressionReasonType
{
    FalsePositive = 0,
    NotExploitable = 1,
    Mitigated = 2,
    Temporary = 3
}

public enum SuppressionStatus
{
    Pending = 0,
    Approved = 1,
    Rejected = 2,
    Expired = 3
}

public enum ProjectCriticalityTier
{
    Tier1 = 0,
    Tier2 = 1,
    Tier3 = 2,
    Experimental = 3
}

public enum PackageHealthSignal
{
    Deprecated = 0,
    Unlisted = 1,
    Abandoned = 2,
    Typosquat = 3
}

public enum PackageRegistryStatus
{
    Ok = 0,
    NotFound = 1,
    VersionNotFound = 2,
    Error = 3
}

public enum ComponentKind
{
    DotnetProject = 0,
    NpmPackage = 1,
    NuGetPackagesConfig = 2,
    Other = 3,
    Unattributed = 4
}

public enum ComponentClassification
{
    Production = 0,
    Test = 1,
    DevOnly = 2
}

public enum ComponentStatus
{
    Active = 0,
    Removed = 1
}
