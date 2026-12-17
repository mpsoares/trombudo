namespace TrombaPortal.Infrastructure.Entities;

public enum ScanSource
{
    CI = 0,
    ActiveScan = 1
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

public enum LicenseDecision
{
    Approved = 0,
    ReviewRequired = 1,
    Denied = 2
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
