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
