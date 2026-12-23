namespace TrombaPortal.Infrastructure.Entities;

/// <summary>Says which license the packages a pattern matches have, for packages that do not declare one.</summary>
public sealed class LicenseIdentificationRule
{
    public Guid Id { get; set; }
    public string Ecosystem { get; set; } = string.Empty;
    public string NamePattern { get; set; } = string.Empty;
    /// <summary>An exact version, a numeric prefix ending in <c>.*</c>, or null for every version.</summary>
    public string? VersionPattern { get; set; }
    public string LicenseId { get; set; } = string.Empty;
    public LicenseCategory Category { get; set; }
    public string Reason { get; set; } = string.Empty;
    public string? Reference { get; set; }
    public string CreatedBy { get; set; } = string.Empty;
    public DateTimeOffset CreatedAt { get; set; }
}

/// <summary>An auditor's decision on a package: one version, every version, or every package a pattern matches.</summary>
public sealed class PackageDecision
{
    public Guid Id { get; set; }
    /// <summary>Null for every project.</summary>
    public Guid? ProjectId { get; set; }
    public string Ecosystem { get; set; } = string.Empty;
    public string NamePattern { get; set; } = string.Empty;
    /// <summary>An exact version, a numeric prefix ending in <c>.*</c>, or null for every version.</summary>
    public string? VersionPattern { get; set; }
    public PackageDecisionKind Decision { get; set; }
    /// <summary>The effective licenses the reviewer saw. An approval applies only to packages that still have one of them.</summary>
    public string[] LicensesAtReview { get; set; } = [];
    public string? Notes { get; set; }
    public string? EvidenceRef { get; set; }
    public string ReviewedBy { get; set; } = string.Empty;
    public DateTimeOffset ReviewedAt { get; set; }
    /// <summary>Set when the decision was revoked or replaced. The row stays as history.</summary>
    public DateTimeOffset? RevokedAt { get; set; }
    public string? RevokedBy { get; set; }

    public Project? Project { get; set; }
}
