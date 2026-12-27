namespace TrombaPortal.Infrastructure.Entities;

/// <summary>Whether a product falls under the EU Cyber Resilience Act.</summary>
public enum ProductScope { Undecided, InScope, OutOfScope }

/// <summary>Something the company sells. It can consist of several projects, and a project can be part of several products.</summary>
public sealed class Product
{
    public Guid Id { get; set; }
    public string Name { get; set; } = string.Empty;
    public string Manufacturer { get; set; } = string.Empty;
    public ProductScope Scope { get; set; }
    public string? ScopeReason { get; set; }
    /// <summary>ISO codes of the EU countries where the product is available, as far as the company knows.</summary>
    public string[] MemberStates { get; set; } = [];
    public DateTimeOffset CreatedAt { get; set; }
    public int Version { get; set; }

    public List<ProductProject> Projects { get; set; } = [];
}

public sealed class ProductProject
{
    public Guid ProductId { get; set; }
    public Guid ProjectId { get; set; }

    public Product Product { get; set; } = null!;
    public Project Project { get; set; } = null!;
}

public enum CraCaseKind { ExploitedVulnerability, SevereIncident }

public enum CraCaseStatus { Assessing, Decided, Closed }

public enum CraDecision { Reportable, Voluntary, NotReportable }

/// <summary><c>KnownBefore</c>: the company knew of the exploitation before reporting started on 2026-09-11.</summary>
public enum CraNotReportableReason { NotExploitedInProduct, CodeNotReachable, KnownBefore, ProductOutOfScope, Other }

/// <summary>The first three go to the authorities, in this order.</summary>
public enum CraStep { EarlyWarning, Notification, FinalReport, UsersInformed, MaintainerInformed, FixShared, VulnerabilityPublished }

/// <summary>
/// An exploited vulnerability or a severe incident in one product, with what the law asks for. It describes a hole that may still be
/// open, so its texts never go to logs, the audit log, the outbox or e-mail. Rules: <c>plan/specs/cra.md</c>, section 3.2.
/// </summary>
public sealed class CraCase
{
    public Guid Id { get; set; }
    /// <summary>Generated. The only name of the case that may leave the Compliance page.</summary>
    public int Number { get; set; }
    public Guid ProductId { get; set; }
    public CraCaseKind Kind { get; set; }
    public string Title { get; set; } = string.Empty;
    public string? AdvisoryId { get; set; }
    public CraCaseStatus Status { get; set; }
    public CraDecision? Decision { get; set; }
    public CraNotReportableReason? DecisionReason { get; set; }
    public string? DecisionNote { get; set; }
    /// <summary>When the company was reasonably certain. The deadlines count from here.</summary>
    public DateTimeOffset? AwareAt { get; set; }
    /// <summary>When users of the company's own product could get a fix or a mitigation.</summary>
    public DateTimeOffset? MeasureAvailableAt { get; set; }
    /// <summary>What people typed for the reports, by the name of a <c>CraField</c>.</summary>
    public Dictionary<string, string> Fields { get; set; } = [];
    public DateTimeOffset OpenedAt { get; set; }
    public DateTimeOffset? ClosedAt { get; set; }
    /// <summary>Grows with every change of the case or its steps.</summary>
    public int Version { get; set; }

    public Product Product { get; set; } = null!;
    public List<CraCaseStep> Steps { get; set; } = [];
}

public sealed class CraCaseStep
{
    public Guid CaseId { get; set; }
    public CraStep Step { get; set; }
    public DateTimeOffset? DoneAt { get; set; }
    /// <summary>The number that the reporting platform gave.</summary>
    public string? Reference { get; set; }
    public string? NotDoneReason { get; set; }
    /// <summary>The text as it was submitted.</summary>
    public string? Text { get; set; }
}

/// <summary>One change of a case. Rows are only added.</summary>
public sealed class CraCaseEvent
{
    public Guid Id { get; set; }
    public Guid CaseId { get; set; }
    public DateTimeOffset At { get; set; }
    public string By { get; set; } = string.Empty;
    public string Action { get; set; } = string.Empty;
    public string DetailsJson { get; set; } = "{}";
}

/// <summary>
/// A version of a product that was sold. What it contained never changes afterwards, so only a withdrawal is ever written to it.
/// Rules: <c>plan/specs/cra.md</c>, section 3.3.
/// </summary>
public sealed class Release
{
    public Guid Id { get; set; }
    public Guid ProductId { get; set; }
    public string Version { get; set; } = string.Empty;
    public DateOnly ReleasedOn { get; set; }
    public DateOnly SupportEndsOn { get; set; }
    /// <summary>Why the support is shorter than five years.</summary>
    public string? SupportReason { get; set; }
    public bool IsSubstantialModification { get; set; }
    public DateTimeOffset? WithdrawnAt { get; set; }
    public string? WithdrawnReason { get; set; }
    /// <summary>When the packages were last checked for vulnerabilities. Null before the first check.</summary>
    public DateTimeOffset? CheckedAt { get; set; }
    public string CreatedBy { get; set; } = string.Empty;
    public DateTimeOffset CreatedAt { get; set; }

    public Product Product { get; set; } = null!;
    public List<ReleaseProject> Projects { get; set; } = [];

    /// <summary>The law asks for ten years, or for the support period if that is longer.</summary>
    public static DateOnly KeptUntil(DateOnly releasedOn, DateOnly supportEndsOn) =>
        releasedOn.AddYears(10) is var tenYears && tenYears > supportEndsOn ? tenYears : supportEndsOn;
}

/// <summary>One project in a release. It comes from a scan or from an uploaded SBOM, never from both.</summary>
public sealed class ReleaseProject
{
    public Guid ReleaseId { get; set; }
    public Guid ProjectId { get; set; }
    /// <summary>The baseline that was frozen. Null for an uploaded SBOM.</summary>
    public Guid? ScanId { get; set; }
    public string? CommitSha { get; set; }
    public string? UploadSha256 { get; set; }
    public string? UploadFileName { get; set; }
    /// <summary>The list of packages is known to have gaps, and an Admin accepted that.</summary>
    public bool IsPartial { get; set; }
    /// <summary>The CycloneDX file exactly as it is served. Text and not jsonb, which would rewrite it and break the hash.</summary>
    public string SbomJson { get; set; } = string.Empty;
    /// <summary>Of <see cref="SbomJson"/> in UTF-8.</summary>
    public string SbomSha256 { get; set; } = string.Empty;

    public Release Release { get; set; } = null!;
    public Project Project { get; set; } = null!;
}

public sealed class ReleasePackage
{
    public Guid ReleaseId { get; set; }
    public Guid ProjectId { get; set; }
    public Guid PackageId { get; set; }
    public bool IsTransitive { get; set; }
    /// <summary>True for a package that only builds or tests the product. Null when that is not known.</summary>
    public bool? IsDev { get; set; }
    /// <summary>As it was known then. The license on the shared package can change.</summary>
    public string? License { get; set; }
}

/// <summary>A vulnerability in something that was released. It has no status, because a release cannot be fixed, only followed by another.</summary>
public sealed class ReleaseFinding
{
    public Guid ReleaseId { get; set; }
    public Guid PackageId { get; set; }
    public string AdvisoryId { get; set; } = string.Empty;
    /// <summary>Every known ID of the advisory, <see cref="AdvisoryId"/> included. Signals and cases may use another one.</summary>
    public string[] Ids { get; set; } = [];
    public FindingSeverity Severity { get; set; }
    /// <summary>Stays true, as for the findings of projects.</summary>
    public bool IsKev { get; set; }
    public string? FixedVersion { get; set; }
    public DateTimeOffset FirstSeenAt { get; set; }
    /// <summary>The same as <see cref="Release.CheckedAt"/> while the feeds still report it.</summary>
    public DateTimeOffset LastSeenAt { get; set; }

    public Release Release { get; set; } = null!;
    public Package Package { get; set; } = null!;
}
