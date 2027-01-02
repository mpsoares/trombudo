namespace TrombaPortal.Infrastructure.Entities;

public enum PackageScoreStatus
{
    Ok,
    /// <summary>At least one pillar has no public data.</summary>
    Partial,
    /// <summary>Not on a public registry, so probably private. Only the security of it is known.</summary>
    NotFound,
    /// <summary>The last lookup failed. The values are from an earlier one, if there was one.</summary>
    Error
}

/// <summary>How a package does on four pillars, 0 to 100. Information only. Rules: <c>plan/specs/sbom-vex-generation.md</c>, section 3.5.</summary>
public sealed class PackageScore
{
    public Guid PackageId { get; set; }
    public PackageScoreStatus Status { get; set; }
    public short? SecurityScore { get; set; }
    public short? ActivityScore { get; set; }
    public short? PopularityScore { get; set; }
    public short? QualityScore { get; set; }
    public short? OverallScore { get; set; }
    /// <summary>The OpenSSF Scorecard of the source repository, 0 to 10.</summary>
    public decimal? ScorecardScore { get; set; }
    public long? MonthlyDownloads { get; set; }
    public int? StarsCount { get; set; }
    public int? ForksCount { get; set; }
    public DateTimeOffset? LatestPublishedAt { get; set; }
    public string? SourceRepoUrl { get; set; }
    public string SourcesJson { get; set; } = "[]";
    /// <summary>A <see cref="PackageScoring.PackageScoreFactors"/>.</summary>
    public string FactorsJson { get; set; } = "{}";
    /// <summary>The last attempt, also when it failed.</summary>
    public DateTimeOffset CheckedAt { get; set; }
    public string? LastError { get; set; }

    public Package Package { get; set; } = null!;
}

public sealed class PackageScoreSettings
{
    public Guid Id { get; set; }
    public bool Enabled { get; set; } = true;
    public bool DepsDevEnabled { get; set; } = true;
    public bool RegistryDownloadsEnabled { get; set; } = true;
    public string? UpdatedBy { get; set; }
    public DateTimeOffset? UpdatedAtUtc { get; set; }
}
