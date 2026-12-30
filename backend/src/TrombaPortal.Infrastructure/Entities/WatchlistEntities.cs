namespace TrombaPortal.Infrastructure.Entities;

public enum SystemAdvisoryStatus
{
    New = 0,
    Acknowledged = 1,
    Dismissed = 2,
    TicketCreated = 3
}

public enum WatchlistSource
{
    Nvd = 0,
    Euvd = 1,
    CisaKev = 2,
    EnisaKev = 3
}

public enum SystemAdvisoryVersionMatch
{
    NotScoped = 0,
    Confirmed = 1,
    Unconfirmed = 2
}

/// <summary>
/// A keyword rule for infrastructure and system products (Keycloak, IIS, AKS, PostgreSQL) that are not
/// package dependencies. Matches never touch findings, so health and SLA metrics stay unaffected.
/// </summary>
public sealed class WatchlistRule
{
    public Guid Id { get; set; }
    public string Keyword { get; set; } = string.Empty;
    public string? Vendor { get; set; }
    public string? Product { get; set; }
    public string? VersionScope { get; set; }
    public FindingSeverity MinSeverity { get; set; } = FindingSeverity.High;
    public bool RequireKev { get; set; }
    public bool CreateWorkItem { get; set; }
    public string? TargetAreaPath { get; set; }
    public string? TargetTags { get; set; }
    public bool IsEnabled { get; set; } = true;
    public DateTimeOffset StartedAt { get; set; }
    public string CreatedBy { get; set; } = string.Empty;
    public DateTimeOffset CreatedAt { get; set; }
    public string UpdatedBy { get; set; } = string.Empty;
    public DateTimeOffset UpdatedAt { get; set; }

    public ICollection<WatchlistSyncState> SyncStates { get; set; } = new List<WatchlistSyncState>();
}

/// <summary>Per-rule, per-source sync high-water mark and latest error for <see cref="WatchlistRule"/>.</summary>
public sealed class WatchlistSyncState
{
    public Guid RuleId { get; set; }
    public WatchlistSource Source { get; set; }
    public DateTimeOffset? LastSucceededAt { get; set; }
    public string? LastError { get; set; }
    public DateTimeOffset? LastErrorAt { get; set; }

    public WatchlistRule Rule { get; set; } = null!;
}

/// <summary>An external advisory (CVE, GHSA, or EUVD) that matched a watchlist rule. One row per ExternalId.</summary>
public sealed class SystemAdvisory
{
    public Guid Id { get; set; }
    public string ExternalId { get; set; } = string.Empty;
    public string[] Aliases { get; set; } = [];
    public string Title { get; set; } = string.Empty;
    public string? Summary { get; set; }
    public string? Vendor { get; set; }
    public string? Product { get; set; }
    public string? AffectedVersions { get; set; }
    public SystemAdvisoryVersionMatch VersionMatch { get; set; } = SystemAdvisoryVersionMatch.NotScoped;
    public FindingSeverity Severity { get; set; }
    public decimal? CvssScore { get; set; }
    public bool IsKev { get; set; }
    public DateTimeOffset? ExploitedSince { get; set; }
    public string[] Sources { get; set; } = [];
    public DateTimeOffset? PublishedAt { get; set; }
    public SystemAdvisoryStatus Status { get; set; } = SystemAdvisoryStatus.New;
    public string? Notes { get; set; }
    public string? WorkItemId { get; set; }
    public string? WorkItemUrl { get; set; }
    public string? WorkItemProvider { get; set; }
    public long? WorkItemRepositoryId { get; set; }
    public Guid? MatchedRuleId { get; set; }
    public string MatchedKeyword { get; set; } = string.Empty;
    public DateTimeOffset FirstSeenAt { get; set; }
    public DateTimeOffset LastSeenAt { get; set; }
    public string UpdatedBy { get; set; } = string.Empty;
    public DateTimeOffset UpdatedAt { get; set; }

    public WatchlistRule? MatchedRule { get; set; }
}
