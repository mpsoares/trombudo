namespace TrombaPortal.Infrastructure.Entities;

public enum SystemAdvisoryStatus
{
    New = 0,
    Acknowledged = 1,
    Dismissed = 2,
    TicketCreated = 3
}

/// <summary>
/// A keyword rule for infrastructure and system products (Keycloak, IIS, AKS, PostgreSQL) that are not
/// package dependencies. Matches never touch findings, so health and SLA metrics stay unaffected.
/// </summary>
public sealed class WatchlistRule
{
    public Guid Id { get; set; }
    public string Keyword { get; set; } = string.Empty;
    public FindingSeverity MinSeverity { get; set; } = FindingSeverity.High;
    public bool RequireKev { get; set; }
    public bool NotifyTeams { get; set; }
    public bool CreateWorkItem { get; set; }
    public string? TargetAreaPath { get; set; }
    public string? TargetTags { get; set; }
    public bool IsEnabled { get; set; } = true;
    public string CreatedBy { get; set; } = string.Empty;
    public DateTimeOffset CreatedAt { get; set; }
    public string UpdatedBy { get; set; } = string.Empty;
    public DateTimeOffset UpdatedAt { get; set; }
}

/// <summary>An external advisory (CVE or GHSA) that matched a watchlist rule. One row per ExternalId.</summary>
public sealed class SystemAdvisory
{
    public Guid Id { get; set; }
    public string ExternalId { get; set; } = string.Empty;
    public string Title { get; set; } = string.Empty;
    public string? Summary { get; set; }
    public string? Vendor { get; set; }
    public string? Product { get; set; }
    public FindingSeverity Severity { get; set; }
    public decimal? CvssScore { get; set; }
    public bool IsKev { get; set; }
    public string Source { get; set; } = string.Empty;
    public DateTimeOffset? PublishedAt { get; set; }
    public SystemAdvisoryStatus Status { get; set; } = SystemAdvisoryStatus.New;
    public string? Notes { get; set; }
    public string? WorkItemId { get; set; }
    public string? WorkItemUrl { get; set; }
    public Guid? MatchedRuleId { get; set; }
    public string MatchedKeyword { get; set; } = string.Empty;
    public DateTimeOffset? TeamsNotifiedAt { get; set; }
    public DateTimeOffset FirstSeenAt { get; set; }
    public DateTimeOffset LastSeenAt { get; set; }
    public string UpdatedBy { get; set; } = string.Empty;
    public DateTimeOffset UpdatedAt { get; set; }

    public WatchlistRule? MatchedRule { get; set; }
}
