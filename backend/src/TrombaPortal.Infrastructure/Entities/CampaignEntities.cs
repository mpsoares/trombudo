namespace TrombaPortal.Infrastructure.Entities;

public enum UpgradeCampaignStatus
{
    Active = 0,
    Closed = 1
}

/// <summary>
/// A tracked upgrade of one package to a target version. Membership and completion are computed from the
/// current inventory, so the campaign stores only what a person decided.
/// </summary>
public sealed class UpgradeCampaign
{
    public Guid Id { get; set; }
    /// <summary>Lower-case ecosystem, currently <c>npm</c> or <c>nuget</c>.</summary>
    public string Ecosystem { get; set; } = string.Empty;
    /// <summary>Package name with the casing seen in inventory when the campaign was created.</summary>
    public string PackageName { get; set; } = string.Empty;
    /// <summary>Lower-case package name used for matching and for the one-active-campaign rule.</summary>
    public string PackageKey { get; set; } = string.Empty;
    public string TargetVersion { get; set; } = string.Empty;
    public DateOnly DueDate { get; set; }
    public string? Notes { get; set; }
    public UpgradeCampaignStatus Status { get; set; }
    public string CreatedBy { get; set; } = string.Empty;
    public DateTimeOffset CreatedAt { get; set; }
    public string UpdatedBy { get; set; } = string.Empty;
    public DateTimeOffset UpdatedAt { get; set; }
    public DateTimeOffset? ClosedAt { get; set; }
}
