namespace TrombaPortal.Infrastructure.Entities;

/// <summary>
/// Turns on README badges for one project. The token is a read-only capability embedded in badge URLs,
/// so the row's existence means badges are enabled. Rotating replaces the token and disabling deletes the row.
/// </summary>
public sealed class ProjectBadge
{
    public Guid ProjectId { get; set; }
    public string Token { get; set; } = string.Empty;
    public DateTimeOffset EnabledAt { get; set; }
    public DateTimeOffset? RotatedAt { get; set; }
    public string UpdatedBy { get; set; } = string.Empty;

    public Project Project { get; set; } = null!;
}
