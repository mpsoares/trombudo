namespace TrombaPortal.Modules.Ingestion.Contracts;

/// <summary>Admin view of a project's README badges. The token is only returned to Admins.</summary>
/// <param name="Slug">The project slug used in the badge URL.</param>
/// <param name="Token">Null while badges are disabled.</param>
public sealed record BadgeSettingsResponse(
    bool Enabled,
    string Slug,
    string? Token,
    DateTimeOffset? EnabledAt,
    DateTimeOffset? RotatedAt);
