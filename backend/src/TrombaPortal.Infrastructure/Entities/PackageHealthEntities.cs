namespace TrombaPortal.Infrastructure.Entities;

public sealed class PackageHealth
{
    public Guid PackageId { get; set; }
    public PackageRegistryStatus RegistryStatus { get; set; }
    public bool IsDeprecated { get; set; }
    public string? DeprecationMessage { get; set; }
    public string[]? DeprecationReasons { get; set; }
    public string? AlternativePackage { get; set; }
    public bool IsUnlisted { get; set; }
    public string? LatestVersion { get; set; }
    public DateTimeOffset? LatestPublishedAt { get; set; }
    public string? TyposquatOf { get; set; }
    public DateTimeOffset CheckedAt { get; set; }
    public string? LastError { get; set; }

    public Package Package { get; set; } = null!;
}

public sealed class PackageHealthSettings
{
    public Guid Id { get; set; }
    public bool Enabled { get; set; } = true;
    public int AbandonedAfterDays { get; set; } = 730;
    public string? UpdatedBy { get; set; }
    public DateTimeOffset? UpdatedAtUtc { get; set; }
}
