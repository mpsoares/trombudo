using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Modules.Scanning.Services.PackageHealth;

public sealed record RegistryVersionMetadata(
    bool IsDeprecated,
    string? DeprecationMessage,
    string[]? DeprecationReasons,
    string? AlternativePackage,
    bool IsUnlisted,
    string? License = null);

public sealed record RegistryPackageMetadata(
    PackageRegistryStatus Status,
    string? LatestVersion = null,
    DateTimeOffset? LatestPublishedAt = null,
    IReadOnlyDictionary<string, RegistryVersionMetadata>? Versions = null,
    IReadOnlySet<string>? TimeVersions = null,
    bool HasUnpublishedFlag = false,
    bool RateLimited = false,
    string? ErrorSummary = null)
{
    public static RegistryPackageMetadata NotFound() => new(PackageRegistryStatus.NotFound);

    public static RegistryPackageMetadata Error(string summary) =>
        new(PackageRegistryStatus.Error, ErrorSummary: TruncateError(summary));

    public static RegistryPackageMetadata HostRateLimited() =>
        new(PackageRegistryStatus.Error, RateLimited: true, ErrorSummary: "HTTP 429 rate limited");

    private static string TruncateError(string value)
    {
        var trimmed = value.Trim();
        return trimmed.Length <= 500 ? trimmed : trimmed[..500];
    }
}

public interface IPackageRegistryClient
{
    Task<RegistryPackageMetadata> FetchAsync(string ecosystem, string packageName, CancellationToken ct);
}
