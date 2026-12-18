namespace TrombaPortal.Modules.Ingestion.Services;

/// <summary>
/// A package as the portal keys it: ecosystem in lower case, name and version trimmed. Scan ingestion and the reachability upload
/// both build their keys here so a package can never be spelled two ways on its way to the same finding.
/// </summary>
public readonly record struct PackageKey(string Ecosystem, string Name, string Version)
{
    public static PackageKey Normalize(string ecosystem, string name, string version) =>
        new(ecosystem.Trim().ToLowerInvariant(), name.Trim(), version.Trim());
}
