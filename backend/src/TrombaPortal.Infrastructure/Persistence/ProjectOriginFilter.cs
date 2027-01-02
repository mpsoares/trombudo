using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Infrastructure.Persistence;

/// <summary>The <c>origin</c> and <c>vendor</c> filters.</summary>
public static class ProjectOriginFilter
{
    /// <summary>Null when the value is valid or absent.</summary>
    public static Dictionary<string, string[]>? Validate(string? origin) =>
        string.IsNullOrWhiteSpace(origin) || Parse(origin) is not null ? null
            : new() { ["origin"] = ["origin must be first-party or third-party."] };

    public static IQueryable<Project> OfOrigin(this IQueryable<Project> projects, string? origin, string? vendor) =>
        projects.OfOrigin(Parse(origin), vendor);

    public static IQueryable<Project> OfOrigin(this IQueryable<Project> projects, ProjectOrigin? origin, string? vendor)
    {
        if (origin is { } wanted) projects = projects.Where(p => p.Origin == wanted);
        if (string.IsNullOrWhiteSpace(vendor)) return projects;
        var pattern = $"%{vendor.Trim().Replace("\\", "\\\\").Replace("%", "\\%").Replace("_", "\\_")}%";
        return projects.Where(p => p.VendorName != null && EF.Functions.ILike(p.VendorName, pattern, "\\"));
    }

    private static ProjectOrigin? Parse(string? origin) => origin?.Trim().ToLowerInvariant() switch
    {
        "first-party" => ProjectOrigin.FirstParty,
        "third-party" => ProjectOrigin.ThirdParty,
        _ => null
    };
}
