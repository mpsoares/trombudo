using System.Security.Claims;
using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Infrastructure.Security;

/// <summary>The two areas of an auditor, license and appsec, and who decides in them (<c>plan/specs/auditor-roles.md</c>, section 3).</summary>
public static class AuditorAreas
{
    public static bool CanDecideLicenses(this ClaimsPrincipal user) =>
        user.IsInRole(AuthRoles.LicenseAuditor) || user.IsInRole(AuthRoles.Auditor) || user.IsInRole(AuthRoles.Admin);

    public static bool CanDecideAppSec(this ClaimsPrincipal user) =>
        user.IsInRole(AuthRoles.AppSecAuditor) || user.IsInRole(AuthRoles.Auditor) || user.IsInRole(AuthRoles.Admin);

    /// <summary>A package suppression hides vulnerability and license findings, so it needs both areas.</summary>
    public static bool CanDecide(this ClaimsPrincipal user, SuppressionTargetType type) => type switch
    {
        SuppressionTargetType.Cve => user.CanDecideAppSec(),
        SuppressionTargetType.License => user.CanDecideLicenses(),
        SuppressionTargetType.Package => user.CanDecideAppSec() && user.CanDecideLicenses(),
        _ => throw new ArgumentOutOfRangeException(nameof(type), type, "No area decides on this target type.")
    };
}
