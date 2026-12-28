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

    public static bool CanDecide(this ClaimsPrincipal user, SuppressionTargetType type) =>
        CanDecide(type, user.CanDecideLicenses(), user.CanDecideAppSec());

    // The same for a stored account that is not signed in.

    public static bool CanDecideLicenses(this UserRole role) => role is UserRole.LicenseAuditor or UserRole.Auditor or UserRole.Admin;

    public static bool CanDecideAppSec(this UserRole role) => role is UserRole.AppSecAuditor or UserRole.Auditor or UserRole.Admin;

    public static bool CanDecide(this UserRole role, SuppressionTargetType type) => CanDecide(type, role.CanDecideLicenses(), role.CanDecideAppSec());

    /// <summary>A package suppression hides vulnerability and license findings, so it needs both areas.</summary>
    private static bool CanDecide(SuppressionTargetType type, bool licenses, bool appSec) => type switch
    {
        SuppressionTargetType.Cve => appSec,
        SuppressionTargetType.License => licenses,
        SuppressionTargetType.Package => appSec && licenses,
        _ => throw new ArgumentOutOfRangeException(nameof(type), type, "No area decides on this target type.")
    };
}
