using System.Security.Claims;
using TrombaPortal.Infrastructure.Security;

namespace TrombaPortal.Api.Auth;

/// <summary>
/// The signed-in caller. <c>User</c>, <c>Roles</c>, <c>AuthScheme</c> and <c>DevAuthEnabled</c> predate local accounts and keep their meaning.
/// </summary>
public sealed record CurrentUserResponse(
    string User,
    IReadOnlyList<string> Roles,
    string AuthScheme,
    bool DevAuthEnabled,
    string? Email = null,
    string? DisplayName = null,
    bool MustChangePassword = false,
    string? AuthMode = null)
{
    public static CurrentUserResponse From(ClaimsPrincipal user, AuthOptions options, IHostEnvironment env)
    {
        var name = user.Identity?.Name ?? user.FindFirstValue(ClaimTypes.NameIdentifier) ?? "unknown";
        var roles = user.FindAll(ClaimTypes.Role)
            .Concat(user.FindAll("roles"))
            .Select(c => c.Value)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
        var authScheme = user.FindFirstValue(AuthClaimTypes.AuthScheme)
            ?? user.Identity?.AuthenticationType
            ?? "Unknown";

        return new CurrentUserResponse(
            User: name,
            Roles: roles,
            AuthScheme: authScheme,
            DevAuthEnabled: options.IsDevAuthActive(env),
            Email: user.FindFirstValue(ClaimTypes.Email),
            DisplayName: user.FindFirstValue(AuthClaimTypes.DisplayName),
            MustChangePassword: string.Equals(user.FindFirstValue(AuthClaimTypes.MustChangePassword), "true", StringComparison.Ordinal),
            AuthMode: options.ResolveMode(env).ToString());
    }
}
