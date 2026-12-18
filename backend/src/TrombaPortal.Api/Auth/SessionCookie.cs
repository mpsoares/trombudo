using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;

namespace TrombaPortal.Api.Auth;

public static class SessionCookie
{
    public const string Name = "tromba.session";

    public static ClaimsPrincipal CreatePrincipal(User user)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, user.Id.ToString()),
            new(ClaimTypes.Name, user.Email),
            new(ClaimTypes.Email, user.Email),
            new(ClaimTypes.Role, user.Role.ToString()),
            new(AuthClaimTypes.DisplayName, user.DisplayName),
            new(AuthClaimTypes.AuthScheme, AuthSchemes.Session),
            new(AuthClaimTypes.SecurityStamp, user.SecurityStamp),
            new(AuthClaimTypes.MustChangePassword, user.MustChangePassword ? "true" : "false")
        };

        return new ClaimsPrincipal(new ClaimsIdentity(claims, AuthSchemes.Session));
    }

    public static AuthenticationProperties CreateProperties(AuthOptions options, DateTimeOffset now) => new()
    {
        IsPersistent = true,
        IssuedUtc = now,
        ExpiresUtc = now.AddHours(options.SessionHours),
        AllowRefresh = false
    };

    public static Task SignInAsync(HttpContext context, User user, AuthOptions options) =>
        context.SignInAsync(AuthSchemes.Session, CreatePrincipal(user), CreateProperties(options, DateTimeOffset.UtcNow));

    /// <summary>True when the request was authenticated by the cookie session (not an API key, bearer token or dev header).</summary>
    public static bool IsSessionPrincipal(ClaimsPrincipal user) =>
        user.Identity?.IsAuthenticated == true
        && string.Equals(user.FindFirstValue(AuthClaimTypes.AuthScheme), AuthSchemes.Session, StringComparison.Ordinal);
}

/// <summary>
/// Cookie settings come from <see cref="AuthOptions"/> at the time the scheme options are first built, so the
/// <c>AUTH_*</c> environment names and late configuration both apply.
/// </summary>
public sealed class SessionCookieSetup(IOptions<AuthOptions> authOptions) : IConfigureNamedOptions<CookieAuthenticationOptions>
{
    public void Configure(CookieAuthenticationOptions options) => Configure(AuthSchemes.Session, options);

    public void Configure(string? name, CookieAuthenticationOptions options)
    {
        if (name != AuthSchemes.Session)
        {
            return;
        }

        var auth = authOptions.Value;

        options.Cookie.Name = SessionCookie.Name;
        options.Cookie.HttpOnly = true;
        options.Cookie.SameSite = SameSiteMode.Lax;
        options.Cookie.SecurePolicy = auth.CookieSecure ? CookieSecurePolicy.Always : CookieSecurePolicy.SameAsRequest;
        options.Cookie.Path = "/";

        // A fixed lifetime: a session never outlives AUTH_SESSION_HOURS, however active the user is.
        options.ExpireTimeSpan = TimeSpan.FromHours(auth.SessionHours);
        options.SlidingExpiration = false;

        // API clients need status codes, not redirects to a login page.
        options.Events.OnRedirectToLogin = context =>
        {
            context.Response.StatusCode = StatusCodes.Status401Unauthorized;
            return Task.CompletedTask;
        };
        options.Events.OnRedirectToAccessDenied = context =>
        {
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            return Task.CompletedTask;
        };
        options.Events.OnValidatePrincipal = ValidatePrincipalAsync;
    }

    /// <summary>
    /// Runs on every request: a disabled user or a rotated security stamp (password change/reset, disable, role change) ends
    /// the session immediately. Role and the must-change flag are re-read so an admin's change applies on the next request.
    /// </summary>
    private static async Task ValidatePrincipalAsync(CookieValidatePrincipalContext context)
    {
        var principal = context.Principal;
        var idClaim = principal?.FindFirstValue(ClaimTypes.NameIdentifier);
        var stamp = principal?.FindFirstValue(AuthClaimTypes.SecurityStamp);

        User? user = null;
        if (Guid.TryParse(idClaim, out var userId) && !string.IsNullOrEmpty(stamp))
        {
            var db = context.HttpContext.RequestServices.GetRequiredService<TrombaDbContext>();
            user = await db.Users.AsNoTracking()
                .FirstOrDefaultAsync(u => u.Id == userId, context.HttpContext.RequestAborted);
        }

        if (user is null
            || !user.IsActive
            || user.AuthProvider != UserAuthProvider.Local
            || !string.Equals(user.SecurityStamp, stamp, StringComparison.Ordinal))
        {
            context.RejectPrincipal();
            await context.HttpContext.SignOutAsync(AuthSchemes.Session);
            return;
        }

        context.ReplacePrincipal(SessionCookie.CreatePrincipal(user));
    }
}
