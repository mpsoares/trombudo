using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Options;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Security;

namespace TrombaPortal.Api.Auth;

public sealed class DevAuthHandler(
    IOptionsMonitor<AuthenticationSchemeOptions> options,
    ILoggerFactory logger,
    UrlEncoder encoder,
    IOptions<AuthOptions> authOptions,
    IHostEnvironment environment)
    : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    protected override Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        // The header bypass trusts the caller's word for their role. It only exists in Dev mode on the Development environment
        // (compose publishes the backend on 127.0.0.1 only), so a request that gets here in any other setup is refused outright.
        if (!authOptions.Value.IsDevAuthActive(environment))
        {
            return Task.FromResult(AuthenticateResult.NoResult());
        }

        if (!Request.Headers.TryGetValue(AuthHeaders.DevRole, out var roleHeader))
        {
            return Task.FromResult(AuthenticateResult.NoResult());
        }

        var requestedRole = roleHeader.ToString().Trim();
        var canonicalRole = AuthRoles.UserRoles.FirstOrDefault(
            r => string.Equals(r, requestedRole, StringComparison.OrdinalIgnoreCase));

        if (canonicalRole is null)
        {
            return Task.FromResult(AuthenticateResult.Fail(
                $"Invalid {AuthHeaders.DevRole} value '{requestedRole}'. Allowed: {string.Join(", ", Enum.GetNames<UserRole>())}."));
        }

        var userName = Request.Headers.TryGetValue(AuthHeaders.DevUser, out var userHeader)
            && !string.IsNullOrWhiteSpace(userHeader.ToString())
            ? userHeader.ToString().Trim()
            : $"dev-{canonicalRole.ToLowerInvariant()}@local";

        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, userName),
            new(ClaimTypes.Name, userName),
            new(ClaimTypes.Role, canonicalRole),
            new(AuthClaimTypes.AuthScheme, AuthSchemes.DevAuth)
        };

        var identity = new ClaimsIdentity(claims, Scheme.Name);
        var principal = new ClaimsPrincipal(identity);
        var ticket = new AuthenticationTicket(principal, Scheme.Name);

        return Task.FromResult(AuthenticateResult.Success(ticket));
    }
}
