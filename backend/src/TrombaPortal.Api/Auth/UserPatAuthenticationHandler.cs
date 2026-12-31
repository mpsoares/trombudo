using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;

namespace TrombaPortal.Api.Auth;

public static class UserPatAuth
{
    public static bool IsPatPrincipal(ClaimsPrincipal user) =>
        user.Identity?.IsAuthenticated == true
        && string.Equals(user.FindFirstValue(AuthClaimTypes.AuthScheme), AuthSchemes.UserPat, StringComparison.Ordinal);

    /// <summary>
    /// Revokes all active (unrevoked, unexpired) personal access tokens for <paramref name="userId"/>.
    /// Call inside the same database transaction as account disablement or password reset.
    /// </summary>
    public static Task<int> RevokeAllActiveAsync(
        TrombaDbContext db,
        Guid userId,
        string revokedBy,
        DateTimeOffset now,
        CancellationToken ct)
    {
        var actor = revokedBy.Length > 200 ? revokedBy[..200] : revokedBy;
        return db.UserPersonalTokens
            .Where(t => t.UserId == userId && t.RevokedAtUtc == null && t.ExpiresAtUtc > now)
            .ExecuteUpdateAsync(s => s
                .SetProperty(t => t.RevokedAtUtc, now)
                .SetProperty(t => t.RevokedBy, actor), ct);
    }
}

public sealed class UserPatAuthenticationHandler(
    IOptionsMonitor<AuthenticationSchemeOptions> options,
    ILoggerFactory logger,
    UrlEncoder encoder,
    TrombaDbContext dbContext,
    TimeProvider clock)
    : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        var authorization = Request.Headers.Authorization.ToString();
        if (!authorization.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            return AuthenticateResult.NoResult();
        }

        var rawToken = authorization["Bearer ".Length..].Trim();
        if (!ApiKeyHasher.IsWellFormedUserPat(rawToken))
        {
            return AuthenticateResult.Fail("Invalid personal access token.");
        }

        var hash = ApiKeyHasher.Hash(rawToken);
        var now = clock.GetUtcNow();

        var match = await (
            from token in dbContext.UserPersonalTokens.AsNoTracking()
            join user in dbContext.Users.AsNoTracking() on token.UserId equals user.Id
            where token.TokenHash == hash
            select new { Token = token, User = user }
        ).FirstOrDefaultAsync(Context.RequestAborted);

        if (match is null)
        {
            return AuthenticateResult.Fail("Invalid personal access token.");
        }

        if (match.Token.RevokedAtUtc is not null)
        {
            return AuthenticateResult.Fail("Personal access token has been revoked.");
        }

        if (match.Token.ExpiresAtUtc <= now)
        {
            return AuthenticateResult.Fail("Personal access token has expired.");
        }

        if (!match.User.IsActive)
        {
            return AuthenticateResult.Fail("Account is disabled.");
        }

        if (match.User.MustChangePassword)
        {
            return AuthenticateResult.Fail("Password change is required.");
        }

        if (match.Token.LastUsedAtUtc is null || now - match.Token.LastUsedAtUtc.Value > TimeSpan.FromMinutes(1))
        {
            await dbContext.UserPersonalTokens
                .Where(t => t.Id == match.Token.Id)
                .ExecuteUpdateAsync(s => s.SetProperty(t => t.LastUsedAtUtc, now), Context.RequestAborted);
        }

        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, match.User.Id.ToString()),
            new(ClaimTypes.Name, match.User.Email),
            new(ClaimTypes.Email, match.User.Email),
            new(ClaimTypes.Role, match.User.Role.ToString()),
            new(AuthClaimTypes.DisplayName, match.User.DisplayName),
            new(AuthClaimTypes.AuthScheme, AuthSchemes.UserPat),
            new(AuthClaimTypes.UserPatId, match.Token.Id.ToString()),
            new(AuthClaimTypes.MustChangePassword, "false")
        };

        var identity = new ClaimsIdentity(claims, Scheme.Name);
        var principal = new ClaimsPrincipal(identity);
        var ticket = new AuthenticationTicket(principal, Scheme.Name);
        return AuthenticateResult.Success(ticket);
    }
}
