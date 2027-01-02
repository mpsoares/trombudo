using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;

namespace TrombaPortal.Api.Auth;

public sealed class ApiKeyAuthenticationHandler(
    IOptionsMonitor<AuthenticationSchemeOptions> options,
    ILoggerFactory logger,
    UrlEncoder encoder,
    TrombaDbContext dbContext)
    : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (!Request.Headers.TryGetValue(AuthHeaders.ApiKey, out var apiKeyHeader))
        {
            return AuthenticateResult.NoResult();
        }

        var rawKey = apiKeyHeader.ToString().Trim();
        if (string.IsNullOrWhiteSpace(rawKey))
        {
            return AuthenticateResult.Fail("API key header is empty.");
        }

        var hash = ApiKeyHasher.Hash(rawKey);
        var now = DateTimeOffset.UtcNow;

        var apiKey = await dbContext.ApiKeys
            .AsNoTracking()
            .FirstOrDefaultAsync(k => k.KeyHash == hash, Context.RequestAborted);

        if (apiKey is null)
        {
            return AuthenticateResult.Fail("Invalid API key.");
        }

        if (apiKey.RevokedAt is not null)
        {
            return AuthenticateResult.Fail("API key has been revoked.");
        }

        if (apiKey.ExpiresAt is not null && apiKey.ExpiresAt <= now)
        {
            return AuthenticateResult.Fail("API key has expired.");
        }

        if (apiKey.LastUsedAt is null || now - apiKey.LastUsedAt.Value > TimeSpan.FromMinutes(1))
        {
            await dbContext.ApiKeys
                .Where(k => k.Id == apiKey.Id)
                .ExecuteUpdateAsync(s => s.SetProperty(k => k.LastUsedAt, now), Context.RequestAborted);
        }

        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, apiKey.Id.ToString()),
            new(ClaimTypes.Name, $"apikey:{apiKey.Name}"),
            new(ClaimTypes.Role, apiKey.Scope == ApiKeyScope.Full ? AuthRoles.Pipeline : AuthRoles.VendorIngest),
            new(AuthClaimTypes.ApiKeyId, apiKey.Id.ToString()),
            new(AuthClaimTypes.AuthScheme, AuthSchemes.ApiKey)
        };

        if (apiKey.ProjectId is not null)
        {
            claims.Add(new Claim(AuthClaimTypes.ScopedProjectId, apiKey.ProjectId.Value.ToString()));
        }

        var identity = new ClaimsIdentity(claims, Scheme.Name);
        var principal = new ClaimsPrincipal(identity);
        var ticket = new AuthenticationTicket(principal, Scheme.Name);

        return AuthenticateResult.Success(ticket);
    }
}
