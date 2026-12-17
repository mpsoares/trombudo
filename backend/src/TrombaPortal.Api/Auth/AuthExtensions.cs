using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;
using TrombaPortal.Infrastructure.Security;

namespace TrombaPortal.Api.Auth;

public static class AuthExtensions
{
    public static IServiceCollection AddTrombaAuth(
        this IServiceCollection services,
        IConfiguration configuration,
        IHostEnvironment environment)
    {
        var authOptions = configuration.GetSection(AuthOptions.SectionName).Get<AuthOptions>() ?? new AuthOptions();
        var devAuthEnabled = environment.IsDevelopment() && authOptions.EnableDevAuth;

        services.Configure<AuthOptions>(configuration.GetSection(AuthOptions.SectionName));

        // A tenant without an audience would accept any token the tenant issued for any app. Fail at startup instead.
        var configuredAudience = !string.IsNullOrWhiteSpace(authOptions.EntraId.Audience)
            ? authOptions.EntraId.Audience
            : authOptions.EntraId.ClientId;
        if (!string.IsNullOrWhiteSpace(authOptions.EntraId.TenantId) && string.IsNullOrWhiteSpace(configuredAudience))
        {
            throw new InvalidOperationException(
                "Auth:EntraId:TenantId is set but neither Auth:EntraId:Audience nor Auth:EntraId:ClientId is. Set one so tokens issued for other apps are rejected.");
        }

        var authBuilder = services
            .AddAuthentication(options =>
            {
                options.DefaultScheme = AuthSchemes.PolicySelector;
                options.DefaultChallengeScheme = AuthSchemes.PolicySelector;
            })
            .AddPolicyScheme(AuthSchemes.PolicySelector, "Tromba Auth Selector", options =>
            {
                options.ForwardDefaultSelector = context =>
                {
                    if (context.Request.Headers.ContainsKey(AuthHeaders.ApiKey))
                    {
                        return AuthSchemes.ApiKey;
                    }

                    var authorization = context.Request.Headers.Authorization.ToString();
                    if (authorization.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
                    {
                        return JwtBearerDefaults.AuthenticationScheme;
                    }

                    if (devAuthEnabled && context.Request.Headers.ContainsKey(AuthHeaders.DevRole))
                    {
                        return AuthSchemes.DevAuth;
                    }

                    return JwtBearerDefaults.AuthenticationScheme;
                };
            })
            .AddJwtBearer(JwtBearerDefaults.AuthenticationScheme, options =>
            {
                var entra = authOptions.EntraId;
                if (!string.IsNullOrWhiteSpace(entra.TenantId))
                {
                    var instance = entra.Instance.TrimEnd('/');
                    options.Authority = $"{instance}/{entra.TenantId}/v2.0";
                }

                var audience = !string.IsNullOrWhiteSpace(entra.Audience) ? entra.Audience : entra.ClientId;
                if (!string.IsNullOrWhiteSpace(audience))
                {
                    options.Audience = audience;
                }

                options.TokenValidationParameters = new TokenValidationParameters
                {
                    ValidateIssuer = !string.IsNullOrWhiteSpace(entra.TenantId),
                    ValidateAudience = !string.IsNullOrWhiteSpace(audience),
                    NameClaimType = "preferred_username",
                    RoleClaimType = "roles"
                };
            })
            .AddScheme<AuthenticationSchemeOptions, ApiKeyAuthenticationHandler>(
                AuthSchemes.ApiKey,
                _ => { });

        if (devAuthEnabled)
        {
            authBuilder.AddScheme<AuthenticationSchemeOptions, DevAuthHandler>(
                AuthSchemes.DevAuth,
                _ => { });
        }

        services.AddAuthorizationBuilder()
            .AddPolicy(AuthPolicies.RequireDev, policy =>
                policy.RequireAuthenticatedUser()
                    .RequireRole(AuthRoles.Dev, AuthRoles.Auditor, AuthRoles.Admin))
            .AddPolicy(AuthPolicies.RequireAuditor, policy =>
                policy.RequireAuthenticatedUser()
                    .RequireRole(AuthRoles.Auditor, AuthRoles.Admin))
            .AddPolicy(AuthPolicies.RequireAdmin, policy =>
                policy.RequireAuthenticatedUser()
                    .RequireRole(AuthRoles.Admin))
            .AddPolicy(AuthPolicies.RequirePipeline, policy =>
                policy.AddAuthenticationSchemes(AuthSchemes.ApiKey)
                    .RequireAuthenticatedUser()
                    .RequireRole(AuthRoles.Pipeline));

        return services;
    }
}
