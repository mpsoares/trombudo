using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Security;

namespace TrombaPortal.Api.Auth;

public static class AuthExtensions
{
    public static IServiceCollection AddTrombaAuth(
        this IServiceCollection services,
        IConfiguration configuration,
        IHostEnvironment environment)
    {
        var authOptions = AuthOptions.Load(configuration);

        // Everything below that reads configuration now (the Entra guard, JWT settings) sees what the host was started with.
        // Settings the request path needs (mode, cookie, lockout) are read from IOptions<AuthOptions> at runtime instead.
        AuthOptionsValidator.ThrowIfInvalid(authOptions, environment);

        services.AddSingleton<IConfigureOptions<AuthOptions>>(new AuthOptionsSetup(configuration));
        services.AddSingleton<IValidateOptions<AuthOptions>>(new AuthOptionsValidator(environment));
        services.AddOptionsWithValidateOnStart<AuthOptions>();

        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<IPasswordHasher<User>, PasswordHasher<User>>();
        services.AddScoped<LocalAccountService>();
        services.AddSingleton<IConfigureOptions<CookieAuthenticationOptions>, SessionCookieSetup>();
        services.AddSingleton<IAuthorizationHandler, PasswordChangeCompletedHandler>();
        services.AddSingleton<IAuthorizationHandler, NotUserPatHandler>();
        services.AddSingleton<IAuthorizationHandler, UserPatOnlyHandler>();
        services.AddSingleton<IAuthorizationHandler, LocalSessionOnlyHandler>();
        services.AddSingleton<IAuthorizationMiddlewareResultHandler, TrombaAuthorizationMiddlewareResultHandler>();

        // A tenant without an audience would accept any token the tenant issued for any app. Fail at startup instead.
        var configuredAudience = !string.IsNullOrWhiteSpace(authOptions.EntraId.Audience)
            ? authOptions.EntraId.Audience
            : authOptions.EntraId.ClientId;
        if (!string.IsNullOrWhiteSpace(authOptions.EntraId.TenantId) && string.IsNullOrWhiteSpace(configuredAudience))
        {
            throw new InvalidOperationException(
                "Auth:EntraId:TenantId is set but neither Auth:EntraId:Audience nor Auth:EntraId:ClientId is. Set one so tokens issued for other apps are rejected.");
        }

        services
            .AddAuthentication(options =>
            {
                options.DefaultScheme = AuthSchemes.PolicySelector;
                options.DefaultChallengeScheme = AuthSchemes.PolicySelector;
            })
            .AddPolicyScheme(AuthSchemes.PolicySelector, "Tromba Auth Selector", options =>
            {
                options.ForwardDefaultSelector = SelectScheme;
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
                _ => { })
            .AddScheme<AuthenticationSchemeOptions, UserPatAuthenticationHandler>(
                AuthSchemes.UserPat,
                _ => { })
            // Cookie settings come from SessionCookieSetup (IOptions<AuthOptions>), not from here.
            .AddCookie(AuthSchemes.Session, _ => { })
            // Always registered, but it only authenticates in Dev mode on the Development environment (see DevAuthHandler).
            .AddScheme<AuthenticationSchemeOptions, DevAuthHandler>(
                AuthSchemes.DevAuth,
                _ => { });

        services.AddAuthorizationBuilder()
            .AddPolicy(AuthPolicies.RequireIdentity, policy =>
                policy.RequireAuthenticatedUser()
                    .RequireRole(AuthRoles.Dev, AuthRoles.LicenseAuditor, AuthRoles.AppSecAuditor, AuthRoles.Auditor, AuthRoles.Admin))
            .AddPolicy(AuthPolicies.RequireSession, policy =>
                policy.RequireAuthenticatedUser()
                    .RequireRole(AuthRoles.Dev, AuthRoles.LicenseAuditor, AuthRoles.AppSecAuditor, AuthRoles.Auditor, AuthRoles.Admin)
                    .AddRequirements(new NotUserPatRequirement()))
            .AddPolicy(AuthPolicies.RequireTokenManagement, policy =>
                policy.RequireAuthenticatedUser()
                    .RequireRole(AuthRoles.Dev, AuthRoles.LicenseAuditor, AuthRoles.AppSecAuditor, AuthRoles.Auditor, AuthRoles.Admin)
                    .AddRequirements(new LocalSessionOnlyRequirement(), new PasswordChangeCompletedRequirement()))
            .AddPolicy(AuthPolicies.RequireAdminTokenManagement, policy =>
                policy.RequireAuthenticatedUser()
                    .RequireRole(AuthRoles.Admin)
                    .AddRequirements(new LocalSessionOnlyRequirement(), new PasswordChangeCompletedRequirement()))
            .AddPolicy(AuthPolicies.RequireAiFix, policy =>
                policy.RequireAuthenticatedUser()
                    .RequireRole(AuthRoles.Dev, AuthRoles.AppSecAuditor, AuthRoles.Auditor, AuthRoles.Admin)
                    .AddRequirements(new UserPatOnlyRequirement(), new PasswordChangeCompletedRequirement()))
            .AddPolicy(AuthPolicies.RequireDev, policy =>
                policy.RequireAuthenticatedUser()
                    .RequireRole(AuthRoles.Dev, AuthRoles.LicenseAuditor, AuthRoles.AppSecAuditor, AuthRoles.Auditor, AuthRoles.Admin)
                    .AddRequirements(new NotUserPatRequirement(), new PasswordChangeCompletedRequirement()))
            .AddPolicy(AuthPolicies.RequireLicenseAuditor, policy =>
                policy.RequireAuthenticatedUser()
                    .RequireRole(AuthRoles.LicenseAuditor, AuthRoles.Auditor, AuthRoles.Admin)
                    .AddRequirements(new NotUserPatRequirement(), new PasswordChangeCompletedRequirement()))
            .AddPolicy(AuthPolicies.RequireAiReviewTriage, policy =>
                policy.RequireAuthenticatedUser()
                    .RequireRole(AuthRoles.Dev, AuthRoles.AppSecAuditor, AuthRoles.Auditor, AuthRoles.Admin)
                    .AddRequirements(new NotUserPatRequirement(), new PasswordChangeCompletedRequirement()))
            .AddPolicy(AuthPolicies.RequireAppSecAuditor, policy =>
                policy.RequireAuthenticatedUser()
                    .RequireRole(AuthRoles.AppSecAuditor, AuthRoles.Auditor, AuthRoles.Admin)
                    .AddRequirements(new NotUserPatRequirement(), new PasswordChangeCompletedRequirement()))
            .AddPolicy(AuthPolicies.RequireAnyAuditor, policy =>
                policy.RequireAuthenticatedUser()
                    .RequireRole(AuthRoles.LicenseAuditor, AuthRoles.AppSecAuditor, AuthRoles.Auditor, AuthRoles.Admin)
                    .AddRequirements(new NotUserPatRequirement(), new PasswordChangeCompletedRequirement()))
            .AddPolicy(AuthPolicies.RequireAdmin, policy =>
                policy.RequireAuthenticatedUser()
                    .RequireRole(AuthRoles.Admin)
                    .AddRequirements(new NotUserPatRequirement(), new PasswordChangeCompletedRequirement()))
            .AddPolicy(AuthPolicies.RequirePolicyRead, policy =>
                policy.RequireAuthenticatedUser()
                    .RequireRole(AuthRoles.Pipeline, AuthRoles.Dev, AuthRoles.LicenseAuditor, AuthRoles.AppSecAuditor, AuthRoles.Auditor, AuthRoles.Admin)
                    .AddRequirements(new NotUserPatRequirement(), new PasswordChangeCompletedRequirement()))
            .AddPolicy(AuthPolicies.RequirePipeline, policy =>
                policy.AddAuthenticationSchemes(AuthSchemes.ApiKey)
                    .RequireAuthenticatedUser()
                    .RequireRole(AuthRoles.Pipeline))
            .AddPolicy(AuthPolicies.RequireSbomIngest, policy =>
                policy.AddAuthenticationSchemes(AuthSchemes.ApiKey)
                    .RequireAuthenticatedUser()
                    .RequireRole(AuthRoles.Pipeline, AuthRoles.VendorIngest));

        return services;
    }

    /// <summary>
    /// Credentials that name themselves win in a fixed order: API key, personal access token (<c>tromba_pat_*</c>) or JWT bearer token,
    /// dev header (Dev mode only), then the session cookie (Local/Hybrid only). Anything else falls through to bearer so the caller gets a 401.
    /// </summary>
    private static string SelectScheme(HttpContext context)
    {
        var request = context.Request;
        if (request.Headers.ContainsKey(AuthHeaders.ApiKey))
        {
            return AuthSchemes.ApiKey;
        }

        var authorization = request.Headers.Authorization.ToString();
        if (authorization.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            var token = authorization["Bearer ".Length..].Trim();
            return ApiKeyHasher.IsUserPatPrefix(token)
                ? AuthSchemes.UserPat
                : JwtBearerDefaults.AuthenticationScheme;
        }

        var options = context.RequestServices.GetRequiredService<IOptions<AuthOptions>>().Value;
        var environment = context.RequestServices.GetRequiredService<IHostEnvironment>();

        if (request.Headers.ContainsKey(AuthHeaders.DevRole) && options.IsDevAuthActive(environment))
        {
            return AuthSchemes.DevAuth;
        }

        if (request.Cookies.ContainsKey(SessionCookie.Name) && options.IsLocalLoginEnabled(environment))
        {
            return AuthSchemes.Session;
        }

        return JwtBearerDefaults.AuthenticationScheme;
    }
}
