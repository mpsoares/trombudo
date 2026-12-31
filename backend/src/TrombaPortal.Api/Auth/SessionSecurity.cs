using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using TrombaPortal.Infrastructure;
using TrombaPortal.Infrastructure.Security;

namespace TrombaPortal.Api.Auth;

/// <summary>
/// A user who still has to replace a temporary password may only reach <c>/auth/*</c> (see <see cref="AuthPolicies.RequireSession"/>).
/// Every other user policy carries this requirement, so the rule holds on the server, not just in the SPA.
/// </summary>
public sealed class PasswordChangeCompletedRequirement : IAuthorizationRequirement;

public sealed class PasswordChangeCompletedHandler : AuthorizationHandler<PasswordChangeCompletedRequirement>
{
    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context,
        PasswordChangeCompletedRequirement requirement)
    {
        var mustChange = string.Equals(
            context.User.FindFirst(AuthClaimTypes.MustChangePassword)?.Value, "true", StringComparison.Ordinal);
        if (!mustChange)
        {
            context.Succeed(requirement);
        }

        return Task.CompletedTask;
    }
}

/// <summary>
/// Rejects personal access tokens (<c>UserPat</c>) on all portal policies except <c>GET /api/v1/auth/me</c> and AI Fix routes.
/// </summary>
public sealed class NotUserPatRequirement : IAuthorizationRequirement;

public sealed class NotUserPatHandler : AuthorizationHandler<NotUserPatRequirement>
{
    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context,
        NotUserPatRequirement requirement)
    {
        if (!UserPatAuth.IsPatPrincipal(context.User))
        {
            context.Succeed(requirement);
        }

        return Task.CompletedTask;
    }
}

/// <summary>
/// Restricts CLI AI Fix endpoints exclusively to <c>UserPat</c> callers.
/// Rejects cookie sessions, JWTs, Dev headers and pipeline API keys with 403.
/// </summary>
public sealed class UserPatOnlyRequirement : IAuthorizationRequirement;

public sealed class UserPatOnlyHandler : AuthorizationHandler<UserPatOnlyRequirement>
{
    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context,
        UserPatOnlyRequirement requirement)
    {
        if (UserPatAuth.IsPatPrincipal(context.User))
        {
            context.Succeed(requirement);
        }

        return Task.CompletedTask;
    }
}

/// <summary>
/// Restricts PAT management endpoints strictly to signed-in local cookie sessions.
/// Any PAT caller fails explicitly with the <c>pat_cannot_manage_tokens</c> code.
/// </summary>
public sealed class LocalSessionOnlyRequirement : IAuthorizationRequirement;

public sealed class LocalSessionOnlyHandler : AuthorizationHandler<LocalSessionOnlyRequirement>
{
    public const string PatCannotManageTokensCode = "pat_cannot_manage_tokens";

    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context,
        LocalSessionOnlyRequirement requirement)
    {
        if (UserPatAuth.IsPatPrincipal(context.User))
        {
            context.Fail(new AuthorizationFailureReason(this, PatCannotManageTokensCode));
            return Task.CompletedTask;
        }

        if (SessionCookie.IsSessionPrincipal(context.User))
        {
            context.Succeed(requirement);
        }

        return Task.CompletedTask;
    }
}

public sealed class TrombaAuthorizationMiddlewareResultHandler : IAuthorizationMiddlewareResultHandler
{
    private readonly AuthorizationMiddlewareResultHandler _fallback = new();

    public async Task HandleAsync(
        RequestDelegate next,
        HttpContext context,
        AuthorizationPolicy policy,
        PolicyAuthorizationResult authorizeResult)
    {
        if (authorizeResult.Forbidden
            && authorizeResult.AuthorizationFailure?.FailureReasons.Any(r =>
                string.Equals(r.Message, LocalSessionOnlyHandler.PatCannotManageTokensCode, StringComparison.Ordinal)) == true)
        {
            await Results.Problem(
                    title: "Personal access tokens cannot manage tokens",
                    detail: "Sign in with a local portal session to create, inspect, or revoke personal access tokens.",
                    statusCode: StatusCodes.Status403Forbidden,
                    extensions: new Dictionary<string, object?> { ["code"] = LocalSessionOnlyHandler.PatCannotManageTokensCode })
                .ExecuteAsync(context);
            return;
        }

        await _fallback.HandleAsync(next, context, policy, authorizeResult);
    }
}

/// <summary>
/// CSRF defence for the cookie session: <c>SameSite=Lax</c> plus a strict <c>Origin</c> check on every state-changing request
/// that the cookie authenticated. API keys, bearer tokens and the dev header are not ambient credentials, so they are not checked.
/// </summary>
public static class OriginPolicy
{
    public static bool IsUnsafeMethod(string method) =>
        !(HttpMethods.IsGet(method) || HttpMethods.IsHead(method) || HttpMethods.IsOptions(method) || HttpMethods.IsTrace(method));

    /// <summary>
    /// Allowed when the origin is the portal itself or one of <see cref="ConfiguredOrigins"/>. They matter behind a proxy
    /// that ends HTTPS or drops the port from <c>Host</c>.
    /// </summary>
    public static bool IsAllowed(HttpRequest request, string origin, IEnumerable<string> allowedOrigins)
    {
        if (!Uri.TryCreate(origin, UriKind.Absolute, out var originUri) || originUri.Scheme is not ("http" or "https"))
        {
            return false;
        }

        var normalized = Normalize(originUri);
        if (string.Equals(normalized, $"{request.Scheme}://{request.Host.Value}".ToLowerInvariant(), StringComparison.Ordinal))
        {
            return true;
        }

        return allowedOrigins.Any(allowed =>
            Uri.TryCreate(allowed, UriKind.Absolute, out var allowedUri)
            && string.Equals(Normalize(allowedUri), normalized, StringComparison.Ordinal));
    }

    /// <summary>The caller's origin, from <c>Origin</c> or else the origin part of <c>Referer</c>. Null when neither is present.</summary>
    public static string? GetRequestOrigin(HttpRequest request)
    {
        var origin = request.Headers.Origin.ToString();
        if (!string.IsNullOrWhiteSpace(origin))
        {
            return origin;
        }

        var referer = request.Headers.Referer.ToString();
        return Uri.TryCreate(referer, UriKind.Absolute, out var refererUri)
            ? refererUri.GetLeftPart(UriPartial.Authority)
            : null;
    }

    /// <summary><c>Cors:AllowedOrigins</c> and the portal's public address.</summary>
    public static string[] ConfiguredOrigins(IConfiguration configuration) =>
    [
        .. configuration.GetSection("Cors:AllowedOrigins").Get<string[]>() ?? [],
        .. PortalAddress.From(configuration) is { } address ? [address] : Array.Empty<string>()
    ];

    private static string Normalize(Uri uri) => $"{uri.Scheme}://{uri.Authority}".ToLowerInvariant();
}

public sealed class SessionCsrfMiddleware(RequestDelegate next, IConfiguration configuration)
{
    public async Task InvokeAsync(HttpContext context)
    {
        if (OriginPolicy.IsUnsafeMethod(context.Request.Method) && SessionCookie.IsSessionPrincipal(context.User))
        {
            var origin = OriginPolicy.GetRequestOrigin(context.Request);
            if (origin is null || !OriginPolicy.IsAllowed(context.Request, origin, OriginPolicy.ConfiguredOrigins(configuration)))
            {
                await Results.Problem(
                        title: "Cross-origin request rejected",
                        detail: "State-changing requests from a browser session must come from the portal's own origin.",
                        statusCode: StatusCodes.Status403Forbidden)
                    .ExecuteAsync(context);
                return;
            }
        }

        await next(context);
    }
}
