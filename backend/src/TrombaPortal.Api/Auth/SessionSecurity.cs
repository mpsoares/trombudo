using Microsoft.AspNetCore.Authorization;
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
