using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;

namespace TrombaPortal.Api.Auth;

public sealed record AuthConfigResponse(
    string Mode,
    bool LocalLoginEnabled,
    bool EntraIdEnabled,
    bool DevAuthEnabled,
    int MinPasswordLength,
    int SessionHours);

public sealed record LoginRequest(string? Email, string? Password);

public sealed record ChangePasswordRequest(string? CurrentPassword, string? NewPassword);

public static class AuthEndpoints
{
    public static IEndpointRouteBuilder MapAuthEndpoints(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapGet("/api/v1/auth/config", GetConfig)
            .AllowAnonymous()
            .WithName("GetAuthConfig")
            .WithTags("Auth")
            .Produces<AuthConfigResponse>(StatusCodes.Status200OK);

        endpoints.MapPost("/api/v1/auth/login", LoginAsync)
            .AllowAnonymous()
            .WithName("Login")
            .WithTags("Auth")
            .Produces<CurrentUserResponse>(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .ProducesProblem(StatusCodes.Status404NotFound);

        endpoints.MapPost("/api/v1/auth/logout", LogoutAsync)
            .AllowAnonymous()
            .WithName("Logout")
            .WithTags("Auth")
            .Produces(StatusCodes.Status204NoContent);

        endpoints.MapGet("/api/v1/auth/me", GetCurrentUser)
            .RequireAuthorization(AuthPolicies.RequireSession)
            .WithName("GetCurrentUser")
            .WithTags("Auth")
            .Produces<CurrentUserResponse>(StatusCodes.Status200OK)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden);

        endpoints.MapPost("/api/v1/auth/change-password", ChangePasswordAsync)
            .RequireAuthorization(AuthPolicies.RequireSession)
            .WithName("ChangePassword")
            .WithTags("Auth")
            .Produces(StatusCodes.Status204NoContent)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .ProducesProblem(StatusCodes.Status429TooManyRequests);

        return endpoints;
    }

    private static IResult GetConfig(IOptions<AuthOptions> options, IHostEnvironment env)
    {
        var auth = options.Value;
        return Results.Ok(new AuthConfigResponse(
            Mode: auth.ResolveMode(env).ToString(),
            LocalLoginEnabled: auth.IsLocalLoginEnabled(env),
            EntraIdEnabled: auth.IsEntraIdEnabled(env),
            DevAuthEnabled: auth.IsDevAuthActive(env),
            MinPasswordLength: AuthOptions.MinPasswordLength,
            SessionHours: auth.SessionHours));
    }

    private static async Task<IResult> LoginAsync(
        LoginRequest request,
        HttpContext http,
        LocalAccountService accounts,
        IOptions<AuthOptions> options,
        IHostEnvironment env,
        IConfiguration configuration,
        CancellationToken ct)
    {
        if (!options.Value.IsLocalLoginEnabled(env))
        {
            return Results.Problem(
                title: "Local sign-in is not enabled",
                detail: "This portal is not configured for local accounts (AUTH_MODE).",
                statusCode: StatusCodes.Status404NotFound);
        }

        // A browser always sends Origin on a cross-site POST, so a mismatch is a forged login (login CSRF).
        var origin = OriginPolicy.GetRequestOrigin(http.Request);
        if (origin is not null && !OriginPolicy.IsAllowed(http.Request, origin, OriginPolicy.ConfiguredOrigins(configuration)))
        {
            return Results.Problem(
                title: "Cross-origin request rejected",
                detail: "Sign in from the portal's own origin.",
                statusCode: StatusCodes.Status403Forbidden);
        }

        if (string.IsNullOrWhiteSpace(request.Email) || string.IsNullOrEmpty(request.Password))
        {
            return Results.ValidationProblem(new Dictionary<string, string[]>
            {
                ["email"] = ["Email and password are required."]
            });
        }

        // Longer than any accepted password: reject before spending hashing time on it.
        if (request.Email.Length > 320 || request.Password.Length > 1024)
        {
            return InvalidCredentials();
        }

        var result = await accounts.LoginAsync(request.Email, request.Password, RemoteIp(http), ct);
        if (result.Outcome != LoginOutcome.Succeeded || result.User is null)
        {
            return InvalidCredentials();
        }

        await SessionCookie.SignInAsync(http, result.User, options.Value);
        return Results.Ok(CurrentUserResponse.From(SessionCookie.CreatePrincipal(result.User), options.Value, env));
    }

    private static async Task<IResult> LogoutAsync(
        HttpContext http,
        TrombaDbContext db,
        TimeProvider clock,
        CancellationToken ct)
    {
        // Idempotent and open to anonymous callers: signing out twice, or with an expired cookie, is not an error.
        if (SessionCookie.IsSessionPrincipal(http.User))
        {
            var actor = http.User.FindFirstValue(ClaimTypes.Name) ?? "unknown";
            var id = http.User.FindFirstValue(ClaimTypes.NameIdentifier) ?? "unknown";
            AuthAudit.Add(db, actor, "Auth.Logout", "User", id, clock.GetUtcNow(), new { remoteIp = RemoteIp(http) });
            await db.SaveChangesAsync(ct);
        }

        await http.SignOutAsync(AuthSchemes.Session);
        return Results.NoContent();
    }

    private static IResult GetCurrentUser(ClaimsPrincipal user, IOptions<AuthOptions> options, IHostEnvironment env) =>
        Results.Ok(CurrentUserResponse.From(user, options.Value, env));

    private static async Task<IResult> ChangePasswordAsync(
        ChangePasswordRequest request,
        HttpContext http,
        LocalAccountService accounts,
        TrombaDbContext db,
        IOptions<AuthOptions> options,
        CancellationToken ct)
    {
        // Only a cookie session belongs to a local account. API keys, bearer tokens and the dev header have no password.
        if (!SessionCookie.IsSessionPrincipal(http.User) || !Guid.TryParse(http.User.FindFirstValue(ClaimTypes.NameIdentifier), out var userId))
        {
            return Results.Problem(
                title: "Password change not available",
                detail: "Only a local account signed in with a password can change its password here.",
                statusCode: StatusCodes.Status400BadRequest);
        }

        var errors = new Dictionary<string, string[]>(StringComparer.Ordinal);
        if (string.IsNullOrEmpty(request.CurrentPassword))
        {
            errors["currentPassword"] = ["Current password is required."];
        }

        if (!LocalPasswordPolicy.TryValidate(request.NewPassword, out var passwordError))
        {
            errors["newPassword"] = [passwordError];
        }
        else if (request.NewPassword == request.CurrentPassword)
        {
            errors["newPassword"] = ["New password must be different from the current password."];
        }

        if (errors.Count > 0)
        {
            return Results.ValidationProblem(errors);
        }

        var outcome = await accounts.ChangePasswordAsync(userId, request.CurrentPassword!, request.NewPassword!, RemoteIp(http), ct);
        if (outcome == ChangePasswordOutcome.LockedOut)
        {
            return Results.Problem(
                title: "Too many attempts",
                detail: "This account is temporarily locked after repeated failed attempts. Try again later.",
                statusCode: StatusCodes.Status429TooManyRequests);
        }

        if (outcome != ChangePasswordOutcome.Succeeded)
        {
            return Results.ValidationProblem(new Dictionary<string, string[]>
            {
                ["currentPassword"] = ["Current password is incorrect."]
            });
        }

        // The stamp changed, so this session would die with the change. Issue a fresh cookie so the caller stays signed in.
        var user = await db.Users.AsNoTracking().FirstAsync(u => u.Id == userId, ct);
        await SessionCookie.SignInAsync(http, user, options.Value);
        return Results.NoContent();
    }

    private static IResult InvalidCredentials() =>
        Results.Problem(
            title: "Invalid credentials",
            detail: "Invalid credentials",
            statusCode: StatusCodes.Status401Unauthorized);

    private static string? RemoteIp(HttpContext http) => http.Connection.RemoteIpAddress?.ToString();
}
