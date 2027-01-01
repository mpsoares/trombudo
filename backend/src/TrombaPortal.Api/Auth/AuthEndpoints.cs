using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Integrations.Contracts;
using TrombaPortal.Modules.Integrations.Services;

namespace TrombaPortal.Api.Auth;

public sealed record AuthConfigResponse(
    string Mode,
    bool LocalLoginEnabled,
    bool EntraIdEnabled,
    bool DevAuthEnabled,
    int MinPasswordLength,
    int SessionHours,
    bool PasswordResetEnabled,
    string[]? DisabledModules = null, TrombaPortal.Infrastructure.RegionalDefaults? Locale = null);

public sealed record LoginRequest(string? Email, string? Password);

public sealed record ChangePasswordRequest(string? CurrentPassword, string? NewPassword);

public sealed record ForgotPasswordRequest(string? Email);

public sealed record SetPasswordRequest(string? Token, string? NewPassword);

/// <param name="EmailReady">Whether the portal can send e-mail at all.</param>
/// <param name="Reviews">Requests and licenses that wait for a decision. Only Auditors and Admins get these.</param>
/// <param name="Decisions">Decisions made by someone else on the user's suppression requests.</param>
/// <param name="Reports">Reports requested by the user that failed or took more than two minutes to complete.</param>
public sealed record EmailSettingsResponse(bool EmailReady, bool Reviews, bool Decisions, bool Reports);

public sealed record EmailSettingsRequest(bool? Reviews = null, bool? Decisions = null, bool? Reports = null);

public static class AuthEndpoints
{
    /// <summary>Every answer takes this long, because an existing account takes more work than an unknown address.</summary>
    private static readonly TimeSpan ForgotPasswordTime = TimeSpan.FromSeconds(1);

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
            .RequireAuthorization(AuthPolicies.RequireIdentity)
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

        endpoints.MapPost("/api/v1/auth/forgot-password", ForgotPasswordAsync)
            .AllowAnonymous()
            .WithName("ForgotPassword")
            .WithTags("Auth")
            .Produces(StatusCodes.Status202Accepted)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .ProducesProblem(StatusCodes.Status404NotFound);

        endpoints.MapPost("/api/v1/auth/set-password", SetPasswordAsync)
            .AllowAnonymous()
            .WithName("SetPassword")
            .WithTags("Auth")
            .Produces(StatusCodes.Status204NoContent)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .ProducesProblem(StatusCodes.Status404NotFound);

        endpoints.MapGet("/api/v1/auth/email-settings", GetEmailSettingsAsync)
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("GetEmailSettings")
            .WithTags("Auth")
            .Produces<EmailSettingsResponse>(StatusCodes.Status200OK)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status404NotFound);

        endpoints.MapPut("/api/v1/auth/email-settings", SetEmailSettingsAsync)
            .RequireAuthorization(AuthPolicies.RequireDev)
            .WithName("SetEmailSettings")
            .WithTags("Auth")
            .Produces(StatusCodes.Status204NoContent)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status404NotFound);

        return endpoints;
    }

    private static async Task<IResult> GetEmailSettingsAsync(ClaimsPrincipal caller, TrombaDbContext db, EmailSettings settings, CancellationToken ct) =>
        await FindAccountAsync(caller, db, ct) is { } user
            ? Results.Ok(new EmailSettingsResponse(settings.State == EmailState.Ready, user.EmailReviews, user.EmailDecisions, user.EmailReports))
            : NoAccount();

    private static async Task<IResult> SetEmailSettingsAsync(EmailSettingsRequest request, ClaimsPrincipal caller, TrombaDbContext db,
        LocalAccountService accounts, TimeProvider clock, CancellationToken ct)
    {
        if (await FindAccountAsync(caller, db, ct) is not { } user) return NoAccount();
        if (request.Reviews is null && request.Decisions is null && request.Reports is null)
            return Results.ValidationProblem(new Dictionary<string, string[]> { ["settings"] = ["Choose on or off for at least one setting."] });

        var reviews = request.Reviews ?? user.EmailReviews;
        var decisions = request.Decisions ?? user.EmailDecisions;
        var reports = request.Reports ?? user.EmailReports;
        if (user.EmailReviews == reviews && user.EmailDecisions == decisions && user.EmailReports == reports) return Results.NoContent();

        accounts.Audit(user.Email, "User.EmailSettingsChanged", user.Id.ToString(), clock.GetUtcNow(),
            new
            {
                before = new { reviews = user.EmailReviews, decisions = user.EmailDecisions, reports = user.EmailReports },
                after = new { reviews, decisions, reports }
            });
        user.EmailReviews = reviews;
        user.EmailDecisions = decisions;
        user.EmailReports = reports;
        await db.SaveChangesAsync(ct);
        return Results.NoContent();
    }

    /// <summary>The caller's own account. Null for an API key and in <c>Dev</c> mode.</summary>
    private static async Task<User?> FindAccountAsync(ClaimsPrincipal caller, TrombaDbContext db, CancellationToken ct) =>
        Guid.TryParse(caller.FindFirstValue(ClaimTypes.NameIdentifier), out var id) ? await db.Users.FindAsync([id], ct) : null;

    private static IResult NoAccount() => Results.Problem(
        title: "No account",
        detail: "Only a signed-in user with an account has e-mail settings.",
        statusCode: StatusCodes.Status404NotFound);

    private static IResult GetConfig(IOptions<AuthOptions> options, IHostEnvironment env, PasswordLinkService links, InstallationPolicy policy)
    {
        var auth = options.Value;
        return Results.Ok(new AuthConfigResponse(
            Mode: auth.ResolveMode(env).ToString(),
            LocalLoginEnabled: auth.IsLocalLoginEnabled(env),
            EntraIdEnabled: auth.IsEntraIdEnabled(env),
            DevAuthEnabled: auth.IsDevAuthActive(env),
            MinPasswordLength: AuthOptions.MinPasswordLength,
            SessionHours: auth.SessionHours,
            PasswordResetEnabled: links.IsAvailable,
            DisabledModules: policy.Managed ? policy.DisabledModules() : null, Locale: policy.Refresh()?.Locale));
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
            return LocalLoginOff();
        }

        if (IsForged(http.Request, configuration))
        {
            return CrossOrigin();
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

    private static async Task<IResult> ForgotPasswordAsync(
        ForgotPasswordRequest request,
        HttpContext http,
        PasswordLinkService links,
        TimeProvider clock,
        IConfiguration configuration,
        CancellationToken ct)
    {
        if (!links.IsAvailable)
        {
            return Results.Problem(
                title: "Password reset by e-mail is not available",
                detail: "Ask an Admin of this portal for a new password.",
                statusCode: StatusCodes.Status404NotFound);
        }

        if (IsForged(http.Request, configuration))
        {
            return CrossOrigin();
        }

        if (string.IsNullOrWhiteSpace(request.Email))
        {
            return Results.ValidationProblem(new Dictionary<string, string[]> { ["email"] = ["Enter your email."] });
        }

        var time = Task.Delay(ForgotPasswordTime, clock, ct);
        if (request.Email.Length <= 320)
        {
            await links.RequestResetAsync(request.Email, RemoteIp(http), ct);
        }

        await time;
        return Results.StatusCode(StatusCodes.Status202Accepted);
    }

    private static async Task<IResult> SetPasswordAsync(
        SetPasswordRequest request,
        HttpContext http,
        PasswordLinkService links,
        IOptions<AuthOptions> options,
        IHostEnvironment env,
        IConfiguration configuration,
        CancellationToken ct)
    {
        if (!options.Value.IsLocalLoginEnabled(env))
        {
            return LocalLoginOff();
        }

        if (IsForged(http.Request, configuration))
        {
            return CrossOrigin();
        }

        // First, so that a password that breaks the rules does not use up the link.
        if (!LocalPasswordPolicy.TryValidate(request.NewPassword, out var passwordError))
        {
            return Results.ValidationProblem(new Dictionary<string, string[]> { ["newPassword"] = [passwordError] });
        }

        if (request.Token is not { Length: > 0 and <= 100 } token
            || !await links.SetPasswordAsync(token, request.NewPassword!, RemoteIp(http), ct))
        {
            return Results.ValidationProblem(new Dictionary<string, string[]>
            {
                ["token"] = ["This link does not work any more. Ask for a new one."]
            });
        }

        return Results.NoContent();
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
        PasswordLinkService links,
        TrombaDbContext db,
        IOptions<AuthOptions> options,
        TimeProvider clock,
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

        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        var outcome = await accounts.ChangePasswordAsync(userId, request.CurrentPassword!, request.NewPassword!, RemoteIp(http), ct);
        if (outcome == ChangePasswordOutcome.Succeeded)
        {
            links.QueueChanged(userId, clock.GetUtcNow());
            await db.SaveChangesAsync(ct);
            await links.EndLinksAsync(userId, ct);
        }

        // Also after a failure, which counts towards the lock and is in the audit log.
        await transaction.CommitAsync(ct);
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

    /// <summary>A browser always sends Origin on a cross-site POST, so a mismatch is a request that another page made.</summary>
    private static bool IsForged(HttpRequest request, IConfiguration configuration) =>
        OriginPolicy.GetRequestOrigin(request) is { } origin
        && !OriginPolicy.IsAllowed(request, origin, OriginPolicy.ConfiguredOrigins(configuration));

    private static IResult CrossOrigin() =>
        Results.Problem(
            title: "Cross-origin request rejected",
            detail: "Sign in from the portal's own origin.",
            statusCode: StatusCodes.Status403Forbidden);

    private static IResult LocalLoginOff() =>
        Results.Problem(
            title: "Local sign-in is not enabled",
            detail: "This portal is not configured for local accounts (AUTH_MODE).",
            statusCode: StatusCodes.Status404NotFound);

    private static IResult InvalidCredentials() =>
        Results.Problem(
            title: "Invalid credentials",
            detail: "Invalid credentials",
            statusCode: StatusCodes.Status401Unauthorized);

    private static string? RemoteIp(HttpContext http) => http.Connection.RemoteIpAddress?.ToString();
}
