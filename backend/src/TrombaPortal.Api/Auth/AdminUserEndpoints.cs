using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;

namespace TrombaPortal.Api.Auth;

/// <summary>A portal account as an admin sees it. The password hash and security stamp are never exposed.</summary>
public sealed record AdminUserResponse(
    Guid Id,
    string Email,
    string DisplayName,
    UserAuthProvider AuthProvider,
    UserRole Role,
    bool IsActive,
    bool MustChangePassword,
    DateTimeOffset? LockoutUntilUtc,
    DateTimeOffset? LastLoginAtUtc,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset UpdatedAtUtc,
    int ActivePatCount = 0,
    long AiFixMonthlyTokenLimit = 0,
    int? AiFixDailyRequestLimit = 50,
    long AiFixMonthlyTokensUsed = 0);

public sealed record UpdateUserAiFixBudgetRequest(
    long MonthlyTokenLimit,
    int? DailyRequestLimit = null);

public sealed record CreateAdminUserRequest(
    string? Email,
    string? DisplayName,
    UserRole? Role,
    string? TemporaryPassword = null,
    bool SendLink = false);

/// <summary>
/// <c>TemporaryPassword</c> is only set when the server generated it. It is shown once and not stored. <c>EmailError</c> says why the
/// mail server did not take the mail with the link.
/// </summary>
public sealed record CreateAdminUserResponse(AdminUserResponse User, string? TemporaryPassword, string? EmailError);

/// <summary>Every field is optional; only what is sent changes.</summary>
public sealed record UpdateAdminUserRequest(string? DisplayName = null, UserRole? Role = null, bool? IsActive = null);

/// <summary>With <c>SendLink</c> the user gets a link by e-mail to choose a password, and no temporary password is returned.</summary>
public sealed record ResetPasswordRequest(string? TemporaryPassword = null, bool SendLink = false);

public sealed record ResetPasswordResponse(AdminUserResponse User, string? TemporaryPassword, string? EmailError);

public static class AdminUserEndpoints
{
    private const string LinkOrPassword = "Send a link or set a temporary password, not both.";
    private const string NoLinks = "Links by e-mail are not available. They need a mail server, and Portal:PublicUrl with https.";

    public static IEndpointRouteBuilder MapAdminUserEndpoints(this IEndpointRouteBuilder endpoints)
    {
        var group = endpoints.MapGroup("/api/v1/admin/users")
            .RequireAuthorization(AuthPolicies.RequireAdmin)
            .WithTags("Admin");

        group.MapGet("", ListUsersAsync)
            .WithName("GetAdminUsers")
            .Produces<IReadOnlyList<AdminUserResponse>>(StatusCodes.Status200OK);

        group.MapPost("", CreateUserAsync)
            .WithName("CreateAdminUser")
            .Produces<CreateAdminUserResponse>(StatusCodes.Status201Created)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status409Conflict);

        group.MapPatch("{id:guid}", UpdateUserAsync)
            .WithName("UpdateAdminUser")
            .Produces<AdminUserResponse>(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status404NotFound)
            .ProducesProblem(StatusCodes.Status409Conflict);

        group.MapPost("{id:guid}/reset-password", ResetPasswordAsync)
            .WithName("ResetAdminUserPassword")
            .Produces<ResetPasswordResponse>(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status404NotFound)
            .ProducesProblem(StatusCodes.Status409Conflict);

        group.MapPut("{userId:guid}/ai-fix-budget", UpdateAiFixBudgetAsync)
            .WithName("UpdateAdminUserAiFixBudget")
            .Produces<AdminUserResponse>(StatusCodes.Status200OK)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status404NotFound);

        return endpoints;
    }

    private static async Task<IResult> ListUsersAsync(TrombaDbContext db, TimeProvider clock, CancellationToken ct)
    {
        var rows = await db.Users.AsNoTracking().OrderBy(u => u.Email).ToListAsync(ct);
        var now = clock.GetUtcNow();
        var utcToday = DateOnly.FromDateTime(now.UtcDateTime);
        var monthStart = new DateTimeOffset(new DateOnly(utcToday.Year, utcToday.Month, 1).ToDateTime(TimeOnly.MinValue, DateTimeKind.Utc));
        var nextMonthStart = new DateTimeOffset(new DateOnly(utcToday.Year, utcToday.Month, 1).AddMonths(1).ToDateTime(TimeOnly.MinValue, DateTimeKind.Utc));

        var patCounts = await db.UserPersonalTokens
            .AsNoTracking()
            .Where(t => t.RevokedAtUtc == null && t.ExpiresAtUtc > now)
            .GroupBy(t => t.UserId)
            .Select(g => new { g.Key, Count = g.Count() })
            .ToDictionaryAsync(x => x.Key, x => x.Count, ct);

        var aiFixTokens = await db.AiFixUsageLogs
            .AsNoTracking()
            .Where(x => x.OccurredAtUtc >= monthStart && x.OccurredAtUtc < nextMonthStart)
            .GroupBy(x => x.UserId)
            .Select(g => new { g.Key, Tokens = g.Sum(x => (long)x.InputTokens + x.OutputTokens) })
            .ToDictionaryAsync(x => x.Key, x => x.Tokens, ct);

        return Results.Ok(rows.Select(u => ToResponse(
            u,
            now,
            patCounts.GetValueOrDefault(u.Id),
            aiFixTokens.GetValueOrDefault(u.Id))).ToList());
    }

    private static async Task<IResult> CreateUserAsync(
        CreateAdminUserRequest request,
        ClaimsPrincipal caller,
        TrombaDbContext db,
        LocalAccountService accounts,
        PasswordLinkService links,
        TimeProvider clock,
        CancellationToken ct)
    {
        var errors = new Dictionary<string, string[]>(StringComparer.Ordinal);
        var email = request.Email is null ? string.Empty : User.NormalizeEmail(request.Email);
        if (!IsValidEmail(email))
        {
            errors["email"] = ["A valid email address (max 320 characters) is required."];
        }

        var displayName = request.DisplayName?.Trim();
        if (string.IsNullOrEmpty(displayName) || displayName.Length > 200)
        {
            errors["displayName"] = ["Display name is required and must be 200 characters or fewer."];
        }

        if (request.Role is null)
        {
            errors["role"] = [$"Role is required ({string.Join(", ", Enum.GetNames<UserRole>())})."];
        }

        var generated = string.IsNullOrEmpty(request.TemporaryPassword);
        var password = generated ? LocalPasswordPolicy.GenerateTemporary() : request.TemporaryPassword!;
        if (!generated && !LocalPasswordPolicy.TryValidate(password, out var passwordError))
        {
            errors["temporaryPassword"] = [passwordError];
        }

        if (request.SendLink && !generated)
        {
            errors["temporaryPassword"] = [LinkOrPassword];
        }

        if (errors.Count > 0)
        {
            return Results.ValidationProblem(errors);
        }

        if (request.SendLink && !links.IsAvailable)
        {
            return Conflict(NoLinks);
        }

        if (await db.Users.AnyAsync(u => u.Email == email, ct))
        {
            return Conflict("A user with this email already exists.");
        }

        var now = clock.GetUtcNow();
        var user = new User
        {
            Id = Guid.NewGuid(),
            Email = email,
            DisplayName = displayName!,
            AuthProvider = UserAuthProvider.Local,
            Role = request.Role!.Value,
            IsActive = true,
            CreatedAtUtc = now
        };
        accounts.SetPassword(user, password, mustChange: true, now);

        db.Users.Add(user);
        AuthAudit.Add(db, Actor(caller), "User.Created", "User", user.Id.ToString(), now,
            new { user.Email, user.DisplayName, role = user.Role.ToString(), authProvider = user.AuthProvider.ToString(), passwordGenerated = generated, linkRequested = request.SendLink });

        try
        {
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateException)
        {
            // Probably lost a race with another admin creating the same address. Anything else is a real failure.
            db.ChangeTracker.Clear();
            if (await db.Users.AsNoTracking().AnyAsync(u => u.Email == email, ct))
            {
                return Conflict("A user with this email already exists.");
            }

            throw;
        }

        var emailError = request.SendLink ? await links.SendForAdminAsync(user, isNew: true, Actor(caller), ct) : null;
        return Results.Created(
            $"/api/v1/admin/users/{user.Id}",
            new CreateAdminUserResponse(ToResponse(user, now), generated && !request.SendLink ? password : null, emailError));
    }

    private static async Task<IResult> UpdateUserAsync(
        Guid id,
        UpdateAdminUserRequest request,
        ClaimsPrincipal caller,
        TrombaDbContext db,
        PasswordLinkService links,
        TimeProvider clock,
        CancellationToken ct)
    {
        var user = await db.Users.FirstOrDefaultAsync(u => u.Id == id, ct);
        if (user is null)
        {
            return NotFound(id);
        }

        var errors = new Dictionary<string, string[]>(StringComparer.Ordinal);
        string? displayName = null;
        if (request.DisplayName is not null)
        {
            displayName = request.DisplayName.Trim();
            if (displayName.Length is 0 or > 200)
            {
                errors["displayName"] = ["Display name must be 1 to 200 characters."];
            }
        }

        if (request.DisplayName is null && request.Role is null && request.IsActive is null)
        {
            errors[""] = ["Nothing to update. Send displayName, role and/or isActive."];
        }

        if (errors.Count > 0)
        {
            return Results.ValidationProblem(errors);
        }

        var nextRole = request.Role ?? user.Role;
        var nextActive = request.IsActive ?? user.IsActive;

        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        // Never remove the last active admin: bootstrap only runs while no Admin exists, so there would be no way back.
        var losesAdmin = user is { Role: UserRole.Admin, IsActive: true } && (nextRole != UserRole.Admin || !nextActive);
        if (losesAdmin)
        {
            // Two admins removed at the same time would each count the other one, so the second waits for the first.
            await db.Database.ExecuteSqlAsync($"""SELECT 1 FROM users WHERE "Role" = 'Admin' ORDER BY "Id" FOR UPDATE""", ct);
            if (!await db.Users.AnyAsync(u => u.Id != id && u.Role == UserRole.Admin && u.IsActive, ct))
            {
                return Conflict("At least one active Admin must remain. Create or promote another Admin first.");
            }
        }

        var now = clock.GetUtcNow();
        var changes = new Dictionary<string, object?>();
        var rotateSessions = false;

        if (displayName is not null && displayName != user.DisplayName)
        {
            changes["displayName"] = new { from = user.DisplayName, to = displayName };
            user.DisplayName = displayName;
        }

        if (nextRole != user.Role)
        {
            changes["role"] = new { from = user.Role.ToString(), to = nextRole.ToString() };
            user.Role = nextRole;
            rotateSessions = true;
        }

        var activeChanged = nextActive != user.IsActive;
        if (activeChanged)
        {
            changes["isActive"] = new { from = user.IsActive, to = nextActive };
            user.IsActive = nextActive;
            rotateSessions = true;
            if (nextActive)
            {
                // Re-enabling is also how an admin lifts a lockout.
                user.FailedLoginCount = 0;
                user.LockoutUntilUtc = null;
            }
        }

        if (changes.Count > 0)
        {
            if (rotateSessions)
            {
                user.SecurityStamp = User.NewSecurityStamp();
            }

            user.UpdatedAtUtc = now;
            var action = activeChanged ? (nextActive ? "User.Enabled" : "User.Disabled") : "User.Updated";
            AuthAudit.Add(db, Actor(caller), action, "User", user.Id.ToString(), now, new { user.Email, changes });
            await db.SaveChangesAsync(ct);
            if (!user.IsActive)
            {
                await links.EndLinksAsync(user.Id, ct);
                await UserPatAuth.RevokeAllActiveAsync(db, user.Id, Actor(caller), now, ct);
            }

            await transaction.CommitAsync(ct);
        }

        var activePatCount = await db.UserPersonalTokens.AsNoTracking()
            .CountAsync(t => t.UserId == user.Id && t.RevokedAtUtc == null && t.ExpiresAtUtc > now, ct);
        var aiFixUsed = await UserAiFixMonthTokensAsync(db, user.Id, now, ct);
        return Results.Ok(ToResponse(user, now, activePatCount, aiFixUsed));
    }

    private static async Task<IResult> ResetPasswordAsync(
        Guid id,
        ResetPasswordRequest request,
        ClaimsPrincipal caller,
        TrombaDbContext db,
        LocalAccountService accounts,
        PasswordLinkService links,
        TimeProvider clock,
        CancellationToken ct)
    {
        var user = await db.Users.FirstOrDefaultAsync(u => u.Id == id, ct);
        if (user is null)
        {
            return NotFound(id);
        }

        if (user.AuthProvider != UserAuthProvider.Local)
        {
            return Conflict("Only local accounts have a password to reset.");
        }

        if (string.Equals(caller.FindFirstValue(ClaimTypes.NameIdentifier), user.Id.ToString(), StringComparison.Ordinal))
        {
            return Conflict("Use change-password to change your own password.");
        }

        var generated = string.IsNullOrEmpty(request.TemporaryPassword);
        var password = generated ? LocalPasswordPolicy.GenerateTemporary() : request.TemporaryPassword!;
        if (!generated && !LocalPasswordPolicy.TryValidate(password, out var passwordError))
        {
            return Results.ValidationProblem(new Dictionary<string, string[]> { ["temporaryPassword"] = [passwordError] });
        }

        if (request.SendLink && !generated)
        {
            return Results.ValidationProblem(new Dictionary<string, string[]> { ["temporaryPassword"] = [LinkOrPassword] });
        }

        if (request.SendLink && !links.IsAvailable)
        {
            return Conflict(NoLinks);
        }

        if (request.SendLink && !user.IsActive)
        {
            return Conflict("A disabled account cannot use a link. Enable the account first.");
        }

        var now = clock.GetUtcNow();
        accounts.SetPassword(user, password, mustChange: true, now);
        AuthAudit.Add(db, Actor(caller), "User.PasswordReset", "User", user.Id.ToString(), now,
            new { user.Email, passwordGenerated = generated, linkRequested = request.SendLink });
        await using (var transaction = await db.Database.BeginTransactionAsync(ct))
        {
            await db.SaveChangesAsync(ct);
            await links.EndLinksAsync(user.Id, ct);
            await UserPatAuth.RevokeAllActiveAsync(db, user.Id, Actor(caller), now, ct);
            await transaction.CommitAsync(ct);
        }

        var emailError = request.SendLink ? await links.SendForAdminAsync(user, isNew: false, Actor(caller), ct) : null;
        var aiFixUsed = await UserAiFixMonthTokensAsync(db, user.Id, now, ct);
        return Results.Ok(new ResetPasswordResponse(ToResponse(user, now, 0, aiFixUsed), generated && !request.SendLink ? password : null, emailError));
    }

    private static async Task<IResult> UpdateAiFixBudgetAsync(
        Guid userId,
        UpdateUserAiFixBudgetRequest request,
        ClaimsPrincipal caller,
        TrombaDbContext db,
        TimeProvider clock,
        CancellationToken ct)
    {
        var errors = new Dictionary<string, string[]>(StringComparer.Ordinal);
        if (request.MonthlyTokenLimit < 0)
        {
            errors["monthlyTokenLimit"] = ["Monthly token limit must be 0 or greater."];
        }

        if (request.DailyRequestLimit is < 1 or > 500)
        {
            errors["dailyRequestLimit"] = ["Daily request limit must be between 1 and 500, or null for unlimited."];
        }

        if (errors.Count > 0)
        {
            return Results.ValidationProblem(errors);
        }

        var user = await db.Users.FirstOrDefaultAsync(u => u.Id == userId, ct);
        if (user is null)
        {
            return NotFound(userId);
        }

        var now = clock.GetUtcNow();
        var oldMonthly = user.AiFixMonthlyTokenLimit;
        var oldDaily = user.AiFixDailyRequestLimit;

        if (oldMonthly != request.MonthlyTokenLimit || oldDaily != request.DailyRequestLimit)
        {
            user.AiFixMonthlyTokenLimit = request.MonthlyTokenLimit;
            user.AiFixDailyRequestLimit = request.DailyRequestLimit;
            user.UpdatedAtUtc = now;

            AuthAudit.Add(db, Actor(caller), "User.AiFixBudgetUpdated", "User", user.Id.ToString(), now, new
            {
                targetUserId = user.Id,
                oldMonthlyTokenLimit = oldMonthly,
                newMonthlyTokenLimit = user.AiFixMonthlyTokenLimit,
                oldDailyRequestLimit = oldDaily,
                newDailyRequestLimit = user.AiFixDailyRequestLimit
            });
            await db.SaveChangesAsync(ct);
        }

        var activePatCount = await db.UserPersonalTokens.AsNoTracking()
            .CountAsync(t => t.UserId == user.Id && t.RevokedAtUtc == null && t.ExpiresAtUtc > now, ct);
        var aiFixUsed = await UserAiFixMonthTokensAsync(db, user.Id, now, ct);
        return Results.Ok(ToResponse(user, now, activePatCount, aiFixUsed));
    }

    private static Task<long> UserAiFixMonthTokensAsync(TrombaDbContext db, Guid userId, DateTimeOffset now, CancellationToken ct)
    {
        var utcToday = DateOnly.FromDateTime(now.UtcDateTime);
        var monthStart = new DateTimeOffset(new DateOnly(utcToday.Year, utcToday.Month, 1).ToDateTime(TimeOnly.MinValue, DateTimeKind.Utc));
        var nextMonthStart = new DateTimeOffset(new DateOnly(utcToday.Year, utcToday.Month, 1).AddMonths(1).ToDateTime(TimeOnly.MinValue, DateTimeKind.Utc));
        return db.AiFixUsageLogs.AsNoTracking()
            .Where(x => x.UserId == userId && x.OccurredAtUtc >= monthStart && x.OccurredAtUtc < nextMonthStart)
            .SumAsync(x => (long)x.InputTokens + x.OutputTokens, ct);
    }

    private static AdminUserResponse ToResponse(User u, DateTimeOffset now, int activePatCount = 0, long aiFixMonthlyTokensUsed = 0) => new(
        u.Id,
        u.Email,
        u.DisplayName,
        u.AuthProvider,
        u.Role,
        u.IsActive,
        u.MustChangePassword,
        u.LockoutUntilUtc is { } until && until > now ? until : null,
        u.LastLoginAtUtc,
        u.CreatedAtUtc,
        u.UpdatedAtUtc,
        activePatCount,
        u.AiFixMonthlyTokenLimit,
        u.AiFixDailyRequestLimit,
        aiFixMonthlyTokensUsed);

    private static bool IsValidEmail(string email)
    {
        var at = email.IndexOf('@');
        return email.Length is > 0 and <= 320
               && at > 0
               && at == email.LastIndexOf('@')
               && at < email.Length - 1
               && !email.Any(char.IsWhiteSpace);
    }

    private static string Actor(ClaimsPrincipal caller) =>
        caller.Identity?.Name ?? caller.FindFirstValue(ClaimTypes.NameIdentifier) ?? "unknown";

    private static IResult Conflict(string detail) =>
        Results.Problem(title: "Conflict", detail: detail, statusCode: StatusCodes.Status409Conflict);

    private static IResult NotFound(Guid id) =>
        Results.Problem(title: "User not found", detail: $"User '{id}' was not found.", statusCode: StatusCodes.Status404NotFound);
}
