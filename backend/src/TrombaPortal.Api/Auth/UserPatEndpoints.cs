using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;

namespace TrombaPortal.Api.Auth;

public enum UserPersonalTokenStatus
{
    Active = 0,
    Expired = 1,
    Revoked = 2
}

public sealed record UserPersonalTokenResponse(
    Guid Id,
    string Name,
    string TokenPrefix,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset ExpiresAtUtc,
    DateTimeOffset? LastUsedAtUtc,
    DateTimeOffset? RevokedAtUtc,
    UserPersonalTokenStatus Status);

public sealed record CreateUserPersonalTokenRequest(
    string? Name,
    int? ExpiresInDays = null);

public sealed record CreateUserPersonalTokenResponse(
    Guid Id,
    string Name,
    string TokenPrefix,
    string Token,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset ExpiresAtUtc,
    UserPersonalTokenStatus Status);

public static class UserPatEndpoints
{
    public const int MaxActiveTokensPerUser = 10;
    public const int DefaultExpiryDays = 90;
    public const int MinExpiryDays = 1;
    public const int MaxExpiryDays = 365;

    public static IEndpointRouteBuilder MapUserPatEndpoints(this IEndpointRouteBuilder endpoints)
    {
        var self = endpoints.MapGroup("/api/v1/auth/tokens")
            .RequireAuthorization(AuthPolicies.RequireTokenManagement)
            .WithTags("Auth");

        self.MapGet("", ListOwnTokensAsync)
            .WithName("GetMyPersonalTokens")
            .Produces<IReadOnlyList<UserPersonalTokenResponse>>(StatusCodes.Status200OK)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden);

        self.MapPost("", CreateOwnTokenAsync)
            .WithName("CreateMyPersonalToken")
            .Produces<CreateUserPersonalTokenResponse>(StatusCodes.Status201Created)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .ProducesProblem(StatusCodes.Status409Conflict);

        self.MapDelete("{tokenId:guid}", RevokeOwnTokenAsync)
            .WithName("RevokeMyPersonalToken")
            .Produces(StatusCodes.Status204NoContent)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .ProducesProblem(StatusCodes.Status404NotFound);

        var admin = endpoints.MapGroup("/api/v1/admin/users/{userId:guid}/tokens")
            .RequireAuthorization(AuthPolicies.RequireAdminTokenManagement)
            .WithTags("Admin");

        admin.MapGet("", ListUserTokensForAdminAsync)
            .WithName("GetAdminUserPersonalTokens")
            .Produces<IReadOnlyList<UserPersonalTokenResponse>>(StatusCodes.Status200OK)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .ProducesProblem(StatusCodes.Status404NotFound);

        admin.MapDelete("{tokenId:guid}", RevokeUserTokenForAdminAsync)
            .WithName("RevokeAdminUserPersonalToken")
            .Produces(StatusCodes.Status204NoContent)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .ProducesProblem(StatusCodes.Status404NotFound);

        return endpoints;
    }

    private static async Task<IResult> ListOwnTokensAsync(
        ClaimsPrincipal caller,
        TrombaDbContext db,
        TimeProvider clock,
        CancellationToken ct)
    {
        if (!TryGetUserId(caller, out var userId))
        {
            return Results.Forbid();
        }

        var now = clock.GetUtcNow();
        var tokens = await db.UserPersonalTokens
            .AsNoTracking()
            .Where(t => t.UserId == userId)
            .OrderByDescending(t => t.CreatedAtUtc)
            .ToListAsync(ct);

        return Results.Ok(tokens.Select(t => ToResponse(t, now)).ToList());
    }

    private static async Task<IResult> CreateOwnTokenAsync(
        CreateUserPersonalTokenRequest request,
        HttpContext http,
        ClaimsPrincipal caller,
        TrombaDbContext db,
        TimeProvider clock,
        CancellationToken ct)
    {
        if (!TryGetUserId(caller, out var userId))
        {
            return Results.Forbid();
        }

        var errors = new Dictionary<string, string[]>(StringComparer.Ordinal);
        var name = request.Name?.Trim() ?? string.Empty;
        if (name.Length is < 1 or > 100 || name.Any(char.IsControl))
        {
            errors["name"] = ["Token name is required and must be 1 to 100 printable characters."];
        }

        var expiresInDays = request.ExpiresInDays ?? DefaultExpiryDays;
        if (expiresInDays is < MinExpiryDays or > MaxExpiryDays)
        {
            errors["expiresInDays"] = [$"Expiry must be between {MinExpiryDays} and {MaxExpiryDays} days."];
        }

        if (errors.Count > 0)
        {
            return Results.ValidationProblem(errors);
        }

        var now = clock.GetUtcNow();
        await using var transaction = await db.Database.BeginTransactionAsync(ct);

        // Lock the owning user row so concurrent token creations for the same user serialize at the 10-token limit.
        var user = await db.Users
            .FromSql($"""SELECT * FROM users WHERE "Id" = {userId} FOR UPDATE""")
            .AsNoTracking()
            .FirstOrDefaultAsync(ct);

        if (user is null || !user.IsActive || user.MustChangePassword)
        {
            return Results.Unauthorized();
        }

        var activeCount = await db.UserPersonalTokens.CountAsync(
            t => t.UserId == userId && t.RevokedAtUtc == null && t.ExpiresAtUtc > now,
            ct);
        if (activeCount >= MaxActiveTokensPerUser)
        {
            return Results.Problem(
                title: "Token limit reached",
                detail: $"You can have at most {MaxActiveTokensPerUser} active personal access tokens. Revoke an existing token first.",
                statusCode: StatusCodes.Status409Conflict);
        }

        var (rawToken, prefix, hash) = ApiKeyHasher.GenerateUserPat();
        var expiresAt = now.AddDays(expiresInDays);
        var entity = new UserPersonalToken
        {
            Id = Guid.NewGuid(),
            UserId = userId,
            Name = name,
            TokenPrefix = prefix,
            TokenHash = hash,
            CreatedAtUtc = now,
            ExpiresAtUtc = expiresAt
        };

        db.UserPersonalTokens.Add(entity);
        AuthAudit.Add(db, Actor(caller), "UserPat.Created", "UserPat", entity.Id.ToString(), now,
            new { tokenId = entity.Id, name = entity.Name, expiresAtUtc = entity.ExpiresAtUtc });

        await db.SaveChangesAsync(ct);
        await transaction.CommitAsync(ct);

        http.Response.Headers.CacheControl = "no-store";
        http.Response.Headers.Pragma = "no-cache";

        return Results.Created(
            $"/api/v1/auth/tokens/{entity.Id}",
            new CreateUserPersonalTokenResponse(
                entity.Id,
                entity.Name,
                entity.TokenPrefix,
                rawToken,
                entity.CreatedAtUtc,
                entity.ExpiresAtUtc,
                UserPersonalTokenStatus.Active));
    }

    private static async Task<IResult> RevokeOwnTokenAsync(
        Guid tokenId,
        ClaimsPrincipal caller,
        TrombaDbContext db,
        TimeProvider clock,
        CancellationToken ct)
    {
        if (!TryGetUserId(caller, out var userId))
        {
            return Results.Forbid();
        }

        var token = await db.UserPersonalTokens
            .FirstOrDefaultAsync(t => t.Id == tokenId && t.UserId == userId, ct);
        if (token is null)
        {
            return TokenNotFound();
        }

        if (token.RevokedAtUtc is not null)
        {
            return Results.NoContent();
        }

        var now = clock.GetUtcNow();
        var actor = Actor(caller);
        token.RevokedAtUtc = now;
        token.RevokedBy = actor;
        AuthAudit.Add(db, actor, "UserPat.Revoked", "UserPat", token.Id.ToString(), now,
            new { tokenId = token.Id, targetUserId = userId, revokedByAdmin = false });

        await db.SaveChangesAsync(ct);
        return Results.NoContent();
    }

    private static async Task<IResult> ListUserTokensForAdminAsync(
        Guid userId,
        TrombaDbContext db,
        TimeProvider clock,
        CancellationToken ct)
    {
        if (!await db.Users.AsNoTracking().AnyAsync(u => u.Id == userId, ct))
        {
            return UserNotFound(userId);
        }

        var now = clock.GetUtcNow();
        var tokens = await db.UserPersonalTokens
            .AsNoTracking()
            .Where(t => t.UserId == userId)
            .OrderByDescending(t => t.CreatedAtUtc)
            .ToListAsync(ct);

        return Results.Ok(tokens.Select(t => ToResponse(t, now)).ToList());
    }

    private static async Task<IResult> RevokeUserTokenForAdminAsync(
        Guid userId,
        Guid tokenId,
        ClaimsPrincipal caller,
        TrombaDbContext db,
        TimeProvider clock,
        CancellationToken ct)
    {
        if (!await db.Users.AsNoTracking().AnyAsync(u => u.Id == userId, ct))
        {
            return UserNotFound(userId);
        }

        var token = await db.UserPersonalTokens
            .FirstOrDefaultAsync(t => t.Id == tokenId && t.UserId == userId, ct);
        if (token is null)
        {
            return TokenNotFound();
        }

        if (token.RevokedAtUtc is not null)
        {
            return Results.NoContent();
        }

        var now = clock.GetUtcNow();
        var actor = Actor(caller);
        token.RevokedAtUtc = now;
        token.RevokedBy = actor;
        AuthAudit.Add(db, actor, "UserPat.Revoked", "UserPat", token.Id.ToString(), now,
            new { tokenId = token.Id, targetUserId = userId, revokedByAdmin = true });

        await db.SaveChangesAsync(ct);
        return Results.NoContent();
    }

    public static UserPersonalTokenStatus ComputeStatus(UserPersonalToken token, DateTimeOffset now)
    {
        if (token.RevokedAtUtc is not null)
        {
            return UserPersonalTokenStatus.Revoked;
        }

        return token.ExpiresAtUtc <= now
            ? UserPersonalTokenStatus.Expired
            : UserPersonalTokenStatus.Active;
    }

    private static UserPersonalTokenResponse ToResponse(UserPersonalToken token, DateTimeOffset now) => new(
        token.Id,
        token.Name,
        token.TokenPrefix,
        token.CreatedAtUtc,
        token.ExpiresAtUtc,
        token.LastUsedAtUtc,
        token.RevokedAtUtc,
        ComputeStatus(token, now));

    private static bool TryGetUserId(ClaimsPrincipal caller, out Guid userId) =>
        Guid.TryParse(caller.FindFirstValue(ClaimTypes.NameIdentifier), out userId);

    private static string Actor(ClaimsPrincipal caller)
    {
        var actor = caller.Identity?.Name ?? caller.FindFirstValue(ClaimTypes.NameIdentifier) ?? "unknown";
        return actor.Length > 200 ? actor[..200] : actor;
    }

    private static IResult TokenNotFound() => Results.Problem(
        title: "Personal access token not found",
        detail: "The personal access token was not found.",
        statusCode: StatusCodes.Status404NotFound);

    private static IResult UserNotFound(Guid userId) => Results.Problem(
        title: "User not found",
        detail: $"User '{userId}' was not found.",
        statusCode: StatusCodes.Status404NotFound);
}
