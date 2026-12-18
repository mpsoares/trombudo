using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;

namespace TrombaPortal.Api.Auth;

public enum LoginOutcome
{
    Succeeded,

    /// <summary>Unknown user, wrong password, disabled or locked. The caller must not say which.</summary>
    InvalidCredentials
}

public sealed record LoginResult(LoginOutcome Outcome, User? User);

public enum ChangePasswordOutcome
{
    Succeeded,
    WrongCurrentPassword,
    NotLocalAccount,

    /// <summary>The account is locked out. The current password is not even checked, so a hijacked session cannot keep guessing.</summary>
    LockedOut
}

/// <summary>Password verification, lockout and the audit trail for local accounts. Never logs or audits a secret.</summary>
public sealed class LocalAccountService(
    TrombaDbContext db,
    IPasswordHasher<User> hasher,
    IOptions<AuthOptions> options,
    TimeProvider clock,
    ILogger<LocalAccountService> logger)
{
    // Verified against when the account does not exist, so an unknown email costs the same time as a wrong password.
    private static readonly Lazy<string> DummyHash = new(() => new PasswordHasher<User>().HashPassword(new User(), "dummy-password-for-timing"));

    public async Task<LoginResult> LoginAsync(string email, string password, string? remoteIp, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var normalized = User.NormalizeEmail(email);
        var user = await db.Users.AsNoTracking()
            .FirstOrDefaultAsync(u => u.Email == normalized && u.AuthProvider == UserAuthProvider.Local, ct);

        string? failure = null;
        if (user is null || string.IsNullOrEmpty(user.PasswordHash))
        {
            hasher.VerifyHashedPassword(new User(), DummyHash.Value, password);
            failure = "UnknownUser";
        }
        else if (!user.IsActive || user.LockoutUntilUtc is { } until && until > now)
        {
            hasher.VerifyHashedPassword(new User(), DummyHash.Value, password);
            failure = user.IsActive ? "LockedOut" : "Disabled";
        }
        else
        {
            var verification = hasher.VerifyHashedPassword(user, user.PasswordHash, password);
            if (verification == PasswordVerificationResult.Failed)
            {
                failure = "WrongPassword";
            }
            else if (verification == PasswordVerificationResult.SuccessRehashNeeded)
            {
                var upgraded = hasher.HashPassword(user, password);
                await db.Users.Where(u => u.Id == user.Id)
                    .ExecuteUpdateAsync(s => s.SetProperty(u => u.PasswordHash, upgraded), ct);
            }
        }

        if (failure is not null)
        {
            var locked = user is not null && failure == "WrongPassword" && await RegisterFailureAsync(user.Id, now, ct);
            Audit(
                actor: user?.Email ?? "anonymous",
                action: "Auth.LoginFailed",
                entityId: user?.Id.ToString() ?? "unknown",
                now,
                // For an unknown email only a short hash is kept: people sometimes type a password into the email field.
                new { reason = failure, lockedOut = locked, remoteIp, attempted = user is null ? ShortHash(normalized) : null });
            await db.SaveChangesAsync(ct);
            return new LoginResult(LoginOutcome.InvalidCredentials, null);
        }

        await db.Users.Where(u => u.Id == user!.Id).ExecuteUpdateAsync(s => s
            .SetProperty(u => u.FailedLoginCount, 0)
            .SetProperty(u => u.LockoutUntilUtc, (DateTimeOffset?)null)
            .SetProperty(u => u.LastLoginAtUtc, now), ct);
        Audit(user!.Email, "Auth.LoginSucceeded", user.Id.ToString(), now, new { remoteIp });
        await db.SaveChangesAsync(ct);

        var fresh = await db.Users.AsNoTracking().FirstAsync(u => u.Id == user.Id, ct);
        return new LoginResult(LoginOutcome.Succeeded, fresh);
    }

    public async Task<ChangePasswordOutcome> ChangePasswordAsync(
        Guid userId, string currentPassword, string newPassword, string? remoteIp, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var user = await db.Users.FirstAsync(u => u.Id == userId, ct);
        if (user.AuthProvider != UserAuthProvider.Local || string.IsNullOrEmpty(user.PasswordHash))
        {
            return ChangePasswordOutcome.NotLocalAccount;
        }

        if (user.LockoutUntilUtc is { } lockedUntil && lockedUntil > now)
        {
            Audit(user.Email, "Auth.PasswordChangeFailed", user.Id.ToString(), now, new { reason = "LockedOut", remoteIp });
            await db.SaveChangesAsync(ct);
            return ChangePasswordOutcome.LockedOut;
        }

        if (hasher.VerifyHashedPassword(user, user.PasswordHash, currentPassword) == PasswordVerificationResult.Failed)
        {
            // Guessing the current password from a hijacked session counts like a failed login.
            var locked = await RegisterFailureAsync(user.Id, now, ct);
            Audit(user.Email, "Auth.PasswordChangeFailed", user.Id.ToString(), now, new { reason = "WrongCurrentPassword", lockedOut = locked, remoteIp });
            await db.SaveChangesAsync(ct);
            return ChangePasswordOutcome.WrongCurrentPassword;
        }

        SetPassword(user, newPassword, mustChange: false, now);
        Audit(user.Email, "Auth.PasswordChanged", user.Id.ToString(), now, new { remoteIp });
        await db.SaveChangesAsync(ct);
        return ChangePasswordOutcome.Succeeded;
    }

    /// <summary>Stores a new hash, rotates the security stamp (ending every other session) and clears any lockout.</summary>
    public void SetPassword(User user, string newPassword, bool mustChange, DateTimeOffset now)
    {
        user.PasswordHash = hasher.HashPassword(user, newPassword);
        user.MustChangePassword = mustChange;
        user.SecurityStamp = User.NewSecurityStamp();
        user.FailedLoginCount = 0;
        user.LockoutUntilUtc = null;
        user.UpdatedAtUtc = now;
    }

    public AuthOptions Options => options.Value;

    /// <summary>Counts a failure atomically and starts the lockout when the limit is reached. Returns true when it locked the account.</summary>
    private async Task<bool> RegisterFailureAsync(Guid userId, DateTimeOffset now, CancellationToken ct)
    {
        await db.Users.Where(u => u.Id == userId)
            .ExecuteUpdateAsync(s => s.SetProperty(u => u.FailedLoginCount, u => u.FailedLoginCount + 1), ct);

        var count = await db.Users.Where(u => u.Id == userId).Select(u => u.FailedLoginCount).FirstAsync(ct);
        if (count < options.Value.LockoutMaxAttempts)
        {
            return false;
        }

        var until = now.AddMinutes(options.Value.LockoutMinutes);
        await db.Users.Where(u => u.Id == userId).ExecuteUpdateAsync(s => s
            .SetProperty(u => u.FailedLoginCount, 0)
            .SetProperty(u => u.LockoutUntilUtc, (DateTimeOffset?)until), ct);
        logger.LogWarning("Local account {UserId} locked until {LockoutUntil:u} after repeated failed sign-ins.", userId, until);
        return true;
    }

    public void Audit(string actor, string action, string entityId, DateTimeOffset timestamp, object details) =>
        AuthAudit.Add(db, actor, action, "User", entityId, timestamp, details);

    private static string ShortHash(string value) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)))[..12].ToLowerInvariant();
}

internal static class AuthAudit
{
    public static void Add(TrombaDbContext db, string actor, string action, string entityType, string entityId, DateTimeOffset timestamp, object details)
    {
        db.AuditLogs.Add(new AuditLog
        {
            Id = Guid.NewGuid(),
            Actor = actor.Length > 200 ? actor[..200] : actor,
            Action = action,
            EntityType = entityType,
            EntityId = entityId,
            DetailsJson = JsonSerializer.Serialize(details),
            Timestamp = timestamp
        });
    }
}
