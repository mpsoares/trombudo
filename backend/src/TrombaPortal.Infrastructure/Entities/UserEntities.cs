namespace TrombaPortal.Infrastructure.Entities;

public enum UserAuthProvider
{
    Local = 0,
    EntraId = 1
}

public enum UserRole
{
    Dev = 0,
    Auditor = 1,
    Admin = 2,
    LicenseAuditor = 3,
    AppSecAuditor = 4
}

/// <summary>
/// A portal user. Local users authenticate with a password and a cookie session. Entra ID users are linked by
/// <see cref="ExternalSubject"/> and never hold a password hash.
/// </summary>
public sealed class User
{
    public Guid Id { get; set; }

    /// <summary>Unique, always stored trimmed and lower-cased.</summary>
    public string Email { get; set; } = string.Empty;

    public string DisplayName { get; set; } = string.Empty;
    public UserAuthProvider AuthProvider { get; set; } = UserAuthProvider.Local;

    /// <summary>Entra <c>oid</c>/<c>sub</c>. Null for local users.</summary>
    public string? ExternalSubject { get; set; }

    /// <summary>ASP.NET Core <c>PasswordHasher</c> output. Null for non-local users. Never returned by the API or logged.</summary>
    public string? PasswordHash { get; set; }

    public UserRole Role { get; set; } = UserRole.Dev;
    public bool IsActive { get; set; } = true;
    public bool MustChangePassword { get; set; }
    public int FailedLoginCount { get; set; }
    public DateTimeOffset? LockoutUntilUtc { get; set; }

    /// <summary>Rotated on password change/reset, disable and role change. A session cookie is only valid while its stamp matches.</summary>
    public string SecurityStamp { get; set; } = string.Empty;

    public DateTimeOffset? LastLoginAtUtc { get; set; }

    /// <summary>Whether an Auditor or Admin wants e-mail about requests and licenses that wait for a decision.</summary>
    public bool EmailReviews { get; set; } = true;

    /// <summary>Whether the user wants e-mail when their suppression requests are decided.</summary>
    public bool EmailDecisions { get; set; } = true;

    /// <summary>Whether the user wants e-mail when their reports are ready (after 2 min) or failed.</summary>
    public bool EmailReports { get; set; } = true;

    /// <summary>Per-developer monthly token budget for Portal AI Fix. Defaults to 0 (disabled).</summary>
    public long AiFixMonthlyTokenLimit { get; set; }

    /// <summary>Optional UTC daily request cap for Portal AI Fix (1..500, or null for unlimited within monthly tokens).</summary>
    public int? AiFixDailyRequestLimit { get; set; } = 50;

    public DateTimeOffset CreatedAtUtc { get; set; }
    public DateTimeOffset UpdatedAtUtc { get; set; }

    public static string NormalizeEmail(string email) => email.Trim().ToLowerInvariant();

    public static string NewSecurityStamp() => Guid.NewGuid().ToString("N");
}

/// <summary>
/// A user-owned personal access token (<c>tromba_pat_*</c>) for CLI identity and AI Fix endpoints.
/// Only the SHA-256 hash and a short display prefix are stored; the raw secret is returned once on creation.
/// </summary>
public sealed class UserPersonalToken
{
    public Guid Id { get; set; }
    public Guid UserId { get; set; }
    public string Name { get; set; } = string.Empty;
    public string TokenPrefix { get; set; } = string.Empty;
    public string TokenHash { get; set; } = string.Empty;
    public DateTimeOffset CreatedAtUtc { get; set; }
    public DateTimeOffset ExpiresAtUtc { get; set; }
    public DateTimeOffset? LastUsedAtUtc { get; set; }
    public DateTimeOffset? RevokedAtUtc { get; set; }
    public string? RevokedBy { get; set; }
}
