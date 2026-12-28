namespace TrombaPortal.Infrastructure.Entities;

public enum PasswordLinkPurpose
{
    Reset,
    Invitation
}

/// <summary>
/// A link sent by e-mail that sets the password of a local account once. An account has at most one of each purpose, so a stranger
/// who asks for a reset cannot end an invitation.
/// </summary>
public sealed class PasswordLink
{
    public Guid UserId { get; set; }
    public PasswordLinkPurpose Purpose { get; set; }

    /// <summary>SHA-256 of the secret value. The value itself exists only in the e-mail.</summary>
    public string TokenHash { get; set; } = string.Empty;

    public DateTimeOffset ExpiresAt { get; set; }

    public User User { get; set; } = null!;
}
