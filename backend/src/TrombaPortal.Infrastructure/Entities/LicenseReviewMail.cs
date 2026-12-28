namespace TrombaPortal.Infrastructure.Entities;

/// <summary>An undecided license that an e-mail to the reviewers covers. Removed when it is decided, so a later change counts as new.</summary>
public sealed class LicenseReviewMail
{
    /// <summary>The license, or the package when its license is not known.</summary>
    public string Key { get; set; } = string.Empty;

    public Guid MailId { get; set; }
}
