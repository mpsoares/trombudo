namespace TrombaPortal.Infrastructure.Entities;

/// <summary>Who runs this installation. Printed in SBOM files, so customers see it. Rules: <c>plan/specs/company-profile.md</c>.</summary>
public sealed class CompanyProfile
{
    /// <summary>The only key, so that there is at most one row.</summary>
    public static readonly Guid SingleId = new("6d1c0b7e-5a43-4f0e-9d52-0c8f3b1a7e64");

    public Guid Id { get; set; } = SingleId;
    public string Name { get; set; } = string.Empty;
    /// <summary>An absolute http(s) address. Set when <see cref="ContactEmail"/> is not.</summary>
    public string? Website { get; set; }
    public string? ContactEmail { get; set; }
    public string UpdatedBy { get; set; } = string.Empty;
    public DateTimeOffset UpdatedAtUtc { get; set; }
}
