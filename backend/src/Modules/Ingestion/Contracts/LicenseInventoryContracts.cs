using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Modules.Ingestion.Contracts;

/// <summary>One license curation rule's decision for one package, as the latest default-branch scan of a project reported it.</summary>
/// <param name="ReviewOverdue">The rule's review date has passed as of today (UTC), whatever the scan saw. Computed on read, so a rule that was fine at scan time shows as overdue without a rescan.</param>
/// <param name="ExpiryPassed">The rule's expiry date has passed as of today. The CLI stops applying the rule at its next scan.</param>
public sealed record LicenseCurationDetail(
    LicenseCurationStatus Status,
    string? DetectedLicense,
    string? DetectedSource,
    string? Rule,
    string? RuleVersion,
    string? Catalog,
    string? Replacement,
    string? When,
    string? Reason,
    string? Author,
    string? Reference,
    DateOnly? ReviewBy,
    DateOnly? Expires,
    bool ReviewOverdue,
    bool ExpiryPassed);

/// <summary>A package in one project's inventory with the license evidence the Tromba CLI uploaded for it.</summary>
public sealed record LicenseInventoryItem(
    Guid ProjectId,
    string ProjectSlug,
    string ProjectName,
    Guid PackageId,
    string Ecosystem,
    string Name,
    string Version,
    bool IsTransitive,
    string? License,
    string? LicenseSource,
    IReadOnlyList<string> Obligations,
    LicenseCurationDetail? Curation,
    string? LicenseTextSha256,
    string? NoticeTextSha256);

public sealed record LicenseObligationInfo(string Id, string Meaning);

public sealed record LicenseObligationCount(string Id, string Meaning, int Packages);

/// <summary>Counts are project-package pairs: a package used by three projects counts three times.</summary>
public sealed record LicenseComplianceSummary(
    int Packages,
    int PackagesWithEvidence,
    int WithCuration,
    int Conflicts,
    int ReviewOverdue,
    int ExpiryPassed,
    int WithLicenseText,
    int WithNoticeText,
    IReadOnlyList<LicenseObligationCount> Obligations);

public sealed record LicenseTextResponse(string Sha256, int SizeBytes, string Content);
