using System.Globalization;
using System.Text.Json.Serialization;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Vex;
using TrombaPortal.Modules.Ingestion.Services;

namespace TrombaPortal.Modules.Ingestion.Reporting;

public static class ReportTypes
{
    public const string Executive = "executive";
    public const string Technical = "technical";
    public const string LicenseCompliance = "license-compliance";
    public const string Sbom = "sbom";

    public static readonly IReadOnlySet<string> All = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        Executive,
        Technical,
        LicenseCompliance,
        Sbom
    };

    public static string? Normalize(string? value)
    {
        var v = value?.Trim().ToLowerInvariant();
        return v switch
        {
            Executive => Executive,
            Technical or "vulnerabilities" => Technical,
            LicenseCompliance or "license" or "compliance" => LicenseCompliance,
            Sbom => Sbom,
            _ => null
        };
    }

    public static string DisplayName(string reportType) => reportType switch
    {
        Executive => "Executive Summary",
        Technical => "Technical & Vulnerabilities",
        LicenseCompliance => "License & Compliance",
        Sbom => "SBOM & Interop",
        _ => reportType
    };
}

public static class ReportFormats
{
    public const string Html = "html";
    public const string InteractiveHtml = "interactive-html";
    public const string Pdf = "pdf";
    public const string Json = "json";
    public const string Csv = "csv";
    public const string Sarif = "sarif";
    /// <summary>CycloneDX 1.6. One project per file.</summary>
    public const string CycloneDx = "cyclonedx";
    /// <summary>SPDX 2.3.</summary>
    public const string Spdx = "spdx";
    /// <summary>SPDX 3.0.1. One project per file.</summary>
    public const string Spdx3 = "spdx3";
    public const string Notice = "notice";
    /// <summary>CycloneDX 1.6 VEX: statements about vulnerabilities, without components. One project per file.</summary>
    public const string CycloneDxVex = "cdx-vex";
    /// <summary>OpenVEX 0.2.0. One project per file.</summary>
    public const string OpenVex = "openvex";

    public static string? Normalize(string? value)
    {
        var v = value?.Trim().ToLowerInvariant();
        return v switch
        {
            Html => Html,
            InteractiveHtml or "interactive" or "interactive_html" => InteractiveHtml,
            Pdf => Pdf,
            Json => Json,
            Csv => Csv,
            Sarif => Sarif,
            CycloneDx or "cyclonedx-json" => CycloneDx,
            Spdx or "spdx-json" => Spdx,
            Spdx3 or "spdx3-json" => Spdx3,
            Notice or "notice.txt" or "txt" => Notice,
            CycloneDxVex => CycloneDxVex,
            OpenVex => OpenVex,
            _ => null
        };
    }

    public static bool NeedsOneProject(string? format) => format is CycloneDx or Spdx3 || IsVex(format);

    public static bool IsVex(string? format) => format is CycloneDxVex or OpenVex;

    public static bool IsSupportedFor(string reportType, string format) => reportType switch
    {
        ReportTypes.Executive => format is Html or InteractiveHtml or Pdf or Json or Csv,
        ReportTypes.Technical => format is Html or InteractiveHtml or Pdf or Json or Csv or Sarif,
        ReportTypes.LicenseCompliance => format is Html or InteractiveHtml or Pdf or Json or Csv or Notice,
        ReportTypes.Sbom => format is CycloneDx or Spdx or Spdx3 or CycloneDxVex or OpenVex or Csv or Json or Html or Pdf,
        _ => false
    };

    public static (string ContentType, string Extension) FileMetadata(string format) => format switch
    {
        Html => ("text/html; charset=utf-8", "html"),
        InteractiveHtml => ("text/html; charset=utf-8", "interactive.html"),
        Pdf => ("application/pdf", "pdf"),
        Json => ("application/json; charset=utf-8", "json"),
        Csv => ("text/csv; charset=utf-8", "csv"),
        Sarif => ("application/sarif+json; charset=utf-8", "sarif"),
        CycloneDx => ("application/vnd.cyclonedx+json; charset=utf-8", "cyclonedx.json"),
        Spdx => ("application/spdx+json; charset=utf-8", "spdx.json"),
        Spdx3 => ("application/spdx+json; charset=utf-8", "spdx3.json"),
        Notice => ("text/plain; charset=utf-8", "NOTICE.txt"),
        CycloneDxVex => ("application/vnd.cyclonedx+json; charset=utf-8", "vex.cdx.json"),
        OpenVex => ("application/json; charset=utf-8", "openvex.json"),
        _ => ("application/octet-stream", "bin")
    };
}

public sealed record ReportScope(
    Guid? ProjectId = null,
    Guid? GroupId = null,
    string? Team = null,
    ProjectCriticalityTier? Tier = null,
    int? Days = null,
    int? StaleDays = null,
    FindingStatus? Status = null,
    FindingSeverity? Severity = null,
    bool? IsKev = null,
    bool IncludeDev = true,
    bool IncludeTest = true,
    bool IncludeExcluded = true);

/// <summary>
/// Single normalized report model shared across HTML, PDF, JSON, CSV, SARIF, CycloneDX/SPDX, and NOTICE.txt renderers.
/// </summary>
public sealed record ReportModel(
    ReportMetadata Metadata,
    ReportSummaryMetrics Summary,
    ReportExecutiveSection? Executive,
    IReadOnlyList<ReportTechnicalFinding> TechnicalFindings,
    IReadOnlyList<ReportLicenseItem> LicenseInventory,
    IReadOnlyList<ReportSuppressionItem> Suppressions,
    IReadOnlyList<ReportSbomItem> SbomComponents)
{
    /// <summary>Set only for a format that describes one project (<see cref="ReportFormats.NeedsOneProject"/>). Not part of the JSON report.</summary>
    [JsonIgnore]
    public SbomSource? Sbom { get; init; }

    /// <summary>Set only for a VEX format.</summary>
    [JsonIgnore]
    public VexDocument? Vex { get; init; }

    /// <summary>Package health signals for scoped packages (populated for interactive reports).</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<ReportPackageHealthItem>? PackageHealth { get; init; }
}

public sealed record ReportPackageHealthItem(
    string ProjectSlug,
    string Ecosystem,
    string PackageName,
    string PackageVersion,
    IReadOnlyList<string> Signals,
    string? DeprecationMessage,
    string? AlternatePackage,
    string? TyposquatTarget,
    DateTimeOffset? LastReleaseAt);

public sealed record ReportFindingComponentInfo(
    string Path,
    string Name,
    string Classification,
    bool IsDirect,
    IReadOnlyList<string>? DependencyPath = null);

public sealed record ReportMetadata(
    string ReportType,
    string Title,
    string ScopeLabel,
    DateTimeOffset GeneratedAtUtc,
    string GeneratedBy,
    Guid? ProjectId,
    string? ProjectSlug,
    string? ProjectName,
    string? Branch,
    string? SourceRevision,
    string? AssessmentId,
    string? AssessmentStatus,
    IReadOnlyDictionary<string, string> AppliedFilters)
{
    /// <summary>Printed next to the figures, because a grade can look at odds with a filtered finding count.</summary>
    internal const string GradeNote =
        "The grade counts open findings as the dashboard does, for every project in scope. It is not changed by finding filters.";

    internal string? FilterLine => AppliedFilters.Count == 0
        ? null : "Filters: " + string.Join(", ", AppliedFilters.Select(kv => $"{kv.Key}={kv.Value}"));
}

public sealed record ReportSummaryMetrics(
    int? HealthScore,
    string? HealthGrade,
    int ActiveProjects,
    int TotalPackages,
    int DirectPackages,
    int TransitivePackages,
    int OpenFindings,
    int CriticalCount,
    int HighCount,
    int MediumCount,
    int LowCount,
    int KevCount,
    int ReachableCount,
    int UnreachableCount,
    int OverdueSlaCount,
    int ResolvedInWindowCount,
    int DeniedLicensesCount,
    int ReviewLicensesCount,
    int ActiveSuppressionsCount,
    double? OverallMttrHours);

public sealed record ReportExecutiveSection(
    int WindowDays,
    int FixableOpenCount,
    IReadOnlyList<ReportTrendPoint> Trend,
    IReadOnlyList<ReportQuickWin> QuickWins,
    IReadOnlyList<ReportHotspot> TopRisks,
    IReadOnlyList<ReportGroupBreakdown> ByGroup,
    IReadOnlyList<ReportStaleProject> StaleProjects);

public sealed record ReportTrendPoint(string Date, int OpenTotal, int NewFindings, int ResolvedFindings);

public sealed record ReportQuickWin(
    string Ecosystem,
    string PackageName,
    string RecommendedVersion,
    int AffectedProjectsCount,
    int TotalFindingsResolved,
    int CriticalResolved,
    int KevResolved);

public sealed record ReportHotspot(
    string ExternalId,
    string Severity,
    bool IsKev,
    decimal? MaxEpssScore,
    int AffectedProjectsCount,
    int OpenFindingCount,
    IReadOnlyList<string> PackageNames,
    IReadOnlyList<string>? Aliases = null,
    string? Summary = null,
    decimal? MaxCvssScore = null,
    IReadOnlyList<string>? ProjectSlugs = null);

public sealed record ReportGroupBreakdown(
    string Name,
    int ProjectCount,
    int? HealthScore,
    string? HealthGrade,
    int OpenCritical,
    int OpenHigh,
    int OverdueSlaCount);

public sealed record ReportStaleProject(
    string Slug,
    string Name,
    string CriticalityTier,
    string? OwnerTeam,
    DateTimeOffset? LastScanAt,
    int? DaysSinceLastScan)
{
    internal string LastScanText => LastScanAt?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) ?? "Never scanned";
}

public sealed record ReportTechnicalFinding(
    Guid Id,
    Guid ProjectId,
    string ProjectSlug,
    string ProjectName,
    string Ecosystem,
    string PackageName,
    string PackageVersion,
    string? PackageLicense,
    string Type,
    string ExternalId,
    string Severity,
    string Status,
    string? FixedVersion,
    decimal? EpssScore,
    bool IsKev,
    string Reachability,
    string? ReachabilityLevel,
    bool? IsDev,
    bool IsTestProject,
    bool IsExcluded,
    string DependencyScope,
    string? VexKind,
    string? VexJustification,
    DateTimeOffset? VexExpiresAt,
    string? SlaStatus,
    DateTimeOffset? SlaDueAt,
    string? WorkItemId,
    DateTimeOffset FirstSeenAt,
    IReadOnlyList<string>? ComponentPaths = null,
    string? WorkItemProvider = null,
    string? WorkItemUrl = null,
    IReadOnlyList<string>? Aliases = null,
    string? Summary = null,
    decimal? CvssScore = null,
    string? SeveritySource = null,
    IReadOnlyList<ReportFindingComponentInfo>? ComponentDetails = null,
    IReadOnlyList<string>? PackageDependencyPath = null,
    IReadOnlyList<string>? HealthSignals = null,
    IReadOnlyList<string>? ReachabilityEvidence = null);

public sealed record ReportLicenseItem(
    string ProjectSlug,
    string Ecosystem,
    string PackageName,
    string PackageVersion,
    string License,
    string? LicenseSource,
    string PolicyDecision,
    IReadOnlyList<string> Obligations,
    string? CurationStatus,
    DateOnly? CurationReviewBy,
    DateOnly? CurationExpires,
    bool IsTransitive,
    string DependencyScope,
    string? LicenseText,
    string? NoticeText,
    IReadOnlyList<string>? ComponentPaths = null);

public sealed record ReportSuppressionItem(
    Guid Id,
    string Scope,
    string TargetType,
    string TargetValue,
    string VexKind,
    string Justification,
    string Status,
    string RequestedBy,
    string? ReviewedBy,
    DateTimeOffset ExpiresAt);

public sealed record ReportSbomItem(
    string ProjectSlug,
    string Ecosystem,
    string Name,
    string Version,
    string? License,
    bool IsTransitive,
    bool? IsDev,
    bool IsTestProject,
    bool IsExcluded,
    string DependencyScope,
    IReadOnlyList<string> Hashes);

// Public API Contracts

public sealed record GenerateReportRequest(
    string ReportType,
    string Format,
    Guid? ProjectId = null,
    Guid? GroupId = null,
    string? Team = null,
    ProjectCriticalityTier? Tier = null,
    int? Days = null,
    int? StaleDays = null,
    FindingStatus? Status = null,
    FindingSeverity? Severity = null,
    bool? IsKev = null,
    bool IncludeDev = true,
    bool IncludeTest = true,
    bool IncludeExcluded = true);

public sealed record ReportArtifactResponse(
    Guid Id,
    string ReportType,
    string Format,
    string Title,
    Guid? ProjectId,
    string ScopeJson,
    string? SourceRevision,
    string? AssessmentId,
    string Status,
    string? FileName,
    long? FileSizeBytes,
    string? ErrorMessage,
    string RequestedBy,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset? CompletedAtUtc,
    DateTimeOffset ExpiresAtUtc);

public sealed record ReportArtifactPageResponse(
    IReadOnlyList<ReportArtifactResponse> Items,
    int Page,
    int PageSize,
    int TotalCount);

public sealed record ReportSettingsResponse(
    int RetentionDays,
    string? UpdatedBy,
    DateTimeOffset? UpdatedAtUtc);

public sealed record UpdateReportSettingsRequest(int RetentionDays);
