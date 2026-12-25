using System.Text.Json.Serialization;

namespace Tromba.Model;

// Property declaration order is the JSON field order. Field names and omission rules mirror
// Vigil's report schema 1.4.0 so reports are baseline-interchangeable.
// Convention: optional strings/lists are null when empty (omitted); optional value types use WhenWritingDefault.

public sealed record PackageCoordinate(string Ecosystem, string Name, string ResolvedVersion);

/// <summary>Validated cryptographic digest extracted from a lockfile (CycloneDX algorithm name + lowercase hex).</summary>
public sealed record ComponentHash(string Algorithm, string Content);

public sealed class PackageOccurrence
{
    public required string Ecosystem { get; set; }
    public required string Name { get; set; }
    public required string ResolvedVersion { get; set; }
    public string? LocalAlias { get; set; }
    public required string ProjectPath { get; set; }
    public required string Context { get; set; }
    public required string InventoryPath { get; set; }
    public required string DependencyContext { get; set; }
    public List<string>? DependencyPath { get; set; }
    public List<string>? Dependencies { get; set; }
    public string? License { get; set; }
    public string? LicenseTier { get; set; }
    /// <summary>Raw license expression from the inventory (npm lockfile); applied only when license scanning is on.</summary>
    [JsonIgnore] public string? RawLicense { get; set; }
    /// <summary>Candidate local .nuspec paths (NuGet global packages folders); read only when license scanning is on.</summary>
    [JsonIgnore] public IReadOnlyList<string>? NuspecCandidates { get; set; }
    /// <summary>Candidate local package directories (e.g. npm/pnpm/Yarn node_modules); read only when license scanning is on.</summary>
    [JsonIgnore] public IReadOnlyList<string>? PackageDirCandidates { get; set; }
    /// <summary>
    /// NuGet: candidate runtime assembly paths for this target (global packages folders). Empty list = the package ships
    /// no runtime assembly for the target ("_._" / build-only); null = unknown (packages.lock.json inventories).
    /// </summary>
    [JsonIgnore] public IReadOnlyList<string>? AssemblyCandidates { get; set; }
    /// <summary>Validated package digests from the lockfile/assets file (emitted into CycloneDX SBOM components).</summary>
    [JsonIgnore] public List<ComponentHash>? Hashes { get; set; }
    public bool? IsDev { get; set; }
    public bool? IsOptional { get; set; }
    public bool IsTestProject { get; set; }

    public PackageCoordinate Coordinate => new(Ecosystem, Name, ResolvedVersion);
}

public sealed class InventoryFile
{
    public required string Path { get; init; }
    public required string Sha256 { get; init; }
    public required string Kind { get; init; }
    public required string Ecosystem { get; init; }
}

public sealed class CoverageItem
{
    public required string ProjectPath { get; init; }
    public string? InventoryPath { get; init; }
    public required string Ecosystem { get; init; }
    public required string Status { get; init; }
    public string? Reason { get; init; }
    public string? Instructions { get; init; }
}

public sealed class UnresolvedItem
{
    public required string ProjectPath { get; init; }
    public required string InventoryPath { get; init; }
    public required string Ecosystem { get; init; }
    public required string Name { get; init; }
    public string? RawSpec { get; init; }
    public required string Reason { get; init; }
}

public sealed class ExcludedPackageItem
{
    public required string Ecosystem { get; init; }
    public required string Name { get; init; }
    public required string ResolvedVersion { get; init; }
    public required string Pattern { get; init; }
    public required string ProjectPath { get; init; }
    public required string Context { get; init; }
}

public sealed class CoverageSummary
{
    public int Discovered { get; set; }
    public int Assessed { get; set; }
    public int Unassessed { get; set; }
    public int Excluded { get; set; }
    public int Unsupported { get; set; }
    public int Failed { get; set; }
    public double CoveragePercent { get; set; }
    public List<CoverageItem> Items { get; set; } = [];
    public List<UnresolvedItem> UnresolvedItems { get; set; } = [];
    public List<ExcludedPackageItem> ExcludedPackages { get; set; } = [];
    public List<string> ExcludedAdvisories { get; set; } = [];

    public void Add(CoverageItem item)
    {
        Items.Add(item);
        Discovered++;
        switch (item.Status)
        {
            case CoverageStatuses.Assessed: Assessed++; break;
            case CoverageStatuses.Unassessed: Unassessed++; break;
            case CoverageStatuses.Excluded: Excluded++; break;
            case CoverageStatuses.Unsupported: Unsupported++; break;
            case CoverageStatuses.Failed: Failed++; break;
        }
    }

    /// <summary>assessed / (discovered - excluded) * 100, rounded half-up to 1 decimal.</summary>
    public void RecomputePercent()
    {
        var eligible = Discovered - Excluded;
        CoveragePercent = eligible > 0 ? Math.Floor((Assessed * 1000.0 / eligible) + 0.5) / 10.0 : 0;
    }
}

public sealed class OperationalError
{
    public required string Code { get; init; }
    public string? Scope { get; init; }
    public required string Message { get; init; }
}

public sealed class EffectiveOptions
{
    public required string Ecosystem { get; init; }
    public List<string>? Sources { get; init; }
    public List<string>? Enrichments { get; init; }
    public required string Format { get; init; }
    public string? Output { get; init; }
    public string? OutputDir { get; init; }
    public string? SplitBy { get; init; }
    public required string FailOn { get; init; }
    public bool FailOnUnknown { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public bool FailOnFixableOnly { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public bool FailOnKev { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public double FailOnEpss { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public bool IgnoreDevInPolicy { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public bool FailOnUnassessed { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public double MinCoverage { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public bool FilterAffectsPolicy { get; init; }
    public string? Baseline { get; set; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public bool AutomaticBaseline { get; set; }
    public string? SuppressionsFile { get; init; }
    public string? LicenseCatalog { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public bool FailOnNewOnly { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public bool Licenses { get; init; }
    public List<string>? FailOnLicense { get; init; }
    public List<string>? DenyLicenses { get; init; }
    public List<string>? AllowLicenses { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public bool Reachability { get; init; }
    public string? ReachabilitySymbols { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public bool HideUnreachable { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public bool IgnoreUnreachableInPolicy { get; init; }
    public List<string>? Health { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public int AbandonedAfterDays { get; init; }
    public List<string>? FailOnHealth { get; init; }
    public List<string>? Trivy { get; init; }
    public List<string>? Images { get; init; }
    public List<string>? ImageArchives { get; init; }
    public List<string>? Severities { get; init; }
    public string? MinSeverity { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public bool FixableOnly { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public bool UnfixableOnly { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public bool KevOnly { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public double MinEpss { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public bool ProdOnly { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public bool ExcludeOptional { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public bool ExcludeTestProjects { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public bool QuickWinsOnly { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public bool DirectOnly { get; init; }
    public string? GroupBy { get; init; }
    public string? View { get; init; }
    public string? Sort { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public int Limit { get; init; }
    public string? ShowCoverage { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public int MaxWidth { get; init; }
    public List<string> ExcludePaths { get; init; } = [];
    public List<string> ExcludePackages { get; init; } = [];
    public List<string>? ExcludeAdvisories { get; init; }
    public bool AllowRestore { get; init; }
    public int TimeoutSeconds { get; init; }
    public string? ConfigPath { get; init; }
    public string? CacheDir { get; init; }
    public string? CacheTtl { get; init; }
    public bool NoColor { get; init; }
    public bool Verbose { get; init; }
}

public sealed class ReportMetadata
{
    public string? AssessmentId { get; set; }
    public string? SourceRevision { get; set; }
    public ReportView? ReportView { get; set; }
    public PolicyDecision? PolicyDecision { get; set; }
    public List<ProviderEvidence> Providers { get; set; } = [];
    public required string SchemaVersion { get; set; }
    public required string ToolVersion { get; set; }
    public required string ScanTimestamp { get; set; }
    public required string TargetPath { get; set; }
    public string? ConfigPath { get; set; }
    public string AdvisorySource { get; set; } = "";
    public List<string>? EnrichmentSources { get; set; }
    public required EffectiveOptions EffectiveOptions { get; set; }
    public List<InventoryFile> AssessedFiles { get; set; } = [];
    public int WithdrawnFiltered { get; set; }
    public required string ScopeDisclaimer { get; set; }
    public required string AssessmentBoundary { get; set; }

    public ReportMetadata ShallowClone() => (ReportMetadata)MemberwiseClone();
}

public sealed record ReportView(string Kind, int Total, int Visible, IReadOnlyList<string> Filters, string? SplitKey = null);

public sealed record PolicyReason(string Code, string Effect, int Count, string Description);

/// <summary>One finding can trigger several rules. BlockingFindings counts each such finding only once.</summary>
public sealed record PolicyDecision(string Status, string Scope, int InputFindings, int BlockingFindings,
    IReadOnlyList<string> Filters, IReadOnlyList<PolicyReason> Reasons)
{
    // View filters may clone a finding and trim its locations. Keep the original gate membership.
    internal HashSet<(FindingPackage, FindingAdvisory)> Blockers { get; init; } = [];
    internal HashSet<string> ManagedBlockers { get; init; } = [];
    public bool Blocks(Finding finding) => Blockers.Contains((finding.Package, finding.Advisory));
    public bool BlocksManaged(ManagedFinding finding) => ManagedBlockers.Contains(finding.Id);
}

public sealed record ProviderEvidence(string Name, string Kind, string Status, string CheckedAt,
    int CacheHits, string? OldestCachedAt);

public sealed class SeverityCounts
{
    public int Critical { get; set; }
    public int High { get; set; }
    public int Medium { get; set; }
    public int Low { get; set; }
    public int Unknown { get; set; }
}

public sealed class Metrics
{
    public int UniqueAdvisories { get; set; }
    public int AffectedPackageVersions { get; set; }
    public int AffectedOccurrences { get; set; }
    public int TotalFindings { get; set; }
    public int DisplayedFindings { get; set; }
    public int FilteredOutFindings { get; set; }
    public SeverityCounts BySeverity { get; set; } = new();
    public int DirectFindings { get; set; }
    public int TransitiveFindings { get; set; }
    public int ProdFindings { get; set; }
    public int DevOnlyFindings { get; set; }
    public int OptionalFindings { get; set; }
    public int FixableFindings { get; set; }
    public int UnfixableFindings { get; set; }
    public int QuickWinFindings { get; set; }
    public int MajorUpgradeFindings { get; set; }
    public int TestOnlyFindings { get; set; }
    public int KnownExploitedFindings { get; set; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public ReachabilityCounts? Reachability { get; set; }
}

public sealed class ReachabilityCounts
{
    public int Reachable { get; set; }
    public int PackageReachable { get; set; }
    public int Unreachable { get; set; }
    public int Unknown { get; set; }
}

public sealed class FindingPackage
{
    public required string Ecosystem { get; init; }
    public required string Name { get; init; }
    public required string ResolvedVersion { get; init; }
    public string? LocalAlias { get; init; }
    public string? License { get; init; }
    public string? LicenseTier { get; init; }
}

public sealed class FindingLocation
{
    public required string ProjectPath { get; set; }
    public required string Context { get; set; }
    public required string InventoryPath { get; set; }
    public string? LocalAlias { get; set; }
    public required string DependencyContext { get; set; }
    public List<string>? DependencyPath { get; set; }
    public bool? IsDev { get; set; }
    public bool? IsOptional { get; set; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public bool IsTestProject { get; set; }
    /// <summary>Per-location static reachability verdict (only with --reachability).</summary>
    public ReachabilityInfo? Reachability { get; set; }

    public FindingLocation ShallowClone() => (FindingLocation)MemberwiseClone();
}

/// <summary>Static reachability verdict. Additive to report schema 1.4.0 (omitted unless --reachability).</summary>
public sealed class ReachabilityInfo
{
    /// <summary>reachable | package-reachable | unreachable | unknown.</summary>
    public required string Status { get; init; }
    /// <summary>symbol | package: granularity the verdict was reached at.</summary>
    public string? Level { get; init; }
    /// <summary>Vulnerable symbols considered (advisory data and/or user symbol file).</summary>
    public List<string>? Symbols { get; init; }
    /// <summary>Human-readable evidence, e.g. a call chain from first-party code.</summary>
    public List<string>? Evidence { get; init; }
    public string? Reason { get; init; }
}

public sealed class FindingDependencyContext
{
    public required string Relationship { get; init; }
    public bool? IsDev { get; init; }
    public bool? IsOptional { get; init; }
}

public sealed record AdvisoryReference
{
    public string? Type { get; init; }
    public required string Url { get; init; }
}

public sealed class FindingAdvisory
{
    public required string Id { get; init; }
    public List<string> Aliases { get; init; } = [];
    public string Summary { get; init; } = "";
    public List<AdvisoryReference> References { get; init; } = [];
    public string? Published { get; init; }
    public string? Modified { get; init; }
    public List<string> Sources { get; init; } = [];
    public string RetrievedAt { get; init; } = "";
}

public sealed class SeverityInfo
{
    public required string Normalized { get; init; }
    public double? RawScore { get; init; }
    public string? Vector { get; init; }
    public string? Source { get; init; }

    public static SeverityInfo Unknown { get; } = new() { Normalized = Severities.Unknown };
}

public sealed class RemediationCandidate
{
    /// <summary>"fixed" | "last_affected".</summary>
    public required string Type { get; init; }
    public required string Version { get; init; }
    public string? RangeType { get; init; }
    public string? AdvisoryId { get; init; }
}

public sealed class ThreatIntel
{
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public bool KnownExploited { get; set; }
    public string? KevDateAdded { get; set; }
    public string? KevDueDate { get; set; }
    [JsonPropertyName("kevRansomwareUse")] public string? KevRansomware { get; set; }
    public double? EpssScore { get; set; }
    public double? EpssPercentile { get; set; }
    public string? EpssDate { get; set; }
}

public sealed class Finding
{
    public required FindingPackage Package { get; init; }
    public List<FindingLocation> Locations { get; set; } = [];
    public required FindingDependencyContext DependencyContext { get; set; }
    public List<string>? DependencyPath { get; set; }
    public required FindingAdvisory Advisory { get; init; }
    public required SeverityInfo Severity { get; init; }
    public ThreatIntel? ThreatIntel { get; set; }
    public List<RemediationCandidate> Remediation { get; init; } = [];
    public string? RecommendedFix { get; init; }
    /// <summary>patch | minor | major.</summary>
    public string? UpgradeType { get; init; }
    public bool IsFixable { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public bool TestOnly { get; set; }
    /// <summary>new | existing.</summary>
    public string? BaselineStatus { get; set; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public bool NewlyKev { get; set; }
    /// <summary>Shown despite the severity display filters because it fails the policy gate.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public bool BelowSeverityFilter { get; set; }
    public List<string> Limitations { get; init; } = [];
    /// <summary>Rollup over locations: reachable &gt; package-reachable &gt; unknown &gt; unreachable (only with --reachability).</summary>
    public ReachabilityInfo? Reachability { get; set; }
    /// <summary>In-memory affected range/version metadata from advisory sources, used to validate remediation targets.</summary>
    [JsonIgnore] public List<Advisory.RawAffected>? Affected { get; init; }

    [JsonIgnore] public string? SuggestedVersion => FeedFix?.Target ?? RecommendedFix;
    [JsonIgnore] public string? SuggestedUpgrade => FeedFix?.Target is { } target ? Versioning.SemVer.ClassifyUpgrade(Package.ResolvedVersion, target) : UpgradeType;
    [JsonIgnore] internal Feeds.FeedFix? FeedFix { get; set; }
    /// <summary>The published fix is shown, but the private feed has neither it nor an approved alternative.</summary>
    [JsonIgnore] public bool NeedsFeedApproval => FeedFix is { Target: null } && RecommendedFix is not null;
    public Finding ShallowClone() => (Finding)MemberwiseClone();
}

public sealed class AssessmentReport
{
    public required ReportMetadata Metadata { get; set; }
    public string AssessmentStatus { get; set; } = AssessmentStatuses.Failed;
    public string PolicyStatus { get; set; } = PolicyStatuses.NotEvaluated;
    public Metrics Metrics { get; set; } = new();
    public CoverageSummary Coverage { get; set; } = new();
    public List<Finding> Findings { get; set; } = [];
    public BaselineSummary? BaselineSummary { get; set; }
    public LicenseSummary? Licenses { get; set; }
    public HealthSummary? Health { get; set; }
    public Feeds.FeedReport? Feeds { get; set; }
    public ManagedScanSection? Managed { get; set; }
    [JsonIgnore] public IReadOnlyList<SuppressionDecision> SuppressionDecisions { get; set; } = [];
    public List<SuppressedFinding>? SuppressedFindings { get; set; }
    public List<ExpiredSuppression>? ExpiredSuppressions { get; set; }
    public List<OperationalError> OperationalErrors { get; set; } = [];

    public AssessmentReport ShallowClone() => (AssessmentReport)MemberwiseClone();
}

public sealed class ResolvedFindingSummary
{
    public required string AdvisoryId { get; init; }
    public required string Ecosystem { get; init; }
    public required string Package { get; init; }
    public required string ResolvedVersion { get; init; }
    public required string Severity { get; init; }
    public List<string>? Projects { get; init; }
}

public sealed class BaselineSummary
{
    public required string BaselinePath { get; init; }
    [JsonPropertyName("new")] public int NewCount { get; set; }
    [JsonPropertyName("existing")] public int ExistingCount { get; set; }
    [JsonPropertyName("resolved")] public int ResolvedCount { get; set; }
    [JsonPropertyName("suppressed"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public int SuppressedCount { get; set; }
    [JsonPropertyName("unconfirmed"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public int UnconfirmedCount { get; set; }
    public string? UnconfirmedReason { get; set; }
    [JsonPropertyName("newlyKev"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public int NewlyKevCount { get; set; }
    public List<ResolvedFindingSummary>? ResolvedFindings { get; set; }
}

/// <summary>One configured rule in declaration order. Matches are credited only to the rule that suppressed them.</summary>
public sealed record SuppressionDecision(string Id, string? Package, string Kind, string Reason,
    string? Author, string Expires, int? DaysRemaining)
{
    public List<Finding> Matches { get; } = [];
    /// <summary>The portal has not approved the rule, so its matches still count.</summary>
    public bool NotApproved { get; init; }
    public bool Expired => DaysRemaining < 0;
    public bool ExpiringSoon => DaysRemaining is >= 0 and <= 30;
    public string Status => Expired ? "Expired" : Matches.Count == 0 ? "Unmatched" : NotApproved ? "Not approved" : "Applied";
}

public sealed class SuppressedFinding
{
    public required Finding Finding { get; init; }
    public required string RuleId { get; init; }
    public string? Package { get; init; }
    /// <summary>risk-accepted | mitigated | not-affected | false-positive (optional).</summary>
    public string? Kind { get; init; }
    public required string Reason { get; init; }
    public string? Author { get; init; }
    public required string Expires { get; init; }
}

public sealed class ExpiredSuppression
{
    public required string Id { get; init; }
    public string? Package { get; init; }
    public required string Reason { get; init; }
    public string? Author { get; init; }
    public required string Expires { get; init; }
    public required string Message { get; init; }
}

public sealed class LicenseTierCounts
{
    public int Proprietary { get; set; }
    public int Permissive { get; set; }
    public int WeakCopyleft { get; set; }
    public int StrongCopyleft { get; set; }
    public int Unknown { get; set; }
}

public sealed record LicenseCuration(string DetectedLicense, string? DetectedSource, string Status,
    string? Package, string? Version, string? Catalog, string? Reason, string? Author, string? Reference,
    string? ReviewBy, string? Expires, string? When, string? Replacement);

internal sealed record LicenseEvidence(string License, string? LicenseText, string? NoticeText);

internal sealed record LicenseLocation(string Project, string Relationship, bool? Dev, bool Test);

public sealed class LicenseInventoryItem
{
    public LicenseCuration? Curation { get; init; }
    internal IReadOnlyList<LicenseEvidence> AdditionalEvidence { get; init; } = [];
    internal IReadOnlyList<LicenseLocation> Locations { get; init; } = [];
    /// <summary>Dev-only package skipped by an active license policy; reports distinguish it apart from compliant packages.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public bool PolicyExcluded { get; internal set; }
    public required string Ecosystem { get; init; }
    public required string Name { get; init; }
    public required string ResolvedVersion { get; init; }
    public required string License { get; init; }
    /// <summary>permissive | weak-copyleft | strong-copyleft | proprietary | unknown.</summary>
    public required string Tier { get; init; }
    public required string Relationship { get; init; }
    public bool? IsDev { get; init; }
    public bool? IsOptional { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public bool IsTestOnly { get; init; }
    public List<string>? Projects { get; init; }
    public string? Authors { get; init; }
    public string? Copyright { get; init; }
    public string? ProjectUrl { get; init; }
    public string? RepositoryUrl { get; init; }
    public string? LicenseUrl { get; init; }
    /// <summary>Where license metadata came from: lockfile | nuspec | node_modules | license-file | registry | config.</summary>
    public string? LicenseSource { get; init; }
    public List<string>? Obligations { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public bool Allowed { get; internal set; }
    public string? AllowReason { get; internal set; }
    public string? AllowAuthor { get; internal set; }
    /// <summary>Expiry (YYYY-MM-DD) of the active <c>licenses.allow</c> exception, when it has one.</summary>
    public string? AllowExpires { get; internal set; }
    /// <summary>The portal's answer for this package, when the portal decided.</summary>
    internal Portal.PortalPackageAnswer? PortalAnswer { get; set; }
    /// <summary>Raw license file text captured locally (used for THIRD-PARTY-NOTICES; omitted from standard scan JSON).</summary>
    [JsonIgnore] public string? LicenseText { get; init; }
    /// <summary>Raw upstream NOTICE file text captured locally (used for THIRD-PARTY-NOTICES; omitted from standard scan JSON).</summary>
    [JsonIgnore] public string? NoticeText { get; init; }
}

public sealed class LicenseViolation
{
    public required string Ecosystem { get; init; }
    public required string Package { get; init; }
    public required string ResolvedVersion { get; init; }
    public required string License { get; init; }
    public required string Tier { get; init; }
    public List<string>? Projects { get; init; }
    /// <summary>deny-license | deny-package | fail-on-tier.</summary>
    public required string Rule { get; init; }
    /// <summary>The SPDX leaf of the expression that failed the policy.</summary>
    public string? MatchedLicense { get; init; }
    public required string Reason { get; init; }
}

public sealed class ExpiredLicenseException
{
    public required string Package { get; init; }
    public string? Reason { get; init; }
    public string? Author { get; init; }
    public required string Expires { get; init; }
    public required string Message { get; init; }
}

public sealed class LicenseSummary
{
    public List<string>? CurationDiagnostics { get; set; }
    public int TotalPackages { get; set; }
    public LicenseTierCounts ByTier { get; set; } = new();
    public List<LicenseViolation>? PolicyViolations { get; set; }
    /// <summary>Portal denials that an approved suppression lifts; uploaded as suppressed findings.</summary>
    internal List<LicenseViolation> SuppressedViolations { get; set; } = [];
    public List<ExpiredLicenseException>? ExpiredExceptions { get; set; }
    public List<LicenseInventoryItem> Packages { get; set; } = [];
}

/// <summary>Supply-chain / package-health signal kinds (<c>--health</c>).</summary>
public static class HealthKinds
{
    public const string Malicious = "malicious";
    public const string Deprecated = "deprecated";
    public const string Unlisted = "unlisted";
    public const string Abandoned = "abandoned";
    public const string Typosquat = "typosquat";

    public static readonly IReadOnlyList<string> All = [Malicious, Deprecated, Unlisted, Abandoned, Typosquat];

    /// <summary>Kinds that need registry metadata (network); malicious and typosquat are offline.</summary>
    public static bool NeedsRegistry(string kind) => kind is Deprecated or Unlisted or Abandoned;
}

public sealed class HealthSummary
{
    /// <summary>Checks that ran, in canonical order.</summary>
    public required List<string> Checks { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public int AbandonedAfterDays { get; init; }
    public HealthCounts Counts { get; set; } = new();
    public List<HealthSignal> Signals { get; set; } = [];
    public List<HealthSignal>? PolicyViolations { get; set; }
}

public sealed class HealthCounts
{
    public int Malicious { get; set; }
    public int Deprecated { get; set; }
    public int Unlisted { get; set; }
    public int Abandoned { get; set; }
    public int Typosquat { get; set; }
}

public sealed class HealthSignal
{
    public required string Kind { get; init; }
    public required string Ecosystem { get; init; }
    public required string Package { get; init; }
    public required string ResolvedVersion { get; init; }
    /// <summary>critical | high | medium | low (signal weight, not a CVSS severity).</summary>
    public required string Severity { get; init; }
    public required string Message { get; init; }
    /// <summary>Registry-suggested replacement (deprecation alternate package).</summary>
    public string? Alternative { get; init; }
    /// <summary>Typosquat: the popular package this name imitates.</summary>
    public string? SimilarTo { get; init; }
    /// <summary>Abandoned: last release date (UTC, yyyy-MM-dd).</summary>
    public string? LastRelease { get; init; }
    /// <summary>Advisory ids (malicious) or registry name (metadata signals).</summary>
    public string? Source { get; init; }
    public List<string> Projects { get; init; } = [];
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public bool DevOnly { get; init; }
}
