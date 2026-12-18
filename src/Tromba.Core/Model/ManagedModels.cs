using System.Text.Json.Serialization;

namespace Tromba.Model;

public static class ManagedEngines
{
    public const string Trivy = "trivy";

    public static bool IsValid(string engine) => string.Equals(engine, Trivy, StringComparison.Ordinal);
}

public static class ManagedCategories
{
    public const string Secrets = "secrets";
    public const string Iac = "iac";
    public const string Containers = "containers";

    public static readonly IReadOnlyList<string> All = [Secrets, Iac, Containers];
    public static readonly IReadOnlyList<string> Filesystem = [Secrets, Iac];

    public static bool IsValid(string category) => category is Secrets or Iac or Containers;

    public static bool IsFilesystem(string category) => category is Secrets or Iac;
}

public static class ManagedRunStatuses
{
    public const string Complete = "complete";
    public const string Failed = "failed";
    public const string Inapplicable = "inapplicable";
}

public static class ManagedDispositions
{
    public const string Active = "active";
    public const string Suppressed = "suppressed";
}

/// <summary>Observed engine DB / bundle metadata recorded when the scanner reports it.</summary>
public sealed record ManagedEngineMetadata(
    int? SchemaVersion = null,
    string? DbUpdatedAt = null,
    string? JavaDbUpdatedAt = null,
    string? CheckBundleDigest = null);

/// <summary>Evidence of one managed scanner invocation (one filesystem category or one container image).</summary>
public sealed class ManagedRun
{
    public required string Id { get; init; }
    public required string Engine { get; init; }
    public string? EngineVersion { get; init; }
    public required string Category { get; init; }
    public required string Target { get; init; }
    public string? ResolvedTarget { get; init; }
    public string? Platform { get; init; }
    public string? Os { get; init; }
    /// <summary>complete | failed | inapplicable.</summary>
    public required string Status { get; init; }
    public double DurationSeconds { get; init; }
    public int FindingCount { get; init; }
    public string? CoverageNote { get; init; }
    public int? EvaluatedChecks { get; init; }
    public int? EvaluatedPackages { get; init; }
    public string? ProblemCode { get; init; }
    public string? ProblemMessage { get; init; }
    public ManagedEngineMetadata? EngineMetadata { get; init; }
}

/// <summary>
/// Normalized finding emitted by a managed scanner (secret, IaC misconfiguration, or built-image vulnerability).
/// Secret material, code snippets, and raw scanner payloads are never stored here.
/// </summary>
public sealed class ManagedFinding
{
    public required string RunId { get; init; }
    public required string Engine { get; init; }
    /// <summary>secrets | iac | containers.</summary>
    public required string Category { get; init; }
    /// <summary>Deterministic ID scoped by engine, category, target, rule, and resource/component/location.</summary>
    public required string Id { get; init; }
    public required string RuleId { get; init; }
    /// <summary>Normalized Tromba severity: critical | high | medium | low | unknown.</summary>
    public required string Severity { get; init; }
    public string? OriginalSeverity { get; init; }
    public required string Title { get; init; }
    /// <summary>Repository-relative path (forward slashes) for secrets/IaC, or image reference for containers.</summary>
    public required string Target { get; init; }
    public string? Guidance { get; init; }
    /// <summary>active | suppressed.</summary>
    public string Disposition { get; set; } = ManagedDispositions.Active;
    /// <summary>new | existing (populated during comparable baseline runs).</summary>
    public string? BaselineStatus { get; set; }

    // Location fields (secrets / IaC)
    public int? StartLine { get; init; }
    public int? EndLine { get; init; }

    // Secret-specific safe metadata
    public string? DetectorCategory { get; init; }

    // IaC-specific safe metadata
    public string? Resource { get; init; }
    /// <summary>dockerfile | kubernetes | helm-template | helm-rendered.</summary>
    public string? ArtifactType { get; init; }

    // Container-image-specific metadata
    public string? ImageReference { get; init; }
    public string? ResolvedDigest { get; init; }
    public string? PackageType { get; init; }
    public string? PackageName { get; init; }
    public string? InstalledVersion { get; init; }
    public string? FixedVersion { get; init; }
    public string? Os { get; init; }
    public string? Platform { get; init; }

    public ManagedFinding ShallowClone() => (ManagedFinding)MemberwiseClone();
}

public sealed class ManagedCategoryCounts
{
    public int Secrets { get; set; }
    public int Iac { get; set; }
    public int Containers { get; set; }
}

public sealed class ManagedMetrics
{
    public int TotalFindings { get; set; }
    public int DisplayedFindings { get; set; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public int FilteredOutFindings { get; set; }
    public SeverityCounts BySeverity { get; set; } = new();
    public ManagedCategoryCounts ByCategory { get; set; } = new();

    public static ManagedMetrics Compute(IReadOnlyList<ManagedFinding> displayed, int totalActive)
    {
        var m = new ManagedMetrics
        {
            TotalFindings = totalActive,
            DisplayedFindings = displayed.Count,
            FilteredOutFindings = Math.Max(0, totalActive - displayed.Count),
        };
        foreach (var f in displayed)
        {
            switch (f.Severity)
            {
                case Severities.Critical: m.BySeverity.Critical++; break;
                case Severities.High: m.BySeverity.High++; break;
                case Severities.Medium: m.BySeverity.Medium++; break;
                case Severities.Low: m.BySeverity.Low++; break;
                default: m.BySeverity.Unknown++; break;
            }

            switch (f.Category)
            {
                case ManagedCategories.Secrets: m.ByCategory.Secrets++; break;
                case ManagedCategories.Iac: m.ByCategory.Iac++; break;
                case ManagedCategories.Containers: m.ByCategory.Containers++; break;
            }
        }

        return m;
    }
}

/// <summary>One configured managed suppression rule in declaration order (used for audit reports; omitted from JSON).</summary>
public sealed record ManagedSuppressionDecision(
    string Category,
    string RuleId,
    string Target,
    string? Resource,
    string? Package,
    string Kind,
    string Reason,
    string? Author,
    string Expires,
    int? DaysRemaining)
{
    public List<ManagedFinding> Matches { get; } = [];
    public bool Expired => DaysRemaining < 0;
    public bool ExpiringSoon => DaysRemaining is >= 0 and <= 30;
    public string Status => Expired ? "Expired" : Matches.Count == 0 ? "Unmatched" : "Applied";
}

public sealed class ManagedSuppressedFinding
{
    public required ManagedFinding Finding { get; init; }
    public required string Category { get; init; }
    public required string RuleId { get; init; }
    public required string Target { get; init; }
    public string? Resource { get; init; }
    public string? Package { get; init; }
    /// <summary>risk-accepted | mitigated | not-affected | false-positive (optional).</summary>
    public string? Kind { get; init; }
    public required string Reason { get; init; }
    public string? Author { get; init; }
    public required string Expires { get; init; }
}

public sealed class ManagedExpiredSuppression
{
    public required string Category { get; init; }
    public required string RuleId { get; init; }
    public required string Target { get; init; }
    public string? Resource { get; init; }
    public string? Package { get; init; }
    public required string Reason { get; init; }
    public string? Author { get; init; }
    public required string Expires { get; init; }
    public required string Message { get; init; }
}

public sealed class ManagedResolvedFindingSummary
{
    public required string Engine { get; init; }
    public required string Category { get; init; }
    public required string RuleId { get; init; }
    public required string Target { get; init; }
    public required string Severity { get; init; }
    public string? Resource { get; init; }
    public string? PackageName { get; init; }
    public string? InstalledVersion { get; init; }
}

public sealed class ManagedBaselineSummary
{
    public bool Comparable { get; set; } = true;
    public string? IncomparableReason { get; set; }
    [JsonPropertyName("new")] public int NewCount { get; set; }
    [JsonPropertyName("existing")] public int ExistingCount { get; set; }
    [JsonPropertyName("resolved")] public int ResolvedCount { get; set; }
    [JsonPropertyName("suppressed"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public int SuppressedCount { get; set; }
    [JsonPropertyName("unconfirmed"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public int UnconfirmedCount { get; set; }
    public string? UnconfirmedReason { get; set; }
    public List<ManagedResolvedFindingSummary>? ResolvedFindings { get; set; }
}

/// <summary>Optional managed-scanner section on <see cref="AssessmentReport"/>; omitted completely for native runs.</summary>
public sealed class ManagedScanSection
{
    public List<ManagedRun> Runs { get; set; } = [];
    public List<ManagedFinding> Findings { get; set; } = [];
    public ManagedMetrics Metrics { get; set; } = new();
    public List<ManagedSuppressedFinding>? SuppressedFindings { get; set; }
    public List<ManagedExpiredSuppression>? ExpiredSuppressions { get; set; }
    public ManagedBaselineSummary? BaselineSummary { get; set; }
    /// <summary>Audit of configured managed suppression rules in file order (omitted from JSON; consumed by renderers).</summary>
    [JsonIgnore] public IReadOnlyList<ManagedSuppressionDecision> SuppressionDecisions { get; set; } = [];

    public ManagedScanSection ShallowClone() => (ManagedScanSection)MemberwiseClone();
}
