using System.Text.RegularExpressions;
using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Infrastructure.Assessments;

/// <summary>
/// Shared rules for what a Tromba CLI assessment says about itself (status, report view, dependency scope, integrity hashes).
/// Lives in Infrastructure because ingestion, Active Scanning and the read APIs all need the same answer and modules must not
/// reference each other.
/// </summary>
public static class AssessmentRules
{
    public const string ViewFull = "full";
    public const string ViewFiltered = "filtered";
    public const string ViewSplit = "split";

    public static bool TryParseStatus(string? text, out AssessmentStatus status)
    {
        switch (text?.Trim().ToLowerInvariant())
        {
            case "complete": status = AssessmentStatus.Complete; return true;
            case "partial": status = AssessmentStatus.Partial; return true;
            case "failed": status = AssessmentStatus.Failed; return true;
            default: status = default; return false;
        }
    }

    public static bool TryParseViewKind(string? text, out string kind)
    {
        kind = text?.Trim().ToLowerInvariant() ?? string.Empty;
        return kind is ViewFull or ViewFiltered or ViewSplit;
    }

    /// <summary>
    /// A partial or failed assessment could not look at everything, and a filtered or split view left findings out on purpose.
    /// In every case a finding that is missing from the upload has not been shown to be fixed.
    /// </summary>
    public static bool IsIncomplete(AssessmentStatus? status, string? viewKind) =>
        status is AssessmentStatus.Partial or AssessmentStatus.Failed
        || string.Equals(viewKind, ViewFiltered, StringComparison.Ordinal)
        || string.Equals(viewKind, ViewSplit, StringComparison.Ordinal);

    /// <summary>
    /// Test projects win over dev-only. A package the CLI could not classify (<paramref name="isDev"/> is null) is treated as
    /// production, so an unknown never hides a package from the production view.
    /// </summary>
    public static DependencyScope Classify(bool? isDev, bool isTestProject) =>
        isTestProject ? DependencyScope.Test : isDev == true ? DependencyScope.Dev : DependencyScope.Production;

    private static readonly Dictionary<string, (string Canonical, int HexLength)> Algorithms = new(StringComparer.Ordinal)
    {
        ["SHA512"] = ("SHA-512", 128),
        ["SHA384"] = ("SHA-384", 96),
        ["SHA256"] = ("SHA-256", 64),
        ["SHA1"] = ("SHA-1", 40),
    };

    public static IReadOnlyList<string> HashAlgorithms { get; } = ["SHA-512", "SHA-384", "SHA-256", "SHA-1"];

    private static readonly Regex HexOnly = new("^[0-9a-fA-F]+$", RegexOptions.Compiled | RegexOptions.CultureInvariant);

    /// <summary>
    /// Accepts the CycloneDX names (<c>SHA-512</c>) and the lockfile spellings (<c>sha512</c>), and returns the canonical
    /// <c>SHA-512:lowercase-hex</c> form. The digest must be the right length for its algorithm.
    /// </summary>
    public static bool TryNormalizeHash(string? algorithm, string? content, out string canonical)
    {
        canonical = string.Empty;
        if (string.IsNullOrWhiteSpace(algorithm) || string.IsNullOrWhiteSpace(content))
        {
            return false;
        }

        var key = new string(algorithm.Where(char.IsLetterOrDigit).ToArray()).ToUpperInvariant();
        if (!Algorithms.TryGetValue(key, out var spec))
        {
            return false;
        }

        var hex = content.Trim();
        if (hex.Length != spec.HexLength || !HexOnly.IsMatch(hex))
        {
            return false;
        }

        canonical = $"{spec.Canonical}:{hex.ToLowerInvariant()}";
        return true;
    }

    public static (string Algorithm, string Content) SplitHash(string stored)
    {
        var i = stored.IndexOf(':', StringComparison.Ordinal);
        return i < 0 ? (stored, string.Empty) : (stored[..i], stored[(i + 1)..]);
    }
}
