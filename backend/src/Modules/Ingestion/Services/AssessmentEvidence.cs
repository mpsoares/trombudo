using System.Text.RegularExpressions;
using TrombaPortal.Infrastructure.Assessments;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Modules.Ingestion.Contracts;

namespace TrombaPortal.Modules.Ingestion.Services;

/// <summary>An assessment's own description of itself, validated and bounded.</summary>
public sealed record NormalizedAssessment(
    string? Id,
    string? SourceRevision,
    AssessmentStatus? Status,
    string? ViewKind,
    int? ViewTotal,
    int? ViewVisible,
    string[]? ViewFilters,
    string? ViewSplitKey)
{
    /// <summary>Partial, failed, filtered or split: a finding missing from this upload has not been shown to be fixed.</summary>
    public bool Incomplete => AssessmentRules.IsIncomplete(Status, ViewKind);

    /// <summary>A failed assessment cannot be trusted to describe the inventory, so the previous inventory is kept.</summary>
    public bool KeepsInventory => Status == AssessmentStatus.Failed;
}

/// <summary>How a package is used in one project, as the CLI classified it.</summary>
public sealed record NormalizedPackageScope(bool? IsDev, bool IsTestProject, bool Excluded, string? ExcludedBy, string[]? Hashes);

/// <summary>
/// Validation and normalisation of the assessment metadata and per-package scope the Tromba CLI sends (P4-08). Strict where a
/// wrong value would be silently misread (status, view kind, revision, digests), bounded where it is only text.
/// </summary>
public static class AssessmentEvidence
{
    public const int MaxHashesPerPackage = 8;
    public const int MaxFilters = 20;
    private const int MaxText = 200;

    private static readonly Regex Revision = new("^([0-9a-fA-F]{40}|[0-9a-fA-F]{64})$", RegexOptions.Compiled | RegexOptions.CultureInvariant);

    public static IEnumerable<(string Field, string Message)> Validate(AssessmentInput? input)
    {
        if (input is null)
        {
            yield break;
        }

        if (!string.IsNullOrWhiteSpace(input.Status) && !AssessmentRules.TryParseStatus(input.Status, out _))
        {
            yield return ("Assessment.Status", "Must be complete, partial or failed.");
        }

        if (!string.IsNullOrWhiteSpace(input.SourceRevision) && !Revision.IsMatch(input.SourceRevision.Trim()))
        {
            yield return ("Assessment.SourceRevision", "Must be a 40 or 64 character commit hash.");
        }

        if (input.ReportView is { } view)
        {
            if (!AssessmentRules.TryParseViewKind(view.Kind, out _))
            {
                yield return ("Assessment.ReportView.Kind", "Must be full, filtered or split.");
            }

            if (view.Total is < 0)
            {
                yield return ("Assessment.ReportView.Total", "Must not be negative.");
            }

            if (view.Visible is < 0)
            {
                yield return ("Assessment.ReportView.Visible", "Must not be negative.");
            }
        }
    }

    public static NormalizedAssessment? Normalize(AssessmentInput? input)
    {
        if (input is null)
        {
            return null;
        }

        AssessmentStatus? status = AssessmentRules.TryParseStatus(input.Status, out var parsedStatus) ? parsedStatus : null;
        string? kind = null;
        int? total = null, visible = null;
        string[]? filters = null;
        string? splitKey = null;
        if (input.ReportView is { } view)
        {
            kind = AssessmentRules.TryParseViewKind(view.Kind, out var parsedKind) ? parsedKind : null;
            total = view.Total;
            visible = view.Visible;
            filters = view.Filters is { Count: > 0 }
                ? view.Filters.Select(f => Bound(f, MaxText)).Where(f => f is not null).Select(f => f!).Distinct(StringComparer.Ordinal)
                    .Take(MaxFilters).ToArray()
                : null;
            splitKey = Bound(view.SplitKey, MaxText);
        }

        var id = Bound(input.Id, MaxText);
        var revision = string.IsNullOrWhiteSpace(input.SourceRevision) ? null : input.SourceRevision.Trim().ToLowerInvariant();
        if (id is null && revision is null && status is null && kind is null)
        {
            return null;
        }

        return new NormalizedAssessment(id, revision, status, kind, total, visible, filters is { Length: > 0 } ? filters : null, splitKey);
    }

    public static IEnumerable<(string Field, string Message)> ValidatePackage(ScanPackageInput package)
    {
        if (package.Hashes is not { Count: > 0 } hashes)
        {
            yield break;
        }

        if (hashes.Count > MaxHashesPerPackage * 2)
        {
            yield return ("Hashes", $"At most {MaxHashesPerPackage * 2} digests per package.");
            yield break;
        }

        for (var i = 0; i < hashes.Count; i++)
        {
            if (hashes[i] is null || !AssessmentRules.TryNormalizeHash(hashes[i].Algorithm, hashes[i].Content, out _))
            {
                yield return ($"Hashes[{i}]", "Must be SHA-512, SHA-384, SHA-256 or SHA-1 with a hex digest of the matching length.");
            }
        }
    }

    public static NormalizedPackageScope? NormalizeScope(ScanPackageInput package)
    {
        string[]? hashes = null;
        if (package.Hashes is { Count: > 0 })
        {
            var list = new SortedSet<string>(StringComparer.Ordinal);
            foreach (var h in package.Hashes)
            {
                if (h is not null && AssessmentRules.TryNormalizeHash(h.Algorithm, h.Content, out var canonical))
                {
                    list.Add(canonical);
                }
            }

            hashes = list.Count == 0 ? null : list.Take(MaxHashesPerPackage).ToArray();
        }

        if (package.IsDev is null && !package.IsTestProject && !package.Excluded && hashes is null)
        {
            return null;
        }

        return new NormalizedPackageScope(
            package.IsDev,
            package.IsTestProject,
            package.Excluded,
            package.Excluded ? Bound(package.ExcludedBy, 300) : null,
            hashes);
    }

    /// <summary>
    /// Merges two entries for the same package. The result can only look <em>more</em> like production than either entry:
    /// dev-only needs every entry to say dev, test needs every entry to say test, and an entry that did not say counts as unknown.
    /// </summary>
    public static NormalizedPackageScope? Merge(NormalizedPackageScope? a, NormalizedPackageScope? b)
    {
        // An entry that carried no scope information at all (null) is an unknown, not a "production" claim and not a "dev" claim.
        var ad = a?.IsDev;
        var bd = b?.IsDev;
        bool? isDev = ad == false || bd == false ? false : ad is null || bd is null ? null : true;
        var test = (a?.IsTestProject ?? false) && (b?.IsTestProject ?? false);
        var excluded = (a?.Excluded ?? false) && (b?.Excluded ?? false);
        var hashes = (a?.Hashes ?? []).Concat(b?.Hashes ?? []).Distinct(StringComparer.Ordinal)
            .OrderBy(h => h, StringComparer.Ordinal).Take(MaxHashesPerPackage).ToArray();

        if (isDev is null && !test && !excluded && hashes.Length == 0)
        {
            return null;
        }

        return new NormalizedPackageScope(
            isDev,
            test,
            excluded,
            excluded ? a?.ExcludedBy ?? b?.ExcludedBy : null,
            hashes.Length == 0 ? null : hashes);
    }

    private static string? Bound(string? text, int max)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        var trimmed = text.Trim();
        return trimmed.Length <= max ? trimmed : trimmed[..max];
    }
}
