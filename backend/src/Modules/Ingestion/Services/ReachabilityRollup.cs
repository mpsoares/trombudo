using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Modules.Ingestion.Contracts;

namespace TrombaPortal.Modules.Ingestion.Services;

/// <summary>A reachability verdict after validation and bounding, ready to store.</summary>
public sealed record NormalizedReachability(
    ReachabilityStatus Status,
    ReachabilityLevel? Level,
    string[] Symbols,
    string[] Evidence,
    string? Reason);

/// <summary>
/// Reads, bounds and combines the static reachability verdicts the Tromba CLI uploads. A verdict is
/// information only: nothing here, and nothing that reads the stored value, changes severity, SLA, health
/// score, alerts or policy. A KEV finding is never treated as lower risk because it is unreachable.
/// </summary>
public static class ReachabilityRollup
{
    // Evidence, symbols and the reason are free-text diagnostics. They are bounded instead of rejected, so
    // a verbose analysis can never make a whole scan upload fail.
    public const int MaxSymbols = 25;
    public const int MaxSymbolLength = 200;
    public const int MaxEvidence = 10;
    public const int MaxEvidenceLength = 500;
    public const int MaxReasonLength = 500;

    /// <summary>Accepts the CLI's names (<c>package-reachable</c>) and the portal's (<c>PackageReachable</c>).</summary>
    public static bool TryParseStatus(string? text, out ReachabilityStatus status)
    {
        status = ReachabilityStatus.Unknown;
        var parsed = Squash(text) switch
        {
            "reachable" => ReachabilityStatus.Reachable,
            "packagereachable" => ReachabilityStatus.PackageReachable,
            "unreachable" => ReachabilityStatus.Unreachable,
            "unknown" => ReachabilityStatus.Unknown,
            _ => (ReachabilityStatus?)null
        };
        if (parsed is null) return false;
        status = parsed.Value;
        return true;
    }

    public static bool TryParseLevel(string? text, out ReachabilityLevel level)
    {
        level = ReachabilityLevel.Package;
        switch (Squash(text))
        {
            case "symbol": level = ReachabilityLevel.Symbol; return true;
            case "package": return true;
            default: return false;
        }
    }

    /// <summary>Problems with the parts of a verdict that must be exact. Free text is never a problem.</summary>
    public static IEnumerable<(string Field, string Message)> Validate(ReachabilityInput? input)
    {
        if (input is null) yield break;
        if (!TryParseStatus(input.Status, out _))
            yield return ("Status", "Status must be reachable, package-reachable, unreachable or unknown.");
        if (!string.IsNullOrWhiteSpace(input.Level) && !TryParseLevel(input.Level, out _))
            yield return ("Level", "Level must be symbol or package.");
    }

    /// <summary>Call only after <see cref="Validate"/> found nothing.</summary>
    public static NormalizedReachability? Normalize(ReachabilityInput? input)
    {
        if (input is null || !TryParseStatus(input.Status, out var status)) return null;
        ReachabilityLevel? level = !string.IsNullOrWhiteSpace(input.Level) && TryParseLevel(input.Level, out var parsed) ? parsed : null;
        return new NormalizedReachability(
            status, level,
            BoundList(input.Symbols, MaxSymbols, MaxSymbolLength),
            BoundList(input.Evidence, MaxEvidence, MaxEvidenceLength),
            Bound(input.Reason, MaxReasonLength));
    }

    /// <summary>
    /// Combines two verdicts for one finding. The most reachable wins, the way the CLI rolls up locations:
    /// reachable, then package-reachable, then unknown, then unreachable. A side that was never analysed counts as
    /// unknown, so combining can never make a finding look safer than the less certain side.
    /// </summary>
    public static NormalizedReachability? Merge(NormalizedReachability? first, NormalizedReachability? second)
    {
        if (first is null && second is null) return null;
        var a = first ?? Unanalysed;
        var b = second ?? Unanalysed;
        var winner = b.Status > a.Status ? b : a;
        return new NormalizedReachability(
            winner.Status,
            winner.Level ?? (ReferenceEquals(winner, a) ? b : a).Level,
            Union(a.Symbols, b.Symbols, MaxSymbols),
            Union(a.Evidence, b.Evidence, MaxEvidence),
            winner.Reason ?? (ReferenceEquals(winner, a) ? b : a).Reason);
    }

    private static readonly NormalizedReachability Unanalysed = new(ReachabilityStatus.Unknown, null, [], [], null);

    public static FindingReachability? ToContract(
        ReachabilityStatus? status, ReachabilityLevel? level, string[]? symbols, string[]? evidence, string? reason,
        string? sourceRevision = null, DateTimeOffset? analyzedAt = null) =>
        status is null ? null : new FindingReachability(status.Value, level, symbols ?? [], evidence ?? [], reason, analyzedAt, sourceRevision);

    // The one place a verdict is written to a finding. A baseline scan and the reachability upload both go through it, so the
    // two can never store the same verdict differently.

    /// <summary>Stores the verdict a scan or an upload reached on <paramref name="revision"/>, replacing whatever was there.</summary>
    public static void Store(Finding finding, NormalizedReachability verdict, string revision, DateTimeOffset analyzedAt)
    {
        finding.Reachability = verdict.Status;
        finding.ReachabilityLevel = verdict.Level;
        finding.ReachabilitySymbols = verdict.Symbols.Length > 0 ? verdict.Symbols : null;
        finding.ReachabilityEvidence = verdict.Evidence.Length > 0 ? verdict.Evidence : null;
        finding.ReachabilityReason = verdict.Reason;
        finding.ReachabilitySourceRevision = revision;
        finding.ReachabilityAnalyzedAt = analyzedAt;
    }

    public static void Clear(Finding finding)
    {
        finding.Reachability = null;
        finding.ReachabilityLevel = null;
        finding.ReachabilitySymbols = null;
        finding.ReachabilityEvidence = null;
        finding.ReachabilityReason = null;
        finding.ReachabilitySourceRevision = null;
        finding.ReachabilityAnalyzedAt = null;
    }

    /// <summary>
    /// A baseline scan that brought no verdict (reachability runs apart from scans). A verdict reached on this same commit still
    /// describes the code, so it stays. One from another commit, or from before revisions were recorded, would show as current
    /// when it is not, so it goes.
    /// </summary>
    public static void KeepOrClear(Finding finding, string scanRevision)
    {
        if (finding.Reachability is null || SameRevision(finding.ReachabilitySourceRevision, scanRevision)) return;
        Clear(finding);
    }

    /// <summary>Equal, or one is an abbreviation (at least 7 characters) of the other: a CLI may report a short commit id.</summary>
    public static bool SameRevision(string? first, string? second)
    {
        if (string.IsNullOrWhiteSpace(first) || string.IsNullOrWhiteSpace(second)) return false;
        var (a, b) = (first.Trim(), second.Trim());
        var (shorter, longer) = a.Length <= b.Length ? (a, b) : (b, a);
        return shorter.Length == longer.Length
            ? string.Equals(a, b, StringComparison.OrdinalIgnoreCase)
            : shorter.Length >= 7 && longer.StartsWith(shorter, StringComparison.OrdinalIgnoreCase);
    }

    private static string Squash(string? text) =>
        string.IsNullOrWhiteSpace(text) ? "" : text.Trim().Replace("-", "").Replace("_", "").Replace(" ", "").ToLowerInvariant();

    private static string? Bound(string? text, int max)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        var trimmed = text.Trim();
        return trimmed.Length <= max ? trimmed : trimmed[..(max - 1)] + "…";
    }

    private static string[] BoundList(IReadOnlyList<string>? items, int maxCount, int maxLength) =>
        items is null
            ? []
            : items.Select(i => Bound(i, maxLength)).OfType<string>().Distinct(StringComparer.Ordinal).Take(maxCount).ToArray();

    private static string[] Union(string[] first, string[] second, int maxCount) =>
        first.Concat(second).Distinct(StringComparer.Ordinal).Take(maxCount).ToArray();
}

/// <summary>The <c>reachability</c> query filter. A comma-separated list, or <c>not-analysed</c> for findings with no verdict.</summary>
public sealed class ReachabilityFilter
{
    private ReachabilityFilter(IReadOnlyList<ReachabilityStatus?> statuses, bool includeNotAnalysed)
    {
        Statuses = statuses;
        IncludeNotAnalysed = includeNotAnalysed;
    }

    public IReadOnlyList<ReachabilityStatus?> Statuses { get; }
    public bool IncludeNotAnalysed { get; }

    /// <summary>No text means no filter. Anything that is not a known value is an error, never a silent "show everything".</summary>
    public static bool TryParse(string? text, out ReachabilityFilter? filter, out string? error)
    {
        filter = null;
        error = null;
        if (string.IsNullOrWhiteSpace(text)) return true;

        var statuses = new List<ReachabilityStatus?>();
        var notAnalysed = false;
        foreach (var token in text.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var squashed = token.Replace("-", "").Replace("_", "").Replace(" ", "").ToLowerInvariant();
            if (squashed is "notanalysed" or "notanalyzed")
                notAnalysed = true;
            else if (ReachabilityRollup.TryParseStatus(token, out var status))
            {
                if (!statuses.Contains(status)) statuses.Add(status);
            }
            else
            {
                error = $"'{token}' is not a reachability value. Use reachable, package-reachable, unknown, unreachable or not-analysed, separated by commas.";
                return false;
            }
        }

        if (statuses.Count == 0 && !notAnalysed) return true;
        filter = new ReachabilityFilter(statuses, notAnalysed);
        return true;
    }

    public IQueryable<Finding> Apply(IQueryable<Finding> query)
    {
        var statuses = Statuses.ToList();
        return IncludeNotAnalysed
            ? query.Where(f => f.Reachability == null || statuses.Contains(f.Reachability))
            : query.Where(f => statuses.Contains(f.Reachability));
    }
}
