using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Modules.Scanning.Reviews;

public sealed record BenchmarkExpectedFinding(
    string FilePath,
    int StartLine,
    int EndLine,
    string Category,
    string? CweId = null);

public sealed record BenchmarkCase(
    string CaseId,
    string Title,
    string FilePath,
    string DiffHunks,
    BenchmarkExpectedFinding[] ExpectedFindings,
    ReviewCodeContext[]? CodeContext = null,
    ReviewPackage[]? AddedPackages = null,
    string? ProfileId = null,
    string? CustomInstructions = null);

public sealed record BenchmarkModelSpec(
    string Model,
    string OutputTokenParameter = "max_tokens",
    int MaxOutputTokens = 4000,
    decimal? Temperature = 0,
    decimal? InputCostPerMillionUsd = null,
    decimal? OutputCostPerMillionUsd = null);

public sealed record ProposeBenchmarkSetRequest(
    string Name,
    string? Description,
    BenchmarkCase[] Cases);

public sealed record DecideBenchmarkSetRequest(string Decision);

public sealed record StartBenchmarkRunRequest(
    Guid BenchmarkSetId,
    BenchmarkModelSpec[] Models,
    bool CapturePreviews = false);

public sealed record BenchmarkSetSummary(
    Guid Id,
    string Name,
    int Version,
    string? Description,
    string Status,
    int CaseCount,
    int ExpectedFindingsCount,
    string CasesSha256,
    string ProposedBy,
    DateTimeOffset ProposedAt,
    string? DecidedBy,
    DateTimeOffset? DecidedAt);

public sealed record BenchmarkSetDetail(
    Guid Id,
    string Name,
    int Version,
    string? Description,
    string Status,
    string CasesSha256,
    string ProposedBy,
    DateTimeOffset ProposedAt,
    string? DecidedBy,
    DateTimeOffset? DecidedAt,
    BenchmarkCase[] Cases);

public sealed record BenchmarkModelScore(
    string Model,
    int TotalCases,
    int SucceededCases,
    int FailedCases,
    double FailureRate,
    int TruePositives,
    int FalsePositives,
    int FalseNegatives,
    double? Precision,
    double? Recall,
    double? F1Score,
    long AvgLatencyMs,
    long P95LatencyMs,
    long TotalInputTokens,
    long TotalOutputTokens,
    long TotalTokens,
    decimal? EstimatedCostUsd);

public sealed record BenchmarkCaseResultDto(
    string Model,
    string CaseId,
    string Outcome,
    string? ErrorReason,
    int ExpectedCount,
    int PredictedCount,
    int TruePositives,
    int FalsePositives,
    int FalseNegatives,
    long LatencyMs,
    int InputTokens,
    int OutputTokens,
    decimal? EstimatedCostUsd,
    Guid Id,
    BenchmarkExpectedFinding[] Expected,
    BenchmarkExpectedFinding[]? Predicted,
    DateTimeOffset? PreviewExpiresAt);

public sealed record BenchmarkRunSummary(
    Guid Id,
    Guid BenchmarkSetId,
    string SetName,
    int SetVersion,
    string CasesSha256,
    string PromptVersion,
    string Status,
    string CreatedBy,
    DateTimeOffset CreatedAt,
    DateTimeOffset? CompletedAt,
    string? ErrorMessage,
    BenchmarkModelSpec[] Models,
    BenchmarkModelScore[] Scores);

public sealed record BenchmarkRunDetail(
    BenchmarkRunSummary Run,
    BenchmarkCaseResultDto[] Results);

public static class BenchmarkScoring
{
    public const int DefaultLineTolerance = 10;

    private static readonly Regex CaseIdPattern = new(@"\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\z", RegexOptions.NonBacktracking);
    private static readonly Regex CwePattern = new(@"\ACWE-[0-9]{1,6}\z", RegexOptions.NonBacktracking);

    public static (int TruePositives, int FalsePositives, int FalseNegatives) ScoreCase(
        IReadOnlyList<BenchmarkExpectedFinding> expected,
        IReadOnlyList<AiReviewFinding> predicted,
        int lineTolerance = DefaultLineTolerance)
    {
        var pairs = new List<(int Distance, int ExpectedIdx, int PredictedIdx)>();
        for (var e = 0; e < expected.Count; e++)
        {
            var exp = expected[e];
            for (var p = 0; p < predicted.Count; p++)
            {
                var pred = predicted[p];
                if (!string.Equals(exp.FilePath, pred.FilePath, StringComparison.OrdinalIgnoreCase)) continue;
                if (!string.Equals(exp.Category, pred.Category, StringComparison.Ordinal)) continue;
                if (exp.CweId != null && !string.Equals(exp.CweId, pred.CweId, StringComparison.OrdinalIgnoreCase)) continue;

                var distance = LineDistance(exp.StartLine, exp.EndLine, pred.StartLine, pred.EndLine);
                if (distance <= lineTolerance)
                    pairs.Add((distance, e, p));
            }
        }

        pairs.Sort(static (a, b) =>
        {
            var cmp = a.Distance.CompareTo(b.Distance);
            if (cmp != 0) return cmp;
            cmp = a.ExpectedIdx.CompareTo(b.ExpectedIdx);
            return cmp != 0 ? cmp : a.PredictedIdx.CompareTo(b.PredictedIdx);
        });

        var matchedExpected = new HashSet<int>();
        var matchedPredicted = new HashSet<int>();
        foreach (var (_, e, p) in pairs)
        {
            if (matchedExpected.Contains(e) || matchedPredicted.Contains(p)) continue;
            matchedExpected.Add(e);
            matchedPredicted.Add(p);
        }

        var tp = matchedPredicted.Count;
        return (tp, predicted.Count - tp, expected.Count - tp);
    }

    public static BenchmarkModelScore AggregateModel(string model, IReadOnlyList<AiBenchmarkResult> rows)
    {
        var total = rows.Count;
        var succeeded = rows.Where(r => r.Outcome == "Succeeded").ToArray();
        var failed = total - succeeded.Length;
        var tp = succeeded.Sum(r => r.TruePositives);
        var fp = succeeded.Sum(r => r.FalsePositives);
        var fn = succeeded.Sum(r => r.FalseNegatives);

        double? precision = tp + fp == 0 ? null : (double)tp / (tp + fp);
        double? recall = tp + fn == 0 ? null : (double)tp / (tp + fn);
        var f1Denominator = 2 * tp + fp + fn;
        double? f1 = f1Denominator == 0 ? null : 2.0 * tp / f1Denominator;

        var latencies = rows.Select(r => r.LatencyMs).Order().ToArray();
        var avgLatency = latencies.Length == 0 ? 0 : (long)Math.Round(latencies.Average());
        var p95Latency = latencies.Length == 0 ? 0 : latencies[(int)Math.Ceiling(latencies.Length * 0.95) - 1];

        var inputTokens = rows.Sum(r => (long)r.InputTokens);
        var outputTokens = rows.Sum(r => (long)r.OutputTokens);
        decimal? cost = rows.Any(r => r.EstimatedCostUsd.HasValue) ? rows.Sum(r => r.EstimatedCostUsd ?? 0m) : null;

        return new BenchmarkModelScore(
            model,
            total,
            succeeded.Length,
            failed,
            total == 0 ? 0.0 : (double)failed / total,
            tp,
            fp,
            fn,
            precision,
            recall,
            f1,
            avgLatency,
            p95Latency,
            inputTokens,
            outputTokens,
            inputTokens + outputTokens,
            cost);
    }

    public static string HashCases(BenchmarkCase[] cases) =>
        Convert.ToHexStringLower(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(cases, JsonSerializerOptions.Web)));

    public static decimal? ComputeCost(int inputTokens, int outputTokens, decimal? inputPerMillion, decimal? outputPerMillion)
    {
        if (inputPerMillion == null && outputPerMillion == null) return null;
        var cost = decimal.Round((inputTokens * (inputPerMillion ?? 0m) + outputTokens * (outputPerMillion ?? 0m)) / 1_000_000m, 6);
        return cost >= 10000m ? null : cost;
    }

    internal static (BenchmarkCase[]? Cases, string? ErrorField, string? ErrorMessage) ValidateAndNormalizeCases(BenchmarkCase[]? raw)
    {
        static bool SafeText(string? s, int max, bool allowNewlines = false) =>
            !string.IsNullOrWhiteSpace(s) && s.Length <= max &&
            !s.Any(c => char.IsControl(c) && (!allowNewlines || c is not ('\n' or '\r' or '\t'))) &&
            ReviewText.Scrub(s) == s;

        if (raw is null or { Length: 0 } or { Length: > 50 })
            return (null, "cases", "Provide between 1 and 50 labeled evaluation cases.");

        var normalized = new List<BenchmarkCase>(raw.Length);
        var seenIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var item in raw)
        {
            if (item == null) return (null, "cases", "Evaluation case cannot be null.");
            var id = item.CaseId?.Trim() ?? "";
            if (!CaseIdPattern.IsMatch(id) || !seenIds.Add(id))
                return (null, "cases", "Each case requires a unique alphanumeric caseId (up to 64 chars).");

            var title = item.Title?.Trim() ?? "";
            if (!SafeText(title, 200))
                return (null, "cases", $"Case '{id}' has an invalid title or unredacted secret.");

            var filePath = item.FilePath?.Trim() ?? "";
            if (!SafeText(filePath, 500) || !ReviewCodeContextPolicy.IsAllowedPath(filePath, "EnclosingMethod"))
                return (null, "cases", $"Case '{id}' has an invalid or disallowed file path.");

            if (string.IsNullOrWhiteSpace(item.DiffHunks) || item.DiffHunks.Contains('\0') ||
                Encoding.UTF8.GetByteCount(item.DiffHunks) > 16384 || ReviewText.Scrub(item.DiffHunks) != item.DiffHunks)
                return (null, "cases", $"Case '{id}' diff must be non-empty, <= 16 KiB, and free of unredacted secrets.");

            if (item.ProfileId != null && ReviewProfiles.Find(item.ProfileId) == null)
                return (null, "cases", $"Case '{id}' references an unknown review profile.");

            var instructions = string.IsNullOrWhiteSpace(item.CustomInstructions) ? null : item.CustomInstructions.Trim();
            if (instructions != null && !SafeText(instructions, 500, allowNewlines: true))
                return (null, "cases", $"Case '{id}' custom instructions exceed 500 chars or contain invalid characters/secrets.");

            ReviewCodeContext[]? codeCtx = null;
            if (item.CodeContext is { Length: > 0 })
            {
                if (item.CodeContext.Length > 10)
                    return (null, "cases", $"Case '{id}' may include at most 10 code context snippets.");
                long ctxBytes = 0;
                var list = new List<ReviewCodeContext>(item.CodeContext.Length);
                foreach (var c in item.CodeContext)
                {
                    if (c == null || !SafeText(c.Path, 500) ||
                        c.Kind is not ("EnclosingMethod" or "ClassDeclaration" or "SecurityHelper") ||
                        !ReviewCodeContextPolicy.IsAllowedPath(c.Path, c.Kind) ||
                        (c.Kind is "EnclosingMethod" or "ClassDeclaration" && !string.Equals(c.Path, filePath, StringComparison.Ordinal)) ||
                        c.StartLine < 1 || c.EndLine < c.StartLine ||
                        string.IsNullOrWhiteSpace(c.Content) || c.Content.Contains('\0') ||
                        ReviewText.Scrub(c.Content) != c.Content ||
                        (c.Symbol != null && !SafeText(c.Symbol, 200)))
                        return (null, "cases", $"Case '{id}' contains an invalid or disallowed code context entry.");
                    ctxBytes += Encoding.UTF8.GetByteCount(c.Content);
                    if (ctxBytes > 16384)
                        return (null, "cases", $"Case '{id}' code context exceeds 16 KiB.");
                    list.Add(c);
                }
                codeCtx = list.ToArray();
            }

            ReviewPackage[]? addedPackages = null;
            if (item.AddedPackages is { Length: > 0 })
            {
                if (item.AddedPackages.Length > 20 || item.AddedPackages.Any(p =>
                        p == null || !SafeText(p.Ecosystem, 64) || !SafeText(p.Name, 200) || !SafeText(p.Version, 128)))
                    return (null, "cases", $"Case '{id}' contains invalid addedPackages entries.");
                addedPackages = item.AddedPackages;
            }

            var expected = item.ExpectedFindings;
            if (expected == null)
                return (null, "cases", $"Case '{id}' requires expectedFindings. Use [] for a clean case.");
            if (expected.Length > 10)
                return (null, "cases", $"Case '{id}' may declare at most 10 expected findings.");

            var normExpected = new List<BenchmarkExpectedFinding>(expected.Length);
            foreach (var exp in expected)
            {
                if (exp == null ||
                    !string.Equals(exp.FilePath?.Trim(), filePath, StringComparison.Ordinal) ||
                    exp.StartLine < 1 || exp.EndLine < exp.StartLine ||
                    exp.Category is not ("CodeSecurity" or "DependencyRisk") ||
                    (exp.CweId != null && !CwePattern.IsMatch(exp.CweId)))
                    return (null, "cases", $"Case '{id}' contains an invalid expected finding.");
                normExpected.Add(new BenchmarkExpectedFinding(filePath, exp.StartLine, exp.EndLine, exp.Category, exp.CweId));
            }

            normalized.Add(new BenchmarkCase(id, title, filePath, item.DiffHunks, normExpected.ToArray(),
                codeCtx, addedPackages, item.ProfileId, instructions));
        }

        return (normalized.OrderBy(c => c.CaseId, StringComparer.Ordinal).ToArray(), null, null);
    }

    private static int LineDistance(int aStart, int aEnd, int bStart, int bEnd)
    {
        if (aStart <= bEnd && bStart <= aEnd) return 0;
        return Math.Max(bStart - aEnd, aStart - bEnd);
    }
}
