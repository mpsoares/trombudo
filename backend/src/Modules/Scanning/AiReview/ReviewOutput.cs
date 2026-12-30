using System.Text.Json;
using System.Text.RegularExpressions;
using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Modules.Scanning.Reviews;

internal static class ReviewOutput
{
    private sealed record ModelFinding(string FilePath, int StartLine, int? EndLine, string Title,
        string? Severity, string? Confidence, string? Category, JsonElement CweId, string? RelatedAdvisoryId,
        string? RelatedPackage, string? Explanation, string? SuggestedFix);

    private sealed record Hunk(int Start, int End, string Text);
    private static readonly Regex Header = new(@"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", RegexOptions.Multiline | RegexOptions.NonBacktracking);

    private static IEnumerable<Hunk> Hunks(string diff)
    {
        var headers = Header.Matches(diff);
        if (headers.Count == 0) yield return new(1, 1 + diff.Count(c => c == '\n'), diff);
        for (var i = 0; i < headers.Count; i++)
        {
            var h = headers[i];
            var start = int.TryParse(h.Groups[1].Value, out var line) ? Math.Max(1, line) : 1;
            var count = int.TryParse(h.Groups[2].Value, out var n) ? Math.Max(n, 1) : 1;
            var end = i + 1 == headers.Count ? diff.Length : headers[i + 1].Index;
            yield return new(start, (int)Math.Min(int.MaxValue, start + (long)count - 1), diff[h.Index..end]);
        }
    }

    private static string UnwrapFences(string content)
    {
        var trimmed = content.Trim();
        if (!trimmed.StartsWith("```", StringComparison.Ordinal)) return trimmed;
        var firstNewline = trimmed.IndexOf('\n');
        var lastFence = trimmed.LastIndexOf("```", StringComparison.Ordinal);
        if (firstNewline > 0 && lastFence > firstNewline)
            return trimmed[(firstNewline + 1)..lastFence].Trim();
        return trimmed;
    }

    /// <summary>Throws only <see cref="JsonException"/> for output that cannot be used.</summary>
    public static List<AiReviewFinding> Parse(string content, ReviewPrompt prompt, bool benchmark = false)
    {
        try { return ParseFindings(content, prompt, benchmark); }
        // An escape such as "\ud800" is valid JSON, but it cannot be read as a string.
        catch (InvalidOperationException) { throw new JsonException("Invalid text"); }
    }

    private static List<AiReviewFinding> ParseFindings(string content, ReviewPrompt prompt, bool benchmark)
    {
        using var doc = JsonDocument.Parse(UnwrapFences(content));
        if (doc.RootElement.ValueKind != JsonValueKind.Object ||
            !doc.RootElement.TryGetProperty("findings", out var array) || array.ValueKind != JsonValueKind.Array)
            throw new JsonException("Expected findings array", "$.findings", null, null);
        var compact = ReviewText.Compact(string.Join('\n',
            prompt.Files.Select(f => f.DiffHunks).Concat(prompt.CodeContext.Select(c => c.Content))));
        var strictChangedLines = prompt.CodeContext.Length > 0;
        var pathComparison = benchmark ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        var result = new List<AiReviewFinding>();
        foreach (var item in array.EnumerateArray().Take(25))
        {
            var f = item.Deserialize<ModelFinding>(JsonSerializerOptions.Web);
            if (f == null || string.IsNullOrWhiteSpace(f.Title) || string.IsNullOrWhiteSpace(f.FilePath))
                throw new JsonException("Missing title or path", "$.required", null, null);
            var file = prompt.Files.FirstOrDefault(x => x.Path.Equals(f.FilePath, pathComparison));
            if (file == null) continue;
            var hunks = Hunks(file.DiffHunks).ToArray();
            var rawEnd = f.EndLine ?? f.StartLine;
            Hunk? hunk;
            if (strictChangedLines)
            {
                var findingEnd = Math.Max(f.StartLine, rawEnd);
                var overlapping = hunks.Where(h => f.StartLine <= h.End && findingEnd >= h.Start).ToArray();
                if (overlapping.Length == 0) continue;
                hunk = overlapping.MinBy(h => Math.Abs((long)f.StartLine - Math.Clamp(f.StartLine, h.Start, h.End)))!;
            }
            else
            {
                hunk = hunks.MinBy(h => Math.Abs((long)f.StartLine - Math.Clamp(f.StartLine, h.Start, h.End)))!;
            }
            // A benchmark scores the model's actual location. Clamping a distant prediction
            // to a nearby hunk can turn a miss into a match. Live reviews keep their anchors.
            if (benchmark && (f.StartLine < 1 || rawEnd < f.StartLine)) throw new JsonException("Invalid range", "$.range", null, null);
            var start = benchmark ? f.StartLine : Math.Clamp(f.StartLine, hunk.Start, hunk.End);
            var category = f.Category == "DependencyRisk" ? f.Category : "CodeSecurity";
            var cwe = f.CweId.ValueKind switch
            {
                JsonValueKind.Null or JsonValueKind.Undefined => null,
                JsonValueKind.String => Regex.IsMatch(f.CweId.GetString()!, @"\ACWE-[0-9]{1,6}\z") ? f.CweId.GetString() : null,
                JsonValueKind.Number when f.CweId.TryGetInt32(out var id) && id is > 0 and <= 999999 => $"CWE-{id}",
                _ => throw new JsonException("Invalid CWE", "$.cweId", null, null)
            };
            result.Add(new AiReviewFinding
            {
                FilePath = file.Path, StartLine = start, EndLine = benchmark ? rawEnd : Math.Clamp(rawEnd, start, hunk.End),
                Title = ReviewText.Title(f.Title, compact, cwe ?? category),
                Category = category, CweId = cwe,
                Severity = f.Severity is "Critical" or "High" or "Medium" or "Low" ? f.Severity : "Info",
                Confidence = f.Confidence is "High" or "Medium" ? f.Confidence : "Low",
                RelatedPackage = f.RelatedPackage is { Length: <= 200 } && prompt.Context.Any(x => x.Name == f.RelatedPackage) ? f.RelatedPackage : null,
                RelatedAdvisoryId = f.RelatedAdvisoryId is { Length: <= 64 } && prompt.Context.Any(x => x.Advisory == f.RelatedAdvisoryId) ? f.RelatedAdvisoryId : null,
                Explanation = f.Explanation == null ? null : ReviewText.Scrub(f.Explanation),
                SuggestedFix = f.SuggestedFix == null ? null : ReviewText.Scrub(f.SuggestedFix),
                FlaggedSnippet = ReviewText.Cap(hunk.Text, 4096)
            });
        }
        return result;
    }
}
