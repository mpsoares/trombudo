using System.Text;
using System.Text.RegularExpressions;

namespace Tromba.Portal;

internal static class ReviewCodeContextCollector
{
    private const int MaxSourceBlobBytes = 512 * 1024;
    private const int MaxClassHeaderLines = 30;
    private const int MaxHelperLines = 120;

    private static readonly HashSet<string> BraceExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".cs", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".java", ".kt", ".go"
    };

    private static readonly HashSet<string> HelperExcludedDirectories = new(StringComparer.OrdinalIgnoreCase)
    {
        "test", "tests", "__tests__", "spec", "specs", "fixtures", "mocks", "tools"
    };

    private static readonly string[] SecurityPathKeywords =
    [
        "auth", "security", "policy", "policies", "permission", "rbac", "guard", "sanitiz", "validat",
        "crypto", "token", "jwt", "session", "secret", "credential", "csrf", "cors", "access",
        "tenant", "role", "claim", "filter", "middleware"
    ];

    private static readonly HashSet<string> ControlKeywords = new(StringComparer.OrdinalIgnoreCase)
    {
        "if", "else", "for", "foreach", "while", "switch", "catch", "try", "finally", "using",
        "lock", "fixed", "checked", "unchecked", "unsafe", "namespace", "do", "get", "set",
        "init", "add", "remove", "return", "throw", "yield", "case", "default", "when", "where"
    };

    private static readonly Regex HunkHeader = new(
        @"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@",
        RegexOptions.Multiline | RegexOptions.NonBacktracking);

    private static readonly Regex TypeHeader = new(
        @"\b(?:class|struct|record|interface)\s+([A-Za-z_][A-Za-z0-9_]*)",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    private static readonly Regex MethodHeader = new(
        @"(?:\b(?:function|func|def)\s+([A-Za-z_][A-Za-z0-9_]*)|" +
        @"\b(?:const|let|var)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:async\s*)?\([^)]*\)\s*=>|" +
        @"\b(Map(?:Get|Post|Put|Patch|Delete|Methods))\s*\(|" +
        @"\b([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>{};]+>)?\s*\([^;{}]*\)(?:\s*(?::\s*[\w<>\[\]|&?.,\s]+|where\s+[^{;]+|=>))?)\s*$",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    private static readonly Regex RelativeImport = new(
        @"(?:from\s+[""'](\.\.?/[^""']+)[""']|require\s*\(\s*[""'](\.\.?/[^""']+)[""']\s*\))",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    private sealed record Candidate(
        int FilePriority,
        int KindPriority,
        string Path,
        string Kind,
        int StartLine,
        int EndLine,
        string Content,
        string? Symbol);

    private sealed record Block(int HeaderStart, int OpenLine, int CloseLine, string Kind, string? Symbol);

    public static async Task<(PrReviewCodeContext[] Context, int Omitted)> CollectAsync(
        PrReviewFile[] selectedFiles,
        PrReviewConfig config,
        IReadOnlyDictionary<string, string> headBlobs,
        ReviewComponents scope,
        Func<string, Task<string?>> readBlobAsync,
        CancellationToken ct)
    {
        if (!config.CodeContextEnabled || selectedFiles.Length == 0 ||
            config.MaxContextBytes <= 0 || config.MaxContextEntries <= 0)
            return ([], 0);

        var candidates = new List<Candidate>();
        var referenceByFile = new List<(string Path, int Priority, string Corpus)>();
        var submittedSet = selectedFiles.Select(f => f.Path).ToHashSet(StringComparer.Ordinal);

        foreach (var file in selectedFiles)
        {
            ct.ThrowIfCancellationRequested();
            var priority = BucketPriority(file.PriorityBucket);
            var corpus = new StringBuilder(file.DiffHunks);
            var ext = Path.GetExtension(file.Path);
            if (!IsSupportedExtension(ext) || !headBlobs.TryGetValue(file.Path, out var blobSha))
            {
                referenceByFile.Add((file.Path, priority, corpus.ToString()));
                continue;
            }

            var source = await ReadTextBlobAsync(blobSha, readBlobAsync).ConfigureAwait(false);
            if (source == null)
            {
                referenceByFile.Add((file.Path, priority, corpus.ToString()));
                continue;
            }

            var hunks = ParseHunks(file.DiffHunks);
            if (hunks.Count == 0)
            {
                referenceByFile.Add((file.Path, priority, corpus.ToString()));
                continue;
            }

            var lines = SplitLines(source);
            var extracted = ext.Equals(".py", StringComparison.OrdinalIgnoreCase)
                ? ExtractPython(file.Path, priority, lines, hunks)
                : ExtractBraceLanguage(file.Path, priority, lines, hunks);

            foreach (var item in extracted)
            {
                candidates.Add(item);
                corpus.Append('\n').Append(item.Content);
            }

            referenceByFile.Add((file.Path, priority, corpus.ToString()));
        }

        // Collect relevant security helper files from committed HEAD tree.
        var helperPaths = new List<(string Path, string BlobSha, int Priority)>();
        foreach (var (path, blobSha) in headBlobs)
        {
            ct.ThrowIfCancellationRequested();
            if (submittedSet.Contains(path) || !IsEligibleHelperPath(path, scope)) continue;

            var matchedPriority = MatchHelperPriority(path, referenceByFile);
            if (matchedPriority.HasValue)
                helperPaths.Add((path, blobSha, matchedPriority.Value));
        }

        foreach (var (path, blobSha, priority) in helperPaths
            .OrderBy(h => h.Priority)
            .ThenBy(h => h.Path, StringComparer.Ordinal))
        {
            ct.ThrowIfCancellationRequested();
            var source = await ReadTextBlobAsync(blobSha, readBlobAsync).ConfigureAwait(false);
            if (source == null) continue;

            var lines = SplitLines(source);
            if (lines.Length == 0) continue;

            var endLine = Math.Min(lines.Length, MaxHelperLines);
            var content = ReviewFilter.Scrub(string.Join('\n', lines.Take(endLine)));
            if (string.IsNullOrWhiteSpace(content)) continue;

            var symbol = ReviewFilter.Scrub(Path.GetFileNameWithoutExtension(path));
            candidates.Add(new Candidate(priority, 2, path, "SecurityHelper", 1, endLine, content,
                symbol.Length is > 0 and <= 200 ? symbol : null));
        }

        // Deterministic ordering and strict byte/entry budgeting.
        var ordered = candidates
            .DistinctBy(c => (c.Path, c.Kind, c.StartLine, c.EndLine))
            .OrderBy(c => c.FilePriority)
            .ThenBy(c => c.KindPriority)
            .ThenBy(c => c.Path, StringComparer.Ordinal)
            .ThenBy(c => c.StartLine)
            .ThenBy(c => c.EndLine)
            .ToList();

        var remaining = config.MaxContextBytes;
        var selected = new List<PrReviewCodeContext>();
        var omitted = 0;

        foreach (var item in ordered)
        {
            var bytes = Encoding.UTF8.GetByteCount(item.Content);
            if (selected.Count >= config.MaxContextEntries || bytes > remaining)
            {
                omitted++;
                continue;
            }

            selected.Add(new PrReviewCodeContext(item.Path, item.Kind, item.StartLine, item.EndLine,
                item.Content, item.Symbol));
            remaining -= bytes;
        }

        return (selected.ToArray(), omitted);
    }

    private static int BucketPriority(string bucket) => bucket switch
    {
        "ScaLinked" => 0,
        "SecurityHotspot" => 1,
        _ => 2
    };

    private static bool IsSupportedExtension(string ext) =>
        BraceExtensions.Contains(ext) || ext.Equals(".py", StringComparison.OrdinalIgnoreCase);

    private static async Task<string?> ReadTextBlobAsync(string blobSha, Func<string, Task<string?>> readBlobAsync)
    {
        var text = await readBlobAsync(blobSha).ConfigureAwait(false);
        if (string.IsNullOrEmpty(text) || text.Contains('\0') || text.Contains('\uFFFD') ||
            Encoding.UTF8.GetByteCount(text) > MaxSourceBlobBytes)
            return null;
        return text;
    }

    private static string[] SplitLines(string text) =>
        text.Replace("\r\n", "\n", StringComparison.Ordinal).Replace('\r', '\n').TrimEnd('\n').Split('\n');

    private static List<(int Start, int End)> ParseHunks(string diffHunks)
    {
        var list = new List<(int Start, int End)>();
        foreach (Match m in HunkHeader.Matches(diffHunks))
        {
            var start = int.TryParse(m.Groups[1].Value, out var s) ? Math.Max(1, s) : 1;
            var count = int.TryParse(m.Groups[2].Value, out var n) ? Math.Max(1, n) : 1;
            list.Add((start, (int)Math.Min(int.MaxValue, start + (long)count - 1)));
        }
        return list;
    }

    private static bool CoveredByAnyHunk(int start, int end, List<(int Start, int End)> hunks) =>
        hunks.Any(h => h.Start <= start && h.End >= end);

    private static int IncludeLeadingAttributes(string[] lines, int headerIdx)
    {
        var start = headerIdx;
        var limit = Math.Max(0, headerIdx - 10);
        for (var i = headerIdx - 1; i >= limit; i--)
        {
            var trimmed = lines[i].Trim();
            if (trimmed.StartsWith('[') || trimmed.StartsWith('@'))
                start = i;
            else
                break;
        }
        return start;
    }

    private static List<Candidate> ExtractBraceLanguage(
        string path, int priority, string[] lines, List<(int Start, int End)> hunks)
    {
        var blocks = ScanBraceBlocks(lines);
        var results = new List<Candidate>();
        var seenMethods = new HashSet<(int, int)>();
        var seenTypes = new HashSet<(int, int)>();

        foreach (var (hStart, hEnd) in hunks)
        {
            var method = blocks
                .Where(b => b.Kind == "EnclosingMethod" && b.HeaderStart <= hEnd && b.CloseLine >= hStart)
                .MinBy(b => b.CloseLine - b.HeaderStart);
            if (method != null)
            {
                var start = IncludeLeadingAttributes(lines, method.HeaderStart - 1) + 1;
                var end = Math.Min(lines.Length, method.CloseLine);
                if (!CoveredByAnyHunk(start, end, hunks) && seenMethods.Add((start, end)))
                {
                    var content = ReviewFilter.Scrub(string.Join('\n', lines[(start - 1)..end]));
                    if (!string.IsNullOrWhiteSpace(content))
                    {
                        var symbol = method.Symbol == null ? null : ReviewFilter.Scrub(method.Symbol);
                        results.Add(new Candidate(priority, 0, path, "EnclosingMethod", start, end, content,
                            symbol is { Length: > 0 and <= 200 } ? symbol : null));
                    }
                }
            }

            var typeBlock = blocks
                .Where(b => b.Kind == "ClassDeclaration" && b.HeaderStart <= hEnd && b.CloseLine >= hStart)
                .MinBy(b => b.CloseLine - b.HeaderStart);
            if (typeBlock != null)
            {
                var start = IncludeLeadingAttributes(lines, typeBlock.HeaderStart - 1) + 1;
                var firstInner = blocks
                    .Where(b => b != typeBlock && b.HeaderStart > typeBlock.OpenLine && b.CloseLine <= typeBlock.CloseLine)
                    .Select(b => IncludeLeadingAttributes(lines, b.HeaderStart - 1))
                    .DefaultIfEmpty(typeBlock.CloseLine)
                    .Min();
                var maxEnd = Math.Min(typeBlock.CloseLine, start + MaxClassHeaderLines - 1);
                var end = Math.Clamp(firstInner, start, maxEnd);
                // Keep at least the opening brace line of the type declaration.
                end = Math.Max(end, Math.Min(typeBlock.OpenLine, maxEnd));
                if (!CoveredByAnyHunk(start, end, hunks) && seenTypes.Add((start, end)))
                {
                    var content = ReviewFilter.Scrub(string.Join('\n', lines[(start - 1)..end]));
                    if (!string.IsNullOrWhiteSpace(content))
                    {
                        var symbol = typeBlock.Symbol == null ? null : ReviewFilter.Scrub(typeBlock.Symbol);
                        results.Add(new Candidate(priority, 1, path, "ClassDeclaration", start, end, content,
                            symbol is { Length: > 0 and <= 200 } ? symbol : null));
                    }
                }
            }
        }

        return results;
    }

    private static List<Block> ScanBraceBlocks(string[] lines)
    {
        var blocks = new List<Block>();
        var stack = new Stack<(int HeaderStart, int OpenLine, string? Kind, string? Symbol)>();
        var inBlockComment = false;
        var inVerbatimString = false;

        for (var lineIdx = 0; lineIdx < lines.Length; lineIdx++)
        {
            var line = lines[lineIdx];
            var inSingle = false;
            var inDouble = false;
            var inBacktick = false;

            for (var i = 0; i < line.Length; i++)
            {
                var ch = line[i];
                var next = i + 1 < line.Length ? line[i + 1] : '\0';

                if (inBlockComment)
                {
                    if (ch == '*' && next == '/') { inBlockComment = false; i++; }
                    continue;
                }
                if (inVerbatimString)
                {
                    if (ch == '"')
                    {
                        if (next == '"') { i++; continue; }
                        inVerbatimString = false;
                    }
                    continue;
                }
                if (inSingle)
                {
                    if (ch == '\\') { i++; continue; }
                    if (ch == '\'') inSingle = false;
                    continue;
                }
                if (inDouble)
                {
                    if (ch == '\\') { i++; continue; }
                    if (ch == '"') inDouble = false;
                    continue;
                }
                if (inBacktick)
                {
                    if (ch == '\\') { i++; continue; }
                    if (ch == '`') inBacktick = false;
                    continue;
                }

                if (ch == '/' && next == '/') break;
                if (ch == '/' && next == '*') { inBlockComment = true; i++; continue; }
                if (ch == '@' && next == '"') { inVerbatimString = true; i++; continue; }
                if (ch == '\'') { inSingle = true; continue; }
                if (ch == '"') { inDouble = true; continue; }
                if (ch == '`') { inBacktick = true; continue; }

                if (ch == '{')
                {
                    var (headerStart, kind, symbol) = ClassifyHeader(lines, lineIdx, i);
                    stack.Push((headerStart + 1, lineIdx + 1, kind, symbol));
                }
                else if (ch == '}' && stack.Count > 0)
                {
                    var open = stack.Pop();
                    if (open.Kind != null)
                        blocks.Add(new Block(open.HeaderStart, open.OpenLine, lineIdx + 1, open.Kind, open.Symbol));
                }
            }
        }

        return blocks;
    }

    private static (int HeaderStart, string? Kind, string? Symbol) ClassifyHeader(string[] lines, int openLineIdx, int braceCol)
    {
        var prefix = lines[openLineIdx][..braceCol].TrimEnd();
        var headerStart = openLineIdx;
        var combined = prefix;

        // Collect up to 3 preceding signature continuation lines if the brace is on its own line or multi-line signature.
        for (var back = 1; back <= 3 && openLineIdx - back >= 0; back++)
        {
            var prev = lines[openLineIdx - back].Trim();
            if (prev.Length == 0 || prev.StartsWith("//", StringComparison.Ordinal) ||
                prev.StartsWith("/*", StringComparison.Ordinal) || prev.StartsWith('*') ||
                prev.EndsWith(';') || prev.EndsWith('{') || prev.EndsWith('}') ||
                prev.StartsWith('[') || prev.StartsWith('@'))
                break;

            if (combined.Length == 0 ||
                prev.EndsWith(',') || prev.EndsWith('(') || prev.EndsWith(')') ||
                prev.EndsWith(':') || prev.EndsWith("=>", StringComparison.Ordinal) ||
                combined.StartsWith("where ", StringComparison.Ordinal) ||
                combined.StartsWith(":", StringComparison.Ordinal))
            {
                combined = prev + " " + combined;
                headerStart = openLineIdx - back;
            }
            else
            {
                break;
            }
        }

        var trimmed = combined.Trim();
        if (trimmed.Length == 0) return (headerStart, null, null);

        var typeMatch = TypeHeader.Match(trimmed);
        if (typeMatch.Success && !trimmed.StartsWith("new ", StringComparison.Ordinal))
            return (headerStart, "ClassDeclaration", typeMatch.Groups[1].Value);

        // Reject obvious control-flow blocks like `if (...)`, `for (...)`, `catch (...)`.
        var firstWord = trimmed.Split([' ', '(', '<', ':'], StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
        if (firstWord != null && ControlKeywords.Contains(firstWord))
            return (headerStart, null, null);

        var methodMatch = MethodHeader.Match(trimmed);
        if (methodMatch.Success)
        {
            var name = methodMatch.Groups[1].Success ? methodMatch.Groups[1].Value
                : methodMatch.Groups[2].Success ? methodMatch.Groups[2].Value
                : methodMatch.Groups[3].Success ? methodMatch.Groups[3].Value
                : methodMatch.Groups[4].Value;
            if (!ControlKeywords.Contains(name))
                return (headerStart, "EnclosingMethod", name);
        }

        return (headerStart, null, null);
    }

    private static List<Candidate> ExtractPython(
        string path, int priority, string[] lines, List<(int Start, int End)> hunks)
    {
        var blocks = new List<Block>();
        for (var i = 0; i < lines.Length; i++)
        {
            var trimmed = lines[i].TrimStart();
            if (trimmed.Length == 0 || trimmed.StartsWith('#')) continue;
            var indent = lines[i].Length - trimmed.Length;
            string? kind = null;
            string? symbol = null;

            if (trimmed.StartsWith("def ", StringComparison.Ordinal) ||
                trimmed.StartsWith("async def ", StringComparison.Ordinal))
            {
                kind = "EnclosingMethod";
                var rest = trimmed.StartsWith("async ", StringComparison.Ordinal) ? trimmed[10..] : trimmed[4..];
                symbol = rest.Split(['(', ':', ' '], StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
            }
            else if (trimmed.StartsWith("class ", StringComparison.Ordinal))
            {
                kind = "ClassDeclaration";
                symbol = trimmed[6..].Split(['(', ':', ' '], StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
            }

            if (kind == null) continue;
            var end = i + 1;
            for (var j = i + 1; j < lines.Length; j++)
            {
                var nextTrim = lines[j].TrimStart();
                if (nextTrim.Length == 0 || nextTrim.StartsWith('#')) continue;
                if (lines[j].Length - nextTrim.Length <= indent) break;
                end = j + 1;
            }
            blocks.Add(new Block(i + 1, i + 1, end, kind, symbol));
        }

        var results = new List<Candidate>();
        var seenMethods = new HashSet<(int, int)>();
        var seenTypes = new HashSet<(int, int)>();

        foreach (var (hStart, hEnd) in hunks)
        {
            var method = blocks
                .Where(b => b.Kind == "EnclosingMethod" && b.HeaderStart <= hEnd && b.CloseLine >= hStart)
                .MinBy(b => b.CloseLine - b.HeaderStart);
            if (method != null)
            {
                var start = IncludeLeadingAttributes(lines, method.HeaderStart - 1) + 1;
                var end = Math.Min(lines.Length, method.CloseLine);
                if (!CoveredByAnyHunk(start, end, hunks) && seenMethods.Add((start, end)))
                {
                    var content = ReviewFilter.Scrub(string.Join('\n', lines[(start - 1)..end]));
                    if (!string.IsNullOrWhiteSpace(content))
                        results.Add(new Candidate(priority, 0, path, "EnclosingMethod", start, end, content,
                            method.Symbol is { Length: > 0 and <= 200 } ? ReviewFilter.Scrub(method.Symbol) : null));
                }
            }

            var typeBlock = blocks
                .Where(b => b.Kind == "ClassDeclaration" && b.HeaderStart <= hEnd && b.CloseLine >= hStart)
                .MinBy(b => b.CloseLine - b.HeaderStart);
            if (typeBlock != null)
            {
                var start = IncludeLeadingAttributes(lines, typeBlock.HeaderStart - 1) + 1;
                var firstInner = blocks
                    .Where(b => b != typeBlock && b.HeaderStart > typeBlock.HeaderStart && b.CloseLine <= typeBlock.CloseLine)
                    .Select(b => IncludeLeadingAttributes(lines, b.HeaderStart - 1))
                    .DefaultIfEmpty(typeBlock.CloseLine)
                    .Min();
                var maxEnd = Math.Min(typeBlock.CloseLine, start + MaxClassHeaderLines - 1);
                var end = Math.Clamp(firstInner, start, maxEnd);
                if (!CoveredByAnyHunk(start, end, hunks) && seenTypes.Add((start, end)))
                {
                    var content = ReviewFilter.Scrub(string.Join('\n', lines[(start - 1)..end]));
                    if (!string.IsNullOrWhiteSpace(content))
                        results.Add(new Candidate(priority, 1, path, "ClassDeclaration", start, end, content,
                            typeBlock.Symbol is { Length: > 0 and <= 200 } ? ReviewFilter.Scrub(typeBlock.Symbol) : null));
                }
            }
        }

        return results;
    }

    private static bool IsEligibleHelperPath(string path, ReviewComponents scope)
    {
        if (string.IsNullOrWhiteSpace(path) || path.Length > 500 || path.Any(char.IsControl) ||
            path.Contains('\uFFFD') || path.Contains('\\') || path.Contains(':') ||
            path.StartsWith('/') || path.EndsWith('/') || ReviewFilter.Scrub(path) != path)
            return false;

        var segments = path.Split('/');
        if (segments.Any(s => s.Length == 0 || s is "." or ".." || HelperExcludedDirectories.Contains(s)))
            return false;

        var fileName = segments[^1].ToLowerInvariant();
        if (fileName.Contains(".spec.", StringComparison.Ordinal) ||
            fileName.Contains(".test.", StringComparison.Ordinal) ||
            fileName.EndsWith("tests.cs", StringComparison.Ordinal) ||
            fileName.EndsWith("test.cs", StringComparison.Ordinal))
            return false;

        if (!IsSupportedExtension(Path.GetExtension(path))) return false;
        if (ReviewFilter.Exclude(path)) return false;
        if (!scope.Include(path, out _)) return false;

        var lower = path.ToLowerInvariant();
        return SecurityPathKeywords.Any(k => lower.Contains(k, StringComparison.Ordinal));
    }

    private static int? MatchHelperPriority(string helperPath, List<(string Path, int Priority, string Corpus)> references)
    {
        var stem = Path.GetFileNameWithoutExtension(helperPath);
        var normalizedStem = stem.Replace("-", "", StringComparison.Ordinal).Replace("_", "", StringComparison.Ordinal);
        var helperWithoutExt = helperPath[..^Path.GetExtension(helperPath).Length];
        int? best = null;

        foreach (var (sourcePath, priority, corpus) in references)
        {
            if (best.HasValue && priority >= best.Value) continue;
            var matched = false;

            if (stem.Length >= 4 && ContainsWholeWord(corpus, stem))
                matched = true;
            else if (normalizedStem.Length >= 4 && !normalizedStem.Equals(stem, StringComparison.Ordinal) &&
                     ContainsWholeWord(corpus, normalizedStem, ignoreCase: true))
                matched = true;
            else
            {
                var sourceDir = sourcePath.LastIndexOf('/') is >= 0 and var idx ? sourcePath[..idx] : "";
                foreach (Match m in RelativeImport.Matches(corpus))
                {
                    var rel = m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Value;
                    var resolved = ResolveRelativePath(sourceDir, rel);
                    if (resolved != null &&
                        (resolved.Equals(helperPath, StringComparison.OrdinalIgnoreCase) ||
                         resolved.Equals(helperWithoutExt, StringComparison.OrdinalIgnoreCase) ||
                         (resolved + "/index").Equals(helperWithoutExt, StringComparison.OrdinalIgnoreCase)))
                    {
                        matched = true;
                        break;
                    }
                }
            }

            if (matched) best = priority;
        }

        return best;
    }

    private static bool ContainsWholeWord(string text, string word, bool ignoreCase = false)
    {
        var comparison = ignoreCase ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        var index = 0;
        while ((index = text.IndexOf(word, index, comparison)) >= 0)
        {
            var beforeOk = index == 0 || !IsIdentChar(text[index - 1]);
            var afterIdx = index + word.Length;
            var afterOk = afterIdx == text.Length || !IsIdentChar(text[afterIdx]);
            if (beforeOk && afterOk) return true;
            index += word.Length;
        }
        return false;
    }

    private static bool IsIdentChar(char c) => char.IsLetterOrDigit(c) || c == '_';

    private static string? ResolveRelativePath(string baseDir, string relative)
    {
        var stack = new List<string>();
        if (baseDir.Length > 0) stack.AddRange(baseDir.Split('/'));
        foreach (var part in relative.Split('/'))
        {
            if (part is "" or ".") continue;
            if (part == "..")
            {
                if (stack.Count == 0) return null;
                stack.RemoveAt(stack.Count - 1);
            }
            else
            {
                stack.Add(part);
            }
        }
        return string.Join('/', stack);
    }
}
