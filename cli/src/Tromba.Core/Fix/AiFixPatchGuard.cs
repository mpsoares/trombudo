using System.Text;
using Tromba.IO;
using Tromba.Portal;

namespace Tromba.Fix;

public sealed record ValidatedFileEdit(
    string RelativePath,
    string FullPath,
    string OriginalText,
    string UpdatedText,
    byte[] OriginalBytes,
    byte[] UpdatedBytes,
    int ChangedLines,
    List<string> Rationales);

/// <summary>
/// Enforces §3.3 patch safety boundaries (source-file allowlist, symlink/traversal rejection, exact unique non-overlapping
/// anchors inside submitted excerpts, no redaction markers, preserved encoding/line endings, cumulative phase caps)
/// and tracks byte-for-byte phase snapshots with concurrent-edit detection.
/// </summary>
public static class AiFixPatchGuard
{
    private static readonly HashSet<string> AllowedExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".cs", ".js", ".jsx", ".ts", ".tsx",
        ".mjs", ".cjs", ".mts", ".cts",
        ".razor", ".cshtml", ".vue",
    };

    private static readonly HashSet<string> BlockedManifestNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "directory.packages.props", "directory.build.props", "directory.build.targets",
        "packages.lock.json", "package.json", "package-lock.json", "pnpm-lock.yaml",
        "yarn.lock", "npm-shrinkwrap.json", "bun.lockb", "global.json", "nuget.config",
    };

    public static bool IsAllowedSourcePath(string repoRoot, string relativePath, out string fullPath, out string? reason)
    {
        fullPath = string.Empty;
        reason = null;

        if (string.IsNullOrWhiteSpace(relativePath) || relativePath.Length > 500
            || relativePath.StartsWith('/') || relativePath.StartsWith('\\')
            || relativePath.Contains('\\') || relativePath.Contains('\0')
            || relativePath.Any(char.IsControl)
            || (relativePath.Length >= 2 && relativePath[1] == ':'))
        {
            reason = $"unsafe path '{relativePath}'";
            return false;
        }

        var segments = relativePath.Split('/');
        if (segments.Any(s => s.Length == 0 || s is "." or ".."))
        {
            reason = $"path traversal rejected for '{relativePath}'";
            return false;
        }

        if (segments.Any(s => s.Equals(".git", StringComparison.OrdinalIgnoreCase)
            || s.Equals(".github", StringComparison.OrdinalIgnoreCase)
            || s.Equals(".tromba", StringComparison.OrdinalIgnoreCase)))
        {
            reason = $"protected directory rejected for '{relativePath}'";
            return false;
        }

        var lower = relativePath.ToLowerInvariant();
        var fileName = Path.GetFileName(lower);
        if (fileName.StartsWith(".env", StringComparison.Ordinal)
            || fileName.Contains("azure-pipelines", StringComparison.Ordinal)
            || BlockedManifestNames.Contains(fileName)
            || lower.EndsWith(".csproj", StringComparison.Ordinal)
            || lower.EndsWith(".fsproj", StringComparison.Ordinal)
            || lower.EndsWith(".vbproj", StringComparison.Ordinal)
            || lower.EndsWith(".sln", StringComparison.Ordinal)
            || ReviewFilter.Exclude(relativePath))
        {
            reason = $"file '{relativePath}' is not an editable source file";
            return false;
        }

        var ext = Path.GetExtension(fileName);
        if (!AllowedExtensions.Contains(ext))
        {
            reason = $"extension '{ext}' is not in the AI Fix source allowlist";
            return false;
        }

        var rootFull = Path.GetFullPath(repoRoot).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var candidate = Path.GetFullPath(Path.Combine(rootFull, relativePath.Replace('/', Path.DirectorySeparatorChar)));
        if (!candidate.StartsWith(rootFull + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
        {
            reason = $"path '{relativePath}' escapes repository root";
            return false;
        }

        if (!File.Exists(candidate))
        {
            reason = $"file '{relativePath}' does not exist (file creation is not permitted)";
            return false;
        }

        // Reject symbolic links / junctions on the file or any ancestor directory within the repo root.
        var attrs = File.GetAttributes(candidate);
        if ((attrs & FileAttributes.ReparsePoint) != 0)
        {
            reason = $"symbolic link rejected for '{relativePath}'";
            return false;
        }

        var dir = Path.GetDirectoryName(candidate);
        while (!string.IsNullOrEmpty(dir) && dir.Length > rootFull.Length)
        {
            if ((File.GetAttributes(dir) & FileAttributes.ReparsePoint) != 0)
            {
                reason = $"symbolic link directory rejected for '{relativePath}'";
                return false;
            }

            dir = Path.GetDirectoryName(dir);
        }

        fullPath = candidate;
        return true;
    }

    /// <summary>
    /// Validates the full patch set against files on disk, submitted excerpts, and cumulative phase limits
    /// before any file is written.
    /// </summary>
    public static bool TryValidatePatches(
        string repoRoot,
        IReadOnlyList<AiFixPatchItem> patches,
        IReadOnlyList<AiFixFileExcerptDto> submittedExcerpts,
        HashSet<string> phaseTouchedFiles,
        int phaseChangedLinesSoFar,
        int maxFilesLimit,
        int maxLinesLimit,
        out List<ValidatedFileEdit> edits,
        out string? error)
    {
        edits = [];
        error = null;

        if (patches.Count == 0)
        {
            return true;
        }

        var excerptsByPath = submittedExcerpts
            .GroupBy(e => e.Path, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.ToList(), StringComparer.Ordinal);

        var grouped = patches.GroupBy(p => p.Path, StringComparer.Ordinal).ToList();
        var projectedFiles = new HashSet<string>(phaseTouchedFiles, StringComparer.Ordinal);
        var effectiveMaxFiles = Math.Min(AiFixRouting.DefaultMaxPatchFiles, Math.Max(1, maxFilesLimit));

        foreach (var group in grouped)
        {
            var path = group.Key;
            if (!excerptsByPath.TryGetValue(path, out var excerpts))
            {
                error = $"patch targets '{path}', which was not in the submitted excerpts";
                return false;
            }

            if (!IsAllowedSourcePath(repoRoot, path, out var fullPath, out var pathReason))
            {
                error = pathReason;
                return false;
            }

            projectedFiles.Add(path);
            if (projectedFiles.Count > effectiveMaxFiles)
            {
                error = $"AI patches would exceed the phase limit of {effectiveMaxFiles} distinct file(s)";
                return false;
            }

            var originalBytes = File.ReadAllBytes(fullPath);
            var (hasBom, eol, originalText) = DecodeText(originalBytes);
            var normalizedOriginal = NormalizeLf(originalText);

            var spans = new List<(int Start, int Length, string Replace, string Rationale)>();
            foreach (var patch in group)
            {
                if (string.IsNullOrEmpty(patch.Search))
                {
                    error = $"patch for '{path}' has an empty search anchor";
                    return false;
                }

                if (patch.Replace.Contains("[REDACTED_SECRET]", StringComparison.Ordinal))
                {
                    error = $"patch for '{path}' contains a redaction marker ([REDACTED_SECRET]) and was rejected";
                    return false;
                }

                var searchLf = NormalizeLf(patch.Search);
                var replaceLf = NormalizeLf(patch.Replace);

                // Ensure the search anchor appears inside at least one submitted excerpt for this file.
                if (!excerpts.Any(ex => NormalizeLf(ex.Text).Contains(searchLf, StringComparison.Ordinal)))
                {
                    error = $"patch anchor for '{path}' does not appear inside the submitted excerpt";
                    return false;
                }

                // Require an exact, unique match in the file on disk (no ambiguous fuzzy patching).
                var firstIdx = normalizedOriginal.IndexOf(searchLf, StringComparison.Ordinal);
                if (firstIdx < 0)
                {
                    error = $"patch anchor for '{path}' was not found on disk";
                    return false;
                }

                if (normalizedOriginal.IndexOf(searchLf, firstIdx + 1, StringComparison.Ordinal) >= 0)
                {
                    error = $"patch anchor for '{path}' is ambiguous (matches multiple locations)";
                    return false;
                }

                spans.Add((firstIdx, searchLf.Length, replaceLf, patch.Rationale));
            }

            // Reject overlapping edits within the same file.
            spans.Sort((a, b) => a.Start.CompareTo(b.Start));
            for (var i = 1; i < spans.Count; i++)
            {
                if (spans[i].Start < spans[i - 1].Start + spans[i - 1].Length)
                {
                    error = $"overlapping patches in '{path}'";
                    return false;
                }
            }

            // Apply edits from end to start on LF-normalized text, then restore original EOL and BOM.
            var sb = new StringBuilder(normalizedOriginal);
            for (var i = spans.Count - 1; i >= 0; i--)
            {
                sb.Remove(spans[i].Start, spans[i].Length);
                sb.Insert(spans[i].Start, spans[i].Replace);
            }

            var updatedLf = sb.ToString();
            var updatedText = eol == "\r\n" ? updatedLf.Replace("\n", "\r\n", StringComparison.Ordinal) : updatedLf;
            var diff = UnifiedDiff.Create(path, normalizedOriginal, updatedLf);
            var changedLines = CountChangedLines(diff);

            var updatedBytes = EncodeText(updatedText, hasBom);
            edits.Add(new ValidatedFileEdit(
                path,
                fullPath,
                originalText,
                updatedText,
                originalBytes,
                updatedBytes,
                changedLines,
                spans.Select(s => s.Rationale).Where(r => !string.IsNullOrWhiteSpace(r)).ToList()));
        }

        var totalNewLines = edits.Sum(e => e.ChangedLines);
        if (phaseChangedLinesSoFar + totalNewLines > maxLinesLimit)
        {
            error = $"AI patches would exceed the phase limit of {maxLinesLimit} changed lines ({phaseChangedLinesSoFar + totalNewLines})";
            return false;
        }

        return true;
    }

    public static int CountChangedLines(string unifiedDiff)
    {
        var count = 0;
        foreach (var line in unifiedDiff.Split('\n'))
        {
            if (line.Length == 0 || line.StartsWith("+++", StringComparison.Ordinal) || line.StartsWith("---", StringComparison.Ordinal))
            {
                continue;
            }

            if (line[0] is '+' or '-')
            {
                count++;
            }
        }

        return count;
    }

    private static (bool HasBom, string Eol, string Text) DecodeText(byte[] bytes)
    {
        var hasBom = bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF;
        var text = hasBom
            ? Encoding.UTF8.GetString(bytes, 3, bytes.Length - 3)
            : Encoding.UTF8.GetString(bytes);
        var eol = text.Contains("\r\n", StringComparison.Ordinal) ? "\r\n" : "\n";
        return (hasBom, eol, text);
    }

    private static byte[] EncodeText(string text, bool hasBom)
    {
        var payload = Encoding.UTF8.GetBytes(text);
        if (!hasBom)
        {
            return payload;
        }

        var withBom = new byte[payload.Length + 3];
        withBom[0] = 0xEF;
        withBom[1] = 0xBB;
        withBom[2] = 0xBF;
        Buffer.BlockCopy(payload, 0, withBom, 3, payload.Length);
        return withBom;
    }

    private static string NormalizeLf(string text) => text.Replace("\r\n", "\n", StringComparison.Ordinal);
}

/// <summary>
/// Per-phase transactional snapshot: tracks original bytes and existence of every managed file before its first edit,
/// verifies no intervening concurrent edits before writes and rollback, preserves conflicting changes and explicitly
/// reports any incomplete rollback paths.
/// </summary>
public sealed class AiFixPhaseSnapshot
{
    private sealed class TrackedFile(string relativePath, string fullPath, byte[]? originalBytes)
    {
        public string RelativePath { get; } = relativePath;
        public string FullPath { get; } = fullPath;
        public byte[]? OriginalBytes { get; } = originalBytes;
        public byte[]? ExpectedCurrentBytes { get; set; } = originalBytes;
        public bool WrittenByRun { get; set; }
    }

    private readonly Dictionary<string, TrackedFile> _files = new(StringComparer.OrdinalIgnoreCase);

    public IReadOnlyList<string> ChangedPaths =>
        _files.Values.Where(f => f.WrittenByRun).Select(f => f.RelativePath).OrderBy(p => p, StringComparer.Ordinal).ToList();

    public void CaptureIfAbsent(string relativePath, string fullPath)
    {
        if (_files.ContainsKey(fullPath))
        {
            return;
        }

        var bytes = File.Exists(fullPath) ? File.ReadAllBytes(fullPath) : null;
        _files[fullPath] = new TrackedFile(relativePath, fullPath, bytes);
    }

    public bool TryWriteEdits(IReadOnlyList<(string RelativePath, string FullPath, byte[]? OriginalBytes, byte[] NewBytes)> edits, out string? conflictError)
    {
        conflictError = null;
        foreach (var (rel, full, original, newBytes) in edits)
        {
            // The diff was prepared before approval. Never adopt a later external edit as our baseline.
            if (!_files.TryGetValue(full, out var tracked))
            {
                tracked = new TrackedFile(rel, full, original);
                _files.Add(full, tracked);
            }

            try
            {
                var current = File.Exists(full) ? File.ReadAllBytes(full) : null;
                if (!BytesEqual(current, original) || !BytesEqual(original, tracked.ExpectedCurrentBytes))
                {
                    conflictError = $"{rel} changed on disk outside this run; aborting write to preserve concurrent edits";
                    return false;
                }

                AtomicFile.Write(full, newBytes);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                conflictError = $"Could not update {rel}: {ex.Message}";
                return false;
            }

            tracked.ExpectedCurrentBytes = newBytes;
            tracked.WrittenByRun = true;
        }

        return true;
    }

    /// <summary>
    /// Updates expected bytes for generated files (lockfiles/restore outputs) after a tool step runs so rollback
    /// knows whether a user modified them concurrently vs. the tool step.
    /// </summary>
    public void RefreshGeneratedSnapshots(IEnumerable<(string RelativePath, string FullPath)> generatedFiles)
    {
        foreach (var (rel, full) in generatedFiles)
        {
            CaptureIfAbsent(rel, full);
            var tracked = _files[full];
            var now = File.Exists(full) ? File.ReadAllBytes(full) : null;
            if (!BytesEqual(now, tracked.OriginalBytes))
            {
                tracked.ExpectedCurrentBytes = now;
                tracked.WrittenByRun = true;
            }
        }
    }

    public List<string> Rollback(Action<string> progress)
    {
        var incomplete = new List<string>();
        foreach (var tracked in _files.Values.Where(f => f.WrittenByRun))
        {
            try
            {
                var current = File.Exists(tracked.FullPath) ? File.ReadAllBytes(tracked.FullPath) : null;
                if (!BytesEqual(current, tracked.ExpectedCurrentBytes))
                {
                    incomplete.Add(tracked.RelativePath);
                    progress($"rollback skipped {tracked.RelativePath}: modified externally during run (preserved concurrent edits)");
                    continue;
                }

                if (tracked.OriginalBytes is null)
                {
                    if (File.Exists(tracked.FullPath))
                    {
                        File.Delete(tracked.FullPath);
                    }
                }
                else
                {
                    AtomicFile.Write(tracked.FullPath, tracked.OriginalBytes);
                }

                tracked.ExpectedCurrentBytes = tracked.OriginalBytes;
                tracked.WrittenByRun = false;
                progress($"rolled back {tracked.RelativePath}");
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                incomplete.Add(tracked.RelativePath);
                progress($"rollback failed for {tracked.RelativePath}: {ex.Message}");
            }
        }

        return incomplete;
    }

    private static bool BytesEqual(byte[]? a, byte[]? b)
    {
        if (a is null && b is null) return true;
        if (a is null || b is null) return false;
        return a.AsSpan().SequenceEqual(b);
    }
}
