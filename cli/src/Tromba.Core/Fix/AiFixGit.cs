using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using Tromba.Portal;

namespace Tromba.Fix;

internal sealed record LocalDiffResult(
    string? HeadCommitSha,
    string? Branch,
    List<AiFixFileExcerptDto> Excerpts,
    int SkippedByBudget);

/// <summary>
/// Local Git inspection for AI Fix: branch/HEAD detection, file dirty checks for Portal finding staleness,
/// and working-tree diff collection (<c>git diff --unified=5 &lt;base&gt;</c> capturing staged + unstaged tracked edits once).
/// </summary>
internal static partial class AiFixGit
{
    private const int OutputLimit = 16 * 1024 * 1024;

    [GeneratedRegex(@"^@@ -[0-9]+(?:,[0-9]+)? \+([0-9]+)(?:,([0-9]+))? @@", RegexOptions.Multiline | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex HunkHeaderRegex();

    public static async Task<string?> GetHeadCommitAsync(string repoRoot, CancellationToken ct) =>
        (await RunGitAsync(repoRoot, ["rev-parse", "--verify", "--quiet", "HEAD^{commit}"], ct).ConfigureAwait(false))?.Trim();

    public static async Task<string?> GetCurrentBranchAsync(string repoRoot, CancellationToken ct) =>
        (await RunGitAsync(repoRoot, ["symbolic-ref", "--short", "--quiet", "HEAD"], ct).ConfigureAwait(false))?.Trim();

    public static async Task<bool> HasLocalChangesAsync(string repoRoot, string relativePath, CancellationToken ct)
    {
        var status = await RunGitAsync(repoRoot, ["status", "--porcelain", "--", relativePath], ct).ConfigureAwait(false);
        return !string.IsNullOrWhiteSpace(status);
    }

    public static async Task<LocalDiffResult> CollectLocalDiffAsync(
        string repoRoot,
        string? explicitTargetBranch,
        int maxFiles,
        int maxPayloadBytes,
        CancellationToken ct)
    {
        var head = await GetHeadCommitAsync(repoRoot, ct).ConfigureAwait(false);
        var branch = await GetCurrentBranchAsync(repoRoot, ct).ConfigureAwait(false);

        string baseRef;
        if (!string.IsNullOrWhiteSpace(explicitTargetBranch))
        {
            if (head is null)
            {
                throw new AiFixException("Cannot resolve --target-branch without a committed Git HEAD.");
            }

            var target = explicitTargetBranch.Trim();
            var targetCommit = await RunGitAsync(repoRoot, ["rev-parse", "--verify", "--quiet", "--end-of-options", target + "^{commit}"], ct).ConfigureAwait(false)
                ?? await RunGitAsync(repoRoot, ["rev-parse", "--verify", "--quiet", "--end-of-options", "refs/remotes/origin/" + target + "^{commit}"], ct).ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(targetCommit))
            {
                throw new AiFixException($"Target branch or ref '{target}' was not found.");
            }

            var mergeBase = (await RunGitAsync(repoRoot, ["merge-base", targetCommit.Trim(), head], ct).ConfigureAwait(false))?.Trim();
            if (string.IsNullOrWhiteSpace(mergeBase))
            {
                throw new AiFixException($"No merge base found between '{target}' and HEAD.");
            }

            baseRef = mergeBase;
        }
        else
        {
            if (head is null)
            {
                throw new AiFixException("Local diff requires a Git repository with at least one commit (HEAD).");
            }

            baseRef = head;
        }

        // Diff against the working tree captures both staged and unstaged tracked edits once; untracked files are excluded.
        var rawNames = await RunGitAsync(repoRoot, [
            "diff", "--name-only", "-z", "--no-ext-diff", "--no-textconv", "--ignore-submodules=all", baseRef, "--"
        ], ct).ConfigureAwait(false);

        if (string.IsNullOrEmpty(rawNames))
        {
            return new LocalDiffResult(head, branch, [], 0);
        }

        var paths = rawNames.Split('\0', StringSplitOptions.RemoveEmptyEntries)
            .Distinct(StringComparer.Ordinal)
            .OrderBy(p => p, StringComparer.Ordinal)
            .ToList();

        var excerpts = new List<AiFixFileExcerptDto>();
        var usedBytes = 0;
        var skipped = 0;

        foreach (var path in paths)
        {
            if (!AiFixPatchGuard.IsAllowedSourcePath(repoRoot, path, out var fullPath, out _))
            {
                continue;
            }

            if (IsTestPath(path))
            {
                continue;
            }

            var diff = await RunGitAsync(repoRoot, [
                "diff", "--unified=5", "--no-ext-diff", "--no-textconv", "--no-color", "--ignore-submodules=all", baseRef, "--", path
            ], ct).ConfigureAwait(false);

            if (string.IsNullOrWhiteSpace(diff))
            {
                continue;
            }

            var fileLines = (await File.ReadAllTextAsync(fullPath, ct).ConfigureAwait(false))
                .Replace("\r\n", "\n", StringComparison.Ordinal)
                .Split('\n');

            var ranges = ExtractChangedRanges(diff, fileLines.Length);
            if (ranges.Count == 0)
            {
                continue;
            }

            var mergedStart = ranges.Min(r => r.Start);
            var mergedEnd = ranges.Max(r => r.End);
            // Keep excerpts bounded; if ranges span a huge file, take the first contiguous hunk window.
            if (mergedEnd - mergedStart > 220)
            {
                mergedStart = ranges[0].Start;
                mergedEnd = Math.Min(fileLines.Length, Math.Max(ranges[0].End, mergedStart + 120));
            }

            var slice = string.Join('\n', fileLines[(mergedStart - 1)..mergedEnd]);
            var scrubbed = ReviewFilter.Scrub(slice);
            if (string.IsNullOrWhiteSpace(scrubbed))
            {
                continue;
            }

            var entryBytes = Encoding.UTF8.GetByteCount(path) + Encoding.UTF8.GetByteCount(scrubbed);
            if (excerpts.Count >= maxFiles || usedBytes + entryBytes > maxPayloadBytes)
            {
                skipped++;
                continue;
            }

            excerpts.Add(new AiFixFileExcerptDto(path, mergedStart, scrubbed));
            usedBytes += entryBytes;
        }

        return new LocalDiffResult(head, branch, excerpts, skipped);
    }

    private static List<(int Start, int End)> ExtractChangedRanges(string diff, int totalLines)
    {
        var ranges = new List<(int Start, int End)>();
        foreach (Match match in HunkHeaderRegex().Matches(diff))
        {
            var start = int.TryParse(match.Groups[1].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var s) ? Math.Max(1, s) : 1;
            var count = match.Groups[2].Success && int.TryParse(match.Groups[2].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var c) ? Math.Max(1, c) : 1;
            var end = Math.Min(totalLines, start + count - 1);
            if (start <= totalLines && end >= start)
            {
                ranges.Add((start, end));
            }
        }

        return ranges;
    }

    private static bool IsTestPath(string path)
    {
        var lower = path.ToLowerInvariant();
        var segments = lower.Split('/');
        return segments.Any(s => s is "test" or "tests" or "__tests__" or "spec" or "specs"
            || s.EndsWith(".tests", StringComparison.Ordinal) || s.EndsWith(".test", StringComparison.Ordinal))
            || lower.EndsWith(".test.ts", StringComparison.Ordinal)
            || lower.EndsWith(".test.tsx", StringComparison.Ordinal)
            || lower.EndsWith(".test.js", StringComparison.Ordinal)
            || lower.EndsWith(".spec.ts", StringComparison.Ordinal)
            || lower.EndsWith(".spec.js", StringComparison.Ordinal)
            || lower.EndsWith("tests.cs", StringComparison.Ordinal);
    }

    private static async Task<string?> RunGitAsync(string root, IReadOnlyList<string> args, CancellationToken ct)
    {
        var psi = new ProcessStartInfo("git")
        {
            WorkingDirectory = root,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8,
        };
        psi.ArgumentList.Add("--literal-pathspecs");
        foreach (var arg in args) psi.ArgumentList.Add(arg);
        psi.Environment["GIT_TERMINAL_PROMPT"] = "0";
        psi.Environment["GIT_NO_LAZY_FETCH"] = "1";
        Feeds.FeedClient.StripSecrets(psi);

        using var proc = Process.Start(psi);
        if (proc is null)
        {
            return null;
        }

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(30));
        try
        {
            var errTask = proc.StandardError.BaseStream.CopyToAsync(Stream.Null, timeout.Token);
            var sb = new StringBuilder();
            var buf = new char[8192];
            int read;
            while ((read = await proc.StandardOutput.ReadAsync(buf.AsMemory(), timeout.Token).ConfigureAwait(false)) > 0)
            {
                if (sb.Length + read > OutputLimit)
                {
                    throw new AiFixException("Git diff output exceeded maximum local size.");
                }

                sb.Append(buf, 0, read);
            }

            await errTask.ConfigureAwait(false);
            await proc.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
            return proc.ExitCode == 0 ? sb.ToString() : null;
        }
        finally
        {
            if (!proc.HasExited)
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
            }
        }
    }
}
