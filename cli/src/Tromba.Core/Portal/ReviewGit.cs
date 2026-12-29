using System.Diagnostics;
using System.Text;

namespace Tromba.Portal;

internal sealed record ReviewChanges(string Head, int Skipped, PrReviewPackage[] Packages, PrReviewFile[] Files,
    PrReviewCoverage Coverage, PrReviewCodeContext[] CodeContext);

/// <summary>Read committed objects only. Never run diff drivers or expose Git's output to the build log.</summary>
internal sealed class ReviewGit(string root, CancellationToken ct)
{
    private const string NoBase = "no merge base with the target branch. Fetch the target and use checkout: self with fetchDepth: 0";
    private const int OutputLimit = 32 * 1024 * 1024;

    private async Task<string?> Git(params string[] args)
    {
        var info = new ProcessStartInfo("git")
        {
            WorkingDirectory = root,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8
        };
        info.ArgumentList.Add("--literal-pathspecs");
        foreach (var arg in args) info.ArgumentList.Add(arg);
        info.Environment["GIT_TERMINAL_PROMPT"] = "0";
        info.Environment["GIT_NO_LAZY_FETCH"] = "1";
        info.Environment.Remove("TROMBA_API_KEY");
        using var process = Process.Start(info) ?? throw new PrReviewException("Git is unavailable");
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(60));
        try
        {
            var errors = process.StandardError.BaseStream.CopyToAsync(Stream.Null, timeout.Token);
            var buffer = new char[16384];
            var output = new StringBuilder();
            int read;
            while ((read = await process.StandardOutput.ReadAsync(buffer.AsMemory(), timeout.Token).ConfigureAwait(false)) > 0)
            {
                if (output.Length + read > OutputLimit) throw new PrReviewException("Git output too large for local review");
                output.Append(buffer, 0, read);
            }
            await errors.ConfigureAwait(false);
            await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
            return process.ExitCode == 0 ? output.ToString() : null;
        }
        finally
        {
            if (!process.HasExited) process.Kill(entireProcessTree: true);
        }
    }

    private async Task<string?> Commit(string name) =>
        (await Git("rev-parse", "--verify", "--quiet", "--end-of-options", name + "^{commit}").ConfigureAwait(false))?.Trim();

    public async Task<ReviewChanges> CollectAsync(string target, string? azureSourceCommit, PrReviewConfig config)
    {
        var head = await Commit("HEAD").ConfigureAwait(false) ?? throw new PrReviewException("no committed Git HEAD");
        var branch = target.StartsWith("refs/heads/", StringComparison.Ordinal) ? target["refs/heads/".Length..] : target;
        var targetSha = await Commit(target).ConfigureAwait(false) ??
            await Commit("refs/remotes/origin/" + branch).ConfigureAwait(false);
        // A PR-only fetch can include the merge parents but no local target ref. Use the first
        // parent only after verifying that the second parent is the source Azure supplied.
        if (targetSha == null && azureSourceCommit != null &&
            azureSourceCommit.Equals(await Commit(head + "^2").ConfigureAwait(false), StringComparison.OrdinalIgnoreCase))
            targetSha = await Commit(head + "^1").ConfigureAwait(false);
        if (targetSha == null || await Git("merge-base", targetSha, head).ConfigureAwait(false) == null)
            throw new PrReviewException(NoBase);

        // A NUL-separated raw header supplies paths without having to interpret quoted patch headers.
        // Rename detection avoids submitting an entire unchanged file under a new name.
        var patch = await Git("diff", "--raw", "-z", "--patch", "--unified=5", "--find-renames", "--no-abbrev", "--no-color",
            "--no-ext-diff", "--no-textconv", "--ignore-submodules=all", targetSha + "..." + head, "--").ConfigureAwait(false)
            ?? throw new PrReviewException("Git could not read the PR diff");
        if (patch.Length == 0) return new(head, 0, [], [], new(0, 0, 0, 0, 0, 0, 0), []);
        var separator = patch.IndexOf("\0\0", StringComparison.Ordinal);
        if (separator <= 0) throw new PrReviewException("unexpected Git diff format");
        var records = patch[..separator].Split('\0');
        var patches = patch[(separator + 2)..].Split("\ndiff --git ", StringSplitOptions.None);
        var record = 0;

        var tree = await Git("ls-tree", "-r", "-z", head).ConfigureAwait(false)
            ?? throw new PrReviewException("Git could not list project manifests");
        var headBlobs = ParseTreeBlobs(tree);
        var scope = new ReviewComponents(root, headBlobs.Keys, config.ComponentOverrides);
        var candidates = new List<(string Path, string? Kind, string Hunks)>();
        var added = new HashSet<PrReviewPackage>();
        var changed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var manifests = new HashSet<string>(StringComparer.Ordinal);
        int unavailable = 0, filtered = 0, nonProduction = 0;
        for (var i = 0; i < patches.Length; i++)
        {
            ct.ThrowIfCancellationRequested();
            if (record + 1 >= records.Length) throw new PrReviewException("inconsistent Git diff paths");
            var header = records[record++].Split(' ');
            if (header.Length != 5) throw new PrReviewException("unexpected Git record");
            if (header[4].StartsWith('R')) record++;
            var path = records[record++];
            var section = patches[i];
            var start = section.IndexOf("\n@@ ", StringComparison.Ordinal);
            if (start < 0 || path.Length > 500 || path.Any(char.IsControl) || path.Contains('\uFFFD') ||
                section.Contains('\0') || section.Contains('\uFFFD') || ReviewFilter.Scrub(path) != path)
            {
                unavailable++;
                continue;
            }
            if (ReviewFilter.Exclude(path)) { filtered++; continue; }
            if (!scope.Include(path, out var kind)) { nonProduction++; continue; }
            var hunks = section[(start + 1)..].TrimEnd('\n') + "\n";
            candidates.Add((path, kind, ReviewFilter.CleanHunks(hunks)));
            if (ReviewPackages.IsManifest(path))
            {
                var before = await Packages(path, header[2]).ConfigureAwait(false);
                var after = await Packages(path, header[3]).ConfigureAwait(false);
                var delta = after.Except(before).ToArray();
                if (delta.Length > 0 || before.Except(after).Any()) manifests.Add(path);
                added.UnionWith(delta);
                changed.UnionWith(delta.Concat(before.Except(after)).Select(p => p.Name));
            }
        }
        if (record != records.Length) throw new PrReviewException("inconsistent Git diff paths");
        var selected = ReviewFilter.Select(head, config, candidates, added, changed, manifests, unavailable, filtered, nonProduction);
        if (!config.CodeContextEnabled || selected.Files.Length == 0)
            return selected;

        var (codeContext, omitted) = await ReviewCodeContextCollector.CollectAsync(
            selected.Files, config, headBlobs, scope, BlobAsync, ct).ConfigureAwait(false);
        return selected with
        {
            Coverage = selected.Coverage with { CodeContextOmitted = omitted },
            CodeContext = codeContext
        };
    }

    private static Dictionary<string, string> ParseTreeBlobs(string tree)
    {
        var blobs = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var entry in tree.Split('\0', StringSplitOptions.RemoveEmptyEntries))
        {
            var tab = entry.IndexOf('\t');
            if (tab <= 0) continue;
            var meta = entry[..tab].Split(' ');
            if (meta.Length >= 3 && meta[1] == "blob")
                blobs[entry[(tab + 1)..]] = meta[2];
        }
        return blobs;
    }

    private Task<string?> BlobAsync(string blob) =>
        blob.All(c => c == '0') ? Task.FromResult<string?>(null) : Git("cat-file", "blob", blob);

    private async Task<PrReviewPackage[]> Packages(string path, string blob)
    {
        var text = await BlobAsync(blob).ConfigureAwait(false);
        return text == null ? [] : ReviewPackages.Read(path, text);
    }
}
