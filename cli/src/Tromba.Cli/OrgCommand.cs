using System.Globalization;
using System.Text;
using Tromba.IO;
using Tromba.Model;
using Tromba.Org;
using Tromba.Render;
using Tromba.Scanning;

namespace Tromba.Cli;

/// <summary><c>tromba org &lt;repos-dir | list-file&gt; --output-dir &lt;dir&gt; [scan options]</c>: multi-repository scan + dashboard.</summary>
internal static class OrgCommand
{
    public const string Help = """
        tromba org - scan many repositories and build an aggregate dashboard with a trend

        USAGE
          tromba org <repos-dir | repos-file> --output-dir <dir> [scan options] [org options]
          (the repositories argument comes first)

        INPUT
          repos-dir     every immediate, non-hidden subdirectory is one repository (e.g. a folder of git clones)
          repos-file    one repository per line: <path> or <name>=<path> (relative to the file); # comments

        OUTPUT (in --output-dir)
          index.html                 aggregate dashboard: org totals with deltas, trend chart, repositories by risk,
                                     vulnerable packages shared across repositories
          org-summary.json           the same data, machine-readable
          history.json               one entry per run (trend data; keep it between runs)
          repos/<name>/report.json   full report per repository (also the baseline for the next run's new/resolved)
          repos/<name>/report.html   remediation plan per repository

        ORG OPTIONS
          --output-dir <dir>   Required. Created if missing; reuse it across runs for trends.
          --parallel <n>       Repositories scanned concurrently (1-16, default 2)
          --keep-runs <n>      Runs kept in history.json (1-1000, default 52)
          --no-diff            Do not diff each repository against its previous report
          --json               Print org-summary.json to stdout instead of the text summary
          -h, --help           Show this help

        Scan options (--source, --fail-on, --prod-only, --health, --licenses, --trivy secrets,iac, --cache-dir, ...)
        apply to every repository; each repository's own .tromba/config.yaml is honoured as in 'tromba scan'.
        --cache-dir is recommended: repositories share most advisories. Report output options, --baseline, and
        container image flags (--trivy containers, --image, --image-tar) are not accepted.

        EXIT CODES
          0  every repository passed      1  at least one repository failed its policy
          2  usage error, or at least one repository could not be scanned completely

        """;

    public static async Task<int> RunAsync(IReadOnlyList<string> args, TextWriter stdout, TextWriter stderr, ScanDependencies deps, CancellationToken ct)
    {
        string? input = null, outDir = null;
        int parallel = 2, keep = 52;
        bool diff = true, json = false;
        var scanArgs = new List<string>();
        var start = 0;
        if (args.Count > 0 && !args[0].StartsWith('-'))
        {
            input = args[0];
            start = 1;
        }

        for (var i = start; i < args.Count; i++)
        {
            var a = args[i];
            var eq = a.StartsWith("--", StringComparison.Ordinal) ? a.IndexOf('=', StringComparison.Ordinal) : -1;
            var name = eq > 0 ? a[..eq] : a;
            string? Value() => eq > 0 ? a[(eq + 1)..] : i + 1 < args.Count ? args[++i] : null;
            switch (name)
            {
                case "-h" or "--help":
                    await stdout.WriteAsync(Help).ConfigureAwait(false);
                    return ExitCodes.Ok;
                case "--output-dir":
                    outDir = Value();
                    if (string.IsNullOrWhiteSpace(outDir)) return await Usage(stderr, "--output-dir requires a value").ConfigureAwait(false);
                    break;
                case "--parallel":
                    if (!int.TryParse(Value(), NumberStyles.None, CultureInfo.InvariantCulture, out parallel) || parallel is < 1 or > 16)
                        return await Usage(stderr, "--parallel must be an integer from 1 to 16").ConfigureAwait(false);
                    break;
                case "--keep-runs":
                    if (!int.TryParse(Value(), NumberStyles.None, CultureInfo.InvariantCulture, out keep) || keep is < 1 or > 1000)
                        return await Usage(stderr, "--keep-runs must be an integer from 1 to 1000").ConfigureAwait(false);
                    break;
                case "--no-diff":
                    diff = false;
                    break;
                case "--json":
                    json = true;
                    break;
                case "--baseline":
                    return await Usage(stderr, "--baseline is not accepted: each repository is diffed against its previous report in --output-dir").ConfigureAwait(false);
                case "--portal-project":
                    return await Usage(stderr, "--portal-project is not accepted in org: each repository uses its own slug when syncing to Tromba Portal").ConfigureAwait(false);
                default:
                    scanArgs.Add(a);
                    break;
            }
        }

        if (input is null) return await Usage(stderr, "missing <repos-dir | repos-file>").ConfigureAwait(false);
        if (outDir is null) return await Usage(stderr, "--output-dir is required").ConfigureAwait(false);
        if (File.Exists(Path.GetFullPath(outDir))) return await Usage(stderr, $"--output-dir \"{outDir}\" is an existing file").ConfigureAwait(false);

        // Validate the shared scan options once, up front, against a placeholder target.
        List<string> ScanArgs(string target) => ["scan", target, .. scanArgs, "--no-tui"];
        try
        {
            var probe = ArgParser.Parse(ScanArgs(Path.GetFullPath(input)));
            if (probe.ExplicitCliOutput || probe.ForceTui)
            {
                return await Usage(stderr, "report output options (--format, --output, --emit, --view, ...) are not accepted by org").ConfigureAwait(false);
            }

            if (probe.Options.Trivy.Contains(ManagedCategories.Containers, StringComparer.Ordinal)
                || probe.Options.Images.Count > 0 || probe.Options.ImageArchives.Count > 0)
            {
                return await Usage(stderr, "--trivy containers / --image / --image-tar is not supported in org until repository-to-image mapping exists (filesystem categories secrets, iac are supported)").ConfigureAwait(false);
            }
        }
        catch (UsageException ex)
        {
            return await Usage(stderr, ex.Message).ConfigureAwait(false);
        }

        List<OrgRepo> repos;
        try
        {
            repos = OrgRepos.Resolve(input, outDir);
        }
        catch (Exception ex) when (ex is OrgInputException or IOException or UnauthorizedAccessException)
        {
            await stderr.WriteLineAsync($"error: {ex.Message}").ConfigureAwait(false);
            return ExitCodes.OperationalError;
        }

        var verbose = scanArgs.Contains("--verbose");
        var log = new object();
        void Progress(string msg)
        {
            lock (log) stderr.WriteLine(TerminalText.Sanitize(msg));
        }

        OrgSummary summary;
        try
        {
            summary = await OrgRunner.RunAsync(repos, Path.GetFullPath(outDir), async (repo, baseline, c) =>
            {
                var opts = ArgParser.Parse(ScanArgs(repo.Path)).Options;
                // Organization history owns comparisons, including a first run with no previous report.
                opts.ExplicitFlags.Add("--baseline");
                if (baseline is not null && !opts.ExplicitFlags.Contains("--no-baseline")) opts.Baseline = baseline;
                // Ensure each repository in an org run publishes under its own distinct Portal project slug.
                if (string.IsNullOrWhiteSpace(opts.PortalProject))
                {
                    opts.PortalProject = repo.Slug;
                }
                var outcome = await ScanPipeline.ExecuteAsync(opts, deps, m => { if (verbose) Progress($"[verbose] {repo.Name}: {m}"); }, c).ConfigureAwait(false);
                if (outcome.PortalUpload is { } portal)
                {
                    Progress($"{repo.Name}: portal synced -> {portal.ProjectUrl}");
                }
                if (outcome.PortalPackages is { } packages)
                {
                    Progress($"{repo.Name}: portal licenses checked for {packages.Checked} packages: {packages.Denied} denied, {packages.NeedsReview} waiting for review");
                }
                foreach (var w in outcome.Warnings) Progress($"{repo.Name}: warning: {w}");
                foreach (var e in outcome.Report.OperationalErrors) Progress($"{repo.Name}: warning: [{e.Code}] {e.Scope}: {e.Message}");
                return outcome;
            }, parallel, keep, diff, deps.Clock, Progress, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            await stderr.WriteLineAsync("error: cancelled").ConfigureAwait(false);
            return ExitCodes.OperationalError;
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or UnauthorizedAccessException)
        {
            await stderr.WriteLineAsync($"error: {ex.Message}").ConfigureAwait(false);
            return ExitCodes.OperationalError;
        }

        if (json)
        {
            await stdout.WriteAsync(FileUtil.Utf8NoBom.GetString(OrgRunner.SummaryJson(summary)) + "\n").ConfigureAwait(false);
        }
        else
        {
            await stdout.WriteAsync(Text(summary, Path.GetFullPath(outDir))).ConfigureAwait(false);
        }

        return summary.ExitCode;
    }

    private static string Text(OrgSummary s, string outDir)
    {
        var sb = new StringBuilder();
        var prev = s.History.Count > 1 ? s.History[^2].Totals : null;
        string D(int now, int? before) => before is { } b && now != b ? $" ({(now > b ? "+" : "")}{now - b})" : "";
        var t = s.Totals;
        sb.Append(CultureInfo.InvariantCulture, $"{ToolInfo.Name} org: {s.Repos.Count} repositories, {t.Findings} findings{D(t.Findings, prev?.Findings)}: critical {t.Critical}{D(t.Critical, prev?.Critical)}, high {t.High}{D(t.High, prev?.High)}, KEV {t.Kev}{D(t.Kev, prev?.Kev)}, fixable {t.Fixable}\n\n");
        var w = Math.Max(10, s.Repos.Max(r => r.Repo.Name.Length));
        var anyManaged = s.Repos.Any(r => r.Report?.Managed is not null);
        sb.Append(CultureInfo.InvariantCulture, $"{"REPOSITORY".PadRight(w)}  {"STATUS",-8} {"CRIT",5} {"HIGH",5} {"MED",5} {"LOW",5} {"KEV",4} {"TOTAL",6} {"NEW",5} {"RESOLVED",8}{(anyManaged ? "  MANAGED" : "")}\n");
        foreach (var r in s.ByRisk)
        {
            var name = TerminalText.Sanitize(r.Repo.Name).PadRight(w);
            if (r.Report is null)
            {
                sb.Append(CultureInfo.InvariantCulture, $"{name}  {"error",-8} {TerminalText.Sanitize(r.FatalError)}\n");
                continue;
            }

            var mCol = "";
            if (anyManaged)
            {
                mCol = r.Report.Managed is not { } m ? "  -"
                    : m.Runs.Any(x => x.Status == ManagedRunStatuses.Failed) ? $"  failed ({m.Findings.Count})"
                    : m.Findings.Count > 0 ? $"  {m.Findings.Count} finding(s)"
                    : "  clean";
            }

            sb.Append(CultureInfo.InvariantCulture, $"{name}  {r.Status,-8} {r.Critical,5} {r.High,5} {r.Medium,5} {r.Low,5} {r.Kev,4} {r.Findings,6} {(r.New?.ToString(CultureInfo.InvariantCulture) ?? "-"),5} {(r.Resolved?.ToString(CultureInfo.InvariantCulture) ?? "-"),8}{mCol}\n");
        }

        var shared = s.Shared.Count(p => p.Repos.Count > 1);
        if (shared > 0) sb.Append(CultureInfo.InvariantCulture, $"\n{shared} vulnerable package version(s) are shared by 2+ repositories (see index.html).\n");
        sb.Append(CultureInfo.InvariantCulture, $"\nDashboard: {Path.Combine(outDir, OrgRunner.IndexFile)}\n");
        return sb.ToString();
    }

    private static async Task<int> Usage(TextWriter stderr, string message)
    {
        await stderr.WriteLineAsync($"error: {message}").ConfigureAwait(false);
        await stderr.WriteLineAsync($"Run '{ToolInfo.Name} org --help' for usage.").ConfigureAwait(false);
        return ExitCodes.OperationalError;
    }
}
