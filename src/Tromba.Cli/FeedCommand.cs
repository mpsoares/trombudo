using Tromba.Config;
using Tromba.Discovery;
using Tromba.Engine;
using Tromba.Feeds;
using Tromba.Render;
using Tromba.Scanning;

namespace Tromba.Cli;

internal static class FeedCommand
{
    private const string Usage = """
        Usage
          tromba feeds check [target] [--json] [--since <base-directory>]
          tromba feeds requests [target] [--format markdown] [--baseline <before.json> | --include-fixes] [--source <local:path|osv|ghsa>] [--enrich kev]
          Common: [--exclude-path <glob>] [--config <path> | --no-config]

        exclude_paths from .tromba/config.yaml apply, as in scan.

        Set TROMBA_NUGET_FEED (one or two comma-separated URLs) and/or TROMBA_NPM_FEED.
        Provide corresponding TROMBA_NUGET_TOKEN and TROMBA_NPM_TOKEN through the environment.
        After building locally, use --baseline with a full scan JSON captured with --licenses before the change.
        Add --source to check the rebuilt inventory and optionally --enrich kev for CISA KEV.
        For a pre-build preview use --include-fixes with --source instead. No package manager is run.
        """;

    internal static async Task<int> RunAsync(List<string> args, TextWriter stdout, TextWriter stderr, ScanDependencies deps, CancellationToken ct)
    {
        if (args.Contains("--help"))
        {
            await stdout.WriteLineAsync(Usage);
            return 0;
        }
        var requests = args.FirstOrDefault() == "requests";
        bool json = false, fixes = false, kev = false, noConfig = false;
        string? target = null, since = null, before = null, source = null, configPath = null;
        var excludePaths = new List<string>();
        async Task<int> Invalid()
        {
            await stderr.WriteLineAsync(Usage);
            return 2;
        }
        if (!requests && args.FirstOrDefault() != "check") return await Invalid();
        for (int i = 1; i < args.Count; i++)
        {
            switch (args[i])
            {
                case "--json" when !requests: json = true; break;
                case "--since" when !requests && i + 1 < args.Count: since = args[++i]; break;
                case "--baseline" when requests && before is null && i + 1 < args.Count: before = args[++i]; break;
                case "--format" when requests && i + 1 < args.Count && args[i + 1] == "markdown": i++; break;
                case "--include-fixes" when requests: fixes = true; break;
                case "--enrich" when requests && i + 1 < args.Count && args[i + 1] == "kev": kev = true; i++; break;
                case "--source" when requests && source is null && i + 1 < args.Count: source = args[++i]; break;
                case "--exclude-path" when i + 1 < args.Count: excludePaths.AddRange(args[++i].Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)); break;
                case "--config" when i + 1 < args.Count: configPath = args[++i]; break;
                case "--no-config": noConfig = true; break;
                default:
                    if (args[i].StartsWith('-') || target is not null) return await Invalid();
                    target = args[i];
                    break;
            }
        }
        if (fixes && before is not null || source is null && (kev || fixes)
            || source is not null && !fixes && before is null) return await Invalid();
        if (source is not (null or "osv" or "ghsa")
            && !(source.StartsWith("local:", StringComparison.Ordinal) && source.Length > 6)) return await Invalid();
        try
        {
            // Path exclusions are a target boundary, shared with scan: --exclude-path plus the repository config.
            RepoConfig? config = null;
            if (!noConfig)
            {
                var located = RepoConfig.Locate(target ?? ".", configPath);
                if (located.Path is not null) config = located.Load();
                if (config?.ExcludePaths is { } configured) excludePaths.AddRange(configured);
            }
            var exclusions = excludePaths.Distinct(StringComparer.Ordinal).ToList();
            DiscoveryResult Read(string path) => Discoverer.DiscoverAndParse(new DiscoveryOptions { Target = path, ExcludePaths = exclusions, CancellationToken = ct });
            var disc = Read(target ?? ".");
            DiscoveryResult? baseline = null;
            if (since is not null)
            {
                try { baseline = Read(since); }
                catch (Exception ex) when (ex is TargetException or IOException or UnauthorizedAccessException) { baseline = new DiscoveryResult(); }
            }
            var previous = before is null ? null : FeedBaseline.Load(before, disc, target ?? ".");
            var report = await FeedCheck.RunAsync(disc, deps, ct, baseline);
            if (report.Skipped.Any(s => s.Reason == "base-incomplete-full-check"))
                await stderr.WriteLineAsync("Base inventory unavailable or incomplete. Checked the full current inventory.");
            if (source is not null) await FeedRemediation.AssessRequestsAsync(report, disc.Occurrences, source, deps, ct, fixes, kev);
            if (requests && report.ExitCode == 2) await stderr.WriteAsync(report.Render());
            if (requests)
            {
                var approval = new ApprovalRequests(report, disc.Occurrences, config?.Licenses, deps.Clock(), previous, source is not null);
                await stdout.WriteAsync(approval.Markdown());
            }
            else await stdout.WriteAsync(json ? JsonReport.SerializeFeeds(report) + "\n" : report.Render());
            return report.ExitCode;
        }
        catch (Exception ex) when (ex is ConfigException or BaselineException)
        {
            await stderr.WriteLineAsync($"error: {TerminalText.Sanitize(ex.Message)}");
            return 2;
        }
        catch (Exception ex) when (ex is TargetException or IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            await stderr.WriteLineAsync("Cannot read the target or write the feed report.");
            return 2;
        }
    }
}
