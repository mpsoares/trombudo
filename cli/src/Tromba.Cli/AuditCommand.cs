using Tromba.Config;
using Tromba.Discovery;
using Tromba.Engine;
using Tromba.IO;
using Tromba.Model;
using Tromba.Render;
using Tromba.Scanning;

namespace Tromba.Cli;

/// <summary><c>tromba audit [target]</c>: report every recorded risk decision (license curation and suppressions). Offline.</summary>
internal static class AuditCommand
{
    public const string Help = """
        tromba audit - report the risk decisions recorded in project settings

        USAGE
          tromba audit [target] [options]

        Lists license overrides, license exceptions, custom license tiers and suppressions (native and Trivy) with
        author, reason, reference, review and expiry dates, and how many package versions each rule covers in the
        current dependency inventory. Runs offline: no advisory or registry lookups.

        FLAGS
          expired          expires date has passed (the rule no longer applies)
          review-overdue   review_by date has passed
          expiring-soon    expires within 30 days
          undated          no expires and no review_by
          no-author        no author recorded
          stale            covers no package in the current inventory (safe to delete)

        SCOPE
          --all                       License decisions and suppressions (default)
          --licenses                  License overrides, exceptions and tiers only
          --suppressions              Suppressions only
          --ecosystem all|nuget|npm   Inventory ecosystems (default: config, else all)
          --exclude-path <glob>       Exclude project paths from the inventory (repeatable / comma-separated)
          --config <file>             Use a specific configuration file

        OUTPUT
          --format <fmt>              table (default) | markdown (md) | html | json
          --output <file>             Write atomically to <file> instead of stdout
          --fail-on-expired           Exit 1 when any decision is expired or past its review date

        EXIT CODES
          0  report written (and no expired decision with --fail-on-expired)
          1  --fail-on-expired and a decision is expired or past review
          2  usage error, invalid config, or write failure

        """;

    public static async Task<int> RunAsync(IReadOnlyList<string> args, TextWriter stdout, TextWriter stderr, ScanDependencies deps, CancellationToken ct)
    {
        string? target = null, configPath = null, output = null, ecosystem = null;
        var format = "table";
        bool licenses = false, suppressions = false, failOnExpired = false;
        var excludePaths = new List<string>();
        for (var i = 0; i < args.Count; i++)
        {
            var a = args[i];
            var eq = a.StartsWith("--", StringComparison.Ordinal) ? a.IndexOf('=', StringComparison.Ordinal) : -1;
            var name = eq > 0 ? a[..eq] : a;
            string? Value() => eq > 0 ? a[(eq + 1)..] : i + 1 < args.Count ? args[++i] : null;
            if (eq > 0 && name is "--all" or "--licenses" or "--suppressions" or "--fail-on-expired")
                return await Usage(stderr, $"{name} does not take a value").ConfigureAwait(false);
            switch (name)
            {
                case "-h" or "--help":
                    await stdout.WriteAsync(Help).ConfigureAwait(false);
                    return ExitCodes.Ok;
                case "--all": licenses = suppressions = true; break;
                case "--licenses": licenses = true; break;
                case "--suppressions": suppressions = true; break;
                case "--fail-on-expired": failOnExpired = true; break;
                case "--format":
                {
                    var v = Value();
                    if (DecisionAuditRenderer.NormalizeFormat(v) is not { } f)
                        return await Usage(stderr, $"invalid --format \"{v}\" for audit (expected table, markdown, html or json)").ConfigureAwait(false);
                    format = f;
                    break;
                }
                case "--output" or "--config" or "--exclude-path" or "--ecosystem":
                {
                    var v = Value()?.Trim();
                    if (string.IsNullOrEmpty(v)) return await Usage(stderr, $"{name} requires a value").ConfigureAwait(false);
                    if (name == "--output") output = v;
                    else if (name == "--config") configPath = v;
                    else if (name == "--exclude-path") excludePaths.AddRange(v.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries));
                    else if (v.ToLowerInvariant() is "all" or "nuget" or "npm") ecosystem = v.ToLowerInvariant();
                    else return await Usage(stderr, $"invalid --ecosystem \"{v}\"; expected all, nuget, or npm").ConfigureAwait(false);
                    break;
                }
                default:
                    if (a.StartsWith('-') && a != "-") return await Usage(stderr, $"unknown option \"{name}\" for '{ToolInfo.Name} audit'").ConfigureAwait(false);
                    if (target is not null) return await Usage(stderr, $"unexpected extra argument \"{a}\"").ConfigureAwait(false);
                    target = a;
                    break;
            }
        }

        if (!licenses && !suppressions) licenses = suppressions = true;
        target ??= ".";
        RepoConfig cfg;
        string? loaded;
        try
        {
            var located = RepoConfig.Locate(target, configPath);
            loaded = located.Path;
            cfg = located.Path is null ? new RepoConfig() : located.Load();
            if (located.Path is not null && !cfg.HasConfigFile && located.Optional) loaded = Path.GetDirectoryName(located.Path);
        }
        catch (ConfigException ex)
        {
            await stderr.WriteLineAsync($"error: {ex.Message}").ConfigureAwait(false);
            return ExitCodes.OperationalError;
        }

        List<PackageOccurrence>? inventory = null;
        var notes = new List<string>();
        try
        {
            var disc = Discoverer.DiscoverAndParse(new DiscoveryOptions
            {
                Target = target,
                Ecosystem = ecosystem ?? cfg.Ecosystem ?? "all",
                ExcludePaths = [.. excludePaths, .. cfg.ExcludePaths ?? []],
            });
            if (disc.Coverage.Assessed > 0) inventory = disc.Occurrences.ToList();
            else notes.Add("No dependency inventory was assessed, so matches and stale rules were not checked.");
            var eligible = ReportText.Eligible(disc.Coverage);
            if (disc.Coverage.Assessed > 0 && disc.Coverage.Assessed < eligible)
                notes.Add($"Only {disc.Coverage.Assessed} of {eligible} projects were assessed (run 'tromba doctor'). Match counts may be low and stale flags wrong.");
        }
        catch (TargetException ex)
        {
            await stderr.WriteLineAsync($"error: {ex.Message}").ConfigureAwait(false);
            return ExitCodes.OperationalError;
        }

        var report = new DecisionAuditReport
        {
            ToolVersion = ToolInfo.Version,
            GeneratedAt = ScanPipeline.FormatTimestamp(deps.Clock()),
            TargetPath = Path.GetFullPath(target),
            ConfigPath = loaded,
            Scope = licenses && suppressions ? "all" : licenses ? "licenses" : "suppressions",
            Packages = inventory?.Select(o => (o.Ecosystem, o.Name, o.ResolvedVersion)).Distinct().Count(),
        };
        if (loaded is null) notes.Add("No project settings found (.tromba/config.yaml).");
        report.Notes.AddRange(notes);
        DecisionAudit.Add(report, cfg, inventory, deps.Clock(), licenses, suppressions);

        var rendered = DecisionAuditRenderer.Render(report, format);
        try
        {
            if (output is not null) AtomicFile.WriteText(output, rendered);
            else
            {
                await stdout.WriteAsync(rendered).ConfigureAwait(false);
                await stdout.FlushAsync(ct).ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            await stderr.WriteLineAsync($"error: failed to write report: {ex.Message}").ConfigureAwait(false);
            return ExitCodes.OperationalError;
        }

        return failOnExpired && report.HasExpired ? ExitCodes.PolicyFailure : ExitCodes.Ok;
    }

    private static async Task<int> Usage(TextWriter stderr, string message)
    {
        await stderr.WriteLineAsync($"error: {message}").ConfigureAwait(false);
        await stderr.WriteLineAsync($"Run '{ToolInfo.Name} audit --help' for usage.").ConfigureAwait(false);
        return ExitCodes.OperationalError;
    }
}
