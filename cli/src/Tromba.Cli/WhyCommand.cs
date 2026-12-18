using System.Globalization;
using Tromba.Config;
using Tromba.Discovery;
using Tromba.Inventory;
using Tromba.Model;
using Tromba.Render;
using Tromba.Scanning;

namespace Tromba.Cli;

/// <summary>
/// <c>tromba why &lt;package[@version]&gt; [target] [options]</c>: offline dependency-path explorer that enumerates every
/// introduction path and direct introducer for a package across NuGet and npm/pnpm/yarn inventories.
/// </summary>
internal static class WhyCommand
{
    public const string Help = """
        tromba why - show every dependency path that introduces a package

        USAGE
          tromba why <package[@version]> [target] [options]

        QUERY
          <package>               Package name or glob (e.g. lodash, System.Text.Encodings.Web, @babel/*)
          <package>@<version>     Match a specific resolved version (e.g. lodash@4.17.20)
          nuget:<pkg> | npm:<pkg> Restrict the query to one ecosystem

        OPTIONS
          --ecosystem all|nuget|npm    Filter scanned ecosystems (default: all)
          --exclude-path <glob>        Exclude project paths (repeatable / comma-separated)
          --prod-only, --exclude-dev   Exclude dev-only package occurrences
          --exclude-test-projects      Skip test projects
          --allow-restore              Run 'dotnet restore' for projects missing project.assets.json
          --timeout <seconds>          Timeout for --allow-restore (default 30)
          --config <file>              Use a specific configuration file
          --no-config                 Ignore project settings
          --max-paths <n>              Max paths per project/context (default 50; 0 = up to 500)
          --format tree|paths|json     Output format (default: tree)
          --json                       Shorthand for --format json
          --no-color                   Disable ANSI color
          --verbose                    Verbose diagnostics on stderr
          -h, --help                   Show this help

        EXIT CODES
          0  matching package found
          1  no matching package found in assessed inventories
          2  usage error, inaccessible target, invalid config, or no assessable projects

        """;

    public static async Task<int> RunAsync(IReadOnlyList<string> args, TextWriter stdout, TextWriter stderr, bool stdoutIsTerminal, ScanDependencies deps, CancellationToken ct)
    {
        if (args.Count == 0)
        {
            await stderr.WriteLineAsync("error: 'why' requires a package query (e.g. 'tromba why lodash .')").ConfigureAwait(false);
            await stderr.WriteLineAsync($"Run '{ToolInfo.Name} why --help' for usage.").ConfigureAwait(false);
            return ExitCodes.OperationalError;
        }

        string? rawQuery = null;
        string? target = null;
        string? ecosystem = null;
        bool noConfig = false;
        string? configPath = null;
        var excludePaths = new List<string>();
        bool prodOnly = false, excludeTests = false, allowRestore = false, noColor = false, verbose = false;
        int? timeout = null;
        var maxPaths = WhyOptions.DefaultMaxPaths;
        var format = "tree";

        for (var i = 0; i < args.Count; i++)
        {
            var a = args[i];
            var eq = a.StartsWith("--", StringComparison.Ordinal) ? a.IndexOf('=', StringComparison.Ordinal) : -1;
            var name = eq > 0 ? a[..eq] : a;
            string? Value() => eq > 0 ? a[(eq + 1)..] : i + 1 < args.Count ? args[++i] : null;
            bool HasEq() => eq > 0;

            switch (name)
            {
                case "-h" or "--help":
                    await stdout.WriteAsync(Help).ConfigureAwait(false);
                    return ExitCodes.Ok;
                case "--ecosystem":
                {
                    var v = Value()?.Trim().ToLowerInvariant();
                    if (v is not ("all" or "nuget" or "npm"))
                    {
                        return await Usage(stderr, $"invalid --ecosystem \"{v}\"; expected all, nuget, or npm").ConfigureAwait(false);
                    }

                    ecosystem = v;
                    break;
                }

                case "--exclude-path":
                {
                    var v = Value();
                    if (string.IsNullOrWhiteSpace(v))
                    {
                        return await Usage(stderr, "--exclude-path requires a value").ConfigureAwait(false);
                    }

                    excludePaths.AddRange(v.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries));
                    break;
                }

                case "--prod-only" or "--exclude-dev":
                    if (HasEq()) return await Usage(stderr, $"{name} does not take a value").ConfigureAwait(false);
                    prodOnly = true;
                    break;
                case "--exclude-test-projects":
                    if (HasEq()) return await Usage(stderr, $"{name} does not take a value").ConfigureAwait(false);
                    excludeTests = true;
                    break;
                case "--allow-restore":
                    if (HasEq()) return await Usage(stderr, $"{name} does not take a value").ConfigureAwait(false);
                    allowRestore = true;
                    break;
                case "--no-color":
                    if (HasEq()) return await Usage(stderr, $"{name} does not take a value").ConfigureAwait(false);
                    noColor = true;
                    break;
                case "--verbose":
                    if (HasEq()) return await Usage(stderr, $"{name} does not take a value").ConfigureAwait(false);
                    verbose = true;
                    break;
                case "--json":
                    if (HasEq()) return await Usage(stderr, $"{name} does not take a value").ConfigureAwait(false);
                    format = "json";
                    break;
                case "--format":
                {
                    var v = Value()?.Trim().ToLowerInvariant();
                    if (v is not ("tree" or "paths" or "json"))
                    {
                        return await Usage(stderr, $"invalid --format \"{v}\" for why (expected tree, paths or json)").ConfigureAwait(false);
                    }

                    format = v;
                    break;
                }

                case "--max-paths":
                {
                    var v = Value();
                    if (v is null || !int.TryParse(v, NumberStyles.None, CultureInfo.InvariantCulture, out var mp))
                    {
                        return await Usage(stderr, "--max-paths requires a non-negative integer").ConfigureAwait(false);
                    }

                    maxPaths = mp;
                    break;
                }

                case "--timeout":
                {
                    var v = Value();
                    if (v is null || !int.TryParse(v, NumberStyles.None, CultureInfo.InvariantCulture, out var t) || t <= 0)
                    {
                        return await Usage(stderr, "--timeout requires a positive integer (seconds)").ConfigureAwait(false);
                    }

                    timeout = t;
                    break;
                }

                case "--no-config": noConfig = true; break;
                case "--config":
                {
                    var v = Value();
                    if (string.IsNullOrWhiteSpace(v))
                    {
                        return await Usage(stderr, "--config requires a file path").ConfigureAwait(false);
                    }

                    configPath = v.Trim();
                    break;
                }

                default:
                    if (a.StartsWith('-') && a != "-")
                    {
                        return await Usage(stderr, $"unknown option \"{name}\" for '{ToolInfo.Name} why'").ConfigureAwait(false);
                    }

                    if (rawQuery is null)
                    {
                        rawQuery = a;
                    }
                    else if (target is null)
                    {
                        target = a;
                    }
                    else
                    {
                        return await Usage(stderr, $"unexpected extra argument \"{a}\"").ConfigureAwait(false);
                    }

                    break;
            }
        }

        if (string.IsNullOrWhiteSpace(rawQuery))
        {
            return await Usage(stderr, "'why' requires a package query (e.g. 'tromba why lodash .')").ConfigureAwait(false);
        }

        target ??= ".";
        var effectiveEco = ecosystem ?? "all";
        var effectiveAllowRestore = allowRestore;
        var effectiveTimeout = timeout ?? 30;
        var effectiveExcludePaths = new List<string>(excludePaths);

        // Inherit discovery defaults from .tromba/config.yaml when present; CLI flags win.
        try
        {
            var located = RepoConfig.Locate(target, configPath, noConfig);

            if (located.Path is not null)
            {
                var cfg = located.Load();
                if (ecosystem is null && cfg.Ecosystem is not null) effectiveEco = cfg.Ecosystem;
                if (!allowRestore && cfg.AllowRestore == true) effectiveAllowRestore = true;
                if (timeout is null && cfg.Timeout is { } ctSec) effectiveTimeout = ctSec;
                if (cfg.ExcludePaths is { Count: > 0 } ep)
                {
                    foreach (var p in ep)
                    {
                        if (!effectiveExcludePaths.Contains(p, StringComparer.Ordinal))
                        {
                            effectiveExcludePaths.Add(p);
                        }
                    }
                }
            }
        }
        catch (ConfigException ex)
        {
            await stderr.WriteLineAsync($"error: {ex.Message}").ConfigureAwait(false);
            return ExitCodes.OperationalError;
        }

        var query = WhyQuery.Parse(rawQuery, effectiveEco is "nuget" or "npm" ? effectiveEco : null);
        if (query is null)
        {
            return await Usage(stderr, $"invalid package query \"{rawQuery}\"").ConfigureAwait(false);
        }

        void Log(string msg)
        {
            if (verbose)
            {
                stderr.WriteLine($"[verbose] {msg}");
            }
        }

        Func<string, string?>? restore = null;
        if (effectiveAllowRestore)
        {
            var opts = new ScanOptions { Target = target, TimeoutSeconds = effectiveTimeout, AllowRestore = true };
            var runner = deps.RestoreRunnerFactory?.Invoke(opts, Log) ?? new Restore.DotnetRestoreRunner(TimeSpan.FromSeconds(effectiveTimeout), Log);
            restore = csproj =>
            {
                try
                {
                    runner.RestoreAsync(csproj, ct).GetAwaiter().GetResult();
                    return null;
                }
                catch (Restore.RestoreException ex)
                {
                    return ex.Message;
                }
            };
        }

        DiscoveryResult disc;
        try
        {
            disc = Discoverer.DiscoverAndParse(new DiscoveryOptions
            {
                Target = target,
                Ecosystem = query.Ecosystem is { } qEco ? qEco.ToLowerInvariant() : effectiveEco,
                ExcludePaths = effectiveExcludePaths,
                VerboseLog = Log,
                Restore = restore,
            });
        }
        catch (TargetException ex)
        {
            await stderr.WriteLineAsync($"error: {ex.Message}").ConfigureAwait(false);
            return ExitCodes.OperationalError;
        }

        foreach (var err in disc.OperationalErrors)
        {
            await stderr.WriteLineAsync($"warning: [{err.Code}] {TerminalText.Sanitize(err.Scope)}: {TerminalText.Sanitize(err.Message)}").ConfigureAwait(false);
        }

        if (disc.Coverage.Assessed == 0)
        {
            await stderr.WriteLineAsync("error: no assessable NuGet or npm dependency inventories were found in target").ConfigureAwait(false);
            return ExitCodes.OperationalError;
        }

        var report = WhyAnalyzer.Analyze(disc.Graphs, query, new WhyOptions
        {
            MaxPaths = maxPaths,
            ProdOnly = prodOnly,
            ExcludeTestProjects = excludeTests,
        });

        var useColor = !noColor && format != "json" && stdoutIsTerminal && deps.GetEnvironmentVariable("NO_COLOR") is null;
        var output = WhyRenderer.Render(report, format, useColor, Path.GetFullPath(target));
        await stdout.WriteAsync(output).ConfigureAwait(false);
        await stdout.FlushAsync(ct).ConfigureAwait(false);

        return report.Found ? ExitCodes.Ok : ExitCodes.PolicyFailure;
    }

    private static async Task<int> Usage(TextWriter stderr, string message)
    {
        await stderr.WriteLineAsync($"error: {message}").ConfigureAwait(false);
        await stderr.WriteLineAsync($"Run '{ToolInfo.Name} why --help' for usage.").ConfigureAwait(false);
        return ExitCodes.OperationalError;
    }
}
