using System.Globalization;
using Tromba.Config;
using Tromba.Model;
using Tromba.Portal;
using Tromba.Render;
using Tromba.Scanning;

namespace Tromba.Cli;

/// <summary><c>tromba sync [target] [--push]</c>: the portal's decisions for reading, and requests for the repository's rules.</summary>
internal static class SyncCommand
{
    public const string Help = """
        tromba sync - compare the repository's rules with the portal's decisions

        USAGE
          tromba sync [target] [--push] [options]

        Writes the portal's license rules, approved suppressions, package decisions and identified licenses to
        .tromba/portal-policy.yaml, for reading only: scans ask the portal and never use the file. Also refreshes the copy in the
        user cache that scans use when the portal cannot be reached, and shows what the portal decided on each suppression rule and
        license exception in .tromba/.

        OPTIONS
          --push                  Request the rules the portal does not know. They count once an auditor approves them.
          --portal-url <url>      Tromba Portal base URL (or TROMBA_PORTAL_URL)
          --api-key <key>         Portal API key (or TROMBA_API_KEY)
          --portal-project <slug> Project slug (default: as for a scan)
          --portal-branch <name>  Branch the requests come from (default: as for a scan)
          --config <path>         Repository config file (default: .tromba/config.yaml)
          --cache-dir <path>      Cache directory (default: the per-user cache)
          --timeout <seconds>     Timeout per request
          -v, --verbose           Diagnostics on stderr

        Exit codes: 0 done, whatever the portal decided; 2 the portal could not be asked (the file stays as it was).

        """;

    public static async Task<int> RunAsync(IReadOnlyList<string> args, TextWriter stdout, TextWriter stderr, ScanDependencies deps, CancellationToken ct)
    {
        var opts = new ScanOptions();
        string? target = null;
        var push = false;
        for (var i = 0; i < args.Count; i++)
        {
            var a = args[i];
            var eq = a.StartsWith("--", StringComparison.Ordinal) ? a.IndexOf('=', StringComparison.Ordinal) : -1;
            var name = eq > 0 ? a[..eq] : a;
            switch (name)
            {
                case "-h" or "--help":
                    await stdout.WriteAsync(Help).ConfigureAwait(false);
                    return ExitCodes.Ok;
                case "--push" or "-v" or "--verbose":
                    if (eq > 0) return await Fail(stderr, $"{name} does not take a value").ConfigureAwait(false);
                    if (name == "--push") push = true;
                    else opts.Verbose = true;
                    break;
                case "--portal-url" or "--api-key" or "--portal-project" or "--portal-branch" or "--config" or "--cache-dir" or "--timeout":
                    var value = (eq > 0 ? a[(eq + 1)..] : i + 1 < args.Count ? args[++i] : "").Trim();
                    if (value.Length == 0) return await Fail(stderr, $"{name} requires a value").ConfigureAwait(false);
                    opts.ExplicitFlags.Add(name);
                    switch (name)
                    {
                        case "--portal-url": opts.PortalUrl = value; break;
                        case "--api-key": opts.ApiKey = value; break;
                        case "--portal-project": opts.PortalProject = value; break;
                        case "--portal-branch": opts.PortalBranch = value; break;
                        case "--config": opts.ConfigPath = value; break;
                        case "--cache-dir": opts.CacheDir = value; break;
                        default:
                            if (!int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var seconds) || seconds < 1)
                                return await Fail(stderr, "--timeout requires a positive number of seconds").ConfigureAwait(false);
                            opts.TimeoutSeconds = seconds;
                            break;
                    }
                    break;
                default:
                    if (a.StartsWith('-')) return await Fail(stderr, $"unknown option \"{name}\" for '{ToolInfo.Name} sync'").ConfigureAwait(false);
                    if (target is not null) return await Fail(stderr, $"unexpected extra argument \"{a}\"").ConfigureAwait(false);
                    target = a;
                    break;
            }
        }

        opts.Target = target ?? ".";
        PortalSyncResult result;
        try
        {
            result = await PortalSync.RunAsync(opts, deps, push, m => { if (opts.Verbose) stderr.WriteLine($"[verbose] {m}"); }, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            return await Fail(stderr, "sync cancelled").ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is PortalSyncException or ConfigException or IOException or UnauthorizedAccessException)
        {
            return await Fail(stderr, ex.Message).ConfigureAwait(false);
        }

        await stdout.WriteAsync(Format(result, push)).ConfigureAwait(false);
        return ExitCodes.Ok;
    }

    private static string Format(PortalSyncResult r, bool push)
    {
        var text = new StringWriter { NewLine = "\n" };
        text.WriteLine($"Portal project {TerminalText.Sanitize(r.Portal.ProjectSlug)}: {r.Policy.LicenseRules.Count} license rule(s), {r.Policy.Suppressions.Count} approved suppression(s), "
            + $"{r.Answer.PackageDecisions?.Count ?? 0} package decision(s), {r.Answer.LicenseIdentifications?.Count ?? 0} identified license(s)");
        text.WriteLine($"{(r.Changed ? "Written to" : "Unchanged:")} {r.File}");
        text.WriteLine(r.Cached ? "Scans use a saved copy when the portal cannot be reached." : "No copy was saved for when the portal cannot be reached, because the cache is off.");
        text.WriteLine();
        if (r.Rules.Count == 0)
        {
            text.WriteLine("The repository has no suppression rules or license exceptions.");
            return text.ToString();
        }

        text.WriteLine("Rules of this repository:");
        foreach (var (label, state, whyNot) in r.Rules)
        {
            var word = state switch { "Approved" => "approved", "Pending" => "waiting", "Rejected" => "rejected", null => "cannot be sent", _ => "not requested" };
            text.WriteLine($"  {word,-15} {TerminalText.Sanitize(label)}{(whyNot is null ? "" : $" ({whyNot})")}");
        }

        text.WriteLine();
        if (push) text.WriteLine($"Requested {r.Answer.Requested} rule(s) from branch {TerminalText.Sanitize(r.Portal.Branch)}. A rule counts once an auditor approves it.");
        else if (r.Rules.Count(x => x.State == "NotRequested") is > 0 and var open) text.WriteLine($"{open} rule(s) not requested. Run '{ToolInfo.Name} sync --push' to request them.");
        else text.WriteLine("Only approved rules count.");
        return text.ToString();
    }

    private static async Task<int> Fail(TextWriter stderr, string message)
    {
        await stderr.WriteLineAsync($"error: {message}").ConfigureAwait(false);
        return ExitCodes.OperationalError;
    }
}
