using System.Globalization;
using Tromba.Config;
using Tromba.Model;
using Tromba.Portal;
using Tromba.Render;
using Tromba.Scanning;

namespace Tromba.Cli;

/// <summary><c>tromba sbom push</c>: sends an SBOM to a portal, also with a vendor key that may do nothing else.</summary>
internal static class SbomCommand
{
    public const string Help = """
        tromba sbom push - send an SBOM to a Tromba Portal

        USAGE
          tromba sbom push <sbom.json> --portal-project <slug> [options]
          tromba sbom push --generate [target] --portal-project <slug> [options]

        The first form sends a CycloneDX (1.4 to 1.6) or SPDX (2.2, 2.3, 3.0) JSON file as it is. The second makes a CycloneDX 1.6
        SBOM of the NuGet and npm packages in target (default: the current folder) and sends that. It has no findings and no
        advisory source is asked. Nothing is read from the portal, so a vendor key is enough.

        OPTIONS
          --generate              Make the SBOM instead of reading a file
          --portal-url <url>      Tromba Portal base URL (or TROMBA_PORTAL_URL)
          --api-key <key>         Portal API key (or TROMBA_API_KEY, which keeps it out of process lists)
          --portal-project <slug> Project at the portal (or TROMBA_PORTAL_PROJECT). Required
          --portal-branch <name>  Branch (default: as for a scan). Only a protected branch of the project replaces its inventory
          --commit-sha <sha>      Commit (default: as for a scan)
          --product-version <v>   Version of the product that the SBOM describes
          --timeout <seconds>     Timeout per request
          -v, --verbose           Diagnostics on stderr

        Exit codes: 0 the portal accepted the SBOM; 2 it did not, or the SBOM could not be read or made.

        """;

    public static async Task<int> RunAsync(IReadOnlyList<string> args, TextWriter stdout, TextWriter stderr, ScanDependencies deps, CancellationToken ct)
    {
        if (args.Count == 0 || args[0] is "-h" or "--help")
        {
            await stdout.WriteAsync(Help).ConfigureAwait(false);
            return args.Count == 0 ? ExitCodes.OperationalError : ExitCodes.Ok;
        }
        if (args[0] != "push") return await Fail(stderr, $"unknown command \"{args[0]}\" for '{ToolInfo.Name} sbom' (expected push)").ConfigureAwait(false);

        var opts = new ScanOptions();
        string? target = null, commitSha = null, productVersion = null;
        var generate = false;
        for (var i = 1; i < args.Count; i++)
        {
            var a = args[i];
            var eq = a.StartsWith("--", StringComparison.Ordinal) ? a.IndexOf('=', StringComparison.Ordinal) : -1;
            var name = eq > 0 ? a[..eq] : a;
            switch (name)
            {
                case "-h" or "--help":
                    await stdout.WriteAsync(Help).ConfigureAwait(false);
                    return ExitCodes.Ok;
                case "--generate" or "-v" or "--verbose":
                    if (eq > 0) return await Fail(stderr, $"{name} does not take a value").ConfigureAwait(false);
                    if (name == "--generate") generate = true;
                    else opts.Verbose = true;
                    break;
                case "--portal-url" or "--api-key" or "--portal-project" or "--portal-branch" or "--commit-sha" or "--product-version" or "--timeout":
                    var value = (eq > 0 ? a[(eq + 1)..] : i + 1 < args.Count ? args[++i] : "").Trim();
                    if (value.Length == 0) return await Fail(stderr, $"{name} requires a value").ConfigureAwait(false);
                    opts.ExplicitFlags.Add(name);
                    switch (name)
                    {
                        case "--portal-url": opts.PortalUrl = value; break;
                        case "--api-key": opts.ApiKey = value; break;
                        case "--portal-project": opts.PortalProject = value; break;
                        case "--portal-branch": opts.PortalBranch = value; break;
                        case "--commit-sha": commitSha = value; break;
                        case "--product-version": productVersion = value; break;
                        default:
                            if (!int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var seconds) || seconds < 1)
                                return await Fail(stderr, "--timeout requires a positive number of seconds").ConfigureAwait(false);
                            opts.TimeoutSeconds = seconds;
                            break;
                    }
                    break;
                default:
                    if (a.StartsWith('-')) return await Fail(stderr, $"unknown option \"{name}\" for '{ToolInfo.Name} sbom push'").ConfigureAwait(false);
                    if (target is not null) return await Fail(stderr, $"unexpected extra argument \"{a}\"").ConfigureAwait(false);
                    target = a;
                    break;
            }
        }

        if (!generate && target is null) return await Fail(stderr, "name the SBOM file to send, or use --generate to make one").ConfigureAwait(false);
        opts.Target = target ?? ".";

        PortalContext portal;
        PortalSbomAnswer answer;
        try
        {
            var path = Path.GetFullPath(opts.Target);
            portal = PortalSbomPush.Resolve(opts, path, commitSha, deps);
            var sbom = generate
                ? await PortalSbomPush.GenerateAsync(opts, deps, m => { if (opts.Verbose) stderr.WriteLine($"[verbose] {m}"); }, ct).ConfigureAwait(false)
                : await File.ReadAllBytesAsync(path, ct).ConfigureAwait(false);
            answer = await PortalSbomPush.PushAsync(portal, sbom, generate ? "tromba.cdx.json" : Path.GetFileName(path), productVersion, opts, deps, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            return await Fail(stderr, "sbom push cancelled").ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is PortalSbomException or ConfigException or IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return await Fail(stderr, TerminalText.Sanitize(ex.Message)).ConfigureAwait(false);
        }

        foreach (var warning in answer.Warnings ?? []) await stderr.WriteLineAsync($"warning: {TerminalText.Sanitize(warning)}").ConfigureAwait(false);
        await stdout.WriteLineAsync($"Sent {answer.Counts.Imported} of {answer.Counts.Components} component(s) to {TerminalText.Sanitize(answer.ProjectSlug)}, branch {TerminalText.Sanitize(answer.Branch)}: "
            + (answer.BaselineMoved ? "this is now the project's inventory" : "the project's inventory did not change, because the branch is not protected or a newer scan exists")).ConfigureAwait(false);
        await stdout.WriteLineAsync(portal.BuildProjectUiUrl(answer.ProjectId)).ConfigureAwait(false);
        return ExitCodes.Ok;
    }

    private static async Task<int> Fail(TextWriter stderr, string message)
    {
        await stderr.WriteLineAsync($"error: {message}").ConfigureAwait(false);
        return ExitCodes.OperationalError;
    }
}
