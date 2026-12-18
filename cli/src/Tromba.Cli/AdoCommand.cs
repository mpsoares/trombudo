using System.Globalization;
using Tromba.Advisory;
using Tromba.Ci;
using Tromba.IO;
using Tromba.Model;
using Tromba.Scanning;

namespace Tromba.Cli;

/// <summary><c>tromba ado pr-comment</c>: publish a rendered report to an Azure Repos pull request.</summary>
internal static class AdoCommand
{
    public const string Help = """
        tromba ado - Azure DevOps integration

        USAGE
          tromba ado pr-comment --body <file> [--report <report.json>] [--status] [options]

        Upserts ONE comment thread on the pull request of the current pipeline run: created on the first run,
        edited in place afterwards (no comment spam), re-opened (active) when the gate fails and closed when it passes.
        The body is any rendered report, typically --format pr-comment (or markdown) written with --emit.

        OPTIONS
          --body <file>              Markdown to post (required). Truncated at a line boundary above ~140k chars.
          --report <report.json>     Tromba/Vigil JSON report: its policyStatus/assessmentStatus decide the thread
                                     status and the PR status state. Without it the thread stays active.
          --status                   Also post a PR status (requires --report): succeeded | failed (policy) |
                                     error (partial/failed assessment). Use with a "Require status check" policy.
          --status-genre <genre>     PR status genre (default tromba).   --status-name <name>  (default scan)
          --key <key>                Thread identity, [A-Za-z0-9._-]{1,64} (default default). Use one key per scan
                                     when a pipeline posts several comments to the same PR.
          --org-url <url>            Default SYSTEM_COLLECTIONURI (https only).
          --project <name|id>        Default SYSTEM_TEAMPROJECTID, then SYSTEM_TEAMPROJECT.
          --repository <name|id>     Default BUILD_REPOSITORY_ID.
          --pull-request <id>        Default SYSTEM_PULLREQUEST_PULLREQUESTID.
          --timeout <seconds>        Per HTTP request (default 30).
          --dry-run                  Print the resolved target and the comment; send nothing.
          --verbose

        AUTHENTICATION (environment only, never arguments; sent only to the collection URI origin)
          TROMBA_ADO_TOKEN           PAT (Code: Read & write). Wins when set.
          SYSTEM_ACCESSTOKEN         Job token; map it in the step: env: { SYSTEM_ACCESSTOKEN: $(System.AccessToken) }.
                                     The '<Project> Build Service' identity needs 'Contribute to pull requests'.

        EXIT CODES
          0  published, unchanged, or skipped (not a PR build, or the repository is not Azure Repos Git)
          2  usage, environment, authentication or HTTP error

        """;

    public static async Task<int> RunAsync(IReadOnlyList<string> args, TextWriter stdout, TextWriter stderr, ScanDependencies deps, CancellationToken ct)
    {
        if (args.Count == 0 || args[0] is "-h" or "--help")
        {
            await stdout.WriteAsync(Help).ConfigureAwait(false);
            return ExitCodes.Ok;
        }

        if (args[0] != "pr-comment")
        {
            return await Fail(stderr, $"unknown ado subcommand \"{args[0]}\" (expected 'pr-comment')").ConfigureAwait(false);
        }

        string? body = null, report = null, orgUrl = null, project = null, repo = null;
        int? prId = null;
        var key = "default";
        var genre = "tromba";
        var name = "scan";
        var status = false;
        var dryRun = false;
        var verbose = false;
        var timeout = 30;
        var seen = new HashSet<string>(StringComparer.Ordinal);
        for (var i = 1; i < args.Count; i++)
        {
            var a = args[i];
            var eq = a.StartsWith("--", StringComparison.Ordinal) ? a.IndexOf('=', StringComparison.Ordinal) : -1;
            var flag = eq > 0 ? a[..eq] : a;
            string Value()
            {
                var v = eq > 0 ? a[(eq + 1)..] : i + 1 < args.Count && !args[i + 1].StartsWith("--", StringComparison.Ordinal) ? args[++i] : null;
                return string.IsNullOrWhiteSpace(v) ? throw new UsageException($"{flag} requires a value") : v;
            }

            if (flag.StartsWith("--", StringComparison.Ordinal) && !seen.Add(flag))
            {
                return await Fail(stderr, $"{flag} specified more than once").ConfigureAwait(false);
            }

            try
            {
                switch (flag)
                {
                    case "-h" or "--help":
                        await stdout.WriteAsync(Help).ConfigureAwait(false);
                        return ExitCodes.Ok;
                    case "--body": body = Value(); break;
                    case "--report": report = Value(); break;
                    case "--status": status = true; break;
                    case "--status-genre": genre = Value(); break;
                    case "--status-name": name = Value(); break;
                    case "--key": key = Value(); break;
                    case "--org-url": orgUrl = Value(); break;
                    case "--project": project = Value(); break;
                    case "--repository": repo = Value(); break;
                    case "--pull-request":
                    {
                        var v = Value();
                        prId = int.TryParse(v, NumberStyles.None, CultureInfo.InvariantCulture, out var n) && n > 0 ? n : throw new UsageException($"invalid --pull-request \"{v}\"");
                        break;
                    }

                    case "--timeout":
                    {
                        var v = Value();
                        timeout = int.TryParse(v, NumberStyles.None, CultureInfo.InvariantCulture, out var n) && n is > 0 and <= 600 ? n : throw new UsageException($"invalid --timeout \"{v}\" (1-600 seconds)");
                        break;
                    }

                    case "--dry-run": dryRun = true; break;
                    case "--verbose": verbose = true; break;
                    default:
                        return await Fail(stderr, $"unknown option \"{a}\" for 'ado pr-comment'").ConfigureAwait(false);
                }
            }
            catch (UsageException ex)
            {
                return await Fail(stderr, ex.Message).ConfigureAwait(false);
            }
        }

        if (body is null)
        {
            return await Fail(stderr, "--body <file> is required").ConfigureAwait(false);
        }

        if (!AdoPullRequestPublisher.IsValidKey(key))
        {
            return await Fail(stderr, $"invalid --key \"{key}\" (expected [A-Za-z0-9._-], 1-64 chars)").ConfigureAwait(false);
        }

        if (status && report is null)
        {
            return await Fail(stderr, "--status requires --report <report.json>").ConfigureAwait(false);
        }

        void Verbose(string m)
        {
            if (verbose)
            {
                stderr.WriteLine($"[verbose] {m}");
            }
        }

        try
        {
            string text;
            try
            {
                text = FileUtil.Utf8NoBom.GetString(FileUtil.ReadStripped(body).Span);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                throw new AdoException($"cannot read --body \"{body}\": {ex.Message}");
            }

            var verdict = report is null ? null : ReportVerdict.Read(report);
            var resolution = AdoEnvironment.Resolve(deps.GetEnvironmentVariable, new AdoOverrides(orgUrl, project, repo, prId));
            if (resolution.PullRequest is not { } pr)
            {
                await stderr.WriteLineAsync($"notice: skipping PR comment: {resolution.SkipReason}").ConfigureAwait(false);
                return ExitCodes.Ok;
            }

            var gatePassed = verdict?.Passed ?? false;
            if (dryRun)
            {
                await stdout.WriteLineAsync($"dry run: {UrlRedaction.SanitizeUrl(pr.ApiBase)} key={key} thread={(gatePassed ? "closed" : "active")}"
                    + (status && verdict is not null ? $" status={genre}/{name}:{verdict.StatusState}" : "")).ConfigureAwait(false);
                await stdout.WriteAsync(AdoPullRequestPublisher.ComposeContent(key, text)).ConfigureAwait(false);
                return ExitCodes.Ok;
            }

            var auth = AdoAuth.FromEnvironment(deps.GetEnvironmentVariable)
                ?? throw new AdoException("no Azure DevOps token: map SYSTEM_ACCESSTOKEN: $(System.AccessToken) into the step's env, or set TROMBA_ADO_TOKEN");

            using var client = deps.HttpHandler is { } h
                ? new HttpClient(h, disposeHandler: false) { Timeout = Timeout.InfiniteTimeSpan }
                : new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false, PooledConnectionLifetime = TimeSpan.FromMinutes(5) }, disposeHandler: true) { Timeout = Timeout.InfiniteTimeSpan };
            var policy = new HttpPolicy { Timeout = TimeSpan.FromSeconds(timeout), Delay = deps.Delay, Clock = deps.Clock };
            var publisher = new AdoPullRequestPublisher(client, policy, pr, auth, Verbose);
            var result = await publisher.UpsertCommentAsync(key, text, gatePassed, ct).ConfigureAwait(false);
            await stderr.WriteLineAsync($"PR {pr.PullRequestId.ToString(CultureInfo.InvariantCulture)}: comment thread {result.ThreadId.ToString(CultureInfo.InvariantCulture)} {result.Action.ToString().ToLowerInvariant()} ({result.ThreadStatus})").ConfigureAwait(false);
            if (status && verdict is not null)
            {
                await publisher.PostStatusAsync(verdict.StatusState, $"Tromba: {verdict.Describe()}", genre, name, ct).ConfigureAwait(false);
                await stderr.WriteLineAsync($"PR {pr.PullRequestId.ToString(CultureInfo.InvariantCulture)}: status {genre}/{name} = {verdict.StatusState}").ConfigureAwait(false);
            }

            return ExitCodes.Ok;
        }
        catch (AdoException ex)
        {
            await stderr.WriteLineAsync($"error: {ex.Message}").ConfigureAwait(false);
            return ExitCodes.OperationalError;
        }
        catch (OperationCanceledException)
        {
            await stderr.WriteLineAsync("error: cancelled").ConfigureAwait(false);
            return ExitCodes.OperationalError;
        }
    }

    private static async Task<int> Fail(TextWriter stderr, string message)
    {
        await stderr.WriteLineAsync($"error: {message}").ConfigureAwait(false);
        await stderr.WriteLineAsync("Run 'tromba ado --help' for usage.").ConfigureAwait(false);
        return ExitCodes.OperationalError;
    }
}
