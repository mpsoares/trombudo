using System.Globalization;
using Tromba.Model;
using Tromba.Portal;
using Tromba.Scanning;

namespace Tromba.Cli;

internal static class AiReviewCommand
{
    private const string Help = """
        tromba ai-review - submit a filtered pull request diff for advisory review

        USAGE
          tromba ai-review [repository] [--target-branch <ref>] [options]

        Checks portal opt-in before collecting committed changes against the merge base.
        Sends scrubbed hunks with five lines of context. Uncommitted files are ignored.
        Azure Pipelines: use checkout: self with fetchDepth: 0. PR metadata is detected automatically.

        OPTIONS
          --portal-url <url>       Portal base URL (TROMBA_PORTAL_URL)
          --api-key <key>          Pipeline key (prefer TROMBA_API_KEY)
          --portal-project <slug>  Project slug (TROMBA_PORTAL_PROJECT or scan default)
          --target-branch <ref>    Target branch or ref (Azure PR target or default branch)
          --source-branch <name>   Source branch (Azure PR source or current branch)
          --pull-request <id>      Azure DevOps PR ID (SYSTEM_PULLREQUEST_PULLREQUESTID)
          --repository <id>        Repository ID (BUILD_REPOSITORY_ID)
          --commit-sha <sha>       Source commit (SYSTEM_PULLREQUEST_SOURCECOMMITID or HEAD)
          --timeout <seconds>      Timeout per portal request (default 30)

        Exit codes: 0 submitted or skipped, including portal or Git failures. 2 incorrect usage.

        """;

    public static async Task<int> RunAsync(IReadOnlyList<string> args, TextWriter stdout, TextWriter stderr,
        ScanDependencies deps, CancellationToken ct)
    {
        var options = new ScanOptions();
        string? repository = null, pr = null, repositoryId = null, sha = null;
        for (var i = 0; i < args.Count; i++)
        {
            var arg = args[i];
            if (arg is "-h" or "--help")
            {
                await stdout.WriteAsync(Help).ConfigureAwait(false);
                return ExitCodes.Ok;
            }
            if (!arg.StartsWith('-'))
            {
                if (repository != null || string.IsNullOrWhiteSpace(arg)) return Usage("expected one repository directory");
                repository = arg;
                continue;
            }

            var eq = arg.IndexOf('=', StringComparison.Ordinal);
            var name = eq < 0 ? arg : arg[..eq];
            if (name is not ("--portal-url" or "--api-key" or "--portal-project" or "--target-branch" or
                "--source-branch" or "--portal-branch" or "--pull-request" or "--repository" or "--commit-sha" or "--timeout"))
                return Usage("unknown option");
            var value = (eq >= 0 ? arg[(eq + 1)..] : i + 1 < args.Count ? args[++i] : "").Trim();
            if (value.Length == 0 || value.StartsWith("--", StringComparison.Ordinal) || value.Any(char.IsControl))
                return Usage($"{name} requires a value");
            switch (name)
            {
                case "--portal-url":
                    if (!Uri.TryCreate(value, UriKind.Absolute, out var url) || url.Scheme is not ("http" or "https")
                        || url.UserInfo.Length + url.Query.Length + url.Fragment.Length != 0)
                        return Usage("invalid --portal-url");
                    options.PortalUrl = value;
                    break;
                case "--api-key": options.ApiKey = value; break;
                case "--portal-project": options.PortalProject = value; break;
                case "--target-branch":
                    if (value.StartsWith('-')) return Usage("invalid --target-branch");
                    options.PortalDefaultBranch = value;
                    break;
                case "--source-branch" or "--portal-branch": options.PortalBranch = value; break;
                case "--pull-request": pr = value; break;
                case "--repository": repositoryId = value; break;
                case "--commit-sha": sha = value; break;
                case "--timeout":
                    if (!int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var seconds) || seconds is < 1 or > 86400)
                        return Usage("--timeout must be between 1 and 86400 seconds");
                    options.TimeoutSeconds = seconds;
                    break;
            }
        }

        options.Target = repository ?? ".";
        try
        {
            var result = await PortalClient.ReviewAsync(options, deps, pr, repositoryId, sha, ct).ConfigureAwait(false);
            await stdout.WriteLineAsync(result).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            // Never print response bodies, command output, credentials or exception messages from transports.
            var reason = ex switch
            {
                PrReviewException known => known.Message,
                OperationCanceledException or TimeoutException => "request timed out or was cancelled",
                HttpRequestException => "portal connection failed",
                System.Text.Json.JsonException => "invalid portal response",
                System.ComponentModel.Win32Exception => "could not start Git",
                _ => "could not prepare or submit the review"
            };
            await stderr.WriteLineAsync($"warning: ai-review: {reason}").ConfigureAwait(false);
        }
        return ExitCodes.Ok;

        int Usage(string message)
        {
            stderr.WriteLine($"error: {message}. Run 'tromba ai-review --help' for usage.");
            return ExitCodes.OperationalError;
        }
    }
}
