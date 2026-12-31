using System.Globalization;
using System.Text;
using System.Text.Json;
using Tromba.Fix;
using Tromba.IO;
using Tromba.Model;
using Tromba.Render;
using Tromba.Scanning;

namespace Tromba.Cli;

/// <summary>
/// <c>tromba fix [target] [scan options] [--apply | --verify]</c>: plans manifest edits for every fixable finding, prints them
/// as a unified diff, and changes files only with an explicit <c>--apply</c> / <c>--verify</c>.
/// With <c>--ai</c> or <c>--ai-scope</c>, layers opt-in local AI-assisted repair on top of deterministic upgrades and mandatory <c>--verify</c> rollback.
/// </summary>
internal static class FixCommand
{
    public const string Help = """
        tromba fix - plan and apply dependency upgrades for fixable findings (with optional AI assistance)

        USAGE
          tromba fix [target] [scan options] [--apply | --verify] [fix options] [ai options]

        Without --apply or --verify nothing is written: the planned edits are printed as a unified diff.

        FIX OPTIONS
          --apply                       Write deterministic manifest edits (refused when --ai is active; use --verify).
          --verify                      Apply, run restore/build/tests and re-scan, rolling back on any failure (exit 1).
          --max-upgrade <level>         Largest version jump applied: patch | minor | major (default: minor)
          --no-transitive               Do not pin transitive packages
          --verify-timeout <dur>        Per-command timeout for --verify (Go duration, default 15m)
          --json                        Machine-readable plan/result on stdout (prompts & progress go to stderr)
          -h, --help                    Show this help

        AI OPTIONS (local developer workflow; off unless --ai or --ai-scope is passed)
          --ai                          Enable AI assistance (defaults to --ai-scope upgrades)
          --ai-scope <scope>            upgrades | security | all (default: upgrades)
          --ai-provider <provider>      portal | direct (inferred when exactly one destination is configured)
          --ai-security-source <src>    auto | portal | local-diff (default: auto)
          --finding <uuid>              Specific Portal AI review finding ID (repeatable; Portal mode only)
          --target-branch <ref>         Base branch/ref for local-diff security analysis (default: HEAD)
          --user-token <token>          Portal PAT (prefer TROMBA_USER_TOKEN env var; pipeline keys rejected)
          --ai-endpoint <url>           Direct OpenAI-compatible base URL (TROMBA_AI_ENDPOINT; https or loopback http)
          --ai-model <model>            Direct provider model name (TROMBA_AI_MODEL)
          --ai-max-retries <0-3>        Additional AI repair attempts after build/test failure (default: 2)
          --ai-run-tests                Require detected tests to run and pass during --verify
          --no-tests                    Skip test execution during --verify (cannot combine with --ai-run-tests)

        Scan options (--source, --config, --prod-only, --exclude-test-projects, --min-severity, --kev-only, ...) select
        which findings are fixed, exactly as for 'tromba scan'. Report output options are not accepted.

        EXIT CODES
          0  plan printed, or edits applied (and verified)
          1  --verify failed; all changes were rolled back
          2  usage or operational error (nothing written)

        """;

    public static async Task<int> RunAsync(IReadOnlyList<string> args, TextWriter stdout, TextWriter stderr, ScanDependencies deps, CancellationToken ct)
    {
        bool apply = false, verify = false, json = false, transitive = true;
        var maxUpgrade = "minor";
        var timeout = TimeSpan.FromMinutes(15);
        var ai = new AiFixOptions();
        var scanArgs = new List<string> { "scan" };

        for (var i = 0; i < args.Count; i++)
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
                case "--apply":
                    apply = true;
                    break;
                case "--verify":
                    verify = apply = true;
                    break;
                case "--json":
                    json = true;
                    break;
                case "--no-transitive":
                    transitive = false;
                    break;
                case "--max-upgrade":
                    var mu = Value();
                    if (mu is not ("patch" or "minor" or "major"))
                    {
                        return await Usage(stderr, "--max-upgrade must be patch, minor or major").ConfigureAwait(false);
                    }

                    maxUpgrade = mu;
                    break;
                case "--verify-timeout":
                    var vt = Value();
                    if (vt is null || !Config.GoDuration.TryParse(vt, out timeout) || timeout <= TimeSpan.Zero)
                    {
                        return await Usage(stderr, "--verify-timeout requires a positive Go duration such as 10m").ConfigureAwait(false);
                    }

                    break;
                case "--ai":
                    ai.Enabled = true;
                    break;
                case "--ai-scope":
                    var sc = Value()?.Trim().ToLowerInvariant();
                    ai.Enabled = true;
                    ai.Scope = sc switch
                    {
                        "upgrades" => AiFixScope.Upgrades,
                        "security" => AiFixScope.Security,
                        "all" => AiFixScope.All,
                        _ => (AiFixScope)(-1),
                    };
                    if (!Enum.IsDefined(ai.Scope))
                    {
                        return await Usage(stderr, "--ai-scope must be upgrades, security or all").ConfigureAwait(false);
                    }

                    break;
                case "--ai-provider":
                    var pr = Value()?.Trim().ToLowerInvariant();
                    ai.ExplicitProvider = pr switch
                    {
                        "portal" => AiFixProviderKind.Portal,
                        "direct" => AiFixProviderKind.Direct,
                        _ => (AiFixProviderKind)(-1),
                    };
                    if (!Enum.IsDefined(ai.ExplicitProvider.Value))
                    {
                        return await Usage(stderr, "--ai-provider must be portal or direct").ConfigureAwait(false);
                    }

                    break;
                case "--ai-security-source":
                    var ss = Value()?.Trim().ToLowerInvariant();
                    ai.SecuritySource = ss switch
                    {
                        "auto" => AiFixSecuritySource.Auto,
                        "portal" => AiFixSecuritySource.Portal,
                        "local-diff" => AiFixSecuritySource.LocalDiff,
                        _ => (AiFixSecuritySource)(-1),
                    };
                    if (!Enum.IsDefined(ai.SecuritySource))
                    {
                        return await Usage(stderr, "--ai-security-source must be auto, portal or local-diff").ConfigureAwait(false);
                    }

                    break;
                case "--finding":
                    var fid = Value()?.Trim();
                    if (!Guid.TryParse(fid, out var parsedId) || parsedId == Guid.Empty)
                    {
                        return await Usage(stderr, "--finding requires a valid UUID").ConfigureAwait(false);
                    }

                    ai.FindingIds.Add(parsedId);
                    break;
                case "--target-branch":
                    var tb = Value()?.Trim();
                    if (string.IsNullOrEmpty(tb) || tb.StartsWith('-'))
                    {
                        return await Usage(stderr, "--target-branch requires a branch or ref name").ConfigureAwait(false);
                    }

                    ai.TargetBranch = tb;
                    break;
                case "--user-token":
                    var ut = Value()?.Trim();
                    if (string.IsNullOrEmpty(ut))
                    {
                        return await Usage(stderr, "--user-token requires a value").ConfigureAwait(false);
                    }

                    ai.UserToken = ut;
                    ai.UserTokenFromFlag = true;
                    break;
                case "--ai-endpoint":
                    var ep = Value()?.Trim();
                    if (string.IsNullOrEmpty(ep))
                    {
                        return await Usage(stderr, "--ai-endpoint requires a URL").ConfigureAwait(false);
                    }

                    ai.AiEndpoint = ep;
                    break;
                case "--ai-model":
                    var md = Value()?.Trim();
                    if (string.IsNullOrEmpty(md))
                    {
                        return await Usage(stderr, "--ai-model requires a model name").ConfigureAwait(false);
                    }

                    ai.AiModel = md;
                    break;
                case "--ai-max-retries":
                    var mr = Value()?.Trim();
                    if (!int.TryParse(mr, NumberStyles.None, CultureInfo.InvariantCulture, out var retries) || retries is < 0 or > 3)
                    {
                        return await Usage(stderr, "--ai-max-retries must be an integer between 0 and 3").ConfigureAwait(false);
                    }

                    ai.MaxRetries = retries;
                    break;
                case "--ai-run-tests":
                    ai.RequireTests = true;
                    break;
                case "--no-tests":
                    ai.SkipTests = true;
                    break;
                default:
                    scanArgs.Add(a);
                    break;
            }
        }

        if (ai.Enabled && apply && !verify)
        {
            return await Usage(stderr, "AI-generated patches require --verify so edits are built, tested, and rolled back on failure").ConfigureAwait(false);
        }

        if (ai.RequireTests && ai.SkipTests)
        {
            return await Usage(stderr, "--ai-run-tests and --no-tests cannot both be specified").ConfigureAwait(false);
        }

        scanArgs.Add("--no-tui");
        ParsedArgs parsed;
        try
        {
            parsed = ArgParser.Parse(scanArgs);
        }
        catch (UsageException ex)
        {
            return await Usage(stderr, ex.Message).ConfigureAwait(false);
        }

        if (parsed.ExplicitCliOutput || parsed.ForceTui)
        {
            return await Usage(stderr, "report output options (--format, --output, --emit, --view, ...) are not accepted by fix; use 'tromba scan' for reports").ConfigureAwait(false);
        }

        if (parsed.Options.Trivy.Count > 0 || parsed.Options.TrivyPath is not null)
        {
            return await Usage(stderr, "--trivy is not accepted by fix; fix applies native dependency upgrades only").ConfigureAwait(false);
        }

        // Validate AI routing & PAT format BEFORE doing any scan or network calls!
        ResolvedAiFixRouting? aiRouting = null;
        if (ai.Enabled)
        {
            if (ai.UserTokenFromFlag)
            {
                await stderr.WriteLineAsync("warning: passing --user-token on the command line may expose it in shell history; prefer TROMBA_USER_TOKEN").ConfigureAwait(false);
            }

            ai.PortalUrl ??= parsed.Options.PortalUrl;
            ai.PortalProject ??= parsed.Options.PortalProject;
            ai.MaxUpgrade = maxUpgrade;
            ai.Transitive = transitive;
            ai.VerifyTimeout = timeout;
            ai.RequestTimeoutSeconds = Math.Max(30, parsed.Options.TimeoutSeconds);

            try
            {
                aiRouting = AiFixRouting.Resolve(ai, deps.GetEnvironmentVariable);
            }
            catch (AiFixUsageException ex)
            {
                return await Usage(stderr, ex.Message).ConfigureAwait(false);
            }
        }

        parsed.Options.EnforceRequiredManaged = false;

        void Verbose(string msg)
        {
            if (parsed.Options.Verbose) stderr.WriteLine($"[verbose] {msg}");
        }

        ScanOutcome outcome;
        try
        {
            outcome = await ScanPipeline.ExecuteAsync(parsed.Options, deps, Verbose, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            await stderr.WriteLineAsync("error: cancelled").ConfigureAwait(false);
            return ExitCodes.OperationalError;
        }

        foreach (var w in outcome.Warnings) await stderr.WriteLineAsync($"warning: {TerminalText.Sanitize(w)}").ConfigureAwait(false);
        if (outcome.FatalError is not null)
        {
            await stderr.WriteLineAsync($"error: {outcome.FatalError}").ConfigureAwait(false);
            return ExitCodes.OperationalError;
        }

        foreach (var e in outcome.Report.OperationalErrors)
        {
            await stderr.WriteLineAsync($"warning: [{e.Code}] {TerminalText.Sanitize(e.Scope)}: {TerminalText.Sanitize(e.Message)}").ConfigureAwait(false);
        }

        if (outcome.Report.Feeds is not null && outcome.Report.AssessmentStatus != AssessmentStatuses.Complete
            && (outcome.Report.Coverage.Failed > 0 || outcome.Report.OperationalErrors.Any(e => e.Code != "FEED_INCOMPLETE")))
        {
            await stderr.WriteLineAsync("Cannot plan fixes with incomplete feed or advisory evidence.").ConfigureAwait(false);
            return ExitCodes.OperationalError;
        }

        FixPlan plan;
        try
        {
            plan = FixPlanner.Build(outcome.Report, outcome.Occurrences, new FixOptions { MaxUpgrade = maxUpgrade, Transitive = transitive }, outcome.AllActiveFindings);
        }
        catch (Exception ex) when (ex is FixFileException or IOException or UnauthorizedAccessException)
        {
            await stderr.WriteLineAsync($"error: {ex.Message}").ConfigureAwait(false);
            return ExitCodes.OperationalError;
        }

        // AI-assisted path (--ai or --ai-scope)
        if (ai.Enabled && aiRouting is not null)
        {
            var repoRoot = Path.GetFullPath(Directory.Exists(parsed.Options.Target) ? parsed.Options.Target : Path.GetDirectoryName(Path.GetFullPath(parsed.Options.Target)) ?? ".");
            IToolRunner runner = verify ? deps.ToolRunnerFactory?.Invoke() ?? new ProcessToolRunner() : new ProcessToolRunner();
            using var client = AiFixClientFactory.Create(aiRouting, deps.HttpHandler, ai.RequestTimeoutSeconds);

            var confirm = deps.ConfirmAiFix ?? ((req, token) => PromptCliApprovalAsync(req, stderr, token));

            AiFixRunReport aiReport;
            try
            {
                aiReport = await AiFixOrchestrator.RunAsync(
                    repoRoot,
                    plan,
                    outcome,
                    ai,
                    aiRouting,
                    verify,
                    client,
                    runner,
                    async c => await ScanPipeline.ExecuteAsync(ArgParser.Parse(scanArgs).Options, deps, Verbose, c).ConfigureAwait(false),
                    confirm,
                    msg => stderr.WriteLine(TerminalText.Sanitize(msg)),
                    ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                await stderr.WriteLineAsync("error: cancelled; active phase changes were rolled back").ConfigureAwait(false);
                return ExitCodes.PolicyFailure;
            }
            catch (AiFixException ex)
            {
                await stderr.WriteLineAsync($"error: {TerminalText.Sanitize(ex.Message)}").ConfigureAwait(false);
                return ExitCodes.OperationalError;
            }

            var aiMode = verify ? "verify" : "dry-run";
            await stdout.WriteAsync(json ? Json(plan, null, aiMode, aiReport) : AiText(plan, aiReport, aiMode)).ConfigureAwait(false);
            await stdout.FlushAsync(ct).ConfigureAwait(false);

            if (!aiReport.Succeeded)
            {
                await stderr.WriteLineAsync($"error: {TerminalText.Sanitize(aiReport.Error ?? "AI Fix failed")}").ConfigureAwait(false);
                var failedCheck = aiReport.Phases.LastOrDefault(p => !p.Succeeded)?.Checks.LastOrDefault(c => c.OutputTail is { Count: > 0 });
                if (failedCheck?.OutputTail is { Count: > 0 } tail)
                {
                    foreach (var line in tail)
                    {
                        await stderr.WriteLineAsync("  | " + TerminalText.Sanitize(line)).ConfigureAwait(false);
                    }
                }

                foreach (var phase in aiReport.Phases.Where(p => p.IncompleteRollbackPaths.Count > 0))
                {
                    await stderr.WriteLineAsync($"warning: incomplete rollback in {phase.Name} phase (external edits preserved): {string.Join(", ", phase.IncompleteRollbackPaths)}").ConfigureAwait(false);
                }

                return verify ? ExitCodes.PolicyFailure : ExitCodes.OperationalError;
            }

            return ExitCodes.Ok;
        }

        // Pure deterministic path (100% unchanged when --ai / --ai-scope are not specified)
        FixRunResult? run = null;
        if (apply && plan.Files.Count > 0)
        {
            if (outcome.Report.Feeds is not null && !await Feeds.FeedRemediation.RecheckAsync(plan, deps, ct))
            {
                await stderr.WriteLineAsync("Could not reconfirm every planned version in the private feeds. No files written.").ConfigureAwait(false);
                return ExitCodes.OperationalError;
            }
            if (outcome.Report.Feeds is not null && !verify)
                plan.Notes.Add("Refresh lockfiles and rerun tromba feeds check before pushing.");

            IToolRunner runner = verify ? deps.ToolRunnerFactory?.Invoke() ?? new ProcessToolRunner() : new ProcessToolRunner();
            try
            {
                run = await FixExecutor.RunAsync(plan, verify, runner, timeout,
                    async c => await ScanPipeline.ExecuteAsync(ArgParser.Parse(scanArgs).Options, deps, Verbose, c).ConfigureAwait(false),
                    msg => stderr.WriteLine(TerminalText.Sanitize(msg)), ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                await stderr.WriteLineAsync("error: cancelled; edits were rolled back").ConfigureAwait(false);
                return ExitCodes.OperationalError;
            }
        }

        var mode = verify ? "verify" : apply ? "apply" : "dry-run";
        await stdout.WriteAsync(json ? Json(plan, run, mode, null) : Text(plan, run, mode)).ConfigureAwait(false);

        if (run?.Failure is { } failure)
        {
            await stderr.WriteLineAsync($"error: {TerminalText.Sanitize(failure)}{(run.RolledBack ? "; all changes were rolled back" : "")}").ConfigureAwait(false);
            if (run.Steps.LastOrDefault() is { Result.Success: false } bad && bad.Result.Output.Length > 0)
            {
                var tail = bad.Result.Output.TrimEnd().Split('\n').TakeLast(20);
                foreach (var line in tail) await stderr.WriteLineAsync("  | " + Restore.DotnetRestoreRunner.Sanitize(TerminalText.Sanitize(line))).ConfigureAwait(false);
            }

            return run.Applied ? ExitCodes.PolicyFailure : ExitCodes.OperationalError;
        }

        return ExitCodes.Ok;
    }

    private static async Task<bool> PromptCliApprovalAsync(AiFixApprovalRequest req, TextWriter stderr, CancellationToken ct)
    {
        await stderr.WriteLineAsync($"\n--- AI proposed source edits ({req.Phase}, attempt {req.Attempt}) ---").ConfigureAwait(false);
        await stderr.WriteLineAsync($"Provider: {S(req.Destination)}").ConfigureAwait(false);
        if (req.RemainingUserMonthlyTokens.HasValue)
        {
            await stderr.WriteLineAsync(string.Create(CultureInfo.InvariantCulture, $"Remaining Portal budget: {req.RemainingUserMonthlyTokens.Value:N0} tokens")).ConfigureAwait(false);
        }

        foreach (var d in req.Diffs)
        {
            foreach (var r in d.Rationales)
            {
                await stderr.WriteLineAsync($"  Rationale ({S(d.Path)}): {S(r)}").ConfigureAwait(false);
            }

            foreach (var line in d.Diff.TrimEnd('\n').Split('\n'))
            {
                await stderr.WriteLineAsync(DiffLine(line)).ConfigureAwait(false);
            }
        }

        await stderr.WriteLineAsync($"WARNING: {req.Warning}").ConfigureAwait(false);

        if (Console.IsInputRedirected)
        {
            await stderr.WriteLineAsync("Interactive confirmation unavailable (stdin is redirected); declining AI edits.").ConfigureAwait(false);
            return false;
        }

        await stderr.WriteAsync("Apply these AI edits and run local verification? [y/N]: ").ConfigureAwait(false);
        await stderr.FlushAsync(ct).ConfigureAwait(false);
        var lineInput = await Console.In.ReadLineAsync(ct).ConfigureAwait(false);
        return lineInput?.Trim().Equals("y", StringComparison.OrdinalIgnoreCase) == true
            || lineInput?.Trim().Equals("yes", StringComparison.OrdinalIgnoreCase) == true;
    }

    private static string AiText(FixPlan plan, AiFixRunReport ai, string mode)
    {
        var sb = new StringBuilder();
        sb.Append(CultureInfo.InvariantCulture, $"{ToolInfo.Name} fix --ai ({ai.Scope}): {mode}\n");
        sb.Append(CultureInfo.InvariantCulture, $"Provider: {S(ai.Destination)}\n");
        if (ai.SecuritySource is not null) sb.Append(CultureInfo.InvariantCulture, $"Security source: {ai.SecuritySource}\n");
        if (ai.RemainingUserMonthlyTokens.HasValue) sb.Append(CultureInfo.InvariantCulture, $"Remaining Portal budget: {ai.RemainingUserMonthlyTokens.Value:N0} tokens\n");

        foreach (var phase in ai.Phases)
        {
            sb.Append(CultureInfo.InvariantCulture, $"\nPhase: {phase.Name}  [{(phase.Succeeded ? (phase.Verified ? "verified" : "ok") : "failed")}]\n");
            if (phase.Reason is not null) sb.Append("  ").Append(S(phase.Reason)).Append('\n');
            if (phase.Attempts > 0)
            {
                sb.Append(CultureInfo.InvariantCulture, $"  AI attempts: {phase.Attempts}  |  tokens: {phase.InputTokens} in / {phase.OutputTokens} out\n");
            }

            if (phase.LocalFindings.Count > 0)
            {
                sb.Append("  Local security findings:\n");
                foreach (var f in phase.LocalFindings)
                {
                    sb.Append(CultureInfo.InvariantCulture, $"    [{S(f.Severity)}] {S(f.Path)}:{f.StartLine}-{f.EndLine}  {S(f.Title)}{(f.CweId is null ? "" : " (" + S(f.CweId) + ")")}\n");
                }
            }

            if (phase.Checks.Count > 0)
            {
                sb.Append("  Verification checks:\n");
                foreach (var c in phase.Checks)
                {
                    sb.Append(CultureInfo.InvariantCulture, $"    [{c.Status}] {S(c.Command)}  {c.DurationMs / 1000.0:0.0}s\n");
                }
            }

            if (phase.ChangedPaths.Count > 0)
            {
                sb.Append("  Changed files: ").Append(string.Join(", ", phase.ChangedPaths.Select(S))).Append('\n');
            }

            if (mode == "dry-run" && phase.PreviewDiffs.Count > 0)
            {
                foreach (var d in phase.PreviewDiffs)
                {
                    sb.Append(CultureInfo.InvariantCulture, $"\n  [{d.Kind}] {S(d.Path)}\n");
                    foreach (var line in d.Diff.TrimEnd('\n').Split('\n')) sb.Append("  ").Append(DiffLine(line)).Append('\n');
                }
            }

            if (phase.ManualSecurityReviewRequired)
            {
                sb.Append("  Manual security review required — findings are never closed automatically.\n");
            }

            foreach (var note in phase.ManualReviewNotes)
            {
                sb.Append("  manual review: ").Append(S(note)).Append('\n');
            }

            if (phase.RolledBack)
            {
                sb.Append(phase.IncompleteRollbackPaths.Count == 0
                    ? "  Rolled back all phase changes.\n"
                    : $"  Incomplete rollback (concurrent edits preserved): {string.Join(", ", phase.IncompleteRollbackPaths.Select(S))}\n");
            }
        }

        foreach (var note in ai.Notes) sb.Append("\nnote: ").Append(S(note)).Append('\n');
        return sb.ToString();
    }

    private static string Text(FixPlan plan, FixRunResult? run, string mode)
    {
        var sb = new StringBuilder();
        var files = plan.Files.Count;
        sb.Append(mode switch
        {
            "dry-run" => $"{ToolInfo.Name} fix: dry run, nothing written (re-run with --apply or --verify)\n",
            "apply" => $"{ToolInfo.Name} fix: --apply\n",
            _ => $"{ToolInfo.Name} fix: --verify\n",
        });
        sb.Append(CultureInfo.InvariantCulture, $"Planned: {plan.Changes.Count} edit(s) in {files} file(s); manual: {plan.Manual.Count}; skipped: {plan.Skipped.Count}\n");

        if (plan.Changes.Count > 0)
        {
            sb.Append("\nEdits\n");
            foreach (var c in plan.Changes)
            {
                var what = c.Package == "(property)" ? c.How : $"{S(c.Package)} {S(c.From)} -> {S(c.To)}  ({c.How})";
                sb.Append("  ").Append(S(c.File)).Append("  ").Append(what).Append('\n');
            }
        }

        if (plan.Manual.Count > 0)
        {
            sb.Append("\nManual (not edited)\n");
            foreach (var m in plan.Manual)
            {
                sb.Append(CultureInfo.InvariantCulture, $"  {S(m.Package)}@{S(m.Version)}{(m.Target is null ? "" : " -> " + S(m.Target))}: {S(m.Reason)}\n");
                foreach (var cmd in m.Commands.Take(3)) sb.Append("      ").Append(S(cmd)).Append('\n');
            }
        }

        if (plan.Skipped.Count > 0)
        {
            sb.Append("\nSkipped\n");
            foreach (var s in plan.Skipped)
            {
                sb.Append(CultureInfo.InvariantCulture, $"  {S(s.Package)}@{S(s.Version)}{(s.Target is null ? "" : " -> " + S(s.Target))}: {S(s.Reason)}\n");
            }
        }

        foreach (var n in plan.Notes) sb.Append("\nnote: ").Append(S(n)).Append('\n');

        if (mode == "dry-run" && files > 0)
        {
            sb.Append('\n');
            foreach (var f in plan.Files)
            {
                foreach (var line in UnifiedDiff.Create(f.RelativePath, f.OriginalText, f.Text).TrimEnd('\n').Split('\n')) sb.Append(DiffLine(line)).Append('\n');
            }

            if (plan.Steps.Count > 0)
            {
                sb.Append("\n--verify would run:\n");
                foreach (var s in plan.Steps) sb.Append("  ").Append(S(s.Display)).Append(s.WorkingDirectory is "" ? "" : $"   (in {S(s.WorkingDirectory)})").Append('\n');
            }
        }
        else if (mode == "apply" && run?.Applied == true)
        {
            sb.Append(CultureInfo.InvariantCulture, $"\nWrote {files} file(s). Lockfiles were not regenerated: run dotnet restore / npm install, then '{ToolInfo.Name} scan' (or use --verify).\n");
        }
        else if (run is not null)
        {
            if (run.Steps.Count > 0)
            {
                sb.Append("\nVerification\n");
                foreach (var s in run.Steps)
                {
                    var status = s.Result.Success ? "ok" : s.Result.NotFound ? "not found" : s.Result.TimedOut ? "timed out" : $"exit {s.Result.ExitCode}";
                    sb.Append(CultureInfo.InvariantCulture, $"  [{status}] {S(s.Step.Display)}  {s.Result.Duration.TotalSeconds:0.0}s\n");
                }
            }

            foreach (var r in run.Remaining) sb.Append(CultureInfo.InvariantCulture, $"  still vulnerable: {S(r.Package)}@{S(r.ResolvedVersion)} in {S(r.ProjectPath)}\n");
            if (run.NewFindings.Count > 0)
            {
                sb.Append("  advisories affecting the upgraded versions:\n");
                foreach (var n in run.NewFindings) sb.Append("    ").Append(S(n)).Append('\n');
            }

            sb.Append(run.Verified ? $"\nVerified: {plan.Targets.Count} targeted finding(s) resolved; {files} file(s) changed and lockfiles regenerated.\n"
                : run.RolledBack ? "\nVerification failed: every change was rolled back.\n" : "");
        }

        if (files == 0)
        {
            sb.Append("\nNothing to edit.\n");
        }

        return sb.ToString();
    }

    private static string S(string s) => TerminalText.Sanitize(s);

    /// <summary>Diff lines keep leading whitespace; control characters (escape sequences) are dropped.</summary>
    private static string DiffLine(string line) => string.Concat(line.Where(c => c == '\t' || !char.IsControl(c)));

    private static string Json(FixPlan plan, FixRunResult? run, string mode, AiFixRunReport? ai)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms, new JsonWriterOptions { Indented = true, Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping }))
        {
            w.WriteStartObject();
            w.WriteString("mode", mode);
            w.WriteString("root", plan.Root);
            w.WriteStartArray("changes");
            foreach (var c in plan.Changes)
            {
                w.WriteStartObject();
                w.WriteString("ecosystem", c.Ecosystem);
                w.WriteString("package", c.Package);
                w.WriteString("from", c.From);
                w.WriteString("to", c.To);
                w.WriteString("file", c.File);
                w.WriteString("how", c.How);
                w.WriteEndObject();
            }

            w.WriteEndArray();
            w.WriteStartArray("files");
            foreach (var f in plan.Files)
            {
                w.WriteStartObject();
                w.WriteString("path", f.RelativePath);
                w.WriteString("diff", UnifiedDiff.Create(f.RelativePath, f.OriginalText, f.Text));
                w.WriteEndObject();
            }

            w.WriteEndArray();
            w.WriteStartArray("manual");
            foreach (var m in plan.Manual)
            {
                w.WriteStartObject();
                w.WriteString("ecosystem", m.Ecosystem);
                w.WriteString("package", m.Package);
                w.WriteString("version", m.Version);
                if (m.Target is not null) w.WriteString("target", m.Target);
                w.WriteString("reason", m.Reason);
                w.WriteStartArray("commands");
                foreach (var c in m.Commands) w.WriteStringValue(c);
                w.WriteEndArray();
                w.WriteEndObject();
            }

            w.WriteEndArray();
            w.WriteStartArray("skipped");
            foreach (var s in plan.Skipped)
            {
                w.WriteStartObject();
                w.WriteString("ecosystem", s.Ecosystem);
                w.WriteString("package", s.Package);
                w.WriteString("version", s.Version);
                if (s.Target is not null) w.WriteString("target", s.Target);
                w.WriteString("reason", s.Reason);
                w.WriteEndObject();
            }

            w.WriteEndArray();
            w.WriteStartArray("verifySteps");
            foreach (var s in plan.Steps)
            {
                w.WriteStartObject();
                w.WriteString("command", s.Display);
                w.WriteString("workingDirectory", s.WorkingDirectory is "" ? "." : s.WorkingDirectory);
                var r = run?.Steps.FirstOrDefault(x => ReferenceEquals(x.Step, s))?.Result;
                if (r is not null)
                {
                    w.WriteNumber("exitCode", r.ExitCode);
                    w.WriteBoolean("timedOut", r.TimedOut);
                    w.WriteNumber("durationMs", (long)r.Duration.TotalMilliseconds);
                }

                w.WriteEndObject();
            }

            w.WriteEndArray();
            w.WriteStartArray("notes");
            foreach (var n in plan.Notes) w.WriteStringValue(n);
            if (ai is not null)
                foreach (var n in ai.Notes) w.WriteStringValue(n);
            w.WriteEndArray();
            if (run is not null)
            {
                w.WriteStartObject("result");
                w.WriteBoolean("applied", run.Applied);
                w.WriteBoolean("verified", run.Verified);
                w.WriteBoolean("rolledBack", run.RolledBack);
                if (run.Failure is not null) w.WriteString("failure", run.Failure);
                w.WriteStartArray("remaining");
                foreach (var r in run.Remaining) w.WriteStringValue($"{r.Package}@{r.ResolvedVersion} ({r.ProjectPath})");
                w.WriteEndArray();
                w.WriteStartArray("newFindings");
                foreach (var n in run.NewFindings) w.WriteStringValue(n);
                w.WriteEndArray();
                w.WriteEndObject();
            }

            if (ai is not null)
            {
                w.WriteStartObject("ai");
                w.WriteString("provider", ai.Provider);
                w.WriteString("destination", ai.Destination);
                w.WriteString("scope", ai.Scope);
                if (ai.SecuritySource is not null) w.WriteString("source", ai.SecuritySource);
                if (ai.Model is not null) w.WriteString("model", ai.Model);
                if (ai.RemainingUserMonthlyTokens.HasValue) w.WriteNumber("remainingUserMonthlyTokens", ai.RemainingUserMonthlyTokens.Value);
                w.WriteBoolean("succeeded", ai.Succeeded);
                if (ai.Error is not null) w.WriteString("error", ai.Error);
                w.WriteStartArray("phases");
                foreach (var p in ai.Phases)
                {
                    w.WriteStartObject();
                    w.WriteString("name", p.Name);
                    w.WriteBoolean("succeeded", p.Succeeded);
                    w.WriteBoolean("verified", p.Verified);
                    w.WriteBoolean("rolledBack", p.RolledBack);
                    w.WriteNumber("attempts", p.Attempts);
                    w.WriteStartObject("usage");
                    w.WriteNumber("inputTokens", p.InputTokens);
                    w.WriteNumber("outputTokens", p.OutputTokens);
                    if (p.EstimatedCostUsd.HasValue) w.WriteNumber("estimatedCostUsd", p.EstimatedCostUsd.Value);
                    w.WriteEndObject();
                    w.WriteStartArray("checks");
                    foreach (var c in p.Checks)
                    {
                        w.WriteStartObject();
                        w.WriteString("command", c.Command);
                        w.WriteString("workingDirectory", c.WorkingDirectory);
                        w.WriteString("status", c.Status);
                        if (c.ExitCode.HasValue) w.WriteNumber("exitCode", c.ExitCode.Value);
                        w.WriteBoolean("skipped", c.Skipped);
                        w.WriteNumber("durationMs", c.DurationMs);
                        w.WriteEndObject();
                    }
                    w.WriteEndArray();
                    w.WriteStartArray("changedPaths");
                    foreach (var cp in p.ChangedPaths) w.WriteStringValue(cp);
                    w.WriteEndArray();
                    w.WriteStartArray("incompleteRollbackPaths");
                    foreach (var ir in p.IncompleteRollbackPaths) w.WriteStringValue(ir);
                    w.WriteEndArray();
                    w.WriteBoolean("manualSecurityReviewRequired", p.ManualSecurityReviewRequired);
                    w.WriteStartArray("manualReviewNotes");
                    foreach (var mn in p.ManualReviewNotes) w.WriteStringValue(mn);
                    w.WriteEndArray();
                    if (p.Reason is not null) w.WriteString("reason", p.Reason);
                    w.WriteEndObject();
                }

                w.WriteEndArray();
                w.WriteEndObject();
            }

            w.WriteEndObject();
        }

        return FileUtil.Utf8NoBom.GetString(ms.ToArray()) + "\n";
    }

    private static async Task<int> Usage(TextWriter stderr, string message)
    {
        await stderr.WriteLineAsync($"error: {message}").ConfigureAwait(false);
        await stderr.WriteLineAsync($"Run '{ToolInfo.Name} fix --help' for usage.").ConfigureAwait(false);
        return ExitCodes.OperationalError;
    }
}
