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
/// </summary>
internal static class FixCommand
{
    public const string Help = """
        tromba fix - plan and apply dependency upgrades for fixable findings

        USAGE
          tromba fix [target] [scan options] [--apply | --verify] [fix options]

        Without --apply or --verify nothing is written: the planned edits are printed as a unified diff.

        FIX OPTIONS
          --apply                   Write the planned edits (csproj, Directory.Packages.props, Directory.Build.props,
                                    package.json). Lockfiles are not regenerated; run restore/install afterwards.
          --verify                  Apply, then run dotnet restore --force-evaluate + dotnet build --no-restore per
                                    affected project and the package manager's lockfile update per npm/pnpm/yarn root,
                                    re-scan, and require every targeted finding to be gone. Any failure restores every
                                    edited file, lockfile and restore output (exit 1).
          --max-upgrade <level>     Largest version jump applied: patch | minor | major (default: minor)
          --no-transitive           Do not pin transitive packages (CPM PackageVersion + transitive pinning, explicit
                                    PackageReference, npm/pnpm overrides, yarn resolutions)
          --verify-timeout <dur>    Per-command timeout for --verify (Go duration, default 15m)
          --json                    Machine-readable plan/result on stdout
          -h, --help                Show this help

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
                default:
                    scanArgs.Add(a);
                    break;
            }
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

        // Feed uncertainty is gated per package by the feed plan. Incomplete advisory evidence still blocks the run.
        if (outcome.Report.Feeds is not null && outcome.Report.AssessmentStatus != AssessmentStatuses.Complete
            && (outcome.Report.Coverage.Failed > 0 || outcome.Report.OperationalErrors.Any(e => e.Code != "FEED_INCOMPLETE")))
        {
            await stderr.WriteLineAsync("Cannot plan fixes with incomplete feed or advisory evidence.");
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

        FixRunResult? run = null;
        if (apply && plan.Files.Count > 0)
        {
            if (outcome.Report.Feeds is not null && !await Feeds.FeedRemediation.RecheckAsync(plan, deps, ct))
            {
                await stderr.WriteLineAsync("Could not reconfirm every planned version in the private feeds. No files written.");
                return ExitCodes.OperationalError;
            }
            if (outcome.Report.Feeds is not null && !verify)
                plan.Notes.Add("Refresh lockfiles and rerun tromba feeds check before pushing.");

            IToolRunner runner = verify ? deps.ToolRunnerFactory?.Invoke() ?? new ProcessToolRunner() : new ProcessToolRunner(); // only --verify runs tools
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
        await stdout.WriteAsync(json ? Json(plan, run, mode) : Text(plan, run, mode)).ConfigureAwait(false);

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

    private static string Json(FixPlan plan, FixRunResult? run, string mode)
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
