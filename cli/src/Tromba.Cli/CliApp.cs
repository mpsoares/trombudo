using System.Text.Json;
using Tromba.IO;
using Tromba.Model;
using Tromba.Render;
using Tromba.Scanning;

namespace Tromba.Cli;

/// <summary>Process-independent entry point: reports go to <c>stdout</c> only; progress, warnings and errors to <c>stderr</c>.</summary>
public static class CliApp
{
    /// <param name="terminal">An interactive terminal (stdin and stdout attached to a console), or null when piped / CI.</param>
    public static async Task<int> RunAsync(IReadOnlyList<string> args, TextWriter stdout, TextWriter stderr, bool stdoutIsTerminal, ScanDependencies? deps = null, CancellationToken ct = default, Tui.ITerminal? terminal = null)
    {
        deps ??= new ScanDependencies { DefaultCacheDir = () => Cache.DiskCache.DefaultUserDir() };
        if (args.Count > 0 && args[0] == "feeds")
            return await FeedCommand.RunAsync(args.Skip(1).ToList(), stdout, stderr, deps ?? new ScanDependencies(), ct);

        if (args.Count > 0 && args[0] == "cache")
        {
            var d = deps ?? new ScanDependencies();
            return await CacheCommand.RunAsync(args.Skip(1).ToList(), stdout, stderr, d.GetEnvironmentVariable, d.Clock).ConfigureAwait(false);
        }

        if (args.Count > 0 && args[0] == "ado")
        {
            return await AdoCommand.RunAsync(args.Skip(1).ToList(), stdout, stderr, deps ?? new ScanDependencies(), ct).ConfigureAwait(false);
        }

        if (args.Count > 0 && args[0] == "org")
        {
            return await OrgCommand.RunAsync(args.Skip(1).ToList(), stdout, stderr, deps ?? new ScanDependencies(), ct).ConfigureAwait(false);
        }

        if (args.Count > 0 && args[0] == "fix")
        {
            return await FixCommand.RunAsync(args.Skip(1).ToList(), stdout, stderr, deps ?? new ScanDependencies(), ct).ConfigureAwait(false);
        }

        if (args.Count > 0 && args[0] == "init")
        {
            return await InitCommand.RunAsync(args.Skip(1).ToList(), stdout, stderr, (deps ?? new ScanDependencies()).Clock()).ConfigureAwait(false);
        }

        if (args.Count > 0 && args[0] == "why")
        {
            return await WhyCommand.RunAsync(args.Skip(1).ToList(), stdout, stderr, stdoutIsTerminal, deps ?? new ScanDependencies(), ct).ConfigureAwait(false);
        }

        if (args.Count > 0 && args[0] == "audit")
        {
            return await AuditCommand.RunAsync(args.Skip(1).ToList(), stdout, stderr, deps ?? new ScanDependencies(), ct).ConfigureAwait(false);
        }

        if (args.Count > 0 && args[0] == "licenses")
        {
            return await LicensesCommand.RunAsync(args.Skip(1).ToList(), stdout, stderr, stdoutIsTerminal, deps ?? new ScanDependencies(), ct).ConfigureAwait(false);
        }

        if (args.Count > 0 && args[0] == "update")
        {
            return await UpdateCommand.RunAsync(args.Skip(1).ToList(), stdout, stderr, deps ?? new ScanDependencies(), ct).ConfigureAwait(false);
        }

        if (args.Count > 0 && args[0] == "ai-review")
        {
            return await AiReviewCommand.RunAsync(args.Skip(1).ToList(), stdout, stderr, deps, ct).ConfigureAwait(false);
        }

        if (args.Count > 0 && args[0] == "sync")
        {
            return await SyncCommand.RunAsync(args.Skip(1).ToList(), stdout, stderr, deps, ct).ConfigureAwait(false);
        }

        if (args.Count > 0 && args[0] == "sbom")
        {
            return await SbomCommand.RunAsync(args.Skip(1).ToList(), stdout, stderr, deps, ct).ConfigureAwait(false);
        }

        if (args.Count > 0 && args[0] == "doctor")
        {
            return await DoctorCommand.RunAsync(args.Skip(1).ToList(), stdout, stderr, stdoutIsTerminal, deps ?? new ScanDependencies(), ct).ConfigureAwait(false);
        }

        ParsedArgs parsed;
        try
        {
            parsed = ArgParser.Parse(args);
        }
        catch (UsageException ex)
        {
            await stderr.WriteLineAsync($"error: {ex.Message}").ConfigureAwait(false);
            await stderr.WriteLineAsync($"Run '{ToolInfo.Name} --help' for usage.").ConfigureAwait(false);
            return ExitCodes.OperationalError;
        }

        switch (parsed.Command)
        {
            case CliCommand.Help:
                await stdout.WriteAsync(HelpText.Text).ConfigureAwait(false);
                return ExitCodes.Ok;
            case CliCommand.Version:
                await stdout.WriteLineAsync($"{ToolInfo.Name} {ToolInfo.Version}").ConfigureAwait(false);
                return ExitCodes.Ok;
        }

        // TUI: forced by --tui or `tui`; by default for `tromba [target]` and `tromba scan` on an interactive terminal unless
        // --no-tui or explicit CLI output flags ask for plain output. `scan` and --tui run the scan immediately.
        var forced = parsed.ForceTui || parsed.Command == CliCommand.Tui;
        var byDefault = parsed.Command is CliCommand.Interactive or CliCommand.Scan && !parsed.ExplicitCliOutput && !parsed.NoTui;
        if (forced || (byDefault && terminal is not null))
        {
            if (terminal is null)
            {
                await stderr.WriteLineAsync("error: the interactive UI needs an interactive terminal (stdin and stdout must not be redirected); use 'scan --no-tui' for CI").ConfigureAwait(false);
                return ExitCodes.OperationalError;
            }

            var tuiArgs = parsed.Command == CliCommand.Tui ? args.Skip(1).ToList() : args.ToList();
            var color = !parsed.Options.NoColor && (deps ?? new ScanDependencies()).GetEnvironmentVariable("NO_COLOR") is null;
            var app = Tui.TuiRunner.CreateApp(tuiArgs, deps ?? new ScanDependencies(), color, autoRun: parsed.ForceTui || parsed.Command == CliCommand.Scan);
            try
            {
                return await Tui.TuiRunner.RunAsync(app, terminal, ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is IOException or InvalidOperationException)
            {
                await stderr.WriteLineAsync($"error: interactive UI failed: {ex.Message}").ConfigureAwait(false);
                return ExitCodes.OperationalError;
            }
        }

        var opts = parsed.Options;
        void Verbose(string msg)
        {
            if (opts.Verbose)
            {
                stderr.WriteLine($"[verbose] {msg}");
            }
        }

        // Fail fast on an unwritable --output / --emit before scanning; an existing file is never touched on failure.
        foreach (var (flag, path) in opts.Emits.Select(e => ("--emit", (string?)e.Path)).Prepend(("--output", opts.Output)))
        {
            if (path is null)
            {
                continue;
            }

            var full = Path.GetFullPath(path);
            var dir = Path.GetDirectoryName(full);
            if (Directory.Exists(full) || dir is null || !Directory.Exists(dir))
            {
                await stderr.WriteLineAsync($"error: {flag} \"{path}\" is not a writable file path (parent directory must exist)").ConfigureAwait(false);
                return ExitCodes.OperationalError;
            }
        }

        // Fail fast before scanning when --output-dir names an existing file (missing directories are created, like mkdir -p).
        if (opts.OutputDir is not null)
        {
            if (File.Exists(Path.GetFullPath(opts.OutputDir)))
            {
                await stderr.WriteLineAsync($"error: --output-dir \"{opts.OutputDir}\" is an existing file, not a directory").ConfigureAwait(false);
                return ExitCodes.OperationalError;
            }
        }

        ScanProgress? previous = null;
        void Progress(ScanProgress p)
        {
            if (previous?.Stage != p.Stage || previous.Retries != p.Retries ||
                (p.Total > 0 && p.Processed == p.Total && previous.Processed != p.Total))
            {
                var count = p.Total > 0 ? $" {p.Processed}/{p.Total}" : "";
                Verbose($"{p.Stage}{count} · cache hits {p.CacheHits}, retries {p.Retries}, rate limits {p.RateLimits}");
            }
            previous = p;
        }

        ScanOutcome outcome;
        try
        {
            outcome = await ScanPipeline.ExecuteAsync(opts, deps ?? new ScanDependencies(), Verbose, ct,
                opts.Verbose ? Progress : null).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            await stderr.WriteLineAsync("error: scan cancelled").ConfigureAwait(false);
            return ExitCodes.OperationalError;
        }

        if (outcome.PortalUpload is { ProjectCreated: true } created)
        {
            await stderr.WriteLineAsync($"created portal project \"{TerminalText.Sanitize(created.ProjectSlug)}\" ({TerminalText.Sanitize(created.ProjectUrl)})").ConfigureAwait(false);
        }

        foreach (var w in outcome.Warnings)
        {
            await stderr.WriteLineAsync($"warning: {TerminalText.Sanitize(w)}").ConfigureAwait(false);
        }

        if (outcome.PortalPackages is { } checkedPackages)
        {
            await stderr.WriteLineAsync($"portal: licenses checked for {checkedPackages.Checked} packages: {checkedPackages.Denied} denied, {checkedPackages.NeedsReview} waiting for review").ConfigureAwait(false);
        }

        if (outcome.FatalError is not null)
        {
            await stderr.WriteLineAsync($"error: {outcome.FatalError}").ConfigureAwait(false);
            return ExitCodes.OperationalError;
        }

        var fullReport = opts.ReportScope == "full" ? outcome.FullReport() : null;
        var report = fullReport ?? outcome.Report;
        foreach (var e in report.OperationalErrors)
        {
            await stderr.WriteLineAsync($"warning: [{e.Code}] {TerminalText.Sanitize(e.Scope)}: {TerminalText.Sanitize(e.Message)}").ConfigureAwait(false);
        }

        var settings = new RenderSettings
        {
            HtmlInteractive = opts.HtmlInteractive,
            UseColor = !opts.NoColor && opts.Output is null && stdoutIsTerminal && Environment.GetEnvironmentVariable("NO_COLOR") is null,
            View = opts.View,
            Limit = opts.Limit,
            ShowCoverage = opts.ShowCoverage,
            MaxWidth = opts.MaxWidth,
            FailOn = opts.FailOn,
            GroupBy = opts.GroupBy,
            Sort = opts.Sort,
            Manifests = FileManifestLocator.ForTarget(report.Metadata.TargetPath),
            SbomClean = opts.SbomClean,
            VexAuthor = opts.VexAuthor,
            VexSbomSerial = opts.VexSbomSerial,
        };
        AssessmentReport ViewFor(string format, bool full) =>
            full || ReportFormats.IsVex(format) ? fullReport ??= outcome.FullReport() : report;

        var exit = ExitCodes.Compute(report.AssessmentStatus, report.PolicyStatus);
        if (opts.SplitBy is not null && opts.OutputDir is not null)
        {
            try
            {
                var summary = SplitReports.Write(report, opts.SplitBy, opts.Format, opts.OutputDir, settings);
                await stdout.WriteLineAsync($"Generated {summary.Entries.Count} {opts.Format} work-item report(s) in {summary.OutputDir} (index: {summary.IndexPath})").ConfigureAwait(false);
                await stdout.FlushAsync(ct).ConfigureAwait(false);
                if (outcome.PortalUpload is { } splitPortal)
                {
                    var baselineNote = splitPortal.DefaultBranchUpdated ? "baseline updated" : "branch scan";
                    await stderr.WriteLineAsync($"portal: synced {TerminalText.Sanitize(splitPortal.ProjectSlug)} ({splitPortal.PackageCount} packages, {splitPortal.FindingCount} findings, {baselineNote}) -> {splitPortal.ProjectUrl}").ConfigureAwait(false);
                }

                return exit;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                await stderr.WriteLineAsync($"error: failed to write split reports to \"{opts.OutputDir}\": {ex.Message}").ConfigureAwait(false);
                return ExitCodes.OperationalError;
            }
        }

        // A VEX document points to the SBOM of the same run. The serial number is made from the SBOM's content, so take it from there.
        var formats = opts.Emits.Append(new ReportEmit(opts.Format, "")).ToList();
        if (settings.VexSbomSerial is null && formats.Any(e => ReportFormats.IsVex(e.Format))
            && formats.Find(e => e.Format == ReportFormats.CycloneDx) is { } sbom)
        {
            using var bom = JsonDocument.Parse(ReportFormats.Render(ViewFor(sbom.Format, sbom.Full), sbom.Format, settings, outcome.Occurrences));
            settings = settings with { VexSbomSerial = bom.RootElement.GetProperty("serialNumber").GetString() };
        }

        // --emit: every extra report comes from this one scan, so JSON, SARIF and a PR comment never disagree.
        // Written before the primary report; colour is never used in files.
        var fileSettings = settings with { UseColor = false };
        foreach (var e in opts.Emits)
        {
            try
            {
                AtomicFile.Write(e.Path, ReportFormats.Render(ViewFor(e.Format, e.Full), e.Format, fileSettings, outcome.Occurrences));
                Verbose($"wrote {e.Format} report atomically to {e.Path}");
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                await stderr.WriteLineAsync($"error: failed to write {e.Format} report to \"{e.Path}\": {ex.Message}").ConfigureAwait(false);
                return ExitCodes.OperationalError;
            }
        }

        var payload = ReportFormats.Render(ViewFor(opts.Format, false), opts.Format, settings, outcome.Occurrences);

        try
        {
            if (opts.Output is not null)
            {
                AtomicFile.Write(opts.Output, payload);
                Verbose($"wrote {opts.Format} report atomically to {opts.Output}");
            }
            else
            {
                await stdout.WriteAsync(FileUtil.Utf8NoBom.GetString(payload)).ConfigureAwait(false);
                await stdout.FlushAsync(ct).ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            await stderr.WriteLineAsync($"error: failed to write report: {ex.Message}").ConfigureAwait(false);
            return ExitCodes.OperationalError;
        }

        if (outcome.PortalUpload is { } portal)
        {
            var baselineNote = portal.DefaultBranchUpdated ? "baseline updated" : "branch scan";
            await stderr.WriteLineAsync($"portal: synced {TerminalText.Sanitize(portal.ProjectSlug)} ({portal.PackageCount} packages, {portal.FindingCount} findings, {baselineNote}) -> {portal.ProjectUrl}").ConfigureAwait(false);
        }

        return exit;
    }
}
