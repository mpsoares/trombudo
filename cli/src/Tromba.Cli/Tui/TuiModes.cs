using System.Globalization;
using System.Text;
using Tromba.Config;
using Tromba.Discovery;
using Tromba.Engine;
using Tromba.Feeds;
using Tromba.IO;
using Tromba.Model;
using Tromba.Render;
using Tromba.Scanning;

namespace Tromba.Cli.Tui;

public enum ResultMode
{
    Scan,
    Licenses,
    Feeds,
    Audit,
}

public sealed class FeedCheckOutcome
{
    public required FeedReport Report { get; init; }
    public required DiscoveryResult Discovery { get; init; }
    public required string TargetPath { get; init; }
    public string? ConfigPath { get; init; }
    public LicenseConfig? LicenseConfig { get; init; }
    public FeedBaseline? Baseline { get; init; }
    public string? FatalError { get; init; }
}

public sealed class DecisionAuditOutcome
{
    public required DecisionAuditReport Report { get; init; }
    public required CoverageSummary Coverage { get; init; }
    public bool FailOnExpired { get; init; }
    public string? FatalError { get; init; }
}

public sealed partial class TuiApp
{
    public const string FeedRequestsMarkdown = "requests-md";
    public const string LicenseNotices = "notices";

    public static readonly string[] LicenseExportFormats =
    [
        ReportFormats.Html,
        InteractiveHtml,
        ReportFormats.Markdown,
        ReportFormats.Csv,
        ReportFormats.Json,
        LicenseNotices,
        ReportFormats.Table,
    ];

    public static readonly string[] FeedExportFormats =
    [
        FeedRequestsMarkdown,
        ReportFormats.Json,
        ReportFormats.FeedsCsv,
        ReportFormats.Table,
    ];

    public static readonly string[] AuditExportFormats =
    [
        "html",
        "markdown",
        "json",
        "table",
    ];

    public static readonly string[] FeedStatusFilters = ["all", "missing", "unknown", "available"];
    public static readonly string[] AuditFlagFilters = ["all", "flagged", DecisionAudit.Expired, DecisionAudit.ReviewOverdue, DecisionAudit.ExpiringSoon, DecisionAudit.Stale, DecisionAudit.Undated, DecisionAudit.NoAuthor];
    public static readonly string[] AuditScopeChoices = ["all", "licenses", "suppressions"];

    public ResultMode Mode { get; private set; } = ResultMode.Scan;
    public FeedCheckOutcome? FeedOutcome { get; private set; }
    public DecisionAuditOutcome? AuditOutcome { get; private set; }

    public int FeedStatusIndex { get; private set; }
    public int AuditFlagIndex { get; private set; }

    // Run-only Decision audit options (shown in F3 only when Decision audit profile is selected; never saved).
    public string AuditScope { get; private set; } = "all";
    public bool AuditFailOnExpired { get; private set; }

    private Task<FeedCheckOutcome>? _feedTask;
    private Task<DecisionAuditOutcome>? _auditTask;

    public string[] ActiveExportFormats => Mode switch
    {
        ResultMode.Licenses => LicenseExportFormats,
        ResultMode.Feeds => FeedExportFormats,
        ResultMode.Audit => AuditExportFormats,
        _ => ExportFormats,
    };

    private bool ExportSupportsScope => Mode is ResultMode.Scan or ResultMode.Licenses;

    private string ExportExtensionForMode(string format) => Mode switch
    {
        ResultMode.Licenses => format switch
        {
            InteractiveHtml or ReportFormats.Html => ".html",
            ReportFormats.Markdown => ".md",
            ReportFormats.Csv => ".csv",
            ReportFormats.Json => ".json",
            _ => ".txt",
        },
        ResultMode.Feeds => format switch
        {
            FeedRequestsMarkdown => ".md",
            ReportFormats.Json => ".json",
            ReportFormats.FeedsCsv => ".csv",
            _ => ".txt",
        },
        ResultMode.Audit => format switch
        {
            "html" => ".html",
            "markdown" => ".md",
            "json" => ".json",
            _ => ".txt",
        },
        _ => ExportExtension(format),
    };

    private string DefaultExportNameForMode(string format) => Mode switch
    {
        ResultMode.Licenses => format switch
        {
            LicenseNotices => "THIRD-PARTY-NOTICES.txt",
            InteractiveHtml => "tromba-licenses-interactive.html",
            _ => "tromba-licenses" + ExportExtensionForMode(format),
        },
        ResultMode.Feeds => format switch
        {
            FeedRequestsMarkdown => "tromba-feed-requests.md",
            _ => "tromba-feeds" + ExportExtensionForMode(format),
        },
        ResultMode.Audit => "tromba-audit" + ExportExtensionForMode(format),
        _ => DefaultExportName(format),
    };

    private void ResetExportSelectionForMode()
    {
        ExportFormatIndex = 0;
        var formats = ActiveExportFormats;
        ExportPath = DefaultExportNameForMode(formats[0]);
    }

    private void StartFeedCheck(ScanOptions o)
    {
        ConfigError = null;
        ConfigNotice = null;
        LastOptions = o;
        Toast = null;
        _progress = null;
        CancelRequested = false;
        _scanCts = new CancellationTokenSource();
        _scanStarted = _clock();
        _lastSpin = _scanStarted;
        Screen = TuiScreen.Scanning;
        ShowHelp = false;
        Dirty = true;
        var ct = _scanCts.Token;
        _feedTask = Task.Run(() => RunFeedCheckAsync(o, _deps, ct), ct);
    }

    private static async Task<FeedCheckOutcome> RunFeedCheckAsync(ScanOptions o, ScanDependencies deps, CancellationToken ct)
    {
        try
        {
            RepoConfig? config = null;
            string? loaded = null;
            var excludePaths = new List<string>(o.ExcludePaths);
            if (!o.ExplicitFlags.Contains("--no-config"))
            {
                var located = RepoConfig.Locate(o.Target, o.ConfigPath);
                loaded = located.Path;
                if (located.Path is not null) config = located.Load();
                if (config?.ExcludePaths is { } configured) excludePaths.AddRange(configured);
            }

            var exclusions = excludePaths.Distinct(StringComparer.Ordinal).ToList();
            var disc = Discoverer.DiscoverAndParse(new DiscoveryOptions
            {
                Target = o.Target,
                Ecosystem = o.Ecosystem,
                ExcludePaths = exclusions,
                CancellationToken = ct,
            });
            FeedBaseline? previous = null;
            if (!string.IsNullOrWhiteSpace(o.Baseline))
            {
                previous = FeedBaseline.Load(o.Baseline, disc, o.Target);
            }

            var report = await FeedCheck.RunAsync(disc, deps, ct).ConfigureAwait(false);
            return new FeedCheckOutcome
            {
                Report = report,
                Discovery = disc,
                TargetPath = Path.GetFullPath(o.Target),
                ConfigPath = loaded,
                LicenseConfig = config?.Licenses,
                Baseline = previous,
            };
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex) when (ex is ConfigException or BaselineException or TargetException or IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return new FeedCheckOutcome
            {
                Report = new FeedReport(),
                Discovery = new DiscoveryResult(),
                TargetPath = o.Target,
                FatalError = ex.Message,
            };
        }
    }

    private void StartDecisionAudit(ScanOptions o)
    {
        ConfigError = null;
        ConfigNotice = null;
        LastOptions = o;
        Toast = null;
        _progress = null;
        CancelRequested = false;
        _scanCts = new CancellationTokenSource();
        _scanStarted = _clock();
        _lastSpin = _scanStarted;
        Screen = TuiScreen.Scanning;
        ShowHelp = false;
        Dirty = true;
        var ct = _scanCts.Token;
        var scope = AuditScope;
        var failOnExpired = AuditFailOnExpired;
        _auditTask = Task.Run(() => RunDecisionAudit(o, scope, failOnExpired, _deps, ct), ct);
    }

    private static DecisionAuditOutcome RunDecisionAudit(ScanOptions o, string scope, bool failOnExpired, ScanDependencies deps, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var licenses = scope is "all" or "licenses";
        var suppressions = scope is "all" or "suppressions";
        try
        {
            var located = RepoConfig.Locate(o.Target, o.ConfigPath, o.ExplicitFlags.Contains("--no-config"));
            var loaded = located.Path;
            var cfg = located.Path is null ? new RepoConfig() : located.Load();
            if (located.Path is not null && !cfg.HasConfigFile && located.Optional)
                loaded = Path.GetDirectoryName(located.Path);

            var disc = Discoverer.DiscoverAndParse(new DiscoveryOptions
            {
                Target = o.Target,
                Ecosystem = o.ExplicitFlags.Contains("--ecosystem") ? o.Ecosystem : cfg.Ecosystem ?? o.Ecosystem,
                ExcludePaths = [.. o.ExcludePaths, .. cfg.ExcludePaths ?? []],
                CancellationToken = ct,
            });
            List<PackageOccurrence>? inventory = disc.Coverage.Assessed > 0 ? disc.Occurrences.ToList() : null;
            var notes = new List<string>();
            if (inventory is null)
                notes.Add("No dependency inventory was assessed, so matches and stale rules were not checked.");
            var eligible = ReportText.Eligible(disc.Coverage);
            if (disc.Coverage.Assessed > 0 && disc.Coverage.Assessed < eligible)
                notes.Add($"Only {disc.Coverage.Assessed} of {eligible} projects were assessed (run 'tromba doctor'). Match counts may be low and stale flags wrong.");
            if (loaded is null) notes.Add("No project settings found (.tromba/config.yaml).");

            var report = new DecisionAuditReport
            {
                ToolVersion = ToolInfo.Version,
                GeneratedAt = ScanPipeline.FormatTimestamp(deps.Clock()),
                TargetPath = Path.GetFullPath(o.Target),
                ConfigPath = loaded,
                Scope = scope,
                Packages = inventory?.Select(x => (x.Ecosystem, x.Name, x.ResolvedVersion)).Distinct().Count(),
            };
            report.Notes.AddRange(notes);
            DecisionAudit.Add(report, cfg, inventory, deps.Clock(), licenses, suppressions);
            return new DecisionAuditOutcome
            {
                Report = report,
                Coverage = disc.Coverage,
                FailOnExpired = failOnExpired,
            };
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex) when (ex is ConfigException or TargetException or IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return new DecisionAuditOutcome
            {
                Report = new DecisionAuditReport
                {
                    ToolVersion = ToolInfo.Version,
                    GeneratedAt = ScanPipeline.FormatTimestamp(deps.Clock()),
                    TargetPath = o.Target,
                    Scope = scope,
                },
                Coverage = new CoverageSummary(),
                FailOnExpired = failOnExpired,
                FatalError = ex.Message,
            };
        }
    }

    private void CompleteFeedCheck(Task<FeedCheckOutcome> task, DateTimeOffset now)
    {
        if (task.IsCanceled || (task.IsFaulted && task.Exception!.InnerExceptions.All(e => e is OperationCanceledException)))
        {
            Screen = TuiScreen.Config;
            SetToast("Feed check cancelled", error: false);
            return;
        }

        if (task.IsFaulted)
        {
            Screen = TuiScreen.Config;
            ConfigError = "feed check failed: " + TerminalText.Sanitize(task.Exception!.GetBaseException().Message);
            return;
        }

        var res = task.Result;
        if (res.FatalError is not null)
        {
            Screen = TuiScreen.Config;
            ConfigError = TerminalText.Sanitize(res.FatalError);
            return;
        }

        FeedOutcome = res;
        AuditOutcome = null;
        Outcome = null;
        Mode = ResultMode.Feeds;
        LicensesOnlyResults = false;
        HasScanned = true;
        _active = [];
        _activeManaged = [];
        _diagnostics = FeedDiagnostics(res);
        FeedStatusIndex = 0;
        Search = "";
        Searching = false;
        Tab = ResultsTab.Feeds;
        Cursor = 0;
        Scroll = 0;
        Screen = TuiScreen.Results;
        var r = res.Report;
        SetToast($"Private feeds checked in {(int)ScanElapsedAt(now).TotalSeconds}s: {r.Available} available, {r.Missing} missing, {r.Unknown} unknown", error: r.ExitCode == 2);
    }

    private void CompleteDecisionAudit(Task<DecisionAuditOutcome> task, DateTimeOffset now)
    {
        if (task.IsCanceled || (task.IsFaulted && task.Exception!.InnerExceptions.All(e => e is OperationCanceledException)))
        {
            Screen = TuiScreen.Config;
            SetToast("Decision audit cancelled", error: false);
            return;
        }

        if (task.IsFaulted)
        {
            Screen = TuiScreen.Config;
            ConfigError = "decision audit failed: " + TerminalText.Sanitize(task.Exception!.GetBaseException().Message);
            return;
        }

        var res = task.Result;
        if (res.FatalError is not null)
        {
            Screen = TuiScreen.Config;
            ConfigError = TerminalText.Sanitize(res.FatalError);
            return;
        }

        AuditOutcome = res;
        FeedOutcome = null;
        Outcome = null;
        Mode = ResultMode.Audit;
        LicensesOnlyResults = false;
        HasScanned = true;
        _active = [];
        _activeManaged = [];
        _diagnostics = AuditDiagnostics(res);
        AuditFlagIndex = 0;
        Search = "";
        Searching = false;
        Tab = ResultsTab.Decisions;
        Cursor = 0;
        Scroll = 0;
        Screen = TuiScreen.Results;
        var flagged = res.Report.Entries.Count(e => e.Flags.Count > 0);
        SetToast($"Decision audit complete: {res.Report.Entries.Count} decision(s), {flagged} flagged", error: res.FailOnExpired && res.Report.HasExpired);
    }

    private static List<Panel> FeedDiagnostics(FeedCheckOutcome res)
    {
        var rows = new List<Panel>();
        var feeds = res.Report;
        rows.Add(new Panel("Private feeds", [feeds.Summary()], feeds.ExitCode switch { 0 => "available", 1 => "missing", _ => "unknown" }));
        foreach (var i in feeds.Issues) rows.Add(new Panel("Incomplete", [i.Project, i.Reason], "unknown"));
        foreach (var skip in feeds.Skipped) rows.Add(new Panel("Skipped", [skip.Project, skip.Reason], "skipped"));
        foreach (var gap in res.Discovery.Coverage.Items.Where(i => i.Status is not (CoverageStatuses.Assessed or CoverageStatuses.Excluded)))
            rows.Add(new Panel(gap.Status, [gap.ProjectPath, gap.Reason ?? "", gap.Instructions ?? ""], gap.Status));
        return rows;
    }

    private static List<Panel> AuditDiagnostics(DecisionAuditOutcome res)
    {
        var rows = new List<Panel>();
        foreach (var note in res.Report.Notes) rows.Add(new Panel("Note", [note], "warning"));
        foreach (var gap in res.Coverage.Items.Where(i => i.Status is not (CoverageStatuses.Assessed or CoverageStatuses.Excluded)))
            rows.Add(new Panel(gap.Status, [gap.ProjectPath, gap.Reason ?? "", gap.Instructions ?? ""], gap.Status));
        if (rows.Count == 0)
            rows.Add(new Panel("Audit status", [$"Scope: {res.Report.Scope}", $"Config: {res.Report.ConfigPath ?? "none"}"], "available"));
        return rows;
    }

    public List<FeedItem> VisibleFeedItems()
    {
        if (FeedOutcome is null) return [];
        var status = FeedStatusFilters[FeedStatusIndex];
        var q = Search.Trim();
        var order = new Dictionary<string, int>(StringComparer.Ordinal) { ["missing"] = 0, ["unknown"] = 1, ["available"] = 2 };
        return FeedOutcome.Report.Packages
            .Where(p => status == "all" || p.Status == status)
            .Where(p => q.Length == 0
                || p.Name.Contains(q, StringComparison.OrdinalIgnoreCase)
                || p.Version.Contains(q, StringComparison.OrdinalIgnoreCase)
                || p.Status.Contains(q, StringComparison.OrdinalIgnoreCase)
                || p.Reason.Contains(q, StringComparison.OrdinalIgnoreCase)
                || p.Ecosystem.Contains(q, StringComparison.OrdinalIgnoreCase)
                || p.Locations.Any(l => l.Project.Contains(q, StringComparison.OrdinalIgnoreCase)))
            .OrderBy(p => order.GetValueOrDefault(p.Status, 3))
            .ThenBy(p => p.Ecosystem, StringComparer.Ordinal)
            .ThenBy(p => p.Name, StringComparer.OrdinalIgnoreCase)
            .ThenBy(p => p.Version, StringComparer.Ordinal)
            .ToList();
    }

    public List<DecisionEntry> VisibleDecisions()
    {
        if (AuditOutcome is null) return [];
        var flag = AuditFlagFilters[AuditFlagIndex];
        var q = Search.Trim();
        return AuditOutcome.Report.Entries
            .Where(e => flag switch
            {
                "all" => true,
                "flagged" => e.Flags.Count > 0,
                _ => e.Flags.Contains(flag),
            })
            .Where(e => q.Length == 0
                || e.Kind.Contains(q, StringComparison.OrdinalIgnoreCase)
                || e.Rule.Contains(q, StringComparison.OrdinalIgnoreCase)
                || e.Decision.Contains(q, StringComparison.OrdinalIgnoreCase)
                || (e.Reason?.Contains(q, StringComparison.OrdinalIgnoreCase) == true)
                || (e.Author?.Contains(q, StringComparison.OrdinalIgnoreCase) == true)
                || (e.Reference?.Contains(q, StringComparison.OrdinalIgnoreCase) == true)
                || (e.Source?.Contains(q, StringComparison.OrdinalIgnoreCase) == true)
                || e.Flags.Any(f => f.Contains(q, StringComparison.OrdinalIgnoreCase)))
            .ToList();
    }

    private CoverageSummary? ActiveCoverage => Mode switch
    {
        ResultMode.Feeds => FeedOutcome?.Discovery.Coverage,
        ResultMode.Audit => AuditOutcome?.Coverage,
        _ => Outcome?.Report.Coverage,
    };

    private LicenseAuditReport BuildLicenseAuditReport(bool fullScope, bool htmlInteractive)
    {
        var report = Outcome!.Report;
        var opts = LastOptions!;
        var visible = fullScope ? null : VisibleLicenses().Select(p => (p.Ecosystem, p.Name, p.ResolvedVersion)).ToHashSet();
        var occurrences = Outcome.Occurrences.Where(o =>
            visible is null || visible.Contains((o.Ecosystem, o.Name, o.ResolvedVersion))).ToList();
        var summary = LicenseInventory.Build(
            occurrences,
            opts.FailOnLicense,
            opts.IgnoreDevInPolicy || (opts.FilterAffectsPolicy && opts.ProdOnly),
            opts.LicenseConfig,
            opts.DenyLicenses,
            opts.AllowLicenses,
            _clock(),
            captureLocations: htmlInteractive);
        var sources = new List<string> { "local lockfiles & package caches" };
        if (opts.LicenseConfig?.Overrides.Count > 0) sources.Add("config");
        return new LicenseAuditReport
        {
            ToolVersion = report.Metadata.ToolVersion,
            ScanTimestamp = report.Metadata.ScanTimestamp,
            TargetPath = report.Metadata.TargetPath,
            ConfigPath = report.Metadata.ConfigPath,
            AssessmentStatus = report.AssessmentStatus,
            PolicyStatus = summary.PolicyViolations is { Count: > 0 } ? PolicyStatuses.Fail : PolicyStatuses.Pass,
            MetadataSources = sources,
            AssessedFiles = report.Metadata.AssessedFiles,
            Coverage = report.Coverage,
            Summary = summary,
            OperationalErrors = report.OperationalErrors,
            ProdOnly = ProdOnly,
            ExcludeTestProjects = ExcludeTestProjects,
            DirectOnly = DirectOnly,
            FailOnLicense = opts.FailOnLicense,
            DenyLicenses = opts.DenyLicenses,
            AllowLicenses = opts.AllowLicenses,
        };
    }

    private (byte[] Bytes, string ToastMessage) RenderExportForMode(string choice)
    {
        switch (Mode)
        {
            case ResultMode.Licenses:
            {
                var htmlInteractive = choice == InteractiveHtml;
                var fmt = htmlInteractive ? ReportFormats.Html : choice;
                var audit = BuildLicenseAuditReport(ExportFull, htmlInteractive);
                var text = LicenseReportRenderer.Render(audit, fmt, new LicenseRenderOptions
                {
                    HtmlInteractive = htmlInteractive,
                    UseColor = false,
                });
                return (Encoding.UTF8.GetBytes(text), $"Exported {audit.Summary.TotalPackages} package(s) as {choice}");
            }
            case ResultMode.Feeds:
            {
                var res = FeedOutcome!;
                string text = choice switch
                {
                    FeedRequestsMarkdown => new ApprovalRequests(res.Report, res.Discovery.Occurrences, res.LicenseConfig, _clock(), res.Baseline, checkedAdvisories: false).Markdown(),
                    ReportFormats.Json => JsonReport.SerializeFeeds(res.Report) + "\n",
                    ReportFormats.FeedsCsv => FeedRenderer.Csv(res.Report),
                    _ => res.Report.Render() + "\n",
                };
                return (Encoding.UTF8.GetBytes(text), $"Exported private feed report ({res.Report.Packages.Count} package(s)) as {choice}");
            }
            case ResultMode.Audit:
            {
                var report = AuditOutcome!.Report;
                var text = DecisionAuditRenderer.Render(report, choice);
                return (Encoding.UTF8.GetBytes(text), $"Exported {report.Entries.Count} decision(s) as {choice}");
            }
            default:
            {
                var fmt = choice == InteractiveHtml ? ReportFormats.Html : choice;
                var settings = new RenderSettings
                {
                    HtmlInteractive = choice == InteractiveHtml,
                    GroupBy = GroupBy,
                    Sort = Sort,
                    View = "compact",
                    FailOn = LastOptions?.FailOn ?? "high",
                    MaxWidth = 140,
                    Manifests = FileManifestLocator.ForTarget(Outcome!.Report.Metadata.TargetPath),
                };
                var report = ExportFull || ReportFormats.IsVex(fmt) ? Outcome.FullReport() : ViewReport();
                return (ReportFormats.Render(report, fmt, settings, Outcome.Occurrences),
                    $"Exported {report.Findings.Count} finding(s) as {choice}");
            }
        }
    }
}
