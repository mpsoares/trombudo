using Tromba.Config;
using Tromba.Engine;
using Tromba.Inventory;
using Tromba.IO;
using Tromba.Model;
using Tromba.Render;
using Tromba.Scanning;

namespace Tromba.Cli.Tui;

public enum TuiScreen
{
    Config,
    Scanning,
    Results,
    Detail,
    Why,
    Suppress,
    Curate,
    Tiers,
    Export,
    Actions,
    Advisories,
    AiFix,
}

public enum ResultsTab
{
    Findings,
    Coverage,
    Licenses,
    Health,
    Diagnostics,
    Managed,
    Feeds,
    Decisions,
}

/// <summary>
/// The interactive UI as a pure state machine: keys and scan completions go in, frames come out. It never touches the console,
/// so every interaction is testable offline; <see cref="TuiRunner"/> wires it to a real terminal.
/// </summary>
public sealed partial class TuiApp
{
    public static readonly string[] SeverityThresholds = ["", Severities.Low, Severities.Medium, Severities.High, Severities.Critical];
    public static readonly string[] SeverityThresholdLabels = ["ALL", "LOW+", "MED+", "HIGH+", "CRITICAL"];
    public static readonly string[] GroupModes = ["package", "finding", "project"];
    public static readonly string[] SortModes = ["cvss", "epss", "count", "package", "severity", "reachability"];
    public static readonly string[] LicenseTierFilters = ["all", LicenseTiers.StrongCopyleft, LicenseTiers.Proprietary, LicenseTiers.WeakCopyleft, LicenseTiers.Unknown, LicenseTiers.Permissive];
    /// <summary>Export-only choice: the HTML report with the offline interactive controls (<c>--html-interactive</c>).</summary>
    public const string InteractiveHtml = "html-interactive";
    public static readonly string[] ExportFormats = [ReportFormats.ActionMarkdown, ReportFormats.PrComment, ReportFormats.Html, InteractiveHtml, ReportFormats.Json, ReportFormats.Markdown, ReportFormats.Sarif, ReportFormats.Csv, ReportFormats.CycloneDx, ReportFormats.Spdx, ReportFormats.Spdx3, ReportFormats.CycloneDxVex, ReportFormats.OpenVex, ReportFormats.Table, ReportFormats.FeedsCsv];

    private readonly Func<ScanOptions, Action<ScanProgress>, CancellationToken, Task<ScanOutcome>> _scanner;
    private readonly ScanDependencies _deps;
    private volatile ScanProgress? _progress;
    public ScanProgress? Progress => _progress;
    private readonly Func<DateTimeOffset> _clock;
    private readonly Theme _theme;
    private readonly bool _color;

    private Task<ScanOutcome>? _scanTask;
    private CancellationTokenSource? _scanCts;
    private DateTimeOffset _scanStarted;
    private DateTimeOffset _lastSpin;
    private List<Finding> _active = [];
    private List<ManagedFinding> _activeManaged = [];

    public TuiApp(ConfigForm form, Func<ScanOptions, CancellationToken, Task<ScanOutcome>> scanner, Func<DateTimeOffset> clock, bool color, string? initialError = null, IEnumerable<string>? initialWarnings = null, ScanDependencies? deps = null)
        : this(form, (options, _, ct) => scanner(options, ct), clock, color, initialError, initialWarnings, deps) { }

    internal TuiApp(ConfigForm form, Func<ScanOptions, Action<ScanProgress>, CancellationToken, Task<ScanOutcome>> scanner,
        Func<DateTimeOffset> clock, bool color, string? initialError = null, IEnumerable<string>? initialWarnings = null, ScanDependencies? deps = null)
    {
        Form = form;
        _scanner = scanner;
        _clock = clock;
        _deps = deps ?? new ScanDependencies { Clock = clock };
        _theme = new Theme(color);
        _color = color;
        ConfigError = initialError;
        var w = (initialWarnings ?? []).ToList();
        if (w.Count > 0)
        {
            SetToast(w.Count == 1 ? $"warning: {w[0]}" : $"{w.Count} warnings: {w[0]}", error: false);
        }
    }

    public ConfigForm Form { get; }
    public TuiScreen Screen { get; private set; } = TuiScreen.Config;
    public bool ShowHelp { get; private set; }
    private int _helpScroll;
    public bool ConfirmSave { get; private set; }
    public bool Quit { get; private set; }
    public bool Dirty { get; set; } = true;
    public bool HasScanned { get; private set; }
    public bool CancelRequested { get; private set; }
    public string? ConfigError { get; private set; }
    public string? ConfigNotice { get; private set; }
    public string? Toast { get; private set; }
    public bool ToastError { get; private set; }
    public ScanOutcome? Outcome { get; private set; }
    public ScanOptions? LastOptions { get; private set; }
    /// <summary>The operation in flight (tests await it, then call <see cref="Poll"/>).</summary>
    public Task? PendingScan => _scanTask ?? (Task?)_feedTask ?? (Task?)_auditTask ?? (Task?)_aiFixPreflightTask ?? _aiFixTask;
    public int SpinnerFrame { get; private set; }

    // Results explorer state (client-side triage over all active findings; no re-query).
    public ResultsTab Tab { get; private set; }
    public int SeverityIndex { get; private set; }
    public List<string> SeveritiesFilter { get; private set; } = [];
    public double MinEpss { get; private set; }
    public bool FixableOnly { get; private set; }
    public bool UnfixableOnly { get; private set; }
    public bool QuickWinsOnly { get; private set; }
    public bool ProdOnly { get; private set; }
    public bool ExcludeTestProjects { get; private set; }
    public bool DirectOnly { get; private set; }
    public bool KevOnly { get; private set; }
    public bool ExcludeOptional { get; private set; }
    public bool HideUnreachable { get; private set; }
    /// <summary>The last scan ran static reachability analysis.</summary>
    public bool HasReachability => Outcome?.Report.Metrics.Reachability is not null;
    public string GroupBy { get; private set; } = "package";
    public string Sort { get; private set; } = "cvss";
    public string Search { get; private set; } = "";
    public bool Searching { get; private set; }
    public bool CoverageGapsOnly { get; private set; }
    public int LicenseTierIndex { get; private set; }
    public int Cursor { get; private set; }
    public int Scroll { get; private set; }
    public List<Finding> Filtered { get; private set; } = [];
    public List<ManagedFinding> FilteredManaged { get; private set; } = [];
    public Metrics FilteredMetrics { get; private set; } = new();
    public List<PackageGroup> PackageGroups { get; private set; } = [];
    public List<ProjectGroup> ProjectGroups { get; private set; } = [];

    // Detail / why / suppression / export state.
    public object? DetailItem { get; private set; }
    public int DetailScroll { get; private set; }
    public WhyReport? WhyReport { get; private set; }
    public int WhyScroll { get; private set; }
    public bool WhyTreeMode { get; private set; } = true;
    public bool WhyAllVersions { get; private set; }
    private (string Ecosystem, string Name, string Version)? _whyTarget;
    private TuiScreen _whyReturn = TuiScreen.Results;
    public string[] SuppressValues { get; } = new string[5];
    public int SuppressFocus { get; private set; }
    public string? SuppressError { get; private set; }
    public int ExportFormatIndex { get; private set; }
    public bool ExportFull { get; private set; }
    private const string OverwritePrompt = "File exists. Press Enter again to overwrite or edit the path.";
    private string? _overwritePath;
    public string ExportPath { get; private set; } = DefaultExportName(ExportFormats[0]);
    public string? ExportError { get; private set; }
    private TuiScreen _exportReturn = TuiScreen.Results;
    private int _viewportRows = 10;

    public static readonly string[] SuppressLabels = ["Advisory ID", "Package", "Reason", "Author (optional)", "Expires (YYYY-MM-DD)"];

    /// <summary>Exit code after the UI closes: 0 before any run, otherwise the last run's 0/1/2.</summary>
    public int ExitCode => !HasScanned ? ExitCodes.Ok : Mode switch
    {
        ResultMode.Feeds => FeedOutcome?.Report.ExitCode ?? ExitCodes.Ok,
        ResultMode.Audit => AuditOutcome is { FailOnExpired: true, Report.HasExpired: true } ? ExitCodes.PolicyFailure : ExitCodes.Ok,
        _ => Outcome is not null ? ExitCodes.Compute(Outcome.Report.AssessmentStatus, Outcome.Report.PolicyStatus) : ExitCodes.Ok,
    };

    public List<Finding> ActiveFindings => _active;

    // ------------------------------------------------------------------ scanning

    public void StartScan()
    {
        if (PendingScan is not null)
        {
            return;
        }

        ScanOptions o;
        try
        {
            o = ProfileOptions();
        }
        catch (Exception ex) when (ex is UsageException or ConfigException or IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            ConfigError = ex.Message;
            Screen = TuiScreen.Config;
            Dirty = true;
            return;
        }

        if (_profile == Profile.Feeds)
        {
            StartFeedCheck(o);
            return;
        }

        if (_profile == Profile.Audit)
        {
            StartDecisionAudit(o);
            return;
        }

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
        try
        {
            _scanTask = _scanner(o, p => _progress = p, _scanCts.Token);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            _scanTask = Task.FromException<ScanOutcome>(ex);
        }
    }

    public void CancelScan()
    {
        if (_scanCts is not null && !_scanCts.IsCancellationRequested)
        {
            CancelRequested = true;
            _scanCts.Cancel();
            Dirty = true;
        }

        CancelAiFix();
    }

    public TimeSpan ScanElapsed => PendingScan is null ? TimeSpan.Zero : _clock() - _scanStarted;

    /// <summary>Advance the spinner and absorb a finished scan. Call on every loop iteration.</summary>
    public void Poll()
    {
        var pending = PendingScan;
        if (pending is null)
        {
            return;
        }

        var now = _clock();
        if (now - _lastSpin >= TimeSpan.FromMilliseconds(100))
        {
            _lastSpin = now;
            SpinnerFrame++;
            Dirty = true;
        }

        if (!pending.IsCompleted)
        {
            return;
        }

        if (_aiFixPreflightTask is { IsCompleted: true } preflightTask)
        {
            _aiFixPreflightTask = null;
            CompleteAiFixPreflight(preflightTask);
            return;
        }

        if (_aiFixTask is { IsCompleted: true } aiFixTask)
        {
            _aiFixTask = null;
            CompleteAiFixRun(aiFixTask);
            return;
        }

        _scanCts?.Dispose();
        _scanCts = null;
        Dirty = true;

        if (_feedTask is { } feedTask)
        {
            _feedTask = null;
            CompleteFeedCheck(feedTask, now);
            return;
        }

        if (_auditTask is { } auditTask)
        {
            _auditTask = null;
            CompleteDecisionAudit(auditTask, now);
            return;
        }

        var task = _scanTask!;
        _scanTask = null;
        if (task.IsCanceled || (task.IsFaulted && task.Exception!.InnerExceptions.All(e => e is OperationCanceledException)))
        {
            Screen = TuiScreen.Config;
            SetToast("Scan cancelled", error: false);
            return;
        }

        if (task.IsFaulted)
        {
            Screen = TuiScreen.Config;
            ConfigError = "scan failed: " + TerminalText.Sanitize(task.Exception!.GetBaseException().Message);
            return;
        }

        var outcome = task.Result;
        Outcome = outcome;
        FeedOutcome = null;
        AuditOutcome = null;
        HasScanned = true;
        LicensesOnlyResults = LastOptions!.LicensesOnly;
        Mode = LicensesOnlyResults ? ResultMode.Licenses : ResultMode.Scan;
        if (outcome.FatalError is not null)
        {
            Screen = TuiScreen.Config;
            ConfigError = TerminalText.Sanitize(outcome.FatalError);
            return;
        }

        _active = [.. outcome.AllActiveFindings];
        _activeManaged = outcome.Report.Managed is null ? [] : [.. (outcome.AllActiveManagedFindings ?? outcome.Report.Managed.Findings)];
        _diagnostics = Diagnostics(outcome);
        Tab = LicensesOnlyResults ? ResultsTab.Licenses : _active.Count == 0 && _activeManaged.Count > 0 ? ResultsTab.Managed : ResultsTab.Findings;
        BlockingOnly = false;
        InitTriage(LastOptions!);
        Recompute();
        Screen = TuiScreen.Results;
        Cursor = 0;
        Scroll = 0;
        var warnings = outcome.Warnings.Count + outcome.Report.OperationalErrors.Count;
        if (warnings > 0)
        {
            var first = outcome.Warnings.Count > 0 ? outcome.Warnings[0] : $"[{outcome.Report.OperationalErrors[0].Code}] {outcome.Report.OperationalErrors[0].Message}";
            SetToast($"{warnings} warning(s): {TerminalText.Sanitize(first)}", error: outcome.Report.OperationalErrors.Count > 0);
        }
        else if (LicensesOnlyResults)
        {
            var lic = outcome.Report.Licenses!;
            SetToast($"License audit complete in {(int)ScanElapsedAt(now).TotalSeconds}s: {lic.TotalPackages} package(s), {lic.ByTier.Unknown} unresolved", error: false);
        }
        else
        {
            var mText = _activeManaged.Count > 0 ? $", {_activeManaged.Count} managed" : "";
            SetToast($"Scan complete in {(int)ScanElapsedAt(now).TotalSeconds}s: {outcome.AllActiveFindings.Count} active finding(s){mText}", error: false);
        }
    }

    private TimeSpan ScanElapsedAt(DateTimeOffset now) => now - _scanStarted;

    private void InitTriage(ScanOptions o)
    {
        ExportFull = o.ReportScope == "full";
        Search = "";
        SeverityIndex = Math.Max(0, Array.IndexOf(SeverityThresholds, o.MinSeverity ?? ""));
        SeveritiesFilter = [.. o.Severities];
        MinEpss = o.MinEpss;
        FixableOnly = o.FixableOnly;
        UnfixableOnly = o.UnfixableOnly;
        QuickWinsOnly = o.QuickWinsOnly;
        ProdOnly = o.ProdOnly;
        ExcludeTestProjects = o.ExcludeTestProjects;
        DirectOnly = o.DirectOnly;
        KevOnly = o.KevOnly;
        ExcludeOptional = o.ExcludeOptional;
        HideUnreachable = o.HideUnreachable;
        GroupBy = Array.IndexOf(GroupModes, Form["group-by"]) >= 0 ? Form["group-by"] : "package";
        Sort = Array.IndexOf(SortModes, o.Sort) >= 0 ? o.Sort : "cvss";
    }

    private FilterOptions CurrentFilters() => new()
    {
        Severities = SeveritiesFilter,
        MinSeverity = SeverityThresholds[SeverityIndex] is { Length: > 0 } s ? s : null,
        MinEpss = MinEpss,
        FixableOnly = FixableOnly,
        UnfixableOnly = UnfixableOnly,
        QuickWinsOnly = QuickWinsOnly,
        ProdOnly = ProdOnly,
        ExcludeTestProjects = ExcludeTestProjects,
        DirectOnly = DirectOnly,
        KevOnly = KevOnly,
        ExcludeOptional = ExcludeOptional,
        HideUnreachable = HideUnreachable,
    };

    private List<string> ViewPredicates()
    {
        var filters = CurrentFilters().Predicates();
        if (BlockingOnly) filters.Add("policy=blocking");
        if (Search.Trim() is { Length: > 0 } q) filters.Add("search=" + q);
        return filters;
    }

    /// <summary>Re-apply triage toggles, search and sort to the active findings (instant; no network).</summary>
    public void Recompute()
    {
        var filters = CurrentFilters();
        var list = FindingFilter.Apply(_active, filters);
        if (BlockingOnly) list.RemoveAll(f => !Blocks(f));
        var q = Search.Trim();
        if (q.Length > 0)
        {
            list = list.Where(f => Matches(f, q)).ToList();
        }

        Filtered = FindingSorter.Sort(list, Sort);
        FilteredMetrics = MetricsCalculator.Compute(Filtered, _active.Count, HasReachability);
        PackageGroups = Grouping.ByPackage(Filtered, Sort);
        ProjectGroups = Grouping.ByProject(Filtered, Sort);

        var mList = ReportViews.FilterManaged(_activeManaged, filters);
        if (BlockingOnly) mList.RemoveAll(mf => !BlocksManaged(mf));
        if (q.Length > 0)
        {
            mList = mList.Where(mf => MatchesManaged(mf, q)).ToList();
        }

        FilteredManaged = mList;
        ClampCursor();
        Dirty = true;
    }

    public static bool MatchesManaged(ManagedFinding f, string q)
    {
        bool Has(string? s) => s is not null && s.Contains(q, StringComparison.OrdinalIgnoreCase);
        return Has(f.Engine) || Has(f.Category) || Has(f.RuleId) || Has(f.Title) || Has(f.Target) || Has(f.Resource) || Has(f.PackageName) || Has(f.Guidance);
    }

    public static bool Matches(Finding f, string q)
    {
        bool Has(string? s) => s is not null && s.Contains(q, StringComparison.OrdinalIgnoreCase);
        return Has(f.Package.Name) || Has(f.Package.ResolvedVersion) || Has(f.Package.LocalAlias) || Has(f.Advisory.Id) || Has(f.Advisory.Summary)
               || f.Advisory.Aliases.Any(Has) || f.Locations.Any(l => Has(l.ProjectPath) || Has(l.Context) || Has(l.LocalAlias));
    }

    public List<CoverageItem> VisibleCoverage() =>
        ActiveCoverage?.Items.Where(i => !CoverageGapsOnly || i.Status is CoverageStatuses.Unassessed or CoverageStatuses.Unsupported or CoverageStatuses.Failed).ToList() ?? [];

    public List<LicenseInventoryItem> VisibleLicenses()
    {
        var tier = LicenseTierFilters[LicenseTierIndex];
        var q = Search.Trim();
        return Outcome?.Report.Licenses?.Packages
            .Where(p => tier == "all" || p.Tier == tier)
            .Where(p => q.Length == 0 || p.Name.Contains(q, StringComparison.OrdinalIgnoreCase) || p.License.Contains(q, StringComparison.OrdinalIgnoreCase))
            .ToList() ?? [];
    }

    public bool HasLicensesTab => Outcome?.Report.Licenses is not null;

    /// <summary>The shown results come from a "Licenses only" scan: no advisories were queried, so there is no Findings tab.</summary>
    public bool LicensesOnlyResults { get; private set; }

    public bool HasManagedTab => Outcome?.Report.Managed is not null;

    public int RowCount => Tab switch
    {
        ResultsTab.Coverage => VisibleCoverage().Count,
        ResultsTab.Diagnostics => _diagnostics.Count,
        ResultsTab.Health => Outcome?.Report.Health?.Signals.Count ?? 0,
        ResultsTab.Licenses => VisibleLicenses().Count,
        ResultsTab.Managed => FilteredManaged.Count,
        ResultsTab.Feeds => VisibleFeedItems().Count,
        ResultsTab.Decisions => VisibleDecisions().Count,
        _ => GroupBy switch { "finding" => Filtered.Count, "project" => ProjectGroups.Count, _ => PackageGroups.Count },
    };

    private object? SelectedItem()
    {
        if (RowCount == 0)
        {
            return null;
        }

        return Tab switch
        {
            ResultsTab.Coverage => VisibleCoverage()[Cursor],
            ResultsTab.Diagnostics => _diagnostics[Cursor],
            ResultsTab.Health => Outcome!.Report.Health!.Signals[Cursor],
            ResultsTab.Licenses => VisibleLicenses()[Cursor],
            ResultsTab.Managed => FilteredManaged[Cursor],
            ResultsTab.Feeds => VisibleFeedItems()[Cursor],
            ResultsTab.Decisions => VisibleDecisions()[Cursor],
            _ => GroupBy switch { "finding" => Filtered[Cursor], "project" => ProjectGroups[Cursor], _ => PackageGroups[Cursor] },
        };
    }

    private void ClampCursor()
    {
        var n = RowCount;
        Cursor = n == 0 ? 0 : Math.Clamp(Cursor, 0, n - 1);
        if (Cursor < Scroll)
        {
            Scroll = Cursor;
        }

        if (Cursor >= Scroll + _viewportRows)
        {
            Scroll = Cursor - _viewportRows + 1;
        }

        Scroll = Math.Max(0, Math.Min(Scroll, Math.Max(0, n - _viewportRows)));
    }

    private void SetToast(string message, bool error)
    {
        Toast = message;
        ToastError = error;
        Dirty = true;
    }

    // ------------------------------------------------------------------ keys

    /// <summary>
    /// Ctrl+letter chord. Matches the decoded key plus Control modifier, and also the raw control character (Ctrl+S = 0x13):
    /// some hosts (ConPTY without win32-input-mode, IME layers, multiplexers) deliver the character with no modifier or with
    /// <c>ConsoleKey</c> 0, so relying on the modifier alone silently drops the chord.
    /// </summary>
    public static bool IsCtrl(ConsoleKeyInfo k, ConsoleKey key) =>
        (k.Key == key && (k.Modifiers & ConsoleModifiers.Control) != 0)
        || (key is >= ConsoleKey.A and <= ConsoleKey.Z && k.KeyChar == (char)(key - ConsoleKey.A + 1) && k.Key is not (ConsoleKey.Tab or ConsoleKey.Enter or ConsoleKey.Backspace));

    /// <summary>
    /// Save chord: Ctrl+S, or F2 for hosts that swallow Ctrl+S (IDE terminals bind it to "save file"; terminals with XON/XOFF
    /// flow control treat it as "stop output").
    /// </summary>
    public static bool IsSave(ConsoleKeyInfo k) => k.Key == ConsoleKey.F2 || IsCtrl(k, ConsoleKey.S);

    /// <summary>Printable input only: drops NUL, control characters and Alt/Ctrl chords (Windows delivers Ctrl+S as '\u0013').</summary>
    public static bool IsPrintable(ConsoleKeyInfo k) =>
        k.KeyChar != '\0' && !char.IsControl(k.KeyChar) && (k.Modifiers & (ConsoleModifiers.Alt | ConsoleModifiers.Control)) == 0;

    public void HandleKey(ConsoleKeyInfo k)
    {
        Dirty = true;
        if (IsCtrl(k, ConsoleKey.C) || IsCtrl(k, ConsoleKey.Q))
        {
            if (Screen == TuiScreen.AiFix && PendingAiFix is not null && !_aiFixCancelRequested)
            {
                CancelAiFix();
                return;
            }

            CancelScan();
            Quit = true;
            return;
        }

        if (ShowHelp)
        {
            switch (k.Key)
            {
                case ConsoleKey.DownArrow: _helpScroll++; break;
                case ConsoleKey.UpArrow: _helpScroll--; break;
                case ConsoleKey.PageDown: _helpScroll += _viewportRows; break;
                case ConsoleKey.PageUp: _helpScroll -= _viewportRows; break;
                case ConsoleKey.Home: _helpScroll = 0; break;
                default: ShowHelp = false; _helpScroll = 0; break;
            }
            return;
        }

        switch (Screen)
        {
            case TuiScreen.Config: ConfigKey(k); break;
            case TuiScreen.Scanning: ScanningKey(k); break;
            case TuiScreen.Results: ResultsKey(k); break;
            case TuiScreen.Detail: DetailKey(k); break;
            case TuiScreen.Why: WhyKey(k); break;
            case TuiScreen.Curate: CurateKey(k); break;
            case TuiScreen.Tiers: TiersKey(k); break;
            case TuiScreen.Suppress: SuppressKey(k); break;
            case TuiScreen.Export: ExportKey(k); break;
            case TuiScreen.Actions or TuiScreen.Advisories: MenuKey(k); break;
            case TuiScreen.AiFix: AiFixKey(k); break;
        }
    }

    private void ConfigKey(ConsoleKeyInfo k)
    {
        if (ConfirmSave)
        {
            ConfirmSave = false;
            if (k.KeyChar is 'y' or 'Y' || k.Key == ConsoleKey.Enter || IsSave(k))
            {
                try
                {
                    var path = Form.Save();
                    ConfigError = null;
                    ConfigNotice = $"Saved configuration to {path} (comments preserved)";
                }
                catch (Exception ex) when (ex is UsageException or ConfigException or IOException or UnauthorizedAccessException or FormatException
                                               or ArgumentException or NotSupportedException or System.Security.SecurityException)
                {
                    ConfigError = "save failed: " + ex.Message;
                }
            }
            else
            {
                ConfigNotice = "Save cancelled";
            }

            return;
        }

        var f = Form.Current;
        if (k.Key == ConsoleKey.F5 || IsCtrl(k, ConsoleKey.R))
        {
            StartScan();
            return;
        }

        if (IsSave(k) || k.Key is ConsoleKey.F3 or ConsoleKey.PageDown or ConsoleKey.PageUp
            or ConsoleKey.Tab or ConsoleKey.UpArrow or ConsoleKey.DownArrow or ConsoleKey.Enter)
        {
            try
            {
                Form.RefreshRepository();
            }
            catch (Exception ex) when (ex is ConfigException or UsageException or ArgumentException or IOException or UnauthorizedAccessException or NotSupportedException)
            {
                ConfigError = ex.Message;
                if (IsSave(k)) return;
            }

            if (IsSave(k))
            {
                if (!CanSaveConfig)
                {
                    ConfigNotice = $"Saving .tromba/config.yaml is disabled in {ProfileNames[(int)_profile]} profile.";
                    return;
                }

                ConfirmSave = true;
                ConfigNotice = null;
                return;
            }
        }

        if (k.Key == ConsoleKey.F1)
        {
            ShowHelp = true;
            return;
        }

        if (k.Key == ConsoleKey.F3)
        {
            _advanced = Compact;
            Form.Cursor = _entryRow = _profileCursor = 0;
            return;
        }
        if (Compact && EntryKey(k)) return;

        switch (k.Key)
        {
            case ConsoleKey.UpArrow:
            case ConsoleKey.Tab when (k.Modifiers & ConsoleModifiers.Shift) != 0:
                MoveConfigCursor(-1);
                return;
            case ConsoleKey.DownArrow:
            case ConsoleKey.Tab:
                MoveConfigCursor(+1);
                return;
            case ConsoleKey.PageUp:
                JumpConfigCursor(-10);
                return;
            case ConsoleKey.PageDown:
                JumpConfigCursor(+10);
                return;
            case ConsoleKey.Escape:
                if (!Compact)
                {
                    _advanced = false;
                    Form.Cursor = 0;
                    _entryRow = 0;
                    _profileCursor = 0;
                }

                return;
        }

        var entry = FocusedConfigEntry();
        if (entry.Id == "audit-scope")
        {
            if (k.Key is ConsoleKey.Enter or ConsoleKey.Spacebar or ConsoleKey.RightArrow)
                AuditScope = AuditScopeChoices[(Array.IndexOf(AuditScopeChoices, AuditScope) + 1) % AuditScopeChoices.Length];
            else if (k.Key == ConsoleKey.LeftArrow)
                AuditScope = AuditScopeChoices[(Array.IndexOf(AuditScopeChoices, AuditScope) + AuditScopeChoices.Length - 1) % AuditScopeChoices.Length];
            return;
        }

        if (entry.Id == "audit-fail-on-expired")
        {
            if (k.Key is ConsoleKey.Enter or ConsoleKey.Spacebar or ConsoleKey.LeftArrow or ConsoleKey.RightArrow)
                AuditFailOnExpired = !AuditFailOnExpired;
            return;
        }

        if (entry.Kind == FieldKind.Button)
        {
            if (k.Key is ConsoleKey.Enter or ConsoleKey.Spacebar) StartScan();
            return;
        }

        if (entry.FormIndex is { } fi) f = ConfigForm.Fields[fi];

        switch (f.Kind)
        {
            case FieldKind.Button when k.Key is ConsoleKey.Enter or ConsoleKey.Spacebar:
                StartScan();
                return;
            case FieldKind.Bool when k.Key is ConsoleKey.Enter or ConsoleKey.Spacebar or ConsoleKey.LeftArrow or ConsoleKey.RightArrow:
                Form.Toggle(f, Checked(f.Id));
                return;
            case FieldKind.Choice when k.Key is ConsoleKey.Enter or ConsoleKey.Spacebar or ConsoleKey.RightArrow:
                Form.Cycle(f, +1);
                return;
            case FieldKind.Choice when k.Key is ConsoleKey.LeftArrow:
                Form.Cycle(f, -1);
                return;
            case FieldKind.Text:
                if (k.Key == ConsoleKey.Enter)
                {
                    StartScan();
                }
                else
                {
                    Form[f.Id] = Edit(f.Id, Form[f.Id], k);
                }

                return;
        }
    }

    private void ScanningKey(ConsoleKeyInfo k)
    {
        if (k.Key == ConsoleKey.Escape || k.KeyChar is 'q' or 'c')
        {
            CancelScan();
        }
    }

    private void ResultsKey(ConsoleKeyInfo k)
    {
        if (Searching)
        {
            switch (k.Key)
            {
                case ConsoleKey.Escape:
                    Search = "";
                    Searching = false;
                    Recompute();
                    return;
                case ConsoleKey.Enter:
                    Searching = false;
                    return;
                case ConsoleKey.UpArrow or ConsoleKey.DownArrow or ConsoleKey.PageUp or ConsoleKey.PageDown:
                    Navigate(k.Key);
                    return;
            }

            Search = Edit("search", Search, k);
            Recompute();

            return;
        }

        switch (k.Key)
        {
            case ConsoleKey.UpArrow or ConsoleKey.DownArrow or ConsoleKey.PageUp or ConsoleKey.PageDown or ConsoleKey.Home or ConsoleKey.End:
                Navigate(k.Key);
                return;
            case ConsoleKey.Tab:
                var tabs = AvailableTabs();
                var step = (k.Modifiers & ConsoleModifiers.Shift) == 0 ? 1 : -1;
                SwitchTab(tabs[(tabs.IndexOf(Tab) + step + tabs.Count) % tabs.Count]);
                return;
            case ConsoleKey.Spacebar:
                OpenActions(SelectedItem());
                return;
            case ConsoleKey.Enter:
                OpenDetail();
                return;
            case ConsoleKey.Escape:
                Toast = null;
                _advanced = false;
                Form.Cursor = 0;
                _entryRow = 0;
                _profileCursor = 0;
                Screen = TuiScreen.Config;
                return;
            case ConsoleKey.F1:
                ShowHelp = true;
                return;
            case ConsoleKey.F3:
                _advanced = true;
                _profileCursor = 0;
                Screen = TuiScreen.Config;
                return;
        }

        if (IsSave(k))
        {
            OpenExport(TuiScreen.Results);
            return;
        }

        switch (k.KeyChar)
        {
            case 'q': Quit = true; return;
            case 'i' when Outcome is not null:
                DetailItem = ViewReport().Metadata;
                DetailScroll = 0;
                Screen = TuiScreen.Detail;
                return;
            case '?': ShowHelp = true; return;
            case '1' when Mode == ResultMode.Feeds: SwitchTab(ResultsTab.Feeds); return;
            case '1' when Mode == ResultMode.Audit: SwitchTab(ResultsTab.Decisions); return;
            case '1' when !LicensesOnlyResults: SwitchTab(ResultsTab.Findings); return;
            case '2': SwitchTab(ResultsTab.Coverage); return;
            case '3' when HasLicensesTab: SwitchTab(ResultsTab.Licenses); return;
            case '4' when Outcome?.Report.Health is not null: SwitchTab(ResultsTab.Health); return;
            case '5': SwitchTab(ResultsTab.Diagnostics); return;
            case '6' when HasManagedTab: SwitchTab(ResultsTab.Managed); return;
            case 'b' when Mode == ResultMode.Scan: ToggleBlockers(); return;
            case '/': _editing = null; Searching = true; return;
            case 'v' when Mode == ResultMode.Scan: SeveritiesFilter = []; SeverityIndex = (SeverityIndex + 1) % SeverityThresholds.Length; break;
            case 'f' when Tab == ResultsTab.Feeds: FeedStatusIndex = (FeedStatusIndex + 1) % FeedStatusFilters.Length; Cursor = 0; Scroll = 0; ClampCursor(); return;
            case 'f' when Tab == ResultsTab.Decisions: AuditFlagIndex = (AuditFlagIndex + 1) % AuditFlagFilters.Length; Cursor = 0; Scroll = 0; ClampCursor(); return;
            case 'f' when Mode == ResultMode.Scan: FixableOnly = !FixableOnly; if (FixableOnly) UnfixableOnly = false; break;
            case 'u' when Mode == ResultMode.Scan: UnfixableOnly = !UnfixableOnly; if (UnfixableOnly) FixableOnly = false; break;
            case 'w' when Mode == ResultMode.Scan: QuickWinsOnly = !QuickWinsOnly; break;
            case 'p' when Mode == ResultMode.Scan: ProdOnly = !ProdOnly; break;
            case 't' when Mode == ResultMode.Scan: ExcludeTestProjects = !ExcludeTestProjects; break;
            case 'T' when Tab == ResultsTab.Licenses && HasLicensesTab: OpenTiers(); return;
            case 'd' when Mode == ResultMode.Scan: DirectOnly = !DirectOnly; break;
            case 'k' when Mode == ResultMode.Scan: KevOnly = !KevOnly; break;
            case 'o' when Tab == ResultsTab.Licenses: OpenCuration(); return;
            case 'o' when Mode == ResultMode.Scan: ExcludeOptional = !ExcludeOptional; break;
            case 'n' when HasReachability: HideUnreachable = !HideUnreachable; break;
            case 'g' when Mode == ResultMode.Scan: GroupBy = GroupModes[(Array.IndexOf(GroupModes, GroupBy) + 1) % GroupModes.Length]; Cursor = 0; Scroll = 0; break;
            case 's' when Mode == ResultMode.Scan: Sort = SortModes[(Array.IndexOf(SortModes, Sort) + 1) % SortModes.Length]; break;
            case 'x': ResetTriage(); break;
            case 'a' when Tab == ResultsTab.Coverage: CoverageGapsOnly = !CoverageGapsOnly; Cursor = 0; Scroll = 0; ClampCursor(); return;
            case 'l' when Tab == ResultsTab.Licenses: LicenseTierIndex = (LicenseTierIndex + 1) % LicenseTierFilters.Length; Cursor = 0; Scroll = 0; ClampCursor(); return;
            case 'c': Screen = TuiScreen.Config; return;
            case 'r': StartScan(); return;
            case 'y': OpenWhy(SelectedItem(), TuiScreen.Results); return;
            case 'e': OpenExport(TuiScreen.Results); return;
            default: return;
        }

        if (Mode == ResultMode.Scan) Recompute();
        else ClampCursor();
    }

    private void ResetTriage()
    {
        SeverityIndex = 0;
        SeveritiesFilter = [];
        MinEpss = 0;
        FixableOnly = UnfixableOnly = QuickWinsOnly = ProdOnly = ExcludeTestProjects = DirectOnly = KevOnly = ExcludeOptional = HideUnreachable = false;
        FeedStatusIndex = 0;
        AuditFlagIndex = 0;
        LicenseTierIndex = 0;
        CoverageGapsOnly = false;
        Search = "";
        Searching = false;
        BlockingOnly = false;
        SetToast("Filters and search cleared", error: false);
    }

    private void SwitchTab(ResultsTab tab)
    {
        Tab = tab;
        Cursor = 0;
        Scroll = 0;
        ClampCursor();
    }

    private void Navigate(ConsoleKey key)
    {
        var n = RowCount;
        if (n == 0)
        {
            return;
        }

        Cursor = key switch
        {
            ConsoleKey.UpArrow => Cursor - 1,
            ConsoleKey.DownArrow => Cursor + 1,
            ConsoleKey.PageUp => Cursor - _viewportRows,
            ConsoleKey.PageDown => Cursor + _viewportRows,
            ConsoleKey.Home => 0,
            ConsoleKey.End => n - 1,
            _ => Cursor,
        };
        ClampCursor();
    }

    private void OpenDetail()
    {
        if (SelectedItem() is { } item)
        {
            DetailItem = item;
            DetailScroll = 0;
            Screen = TuiScreen.Detail;
        }
    }

    private void DetailKey(ConsoleKeyInfo k)
    {
        switch (k.Key)
        {
            case ConsoleKey.V when k.Modifiers == 0 && DetailItem is FixPreview { Steps.Count: > 0 } preview:
                preview.Expanded = !preview.Expanded;
                preview.RevealSteps = preview.Expanded;
                if (preview.Expanded) preview.PreviousScroll = DetailScroll;
                else DetailScroll = preview.PreviousScroll;
                return;
            case ConsoleKey.Spacebar when DetailItem is not (Panel or FixPreview):
                OpenActions(DetailItem);
                return;
            case ConsoleKey.Escape or ConsoleKey.Backspace or ConsoleKey.LeftArrow:
                Screen = TuiScreen.Results;
                return;
            case ConsoleKey.UpArrow: DetailScroll = Math.Max(0, DetailScroll - 1); return;
            case ConsoleKey.DownArrow: DetailScroll++; return;
            case ConsoleKey.PageUp: DetailScroll = Math.Max(0, DetailScroll - _viewportRows); return;
            case ConsoleKey.PageDown: DetailScroll += _viewportRows; return;
            case ConsoleKey.Home: DetailScroll = 0; return;
            case ConsoleKey.F1: ShowHelp = true; return;
        }

        if (IsSave(k))
        {
            OpenExport(TuiScreen.Detail);
            return;
        }

        switch (k.KeyChar)
        {
            case 'q': Screen = TuiScreen.Results; return;
            case '?': ShowHelp = true; return;
            case 's': OpenSuppress(); return;
            case 'y': OpenWhy(DetailItem, TuiScreen.Detail); return;
            case 'e': OpenExport(TuiScreen.Detail); return;
        }
    }

    public bool OpenWhy(object? item, TuiScreen returnTo)
    {
        var target = WhyTargetOf(item);
        if (target is null)
        {
            SetToast("Dependency paths apply to a package, finding or license row", error: true);
            return false;
        }

        _whyTarget = target;
        _whyReturn = returnTo;
        WhyAllVersions = false;
        WhyScroll = 0;
        RecomputeWhy();
        Screen = TuiScreen.Why;
        return true;
    }

    private static (string Ecosystem, string Name, string Version)? WhyTargetOf(object? item) => item switch
    {
        Finding f => (f.Package.Ecosystem, f.Package.Name, f.Package.ResolvedVersion),
        PackageGroup g => (g.Ecosystem, g.Name, g.ResolvedVersion),
        HealthSignal h => (h.Ecosystem, h.Package, h.ResolvedVersion),
        LicenseInventoryItem l => (l.Ecosystem, l.Name, l.ResolvedVersion),
        Feeds.FeedItem fi => (fi.Ecosystem, fi.Name, fi.Version),
        _ => null,
    };

    private IReadOnlyList<ContextGraph> EffectiveGraphs()
    {
        if (Mode == ResultMode.Feeds && FeedOutcome is { } fo)
        {
            return fo.Discovery.Graphs.Count > 0 ? fo.Discovery.Graphs : WhyAnalyzer.BuildGraphsFromOccurrences(fo.Discovery.Occurrences);
        }

        if (Outcome is null)
        {
            return [];
        }

        return Outcome.Graphs.Count > 0 ? Outcome.Graphs : WhyAnalyzer.BuildGraphsFromOccurrences(Outcome.Occurrences);
    }

    private void RecomputeWhy()
    {
        if (_whyTarget is not { } t)
        {
            WhyReport = null;
            return;
        }

        var raw = WhyAllVersions ? $"{t.Ecosystem.ToLowerInvariant()}:{t.Name}" : $"{t.Ecosystem.ToLowerInvariant()}:{t.Name}@{t.Version}";
        var query = new WhyQuery(raw, t.Ecosystem, t.Name, WhyAllVersions ? null : t.Version);
        WhyReport = WhyAnalyzer.Analyze(EffectiveGraphs(), query, new WhyOptions
        {
            MaxPaths = WhyOptions.DefaultMaxPaths,
            ProdOnly = ProdOnly,
            ExcludeTestProjects = ExcludeTestProjects,
        });
        WhyScroll = 0;
    }

    private void WhyKey(ConsoleKeyInfo k)
    {
        switch (k.Key)
        {
            case ConsoleKey.Escape or ConsoleKey.Backspace or ConsoleKey.LeftArrow:
                Screen = _whyReturn;
                return;
            case ConsoleKey.UpArrow: WhyScroll = Math.Max(0, WhyScroll - 1); return;
            case ConsoleKey.DownArrow: WhyScroll++; return;
            case ConsoleKey.PageUp: WhyScroll = Math.Max(0, WhyScroll - _viewportRows); return;
            case ConsoleKey.PageDown: WhyScroll += _viewportRows; return;
            case ConsoleKey.Home: WhyScroll = 0; return;
            case ConsoleKey.End: WhyScroll = int.MaxValue; return;
            case ConsoleKey.F1: ShowHelp = true; return;
        }

        if (IsSave(k))
        {
            OpenExport(TuiScreen.Why);
            return;
        }

        switch (k.KeyChar)
        {
            case 'q': Screen = _whyReturn; return;
            case '?': ShowHelp = true; return;
            case 'm': WhyTreeMode = !WhyTreeMode; WhyScroll = 0; return;
            case 'a': WhyAllVersions = !WhyAllVersions; RecomputeWhy(); return;
            case 'e': OpenExport(TuiScreen.Why); return;
        }
    }

    private string ProjectAnchor()
    {
        if (LastOptions?.ProjectAnchor is { } path) return Path.GetFullPath(path);
        var target = Outcome!.Report.Metadata.TargetPath;
        return Path.Combine(File.Exists(target) ? Path.GetDirectoryName(target)! : target, RepoConfig.FileName);
    }

    private string SuppressionPath() => RepoConfig.Companion(ProjectAnchor(), LastOptions?.SuppressionsFile ?? RepoConfig.SuppressionName);
    private string CatalogPath() => RepoConfig.Companion(ProjectAnchor(), LastOptions?.LicenseConfig?.OverridesFile ?? RepoConfig.CatalogName);

    private RepoConfig ReloadForEdit(string destination, bool catalog)
    {
        var anchor = ProjectAnchor();
        if (LastOptions!.ExplicitFlags.Contains("--no-config") || catalog && LastOptions.ExplicitFlags.Contains("--no-license-overrides"))
            throw new ConfigException("Re-enable project settings before saving.");
        var cfg = RepoConfig.LoadFile(anchor, optional: LastOptions.ConfigPath is null);
        var file = catalog ? cfg.Licenses.OverridesFile : cfg.SuppressionsFile;
        if (file is null && Path.GetFileName(Path.GetDirectoryName(anchor)) != ".tromba")
            throw new ConfigException("Set an explicit companion path for this custom configuration before saving.");
        var current = RepoConfig.Companion(anchor, file ?? (catalog ? RepoConfig.CatalogName : RepoConfig.SuppressionName));
        if (destination != current) throw new ConfigException("Project file selection changed. Rescan before saving.");
        return cfg;
    }

    private Finding? SuppressTarget() => DetailItem switch
    {
        Finding f => f,
        PackageGroup g when g.Findings.Count == 1 => g.Findings[0],
        _ => null,
    };

    public bool OpenSuppress()
    {
        if (DetailItem is PackageGroup { Findings.Count: > 1 } or ProjectGroup)
        {
            _menuReturn = TuiScreen.Detail;
            ChooseAdvisory(DetailItem);
            return true;
        }

        _editing = null;
        if (DetailItem is ManagedFinding)
        {
            SetToast("Managed findings use trivy.suppressions in suppressions.yaml", error: true);
            return false;
        }

        if (SuppressTarget() is not { } f)
        {
            SetToast("Suppression applies to a finding or package; open one first", error: true);
            return false;
        }

        SuppressValues[0] = f.Advisory.Aliases.FirstOrDefault(a => a.StartsWith("CVE-", StringComparison.OrdinalIgnoreCase)) ?? f.Advisory.Id;
        SuppressValues[1] = $"{f.Package.Ecosystem.ToLowerInvariant()}:{f.Package.Name}";
        SuppressValues[2] = "";
        SuppressValues[3] = "";
        SuppressValues[4] = _clock().UtcDateTime.AddMonths(1).ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture);
        SuppressFocus = 2;
        SuppressError = null;
        Screen = TuiScreen.Suppress;
        return true;
    }

    private void SuppressKey(ConsoleKeyInfo k)
    {
        const int saveIndex = 5;
        if (IsSave(k))
        {
            PerformSuppress();
            return;
        }

        switch (k.Key)
        {
            case ConsoleKey.Escape:
                Screen = TuiScreen.Detail;
                return;
            case ConsoleKey.UpArrow:
            case ConsoleKey.Tab when (k.Modifiers & ConsoleModifiers.Shift) != 0:
                SuppressFocus = (SuppressFocus + saveIndex) % (saveIndex + 1);
                return;
            case ConsoleKey.DownArrow or ConsoleKey.Tab:
                SuppressFocus = (SuppressFocus + 1) % (saveIndex + 1);
                return;
            case ConsoleKey.Enter:
                if (SuppressFocus == saveIndex)
                {
                    PerformSuppress();
                }
                else
                {
                    SuppressFocus++;
                }

                return;
        }

        if (SuppressFocus == saveIndex)
        {
            return;
        }

        SuppressValues[SuppressFocus] = Edit(SuppressLabels[SuppressFocus], SuppressValues[SuppressFocus], k);
    }

    private SuppressionRule PendingRule() => new()
    {
        Id = SuppressValues[0].Trim(),
        Package = SuppressValues[1].Trim() is { Length: > 0 } p ? p : null,
        Reason = SuppressValues[2].Trim(),
        Author = SuppressValues[3].Trim() is { Length: > 0 } a ? a : null,
        Expires = SuppressValues[4].Trim(),
    };

    public void PerformSuppress()
    {
        var rule = PendingRule();
        if (rule.Reason.Length == 0)
        {
            SuppressError = "reason is required";
            return;
        }

        if (!RepoConfig.IsDate(rule.Expires))
        {
            SuppressError = "expires must be a valid YYYY-MM-DD date";
            return;
        }

        var result = Suppressions.Apply(_active, [rule], _clock());
        if (result.Suppressed.Count == 0)
        {
            SuppressError = "No active findings match this rule. Check the ID, package and expiry.";
            return;
        }

        var dest = SuppressionPath();
        try
        {
            ReloadForEdit(dest, false);
            YamlEditor.LoadCompanion(dest, "suppressions").AppendSuppression(rule).SaveSuppressions(dest);
        }
        catch (Exception ex) when (ex is ConfigException or IOException or UnauthorizedAccessException)
        {
            SuppressError = ex.Message;
            return;
        }

        SuppressError = null;
        Screen = TuiScreen.Results;
        if (Outcome!.PortalDecidesSuppressions)
        {
            SetToast($"Saved {rule.Id} ({rule.Package ?? "any package"}) to {dest}. Its {result.Suppressed.Count} finding(s) stay until it is approved in the portal, which gets it as a request from the next scan", error: false);
            return;
        }

        _active = result.Active;
        Outcome!.ApplySuppressions(result.Active, result.Suppressed, result.Decisions);
        _diagnostics = Diagnostics(Outcome);
        Recompute();
        SetToast($"Suppressed {rule.Id} ({rule.Package ?? "any package"}) until {rule.Expires}: {result.Suppressed.Count} finding(s) hidden; saved to {dest}", error: false);
    }

    private ResultMode _lastExportMode = ResultMode.Scan;

    private void OpenExport(TuiScreen returnTo)
    {
        _editing = null;
        _exportReturn = returnTo;
        _overwritePath = null;
        ExportError = null;
        var formats = ActiveExportFormats;
        if (ExportFormatIndex < 0 || ExportFormatIndex >= formats.Length || _lastExportMode != Mode)
        {
            ResetExportSelectionForMode();
            _lastExportMode = Mode;
        }
        Screen = TuiScreen.Export;
    }

    private void ExportKey(ConsoleKeyInfo k)
    {
        if (!IsSave(k) && k.Key != ConsoleKey.Enter)
        {
            _overwritePath = null;
            ExportError = null;
        }

        if (IsSave(k))
        {
            PerformExport();
            return;
        }

        var formats = ActiveExportFormats;
        switch (k.Key)
        {
            case ConsoleKey.Escape:
                Screen = _exportReturn;
                return;
            case ConsoleKey.Tab when ExportSupportsScope:
                ExportFull = !ExportFull;
                return;
            case ConsoleKey.LeftArrow or ConsoleKey.RightArrow when _editing != "export":
            case ConsoleKey.UpArrow or ConsoleKey.DownArrow:
            {
                var dir = k.Key is ConsoleKey.LeftArrow or ConsoleKey.UpArrow ? -1 : 1;
                var previous = formats[ExportFormatIndex];
                ExportFormatIndex = (ExportFormatIndex + dir + formats.Length) % formats.Length;
                UpdateExportExtension(previous);
                return;
            }

            case ConsoleKey.Enter:
                PerformExport();
                return;
        }

        ExportPath = Edit("export", ExportPath, k);
    }

    public static string ExportExtension(string format) => format == InteractiveHtml ? ".html" : ReportFormats.FileExtension(format);

    public static string DefaultExportName(string format) => format switch
    {
        ReportFormats.ActionMarkdown => "tromba-action-plan",
        ReportFormats.PrComment => "tromba-pr-comment",
        InteractiveHtml => "tromba-report-interactive",
        ReportFormats.Sarif or ReportFormats.Csv => "tromba-findings",
        ReportFormats.FeedsCsv => "tromba-feeds",
        ReportFormats.CycloneDx or ReportFormats.Spdx or ReportFormats.Spdx3 => "tromba-sbom",
        ReportFormats.CycloneDxVex or ReportFormats.OpenVex => "tromba-vex",
        _ => "tromba-report",
    } + ExportExtension(format);

    private void UpdateExportExtension(string previous)
    {
        var path = ExportPath.TrimEnd();
        var name = Path.GetFileName(path);
        if (string.IsNullOrWhiteSpace(name) || name is "." or "..") return;

        // An unedited default name follows the report type. Otherwise strip only a report extension, preferring the
        // previous format's, so dotted stems such as release.2026 or audit.cdx survive.
        var formats = ActiveExportFormats;
        var format = formats[ExportFormatIndex];
        var ext = string.Equals(name, DefaultExportNameForMode(previous), StringComparison.OrdinalIgnoreCase) ? name
            : formats.Select(ExportExtensionForMode).OrderByDescending(e => e.Length).Prepend(ExportExtensionForMode(previous))
                .FirstOrDefault(e => name.Length > e.Length && name.EndsWith(e, StringComparison.OrdinalIgnoreCase));
        var stem = ext is null ? path : path[..^ext.Length];
        ExportPath = stem + (ext == name ? DefaultExportNameForMode(format) : ExportExtensionForMode(format));
        if (_editing == "export" && (_caret > stem.Length || _caret >= path.Length))
            _caret = ExportPath.Length;
    }

    /// <summary>The report as currently triaged: filtered findings and their metrics (export and on-screen KPIs).</summary>
    public AssessmentReport ViewReport() => ReportViews.Project(Outcome!.Report, Filtered, _active.Count, ViewPredicates(),
        visibleManaged: Outcome.Report.Managed is null ? null : FilteredManaged,
        totalManaged: Outcome.Report.Managed is null ? null : _activeManaged.Count);

    public void PerformExport()
    {
        var path = ExportPath.Trim();
        if (path.Length == 0)
        {
            ExportError = "output path is required";
            return;
        }

        var formats = ActiveExportFormats;
        var choice = formats[ExportFormatIndex];
        try
        {
            var full = Path.GetFullPath(path);
            if (Directory.Exists(full))
            {
                ExportError = $"\"{path}\" is a directory";
                return;
            }

            if (File.Exists(full) && _overwritePath != full)
            {
                _overwritePath = full;
                ExportError = OverwritePrompt;
                return;
            }

            var (bytes, message) = RenderExportForMode(choice);
            AtomicFile.Write(full, bytes);
            _overwritePath = null;
            ExportError = null;
            Screen = _exportReturn;
            SetToast($"{message} to {full}", error: false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            ExportError = "export failed: " + ex.Message;
        }
    }
}
