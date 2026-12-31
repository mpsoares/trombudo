using System.Globalization;
using System.Text;
using Tromba.Model;
using Tromba.Render;

namespace Tromba.Cli.Tui;

public sealed partial class TuiApp
{
    private static readonly string[] Spinner = ["|", "/", "-", "\\"];

    private static string S(string? s) => TerminalText.Sanitize(s);

    private static string F1(double? v) => v is { } d ? d.ToString("0.0", CultureInfo.InvariantCulture) : "";

    private static string Num(double v) => v.ToString("0.#####", CultureInfo.InvariantCulture);

    private static string Pct(double v) => v.ToString("0.0", CultureInfo.InvariantCulture) + "%";

    private static string Pad(string s, int w) => Ansi.Fit(s, w);

    private string Selection(string text, int width) =>
        _theme.Reverse(Pad((_color ? "> " : "") + text, width - (_color ? 0 : 2)));

    /// <summary>One frame: exactly <paramref name="height"/> lines, each fitted to <paramref name="width"/> columns.</summary>
    public List<string> Render(int width, int height)
    {
        width = Math.Max(20, width);
        height = Math.Max(8, height);
        var body = new List<string>();
        var screenName = Screen switch
        {
            TuiScreen.Config => "Configuration · " + ProfileNames[(int)_profile],
            TuiScreen.Actions => "Actions",
            TuiScreen.Advisories => "Choose an advisory",
            TuiScreen.Scanning => "Scanning",
            TuiScreen.Results => Mode switch
            {
                ResultMode.Feeds => "Results · Private feeds",
                ResultMode.Audit => "Results · Decision audit",
                _ => "Results",
            },
            TuiScreen.Detail => "Detail",
            TuiScreen.Why => "Why (dependency paths)",
            TuiScreen.Curate => "Review license override",
            TuiScreen.Tiers => "License tiers",
            TuiScreen.Suppress => "Suppress finding",
            TuiScreen.AiFix => AiFixScreenTitle(),
            _ => "Export report",
        };
        var title = _theme.Title(Pad($" {ToolInfo.Name} {ToolInfo.Version}  ·  {screenName}", width));
        var status = Toast is null ? "" : ToastError ? _theme.Error(S(Toast)) : _theme.Ok(S(Toast));
        var bodyHeight = height - 3; // title, toast/status, key bar
        if (ShowHelp)
        {
            var help = new List<string>();
            foreach (var line in HelpLines()) Wrap(line, width, help);
            _viewportRows = bodyHeight;
            _helpScroll = Math.Clamp(_helpScroll, 0, Math.Max(0, help.Count - bodyHeight));
            body.AddRange(help.Skip(_helpScroll).Take(bodyHeight));
        }
        else
        {
            switch (Screen)
            {
                case TuiScreen.Config: RenderConfig(body, width, bodyHeight); break;
                case TuiScreen.Scanning: RenderScanning(body); break;
                case TuiScreen.Results: RenderResults(body, width, bodyHeight); break;
                case TuiScreen.Detail: RenderDetail(body, width, bodyHeight); break;
                case TuiScreen.Why: RenderWhy(body, width, bodyHeight); break;
                case TuiScreen.Actions or TuiScreen.Advisories: RenderMenu(body, width, bodyHeight); break;
                case TuiScreen.Curate: status = RenderCurate(body, width, bodyHeight); break;
                case TuiScreen.Tiers: status = RenderTiers(body, width, bodyHeight); break;
                case TuiScreen.Suppress: RenderSuppress(body, width, bodyHeight); break;
                case TuiScreen.Export: RenderExport(body, width); break;
                case TuiScreen.AiFix: RenderAiFix(body, width, bodyHeight); break;
            }
        }

        var lines = new List<string>(height) { title };
        lines.AddRange(body.Take(bodyHeight).Select(l => Pad(l, width)));
        while (lines.Count < height - 2)
        {
            lines.Add(new string(' ', width));
        }

        if (Screen == TuiScreen.Config && ConfirmSave)
        {
            var question = width < 36 ? "Save? " : "Save configuration? ";
            status = _theme.Warn(question) + PathTail(Form.ResolveSavePath(), width - question.Length);
        }

        if (!ShowHelp && Screen == TuiScreen.Suppress && SuppressError is not null) status = _theme.Error(S(SuppressError));

        lines.Add(Pad(status, width));
        lines.Add(_theme.Dim(Pad(KeyHints(width), width)));
        return lines;
    }

    private string KeyHints(int width)
    {
        if (ShowHelp)
        {
            return " ↑↓/PgUp/PgDn Scroll help   Esc Back   Ctrl+C Quit";
        }

        if (Screen == TuiScreen.Config && ConfirmSave && width < 31) return "y Save  Esc Cancel";
        if (Screen == TuiScreen.Config && ConfirmSave) return " Enter/y: save  Esc/n: cancel   Comments are preserved";
        return Screen switch
        {
            TuiScreen.Actions or TuiScreen.Advisories => " ↑↓ Select   Enter Choose   Esc Back",
            TuiScreen.Config when Compact => " ↑↓ Field   ←→ Profile   Enter Run   F3 Options   F1 Help   Ctrl+C Quit",
            TuiScreen.Config => " F3 Compact  ↑↓/Tab: field  Space/←→: toggle/cycle  Enter/F5: run" + (CanSaveConfig ? "  Ctrl+S/F2: save config" : "") + "  F1: help  Esc: profile  Ctrl+C: quit",
            TuiScreen.Scanning => " Esc: cancel   Ctrl+C: quit",
            TuiScreen.Results when Searching => " type to search  Enter: keep  Esc: clear  ↑↓: move",
            TuiScreen.Curate when _preview is not null => width < 49
                ? "Enter Save  Esc Edit" : "Enter Save and rescan   Esc Edit   Up/Down Scroll",
            TuiScreen.Curate => " Tab Field   Enter Preview / Confirm   Esc Back",
            TuiScreen.Tiers when _tierPreview is not null => " Enter Save and rescan   Esc Edit",
            TuiScreen.Tiers when _tierEditing => " Tab Field   ←→ Tier   Enter Preview   Esc Back",
            TuiScreen.Tiers => " ↑↓ Select   Enter Edit   a Add   Esc Back",
            TuiScreen.Results when Tab == ResultsTab.Licenses => " o Curate   T Tiers   l Filter   e Export   / Search   Esc Profile   q",
            TuiScreen.Results when Tab == ResultsTab.Feeds => " f Status   Enter Detail   y Paths   e Export   / Search   Esc Profile   q",
            TuiScreen.Results when Tab == ResultsTab.Decisions => " f Flag   Enter Detail   e Export   / Search   Esc Profile   q",
            TuiScreen.Results => " Space Actions  Enter Detail  b Blockers  e Export  F3 Options  Esc Profile  q",
            TuiScreen.Detail when DetailItem is FixPreview { Steps.Count: > 0 } => " v Verification   PgUp/PgDn Scroll   Home Top   Esc Results",
            TuiScreen.Detail when DetailItem is Panel or FixPreview => " ↑↓/PgUp/PgDn Scroll   Esc Results",
            TuiScreen.Detail when DetailItem is LicenseInventoryItem or HealthSignal or Feeds.FeedItem => " Space Actions   y Paths   e Export   Esc Back",
            TuiScreen.Detail when DetailItem is ManagedFinding or CoverageItem or Engine.DecisionEntry => " Space Actions   e Export   Esc Back",
            TuiScreen.Detail => " ↑↓ Scroll   Space Actions   y Paths   s Suppress   e Export   Esc Back",
            TuiScreen.Why => " ↑↓/PgUp/PgDn Scroll  m Tree/paths  a Versions  e Export  Esc Back  ? Help",
            TuiScreen.Suppress => " ↑↓/Tab: field  Enter: next/save  Ctrl+S/F2: save  Esc: cancel",
            TuiScreen.AiFix => AiFixKeyHints(),
            _ => (ExportSupportsScope ? " Tab Scope  " : " ") + "↑↓ Format   Type path   Enter Export   Esc Cancel",
        };
    }

    private List<string> HelpLines() =>
    [
        _theme.Bold("Controls"),
        "",
        _theme.Accent("Configuration"),
        "  F3                   compact/advanced configuration; from results: change options and re-run",
        "  ↑/↓, Tab/Shift+Tab   move between fields          Space, ←/→   toggle a checkbox or cycle a choice",
        "  typing / Backspace   edit text (Ctrl+U clears)     Enter        run scan (toggles on checkbox/choice)",
        "  F5 or Ctrl+R         run from any field           Ctrl+S / F2  save to .tromba/config.yaml (scan profiles only)",
        "  Esc                  back to the initial profile screen",
        "",
        _theme.Accent("Results"),
        "  ↑/↓ PgUp/PgDn Home/End  move                       Enter        inspect the selected row",
        "  Space                actions for this row, including dependency paths and fix preview",
        "  * after a fix        published version needs feed review",
        "  b                    show all blocking findings (clears search and filters)",
        "  Tab, 1-6             switch tabs (findings/feeds/decisions, coverage, licenses, health, diagnostics, managed)",
        "  v                    severity threshold: ALL, LOW+, MED+, HIGH+, CRITICAL",
        "  f u w                fixable/unfixable/quick-wins (or status/flag filter in feeds/audit)",
        "  p t d k o            prod only, exclude test projects, direct only, KEV only, exclude optional",
        "  o / T (Licenses)     curate override (or edit tier on declared license) · T: manage license tiers",
        "  n                    hide statically unreachable findings (after a scan with reachability)",
        "  g / s                group (package, finding, project) / sort (cvss, epss, count, package, severity, reachability)",
        "  /                    live search; x resets all filters",
        "  a / l                coverage: gaps only   ·   licenses: cycle tier filter",
        "  e  r  c  Esc  q      export supported reports, re-run, options, back to profile screen, quit",
        "  i                    assessment details, policy rules and provider freshness",
        "  y                    why: show all dependency paths introducing the selected package",
        "",
        _theme.Accent("Detail & Why"),
        "  v                    fix preview only: expand or collapse verification commands (never runs them)",
        "  ↑/↓ PgUp/PgDn        scroll                        s            suppress (writes the repository config)",
        "  y                    inspect all dependency paths  m / a        why: toggle tree/paths · toggle all versions",
        "  e                    export current results        Esc          back",
        "",
        "  Ctrl+C quits from anywhere; the exit code is the last scan's (0 before any scan).",
    ];

    // ------------------------------------------------------------------ config

    private void RenderConfig(List<string> body, int width, int bodyHeight)
    {
        if (ConfigError is not null)
        {
            body.Add(_theme.Error("Error: " + S(ConfigError)));
        }

        if (ConfigNotice is not null)
        {
            body.Add(_theme.Ok(S(ConfigNotice)));
        }

        if (Compact)
        {
            RenderEntry(body, width);
            return;
        }
        var source = !CanSaveConfig
            ? $"Profile: {ProfileNames[(int)_profile]} · run-only options (saving to .tromba/config.yaml disabled)"
            : Form.LoadedConfigPath is { } p
                ? $"Repository config: {S(p)}"
                : "Repository config: none found (saving creates .tromba/config.yaml in the target)";
        body.Add(_theme.Dim(source));

        var entries = VisibleConfigEntries();
        var focusedIndex = UsesFilteredConfig
            ? Math.Clamp(_profileCursor, 0, entries.Count - 1)
            : Math.Clamp(Form.Cursor, 0, entries.Count - 1);
        var rows = new List<(string Text, int EntryIndex)>();
        var section = "";
        for (var i = 0; i < entries.Count; i++)
        {
            var e = entries[i];
            if (e.Section != section && e.Section.Length > 0)
            {
                section = e.Section;
                rows.Add((_theme.Accent("── " + section + " "), -1));
                if (section == "AI Fix (per run)")
                {
                    var patSet = !string.IsNullOrWhiteSpace(_deps.GetEnvironmentVariable("TROMBA_USER_TOKEN"));
                    var directKeySet = !string.IsNullOrWhiteSpace(_deps.GetEnvironmentVariable("TROMBA_AI_API_KEY"));
                    rows.Add((_theme.Dim($"   Credentials: TROMBA_USER_TOKEN {(patSet ? "set" : "not set")} · TROMBA_AI_API_KEY {(directKeySet ? "set" : "not set")} (never shown or saved)"), -1));
                }
            }
            else if (e.Kind == FieldKind.Button)
            {
                rows.Add(("", -1));
            }

            rows.Add((ProfileEntryLine(e, i == focusedIndex, width), i));
        }

        var available = Math.Max(3, bodyHeight - body.Count);
        var cursorRow = rows.FindIndex(r => r.EntryIndex == focusedIndex);
        var start = Math.Clamp(cursorRow - (available / 2), 0, Math.Max(0, rows.Count - available));
        body.AddRange(rows.Skip(start).Take(available).Select(r => r.Text));
    }

    private string ProfileEntryLine(ProfileConfigEntry e, bool focused, int width)
    {
        if (e.Kind == FieldKind.Button)
        {
            return focused ? "  " + _theme.Reverse(e.Label) : "  " + _theme.Bold(e.Label);
        }

        if (e.FormIndex is { } fi)
        {
            return FieldLine(ConfigForm.Fields[fi], focused, width);
        }

        var labelWidth = Math.Min(24, width / 2);
        var value = e.Id switch
        {
            "audit-scope" => $"‹ {S(AuditScope)} ›",
            "audit-fail-on-expired" => AuditFailOnExpired ? "[x]" : "[ ]",
            _ => "",
        };
        var label = Pad((e.Label + " ").PadRight(labelWidth, '.'), labelWidth);
        var line = $"  {label} {value}";
        if (focused)
        {
            line = _theme.Reverse(Ansi.Fit(line, Math.Min(width - 2, Math.Max(40, Ansi.VisibleLength(line) + 1))));
            if (e.Hint.Length > 0) line += "  " + _theme.Dim(e.Hint);
        }

        return line;
    }

    private string FieldLine(ConfigField f, bool focused, int width)
    {
        if (f.Kind == FieldKind.Button)
        {
            return focused ? "  " + _theme.Reverse(f.Label) : "  " + _theme.Bold(f.Label);
        }

        var v = Form[f.Id];
        var labelWidth = Math.Min(24, width / 2);
        var value = f.Kind switch
        {
            FieldKind.Bool when ProfileDefault(f.Id) => "[x] (profile)",
            FieldKind.Bool => Checked(f.Id) ? "[x]" : "[ ]",
            FieldKind.Choice => $"‹ {(v.Length == 0 ? "all" : S(v))} ›",
            _ => EditorText(f.Id, v, focused, width - labelWidth - 6),
        };
        var label = Pad((f.Label + " ").PadRight(labelWidth, '.'), labelWidth);
        var changed = Form.Modified.Contains(f.Id);
        var mod = changed ? "*" : " ";
        var line = $" {mod}{label} {value}";
        if (changed && !focused) return " " + _theme.Accent("*" + label) + " " + _theme.Bold(value);
        if (focused)
        {
            line = _theme.Reverse(Ansi.Fit(line, Math.Min(width - 2, Math.Max(40, Ansi.VisibleLength(line) + 1))));
            if (f.Hint.Length > 0)
            {
                line += "  " + _theme.Dim(f.Hint);
            }
        }

        return line;
    }

    // ------------------------------------------------------------------ scanning

    private void RenderScanning(List<string> body)
    {
        body.Add("");
        var target = S(LastOptions?.Target);
        body.Add($"  {_theme.Accent(Spinner[SpinnerFrame % Spinner.Length])} Scanning {target}");
        body.Add("");
        body.Add($"  Elapsed: {(int)ScanElapsed.TotalSeconds}s");
        if (Progress is { } p)
        {
            var count = p.Total > 0 ? $" · {p.Processed}/{p.Total}" : "";
            body.Add($"  {_theme.Accent(p.Stage.ToString())}{count}   {S(p.Activity)}");
            var retries = $"Retries {p.Retries}   Rate limits {p.RateLimits}";
            body.Add($"  Cache hits {p.CacheHits}   " + (p.Retries + p.RateLimits > 0 ? _theme.Warn(retries) : retries));
            body.Add($"  Last activity {Math.Max(0, (int)(_clock() - p.UpdatedAt).TotalSeconds)}s ago");
        }
        body.Add("");
        if (CancelRequested) body[0] = _theme.Warn("  Cancelling…");
        else body.Add(_theme.Dim("  Press Esc to cancel and return to the configuration screen."));
    }

    // ------------------------------------------------------------------ results

    private void RenderResults(List<string> body, int width, int bodyHeight)
    {
        if (Mode == ResultMode.Feeds)
        {
            RenderFeedResults(body, width, bodyHeight);
            return;
        }

        if (Mode == ResultMode.Audit)
        {
            RenderAuditResults(body, width, bodyHeight);
            return;
        }

        var r = Outcome!.Report;
        var m = FilteredMetrics;
        var c = r.Coverage;
        var policy = r.PolicyStatus switch
        {
            PolicyStatuses.Pass => _theme.Ok("PASS"),
            PolicyStatuses.Fail => _theme.Error("FAIL"),
            _ => _theme.Dim(r.PolicyStatus),
        };
        if (width < 45)
        {
            body.Add($" Assessment {S(r.AssessmentStatus)}");
            body.Add("Policy " + policy);
        }
        else body.Add($" Assessment {S(r.AssessmentStatus)}   Policy {policy}   [i] Policy and sources");
        var statusRows = body.Count;
        body.Add($" Coverage {c.Assessed}/{ReportText.Eligible(c)} ({Pct(c.CoveragePercent)})");
        if (LicensesOnlyResults)
        {
            var lic = r.Licenses!;
            body.Add($" Licenses {lic.TotalPackages} package(s)   {lic.ByTier.Unknown} unresolved   {lic.PolicyViolations?.Count ?? 0} violation(s)   no vulnerability lookups");
        }
        else body.Add($" Findings {m.DisplayedFindings}/{_active.Count}   "
                 + $"{_theme.Severity(Severities.Critical, $" C {m.BySeverity.Critical} ")} {_theme.Severity(Severities.High, $"H {m.BySeverity.High}")} "
                 + $"{_theme.Severity(Severities.Medium, $"M {m.BySeverity.Medium}")} {_theme.Severity(Severities.Low, $"L {m.BySeverity.Low}")} {_theme.Dim($"U {m.BySeverity.Unknown}")}   "
                 + $"KEV {m.KnownExploitedFindings}   Fixable {m.FixableFindings}");
        if (r.Metadata.PolicyDecision is { } gate && !LicensesOnlyResults)
        {
            var scope = gate.Scope == "all-active" ? "all active findings" : "scan filters";
            body.Add($" {gate.BlockingFindings} blocking out of {gate.InputFindings} findings evaluated · {scope}");
        }

        var second = new StringBuilder();

        if (r.BaselineSummary is { } b)
        {
            second.Append(CultureInfo.InvariantCulture, $"   Baseline: {b.NewCount} new, {b.ExistingCount} existing, {b.ResolvedCount} resolved");
            if (b.SuppressedCount > 0)
            {
                second.Append(CultureInfo.InvariantCulture, $", {b.SuppressedCount} suppressed");
            }

            if (b.UnconfirmedCount > 0)
            {
                second.Append(CultureInfo.InvariantCulture, $", {b.UnconfirmedCount} unconfirmed");
            }

            if (b.NewlyKevCount > 0)
            {
                second.Append(CultureInfo.InvariantCulture, $", {b.NewlyKevCount} newly KEV");
            }
        }

        if (r.SuppressedFindings is { Count: > 0 } sup)
        {
            second.Append(CultureInfo.InvariantCulture, $"   Suppressed {sup.Count}");
        }

        if (second.Length > 0) body.Add(second.ToString());
        if (c.CoveragePercent < 100 && ReportText.Eligible(c) > 0)
        {
            body.Add(_theme.Warn($" ! Coverage gaps · {ReportText.CoverageGaps(c)} · [2] Details"));
        }

        string Tab_(ResultsTab t, string label) => Tab == t ? _theme.Reverse($" {label} ") : $" {label} ";
        var tabs = (LicensesOnlyResults ? "" : Tab_(ResultsTab.Findings, "1 Findings")) + Tab_(ResultsTab.Coverage, "2 Coverage") + (HasLicensesTab ? Tab_(ResultsTab.Licenses, "3 Licenses") : "");
        if (r.Health is not null) tabs += Tab_(ResultsTab.Health, "4 Health");
        tabs += Tab_(ResultsTab.Diagnostics, "5 Diagnostics");
        if (HasManagedTab) tabs += Tab_(ResultsTab.Managed, $"6 Managed ({FilteredManaged.Count})");
        if (r.Feeds is { } feeds)
        {
            var status = feeds.ExitCode switch { 0 => "available", 1 => "missing", _ => "unknown" };
            body.Add(" [5] Feeds  " + StatusText(status, $"{feeds.Missing} missing  {feeds.Unknown} unknown  {feeds.Issues.Count} incomplete") +
                $"  {feeds.Available} available  {feeds.Skipped.Count} skipped");
        }
        body.Add(width < 45 && Ansi.VisibleLength(tabs) > width
            ? Tab_(Tab, $"{(int)Tab + 1} {Tab}") + (width < 30 ? " Tab" : " Tab: switch") : tabs);
        var showFilters = Tab is ResultsTab.Findings or ResultsTab.Coverage or ResultsTab.Licenses or ResultsTab.Managed;
        var roomForBoth = bodyHeight >= statusRows + 4; // tabs, filters, header and one result
        if (showFilters && (roomForBoth || Searching)) body.Add(FilterChips());

        var compact = width < 116;
        var header = Tab switch
        {
            ResultsTab.Diagnostics => "   DIAGNOSTIC          DETAILS",
            ResultsTab.Health => "   GATE   SIGNAL          PACKAGE                  EVIDENCE",
            ResultsTab.Managed when compact => $"   GATE  SEVERITY CAT   {Pad("RULE", 18)} TARGET",
            ResultsTab.Managed => $"   GATE  {"SEVERITY",-9} {"CATEGORY",-10} {"RULE",-22} {"TARGET",-36} TITLE",
            ResultsTab.Findings when compact => CompactHeader(width),
            ResultsTab.Licenses when compact => "   TIER              LICENSE         PACKAGE",
            ResultsTab.Coverage when compact => "   STATUS      ECO   PROJECT",
            ResultsTab.Coverage => $"   {"STATUS",-11} {"ECO",-5} {"PROJECT",-48} REASON",
            ResultsTab.Licenses => $"   {"TIER",-16} {"LICENSE",-22} {"PACKAGE",-44} PROJECTS",
            _ => GroupBy switch
            {
                "finding" => $"   GATE  {"SEVERITY",-15} {"KEV",-3} {"ADVISORY",-22} {"PACKAGE",-40} {"FIX",-12} SUMMARY",
                "project" => $"   GATE  {"SEVERITY",-15} {"PROJECT",-56} {"FINDINGS",-9} {"PKGS",-5} SEVERITIES",
                _ => $"   GATE  {"SEVERITY",-15} {"KEV",-3} {"PACKAGE",-44} {"FIX",-14} {"ADV",-4} SEVERITIES  CONTEXT",
            },
        };
        if (roomForBoth || !Searching) body.Add(_theme.Bold(header));

        // Discard secondary summaries before either verdict, even when they occupy two lines.
        if (body.Count >= bodyHeight) body.RemoveRange(statusRows, body.Count - bodyHeight + 1);
        _viewportRows = Math.Max(1, bodyHeight - body.Count);
        ClampCursor();
        var rows = RowTexts(width);
        if (RowCount == 0)
        {
            body.Add(_theme.Dim(Tab == ResultsTab.Findings
                ? (_active.Count == 0 ? "   No active findings for the assessed inventories." : "   No findings match the current filters (x resets).")
                : "   Nothing to show."));
            return;
        }

        var rowIndex = Scroll;
        foreach (var row in rows.Skip(Scroll).Take(_viewportRows))
        {
            body.Add(rowIndex++ == Cursor ? Selection(Ansi.Strip(row)[2..], width) : row);
        }
    }

    private void RenderFeedResults(List<string> body, int width, int bodyHeight)
    {
        var res = FeedOutcome!;
        var feeds = res.Report;
        var c = res.Discovery.Coverage;
        var status = feeds.ExitCode switch { 0 => "available", 1 => "missing", _ => "unknown" };
        body.Add($" Private feeds   Status {StatusText(status, status.ToUpperInvariant())}   [e] Export approval requests");
        var statusRows = body.Count;
        body.Add($" Coverage {c.Assessed}/{ReportText.Eligible(c)} ({Pct(c.CoveragePercent)})   {feeds.Available} available   {feeds.Missing} missing   {feeds.Unknown} unknown   {feeds.Issues.Count} incomplete");
        string Tab_(ResultsTab t, string label) => Tab == t ? _theme.Reverse($" {label} ") : $" {label} ";
        body.Add(Tab_(ResultsTab.Feeds, $"1 Feeds ({feeds.Packages.Count})") + Tab_(ResultsTab.Coverage, "2 Coverage") + Tab_(ResultsTab.Diagnostics, "5 Diagnostics"));
        var search = Searching ? _theme.Accent("/" + EditorText("search", Search, true, 38)) : Search.Length > 0 ? _theme.Accent($"search \"{S(Search)}\"") : "";
        var chip = Tab == ResultsTab.Coverage ? (CoverageGapsOnly ? "gaps only" : "all items") : $"status {FeedStatusFilters[FeedStatusIndex]}";
        if (Tab is ResultsTab.Feeds or ResultsTab.Coverage)
            body.Add(" " + (search.Length > 0 ? search + "  " : "") + _theme.Dim(chip));
        var header = Tab switch
        {
            ResultsTab.Coverage => $"   {"STATUS",-11} {"ECO",-5} {"PROJECT",-48} REASON",
            ResultsTab.Diagnostics => "   DIAGNOSTIC          DETAILS",
            _ when width < 100 => "   STATUS    ECO   PACKAGE",
            _ => $"   {"STATUS",-10} {"ECO",-6} {"PACKAGE",-44} {"PROJECTS",-9} REASON",
        };
        body.Add(_theme.Bold(header));
        if (body.Count >= bodyHeight) body.RemoveRange(statusRows, body.Count - bodyHeight + 1);
        _viewportRows = Math.Max(1, bodyHeight - body.Count);
        ClampCursor();
        var rows = RowTexts(width);
        if (RowCount == 0)
        {
            body.Add(_theme.Dim(Tab == ResultsTab.Feeds && feeds.Packages.Count == 0
                ? "   No packages checked. Check TROMBA_NUGET_FEED / TROMBA_NPM_FEED and diagnostics [5]."
                : "   Nothing matches the current filters (x resets)."));
            return;
        }

        var rowIndex = Scroll;
        foreach (var row in rows.Skip(Scroll).Take(_viewportRows))
            body.Add(rowIndex++ == Cursor ? Selection(Ansi.Strip(row)[2..], width) : row);
    }

    private void RenderAuditResults(List<string> body, int width, int bodyHeight)
    {
        var res = AuditOutcome!;
        var report = res.Report;
        var c = res.Coverage;
        var flagged = report.Entries.Count(e => e.Flags.Count > 0);
        var verdict = res.FailOnExpired && report.HasExpired ? _theme.Error("FAIL (expired)") : _theme.Ok("OK");
        body.Add($" Decision audit ({S(report.Scope)})   Status {verdict}   [e] Export report");
        var statusRows = body.Count;
        body.Add($" Decisions {report.Entries.Count}   Flagged {flagged}   Coverage {c.Assessed}/{ReportText.Eligible(c)} ({Pct(c.CoveragePercent)})   Config {S(report.ConfigPath ?? "none")}");
        string Tab_(ResultsTab t, string label) => Tab == t ? _theme.Reverse($" {label} ") : $" {label} ";
        body.Add(Tab_(ResultsTab.Decisions, $"1 Decisions ({report.Entries.Count})") + Tab_(ResultsTab.Coverage, "2 Coverage") + Tab_(ResultsTab.Diagnostics, "5 Diagnostics"));
        var search = Searching ? _theme.Accent("/" + EditorText("search", Search, true, 38)) : Search.Length > 0 ? _theme.Accent($"search \"{S(Search)}\"") : "";
        var chip = Tab == ResultsTab.Coverage ? (CoverageGapsOnly ? "gaps only" : "all items") : $"flag {AuditFlagFilters[AuditFlagIndex]}";
        if (Tab is ResultsTab.Decisions or ResultsTab.Coverage)
            body.Add(" " + (search.Length > 0 ? search + "  " : "") + _theme.Dim(chip));
        var header = Tab switch
        {
            ResultsTab.Coverage => $"   {"STATUS",-11} {"ECO",-5} {"PROJECT",-48} REASON",
            ResultsTab.Diagnostics => "   DIAGNOSTIC          DETAILS",
            _ when width < 108 => "   FLAGS      KIND              RULE",
            _ => $"   {"FLAGS",-16} {"KIND",-18} {"RULE",-34} {"MATCHES",-8} DECISION",
        };
        body.Add(_theme.Bold(header));
        if (body.Count >= bodyHeight) body.RemoveRange(statusRows, body.Count - bodyHeight + 1);
        _viewportRows = Math.Max(1, bodyHeight - body.Count);
        ClampCursor();
        var rows = RowTexts(width);
        if (RowCount == 0)
        {
            body.Add(_theme.Dim(Tab == ResultsTab.Decisions && report.Entries.Count == 0
                ? "   No recorded decisions found in project settings."
                : "   Nothing matches the current filters (x resets)."));
            return;
        }

        var rowIndex = Scroll;
        foreach (var row in rows.Skip(Scroll).Take(_viewportRows))
            body.Add(rowIndex++ == Cursor ? Selection(Ansi.Strip(row)[2..], width) : row);
    }

    private string FilterChips()
    {
        var chips = new List<string>();
        if (BlockingOnly) chips.Add("BLOCKERS");
        if (SeveritiesFilter.Count > 0)
        {
            chips.Add($"severity {string.Join(",", SeveritiesFilter.Select(s => s.ToUpperInvariant()))}");
        }
        else
        {
            chips.Add($"severity {SeverityThresholdLabels[SeverityIndex]}");
        }

        if (MinEpss > 0) chips.Add($"epss>={Num(MinEpss)}");
        if (FixableOnly) chips.Add("fixable");
        if (UnfixableOnly) chips.Add("unfixable");
        if (QuickWinsOnly) chips.Add("quick-wins");
        if (ProdOnly) chips.Add("prod-only");
        if (ExcludeTestProjects) chips.Add("no-tests");
        if (DirectOnly) chips.Add("direct-only");
        if (KevOnly) chips.Add("KEV-only");
        if (ExcludeOptional) chips.Add("no-optional");
        if (HideUnreachable) chips.Add("hide-unreachable");
        chips.Add($"group {GroupBy}");
        chips.Add($"sort {Sort}");
        if (Tab == ResultsTab.Coverage) chips.Add(CoverageGapsOnly ? "gaps only" : "all items");
        if (Tab == ResultsTab.Licenses) chips.Add($"tier {LicenseTierFilters[LicenseTierIndex]}");
        var search = Searching ? _theme.Accent("/" + EditorText("search", Search, true, 38)) : Search.Length > 0 ? _theme.Accent($"search \"{S(Search)}\"") : "";
        return " " + (search.Length > 0 ? search + "  " : "") + _theme.Dim(string.Join(" · ", chips));
    }

    private string Sev(string severity, double? score)
    {
        var label = severity.ToUpperInvariant() + (score is { } s ? " " + F1(s) : "");
        return _theme.Severity(severity, label.PadRight(15));
    }

    private string KevMark(bool kev) => kev ? _theme.Kev("KEV") : "   ";

    private string CompactHeader(int width) => GroupBy switch
    {
        "project" => $"   GATE  SEVERITY {Pad("PROJECT", Math.Max(8, width - 36))} FINDINGS PKGS",
        "finding" => $"   GATE  SEVERITY {Pad("PACKAGE", Math.Max(8, width - 53))} {Pad("ADVISORY", 21)} FIX",
        _ => $"   GATE  SEVERITY {Pad("PACKAGE", Math.Max(8, width - 39))} {Pad("FIX", 12)} ADV",
    };

    private string StatusText(string? status, string label) => status switch
    {
        "available" or CoverageStatuses.Assessed or AssessmentStatuses.Complete => _theme.Ok(label),
        "missing" or CoverageStatuses.Failed => _theme.Error(label),
        "skipped" or CoverageStatuses.Excluded => _theme.Dim(label),
        "unknown" or "warning" or CoverageStatuses.Unsupported or CoverageStatuses.Unassessed or AssessmentStatuses.Partial => _theme.Warn(label),
        _ => _theme.Accent(label),
    };

    private string LicenseTier(string tier, int width = 0)
    {
        var label = S(tier).PadRight(width);
        return tier switch
        {
            Engine.LicenseTiers.Proprietary => _theme.Accent(label),
            Engine.LicenseTiers.StrongCopyleft => _theme.Error(label),
            Engine.LicenseTiers.Unknown or Engine.LicenseTiers.WeakCopyleft => _theme.Warn(label),
            _ => _theme.Ok(label),
        };
    }

    private string FixLabel(string? version, bool needsReview, int width = 0)
    {
        var label = version is null ? "-" : S(version);
        if (needsReview && version is not null)
            label = (width > 0 && Ansi.VisibleLength(label) >= width ? Pad(label, width - 1) : label) + "*";
        if (width > 0) label = Pad(label, width);
        return version is null ? _theme.Dim(label) : needsReview ? _theme.Warn(label) : _theme.Accent(label);
    }

    private IEnumerable<string> CompactRows(int width)
    {
        string Lead(bool blocks, string severity) =>
            $"   {(blocks ? _theme.Error("BLOCK") : "  -  ")} {_theme.Severity(severity, Pad(severity.ToUpperInvariant(), 8))}";
        return GroupBy switch
        {
            "project" => ProjectGroups.Select(g =>
                $"{Lead(g.Findings.Any(Blocks), g.MaxSeverity)} {Pad(S(g.ProjectPath), Math.Max(8, width - 36))} {g.FindingCount,-8} {g.PackageCount}"),
            "finding" => Filtered.Select(f =>
                $"{Lead(Blocks(f), f.Severity.Normalized)} {Pad(S($"{f.Package.Name}@{f.Package.ResolvedVersion}"), Math.Max(8, width - 53))} {Pad(S(f.Advisory.Id), 21)} {FixLabel(f.SuggestedVersion, f.NeedsFeedApproval)}"),
            _ => PackageGroups.Select(g =>
                $"{Lead(g.Findings.Any(Blocks), g.MaxSeverity)} {Pad(S($"{g.Name}@{g.ResolvedVersion}"), Math.Max(8, width - 39))} {FixLabel(g.DisplayFix, g.NeedsFeedApproval, 12)} {g.AdvisoryCount}"),
        };
    }

    private IEnumerable<string> RowTexts(int width)
    {
        string Gate(bool block) => block ? _theme.Error("BLOCK") : "  -  ";
        switch (Tab)
        {
            case ResultsTab.Diagnostics:
                return _diagnostics.Select(d => $"   {StatusText(d.Status, Pad(S(d.Heading), 19))} {S(d.Lines.FirstOrDefault())}");
            case ResultsTab.Health:
                var health = Outcome!.Report.Health!;
                return health.Signals.Select(h =>
                    $"   {(health.PolicyViolations?.Contains(h) == true ? _theme.Error("BLOCK") : "-    ")}  {Pad(S(h.Kind), 15)} {Pad(S($"{h.Package}@{h.ResolvedVersion}"), 24)} {S(h.Message)}");
            case ResultsTab.Managed when width < 116:
                return FilteredManaged.Select(mf =>
                {
                    var cat = mf.Category.Length > 5 ? mf.Category[..5] : mf.Category;
                    return $"   {Gate(BlocksManaged(mf))} {_theme.Severity(mf.Severity, Pad(mf.Severity.ToUpperInvariant(), 8))} {Pad(cat, 5)} {Pad(S(mf.RuleId), 18)} {S(mf.Target)}";
                });
            case ResultsTab.Managed:
                return FilteredManaged.Select(mf =>
                    $"   {Gate(BlocksManaged(mf))} {_theme.Severity(mf.Severity, Pad(mf.Severity.ToUpperInvariant(), 9))} {Pad(S(mf.Category), 10)} {Pad(S(mf.RuleId), 22)} {Pad(S(mf.Target), 36)} {S(mf.Title)}");
            case ResultsTab.Findings when width < 116:
                return CompactRows(width);
            case ResultsTab.Coverage:
                return VisibleCoverage().Select(i =>
                {
                    var status = StatusText(i.Status, S(i.Status).PadRight(11));
                    return $"   {status} {S(i.Ecosystem),-5} {Ansi.Fit(S(i.ProjectPath), 48)} {S(i.Reason)}";
                });
            case ResultsTab.Licenses:
                return VisibleLicenses().Select(l =>
                {
                    var tier = LicenseTier(l.Tier, 16);
                    return $"   {tier} {Ansi.Fit(S(l.License), width < 108 ? 15 : 22)} {Ansi.Fit(S($"{l.Name}@{l.ResolvedVersion}"), 44)} {(l.Projects?.Count ?? 0)}{(l.Allowed ? "  (allowed)" : "")}";
                });
            case ResultsTab.Feeds:
                return VisibleFeedItems().Select(fi =>
                {
                    var st = StatusText(fi.Status, S(fi.Status).PadRight(width < 100 ? 9 : 10));
                    var pkg = $"{fi.Name}@{fi.Version}";
                    return width < 100
                        ? $"   {st} {S(fi.Ecosystem),-5} {S(pkg)}"
                        : $"   {st} {S(fi.Ecosystem),-6} {Ansi.Fit(S(pkg), 44)} {fi.Locations.Count,-9} {S(fi.Reason)}";
                });
            case ResultsTab.Decisions:
                return VisibleDecisions().Select(d =>
                {
                    var flagLabel = d.Flags.Count == 0 ? "ok" : string.Join(",", d.Flags);
                    var flagStyled = d.Flags.Contains(Engine.DecisionAudit.Expired) || d.Flags.Contains(Engine.DecisionAudit.ReviewOverdue)
                        ? _theme.Error(Ansi.Fit(flagLabel, width < 108 ? 10 : 16))
                        : d.Flags.Count > 0
                            ? _theme.Warn(Ansi.Fit(flagLabel, width < 108 ? 10 : 16))
                            : _theme.Ok(Ansi.Fit("ok", width < 108 ? 10 : 16));
                    var matches = d.Matches?.ToString(CultureInfo.InvariantCulture) ?? "-";
                    return width < 108
                        ? $"   {flagStyled} {Ansi.Fit(S(d.Kind), 17)} {S(d.Rule)}"
                        : $"   {flagStyled} {Ansi.Fit(S(d.Kind), 18)} {Ansi.Fit(S(d.Rule), 34)} {matches,-8} {S(d.Decision)}";
                });
        }

        return GroupBy switch
        {
            "finding" => Filtered.Select(f =>
                $"   {Gate(Blocks(f))} {Sev(f.Severity.Normalized, f.Severity.RawScore)} {KevMark(f.ThreatIntel?.KnownExploited == true)} {Ansi.Fit(S(f.Advisory.Id), 22)} {Ansi.Fit(S($"{f.Package.Name}@{f.Package.ResolvedVersion}"), 40)} {FixLabel(f.SuggestedVersion, f.NeedsFeedApproval, 12)} {S(f.Advisory.Summary)}"),
            "project" => ProjectGroups.Select(g =>
                $"   {Gate(g.Findings.Any(Blocks))} {Sev(g.MaxSeverity, g.MaxRawScore)} {Ansi.Fit(S(g.ProjectPath), 56)} {g.FindingCount,-9} {g.PackageCount,-5} {Grouping.Chips(g.Counts)}"),
            _ => PackageGroups.Select(g =>
                $"   {Gate(g.Findings.Any(Blocks))} {Sev(g.MaxSeverity, g.MaxRawScore)} {KevMark(g.HasKev)} {Ansi.Fit(S($"{g.Name}@{g.ResolvedVersion}"), 44)} {FixLabel(g.DisplayFix is null ? null : ">= " + g.DisplayFix, g.NeedsFeedApproval, 14)} {g.AdvisoryCount,-4} {Grouping.Chips(g.Counts),-11} {ReportText.ContextBadge(g.Relationship, g.IsDev, g.IsOptional)}"),
        };
    }

    // ------------------------------------------------------------------ detail

    private void RenderDetail(List<string> body, int width, int bodyHeight)
    {
        var lines = DetailLines(DetailItem, width);
        _viewportRows = Math.Max(1, bodyHeight - 1);
        DetailScroll = Math.Clamp(DetailScroll, 0, Math.Max(0, lines.Count - _viewportRows));
        body.AddRange(lines.Skip(DetailScroll).Take(_viewportRows));
        if (lines.Count > _viewportRows)
        {
            body.Add(_theme.Dim($" lines {DetailScroll + 1}-{Math.Min(lines.Count, DetailScroll + _viewportRows)} of {lines.Count}"));
        }
    }

    private void RenderWhy(List<string> body, int width, int bodyHeight)
    {
        var lines = WhyLines(width - 1);
        _viewportRows = Math.Max(1, bodyHeight - 1);
        WhyScroll = Math.Clamp(WhyScroll, 0, Math.Max(0, lines.Count - _viewportRows));
        body.AddRange(lines.Skip(WhyScroll).Take(_viewportRows));
        if (lines.Count > _viewportRows)
        {
            body.Add(_theme.Dim($" lines {WhyScroll + 1}-{Math.Min(lines.Count, WhyScroll + _viewportRows)} of {lines.Count}"));
        }
    }

    /// <summary>Rendered lines for the interactive Why screen (public for tests).</summary>
    public List<string> WhyLines(int width)
    {
        var raw = new List<string>();
        var report = WhyReport;
        if (report is null || !report.Found)
        {
            raw.Add($"No dependency paths found for {S(report?.Query.Raw ?? "")}.");
            if (ProdOnly || ExcludeTestProjects)
            {
                raw.Add(_theme.Dim("Active triage filters (prod-only / no-tests) are applied; press x on Results to clear."));
            }

            return Wrapped(raw, width);
        }

        var modeTag = WhyTreeMode ? "tree" : "paths";
        var scopeTag = WhyAllVersions ? "all versions" : "this version";
        var filterTag = (ProdOnly ? " · prod-only" : "") + (ExcludeTestProjects ? " · no-tests" : "");
        raw.Add(_theme.Dim($" View: {modeTag} (m to toggle) · Scope: {scopeTag} (a to toggle){filterTag}"));
        raw.Add("");

        for (var pi = 0; pi < report.Packages.Count; pi++)
        {
            if (pi > 0)
            {
                raw.Add("");
                raw.Add(_theme.Accent(new string('─', Math.Min(60, width))));
                raw.Add("");
            }

            var pkg = report.Packages[pi];
            var pathWord = pkg.TotalPaths == 1 ? "path" : "paths";
            var projWord = pkg.ProjectCount == 1 ? "project" : "projects";
            var trunc = pkg.AnyTruncated ? "+" : "";
            raw.Add(_theme.Accent("Target  ") + _theme.Bold($"{S(pkg.Name)}@{S(pkg.ResolvedVersion)}") + $"  ({S(pkg.Ecosystem)})  ·  {pkg.ProjectCount} {projWord}, {pkg.TotalPaths}{trunc} {pathWord}");

            var pkgFindings = _active.Where(f =>
                f.Package.Ecosystem == pkg.Ecosystem
                && string.Equals(f.Package.Name, pkg.Name, Ecosystems.NameComparison(pkg.Ecosystem))
                && f.Package.ResolvedVersion == pkg.ResolvedVersion).ToList();
            if (pkgFindings.Count > 0)
            {
                var top = pkgFindings.OrderByDescending(f => Severities.Rank(f.Severity.Normalized)).ThenByDescending(f => f.Severity.RawScore ?? -1).First();
                var kev = pkgFindings.Any(f => f.ThreatIntel?.KnownExploited == true);
                var fix = Grouping.ByPackage(pkgFindings, "package").First();
                raw.Add($"  Advisories: {pkgFindings.Count} · max {_theme.Severity(top.Severity.Normalized, top.Severity.Normalized.ToUpperInvariant())}"
                        + (kev ? " · " + _theme.Kev("CISA KEV") : "")
                        + (fix.DisplayFix is null ? "" : (fix.NeedsFeedApproval ? " | published, review feed " : " | fix >= ")
                            + FixLabel(fix.DisplayFix, fix.NeedsFeedApproval)));
            }

            if (pkg.DirectIntroducers.Count > 0)
            {
                raw.Add(_theme.Accent("  Direct introducers: ") + string.Join(", ", pkg.DirectIntroducers.Select(S)));
            }

            foreach (var ctx in pkg.Contexts)
            {
                raw.Add("");
                raw.AddRange(WhyRenderer.RenderContextLines(ctx, WhyTreeMode, _color, indent: "  "));
            }
        }

        return Wrapped(raw, width);
    }

    /// <summary>Plain-text detail content (wrapped). Public for tests.</summary>
    public List<string> DetailLines(object? item, int width)
    {
        var raw = new List<string>();
        switch (item)
        {
            case FixPreview preview:
                return PreviewLines(preview, Math.Max(20, width));
            case Panel panel:
                raw.Add(StatusText(panel.Status, S(panel.Heading)));
                if (panel.Lines.Count > 0) raw.Add(_theme.Bold(S(panel.Lines[0])));
                raw.AddRange(panel.Lines.Skip(1).Where(l => l.Length > 0).Select(S));
                if (panel.Status == "missing") raw.Add(_theme.Warn("Request approval or choose an approved version."));
                if (panel.Status == "unknown") raw.Add(_theme.Warn("Review the evidence and retry the feed check."));
                break;
            case HealthSignal signal:
                if (Outcome?.Report.Health?.PolicyViolations?.Contains(signal) == true)
                    raw.Add(_theme.Error("BLOCK - package health policy"));
                raw.Add(_theme.Warn(S(signal.Kind)) + "  " + _theme.Bold($"{S(signal.Package)}@{S(signal.ResolvedVersion)}"));
                raw.Add(S(signal.Message));
                raw.Add("Source · " + S(signal.Source));
                raw.AddRange(signal.Projects.Select(S));
                break;
            case ReportMetadata metadata:
                raw.Add(_theme.Bold("Assessment details"));
                raw.AddRange(ReportText.AssessmentLines(metadata).Select(S));
                break;
            case Finding f:
                FindingDetail(raw, f);
                break;
            case ManagedFinding mf:
                ManagedDetail(raw, mf);
                break;
            case PackageGroup g:
                raw.Add(_theme.Bold($"{S(g.Name)} {S(g.ResolvedVersion)}") + $"  ({S(g.Ecosystem)}, {ReportText.ContextBadge(g.Relationship, g.IsDev, g.IsOptional)})");
                raw.Add($"Advisories: {g.AdvisoryCount}   Severities: {Grouping.Chips(g.Counts)}   Fixable: {g.FixableCount}/{g.AdvisoryCount}" + (g.HasKev ? "   " + _theme.Kev("CISA KEV") : ""));
                raw.Add(g.NeedsFeedApproval
                    ? _theme.Warn("Published fix: " + S(g.DisplayFix) + " (review private feed evidence)")
                    : "Upgrade target: " + (g.DisplayFix is null ? "no single fixed version covers every advisory" : _theme.Accent(">= " + S(g.DisplayFix))));
                if (g.License is not null) raw.Add($"License: {S(g.License)} ({S(g.LicenseTier)})");
                raw.Add($"Projects: {string.Join(", ", g.Projects.Select(S))}");
                foreach (var f in g.Findings)
                {
                    raw.Add("");
                    raw.Add(_theme.Accent(new string('─', Math.Min(60, width))));
                    FindingDetail(raw, f);
                }

                break;
            case ProjectGroup p:
                raw.Add(_theme.Bold(S(p.ProjectPath)));
                raw.Add($"Findings: {p.FindingCount}   Packages: {p.PackageCount}   Severities: {Grouping.Chips(p.Counts)}");
                raw.Add("");
                foreach (var f in p.Findings)
                {
                    raw.Add($"{_theme.Severity(f.Severity.Normalized, f.Severity.Normalized.ToUpperInvariant().PadRight(9))} {S(f.Advisory.Id),-22} {S(f.Package.Name)}@{S(f.Package.ResolvedVersion)} -> {FixLabel(f.SuggestedVersion, f.NeedsFeedApproval)}  {S(f.Advisory.Summary)}");
                }

                break;
            case LicenseInventoryItem l:
                raw.Add(_theme.Bold($"{S(l.Name)} {S(l.ResolvedVersion)}") + $"  ({S(l.Ecosystem)}, {S(l.Relationship)}{(l.IsDev == true ? ", dev" : "")}{(l.IsOptional == true ? ", optional" : "")}{(l.IsTestOnly ? ", test" : "")})");
                raw.Add($"License: {S(l.License)}" + (l.LicenseSource is { Length: > 0 } ls ? $"  (from {S(ls)})" : ""));
                raw.Add("Tier: " + LicenseTier(l.Tier));
                var violation = Outcome?.Report.Licenses?.PolicyViolations?.FirstOrDefault(v =>
                    v.Ecosystem == l.Ecosystem && v.Package == l.Name && v.ResolvedVersion == l.ResolvedVersion);
                if (violation is not null) raw.Add(_theme.Error("BLOCK - " + S(violation.Reason)));
                if (l.PolicyExcluded) raw.Add(_theme.Dim("Excluded from license policy"));
                if (l.Allowed)
                {
                    raw.Add(_theme.Accent("Allowed by exception") + "  " + S(l.AllowReason));
                    if (l.AllowAuthor is not null) raw.Add("Owner  " + S(l.AllowAuthor));
                    if (l.AllowExpires is not null) raw.Add(_theme.Warn("Expires  " + S(l.AllowExpires)));
                }
                if (l.Curation is not null) raw.Add(S(Tromba.Render.LicenseReportRenderer.AuditText(l)));
                if (l.Obligations is { Count: > 0 } obs) raw.Add($"Obligations: {string.Join(", ", obs.Select(S))}");
                if (!string.IsNullOrWhiteSpace(l.Authors)) raw.Add($"Authors: {S(l.Authors)}");
                if (!string.IsNullOrWhiteSpace(l.Copyright)) raw.Add($"Copyright: {S(l.Copyright)}");
                if (!string.IsNullOrWhiteSpace(l.ProjectUrl)) raw.Add($"Project URL: {S(l.ProjectUrl)}");
                if (!string.IsNullOrWhiteSpace(l.RepositoryUrl)) raw.Add($"Repository: {S(l.RepositoryUrl)}");
                if (!string.IsNullOrWhiteSpace(l.LicenseUrl)) raw.Add($"License URL: {S(l.LicenseUrl)}");
                raw.Add("Projects:");
                raw.AddRange((l.Projects ?? []).Select(p => "  " + S(p)));
                raw.Add(_theme.Dim("Press y to inspect all dependency paths introducing this package."));
                break;
            case CoverageItem ci:
                raw.Add(_theme.Bold(S(ci.ProjectPath)));
                raw.Add($"Ecosystem: {S(ci.Ecosystem)}   Status: {StatusText(ci.Status, S(ci.Status))}");
                if (ci.InventoryPath is not null) raw.Add($"Inventory: {S(ci.InventoryPath)}");
                if (ci.Reason is not null) raw.Add($"Reason: {S(ci.Reason)}");
                if (ci.Instructions is not null) raw.Add(_theme.Accent("How to fix: ") + S(ci.Instructions));
                break;
            case Feeds.FeedItem fi:
                raw.Add(_theme.Bold($"{S(fi.Name)} {S(fi.Version)}") + $"  ({S(fi.Ecosystem)})");
                raw.Add("Status: " + StatusText(fi.Status, S(fi.Status)) + $"   Reason: {S(fi.Reason)}");
                if (fi.Status == "missing") raw.Add(_theme.Warn("Package version not found in configured private feeds. Press e to export an approval request report."));
                if (fi.Status == "unknown") raw.Add(_theme.Warn("Feed check could not confirm availability. Verify feed URLs, credentials and connectivity."));
                raw.Add("");
                raw.Add(_theme.Accent("Locations:"));
                foreach (var loc in fi.Locations)
                {
                    raw.Add($"  {S(loc.Project)} ({S(loc.Context)}) {S(loc.Relationship)} · {S(loc.Inventory)}");
                    if (loc.Path is { Count: > 0 } p) raw.Add($"    via {string.Join(" -> ", p.Select(S))}");
                }
                raw.Add("");
                raw.Add(_theme.Dim("Press y for full dependency path tree · e to export approval requests."));
                break;
            case Engine.DecisionEntry de:
                raw.Add(_theme.Bold($"[{S(de.Kind)}] {S(de.Rule)}"));
                raw.Add($"Decision: {S(de.Decision)}");
                raw.Add("Flags: " + (de.Flags.Count == 0
                    ? _theme.Ok("none")
                    : de.Flags.Contains(Engine.DecisionAudit.Expired) || de.Flags.Contains(Engine.DecisionAudit.ReviewOverdue)
                        ? _theme.Error(string.Join(", ", de.Flags))
                        : _theme.Warn(string.Join(", ", de.Flags))));
                raw.Add("Matches in inventory: " + (de.Matches?.ToString(CultureInfo.InvariantCulture) ?? "not checked"));
                if (de.Reason is not null) raw.Add($"Reason: {S(de.Reason)}");
                if (de.Author is not null) raw.Add($"Author: {S(de.Author)}");
                if (de.Reference is not null) raw.Add($"Reference: {S(de.Reference)}");
                if (de.ReviewBy is not null) raw.Add($"Review by: {S(de.ReviewBy)}");
                if (de.Expires is not null) raw.Add($"Expires: {S(de.Expires)}");
                if (de.Source is not null) raw.Add($"Source: {S(de.Source)}");
                break;
            default:
                raw.Add("Nothing selected.");
                break;
        }

        return Wrapped(raw, width);
    }

    private static List<string> Wrapped(List<string> raw, int width)
    {
        var wrapped = new List<string>();
        foreach (var line in raw)
        {
            Wrap(line, Math.Max(20, width), wrapped);
        }

        return wrapped;
    }

    private void FindingDetail(List<string> raw, Finding f)
    {
        if (Blocks(f)) raw.Add(_theme.Error("BLOCK · this finding fails the scan policy"));
        var sev = f.Severity;
        raw.Add(_theme.Bold($"{S(f.Package.Name)} {S(f.Package.ResolvedVersion)}") + $"  ({S(f.Package.Ecosystem)}" + (f.Package.LocalAlias is { } alias ? $", installed as {S(alias)}" : "") + ")");
        raw.Add($"Advisory: {S(f.Advisory.Id)}" + (f.Advisory.Aliases.Count > 0 ? $"   Aliases: {string.Join(", ", f.Advisory.Aliases.Select(S))}" : ""));
        raw.Add($"Severity: {_theme.Severity(sev.Normalized, sev.Normalized.ToUpperInvariant())}" + (sev.RawScore is { } rs ? $" {F1(rs)}" : "") + (sev.Source is { } src ? $" (from {S(src)})" : ""));
        var recommended = f.SuggestedVersion is { } fix
            ? ">= " + S(fix) + (f.SuggestedUpgrade is { } ut ? $" ({S(ut)})" : "") : "none listed";
        raw.Add((f.NeedsFeedApproval ? _theme.Warn("Published fix: " + recommended + " (review private feed evidence)")
            : "Recommended fix: " + _theme.Accent(recommended)) + $"   Fixable: {(f.IsFixable ? "yes" : "no")}" +
            (f.BaselineStatus is { } bs ? $"   Baseline: {S(bs)}" + (f.NewlyKev ? " (newly KEV)" : "") : ""));
        var feed = Outcome?.Report.Feeds?.Fixes.FirstOrDefault(x => x.Ecosystem == f.Package.Ecosystem &&
            x.Name == f.Package.Name && x.Installed == f.Package.ResolvedVersion);
        if (feed is not null)
        {
            raw.Add("Private feed: " + (feed.Target is null ? _theme.Warn(S(feed.Reason)) : _theme.Ok(S(feed.Target))) +
                (feed.Detail is null ? "" : "  " + S(feed.Detail)));
        }
        raw.Add("");
        raw.Add(_theme.Accent("Advisory evidence"));
        if (sev.Vector is { } vec) raw.Add($"Vector: {S(vec)}");
        if (f.Advisory.Summary.Length > 0) raw.Add($"Summary: {S(f.Advisory.Summary)}");
        if (f.ThreatIntel is { } ti)
        {
            if (ti.KnownExploited)
            {
                raw.Add(_theme.Kev("CISA KEV") + $" added {S(ti.KevDateAdded ?? "?")}, due {S(ti.KevDueDate ?? "?")}" + (ti.KevRansomware is { } rw ? $", ransomware use: {S(rw)}" : ""));
            }

            if (ti.EpssScore is { } es)
            {
                raw.Add($"EPSS: {Num(es)} (percentile {Num(ti.EpssPercentile ?? 0)})" + (ti.EpssDate is { } d ? $" as of {S(d)}" : ""));
            }
        }

        if (f.Reachability is { } ra)
        {
            raw.Add($"Reachability: {S(ra.Status)}" + (ra.Level is { } lvl ? $" ({S(lvl)} level)" : "") + (ra.Reason is { } why ? $": {S(why)}" : ""));
            foreach (var ev in ra.Evidence ?? [])
            {
                raw.Add($"  {S(ev)}");
            }
        }

        raw.Add("");
        raw.Add(_theme.Accent("Dependency context"));
        raw.Add($"Context: {ReportText.ContextBadge(f.DependencyContext.Relationship, f.DependencyContext.IsDev, f.DependencyContext.IsOptional)}" + (f.TestOnly ? "   (test projects only)" : ""));
        if (f.DependencyPath is { Count: > 0 } chain) raw.Add($"Introduced by: {string.Join(" -> ", chain.Select(S))}");
        if (Outcome is not null && (Outcome.Graphs.Count > 0 || Outcome.Occurrences.Count > 0))
        {
            var why = Inventory.WhyAnalyzer.Analyze(EffectiveGraphs(),
                new Inventory.WhyQuery(f.Package.Name, f.Package.Ecosystem, f.Package.Name, f.Package.ResolvedVersion),
                new Inventory.WhyOptions { MaxPaths = Inventory.WhyOptions.DefaultMaxPaths, ProdOnly = ProdOnly, ExcludeTestProjects = ExcludeTestProjects });
            if (why.Packages.FirstOrDefault() is { } wp && wp.TotalPaths > 0)
            {
                var pWord = wp.TotalPaths == 1 ? "path" : "paths";
                var intro = wp.DirectIntroducers.Count > 0 ? $" via {string.Join(", ", wp.DirectIntroducers.Take(4).Select(S))}" + (wp.DirectIntroducers.Count > 4 ? ", ..." : "") : "";
                raw.Add($"Dependency paths: {wp.TotalPaths}{(wp.AnyTruncated ? "+" : "")} {pWord}{intro}  (press y for full tree)");
            }
        }
        raw.Add(_theme.Accent("Locations:"));
        foreach (var l in f.Locations)
        {
            var kind = l.IsTestProject ? _theme.Dim("[test]") : _theme.Accent("[prod]");
            raw.Add($"  {kind} {S(l.ProjectPath)} ({S(l.Context)}) {S(l.DependencyContext)}{(l.IsDev == true ? ", dev" : "")}{(l.IsOptional == true ? ", optional" : "")} · {S(l.InventoryPath)}");
            if (l.DependencyPath is { Count: > 1 } lp) raw.Add($"      via {string.Join(" -> ", lp.Select(S))}");
        }

        if (f.Remediation.Count > 0)
        {
            raw.Add(_theme.Accent("Remediation candidates:"));
            raw.AddRange(f.Remediation.Select(rc => $"  - {S(rc.Type)} {S(rc.Version)}" + (rc.RangeType is { } rt ? $" ({S(rt)})" : "") + (rc.AdvisoryId is { } aid ? $" from {S(aid)}" : "")));
        }

        if (f.Advisory.References.Count > 0)
        {
            raw.Add(_theme.Accent("References:"));
            raw.AddRange(f.Advisory.References.Select(r => $"  - {(r.Type is { } t ? S(t) + ": " : "")}{S(r.Url)}"));
        }

        if (f.Limitations.Count > 0)
        {
            raw.Add(_theme.Accent("Limitations:"));
            raw.AddRange(f.Limitations.Select(l => "  - " + S(l)));
        }

        raw.Add($"Sources: {string.Join(", ", f.Advisory.Sources.Select(S))}" + (f.Advisory.Published is { } pub ? $"   Published {S(pub)}" : "") + (f.Advisory.Modified is { } mod ? $"   Modified {S(mod)}" : ""));
    }

    private void ManagedDetail(List<string> raw, ManagedFinding mf)
    {
        if (BlocksManaged(mf)) raw.Add(_theme.Error("BLOCK · this managed finding fails the scan policy"));
        raw.Add(_theme.Bold($"trivy/{S(mf.Category)} · {S(mf.RuleId)}") + $"   ({_theme.Severity(mf.Severity, mf.Severity.ToUpperInvariant())})");
        raw.Add(_theme.Accent("Title:    ") + S(mf.Title));
        var loc = mf.StartLine is { } sl
            ? mf.EndLine is { } el && el != sl ? $"{mf.Target}:{sl}-{el}" : $"{mf.Target}:{sl}"
            : mf.Target;
        raw.Add($"Target:   {S(loc)}" + (mf.BaselineStatus is { } bs ? $"   Baseline: {S(bs)}" : ""));
        if (!string.IsNullOrEmpty(mf.Resource)) raw.Add($"Resource: {S(mf.Resource)}");
        if (!string.IsNullOrEmpty(mf.ArtifactType)) raw.Add($"Type:     {S(mf.ArtifactType)}");
        if (!string.IsNullOrEmpty(mf.DetectorCategory)) raw.Add($"Detector: {S(mf.DetectorCategory)}");
        if (!string.IsNullOrEmpty(mf.PackageName))
        {
            raw.Add($"Package:  {S(mf.PackageType)}:{S(mf.PackageName)}@{S(mf.InstalledVersion)}   Fix: {S(mf.FixedVersion ?? "none listed")}");
        }

        if (!string.IsNullOrEmpty(mf.ResolvedDigest)) raw.Add($"Digest:   {S(mf.ResolvedDigest)}");
        if (!string.IsNullOrEmpty(mf.Os) || !string.IsNullOrEmpty(mf.Platform))
        {
            raw.Add($"Image:    {S(mf.Os ?? "")} {S(mf.Platform ?? "")}".TrimEnd());
        }

        if (!string.IsNullOrEmpty(mf.Guidance)) raw.Add(_theme.Accent("Guidance: ") + S(mf.Guidance));
        raw.Add("");
        raw.Add(_theme.Dim("Package-only actions (dependency paths, fix preview, native suppress) do not apply to managed findings."));
        raw.Add(_theme.Dim("To suppress this finding, add an entry under trivy.suppressions in suppressions.yaml."));
    }

    private static void Wrap(string line, int width, List<string> output) =>
        Ansi.Wrap(line, width, output);

    // ------------------------------------------------------------------ forms

    private void RenderSuppress(List<string> body, int width, int bodyHeight)
    {
        if (bodyHeight >= 9) body.Add(_theme.Bold(Outcome?.PortalDecidesSuppressions == true ? "  Request a suppression from the portal" : "  Suppress a finding until expiry"));
        body.Add("  Config: " + PathTail(SuppressionPath(), width - 10));
        var matched = Engine.Suppressions.Apply(_active, [PendingRule()], _clock()).Suppressed;
        var projects = matched.SelectMany(s => s.Finding.Locations).Select(l => l.ProjectPath).Distinct(StringComparer.Ordinal).Count();
        body.Add(_theme.Accent("  Impact") + $" · {matched.Count} finding(s) in {projects} project(s) across the full assessment");
        var firstField = body.Count;
        for (var i = 0; i < SuppressLabels.Length; i++)
        {
            var focused = i == SuppressFocus;
            var line = ReviewField(SuppressLabels[i], SuppressValues[i], focused, width);
            body.Add(focused ? _theme.Reverse(line) : line);
        }

        const string save = "[ Save suppression ]";
        body.Add(SuppressFocus == SuppressLabels.Length ? _theme.Reverse(save) : _theme.Bold(save));
        KeepFocusedField(body, firstField, SuppressFocus, bodyHeight);
    }

    private static void KeepFocusedField(List<string> body, int firstField, int focus, int height)
    {
        if (body.Count <= height) return;
        var skip = Math.Clamp(focus - (height - firstField) / 2, 0, body.Count - height);
        body.RemoveRange(firstField, skip);
    }

    private static string PathTail(string path, int width)
    {
        var safe = S(path);
        var length = Ansi.VisibleLength(safe);
        if (length <= width) return safe;
        if (width <= 1) return "…";
        var cut = Ansi.PrefixLength(safe, length - width + 1);
        if (Ansi.VisibleLength(safe[cut..]) >= width)
            cut += StringInfo.GetNextTextElementLength(safe, cut);
        return "…" + safe[cut..];
    }

    private string ReviewField(string label, string value, bool focused, int width)
    {
        var size = Math.Min(22, width / 2);
        return $"  {Pad(label.PadRight(size, '.'), size)} {EditorText(label, value, focused, width - size - 5)}";
    }

    private void RenderExport(List<string> body, int width)
    {
        var formats = ActiveExportFormats;
        var idx = Math.Clamp(ExportFormatIndex, 0, formats.Length - 1);
        var format = formats[idx];
        if (ExportSupportsScope)
        {
            var scope = Mode == ResultMode.Licenses
                ? (ExportFull ? $"Full license inventory ({Outcome?.Report.Licenses?.TotalPackages ?? 0})" : $"Current view ({VisibleLicenses().Count})")
                : (ExportFull ? $"Full assessment ({_active.Count})" : $"Current view ({Filtered.Count})");
            body.Add("  Scope   " + _theme.Reverse(scope) + "   Tab to switch");
        }
        else
        {
            var label = Mode == ResultMode.Feeds
                ? $"Private feed check ({FeedOutcome?.Report.Packages.Count ?? 0} packages)"
                : $"Decision audit ({AuditOutcome?.Report.Entries.Count ?? 0} decisions)";
            body.Add("  Report  " + _theme.Bold(label));
        }

        body.Add("  Format  " + _theme.Accent(format) + "  " + ExportExtensionForMode(format) +
            _theme.Dim($"   {idx + 1}/{formats.Length}"));
        body.Add("  Path    " + EditorText("export", ExportPath, true, width - 11));
        if (ExportError is not null)
        {
            if (_overwritePath is not null && ExportError == OverwritePrompt)
            {
                body.Add(_theme.Warn("  Enter to overwrite, Esc to cancel"));
                body.Add("  " + PathTail(_overwritePath, width - 2));
            }
            else body.Add(_theme.Error("  " + S(ExportError)));
        }
        body.Add("");
        if (Mode == ResultMode.Scan)
        {
            var filters = ViewPredicates();
            body.Add("  Filters " + (ExportFull || filters.Count == 0 ? "none" : S(string.Join(", ", filters))));
            if (Outcome?.Report.Metadata.PolicyDecision is { } gate)
                body.Add($"  Policy  {gate.Status} · {gate.Scope} · {gate.InputFindings} findings evaluated");
        }
        else if (Mode == ResultMode.Licenses)
        {
            var lic = Outcome?.Report.Licenses;
            body.Add($"  Summary {lic?.TotalPackages ?? 0} packages · {lic?.ByTier.Unknown ?? 0} unresolved · {lic?.PolicyViolations?.Count ?? 0} violation(s)");
            if (format == LicenseNotices)
                body.Add(_theme.Dim("  Generates THIRD-PARTY-NOTICES with deduplicated license texts and upstream NOTICE excerpts."));
        }
        else if (Mode == ResultMode.Feeds)
        {
            var fr = FeedOutcome!.Report;
            body.Add($"  Summary {fr.Available} available · {fr.Missing} missing · {fr.Unknown} unknown");
            if (format == FeedRequestsMarkdown)
                body.Add(_theme.Dim("  Generates a package approval request report in Markdown for missing feed packages."));
        }
        else if (Mode == ResultMode.Audit)
        {
            var ar = AuditOutcome!.Report;
            body.Add($"  Summary {ar.Entries.Count} decisions · scope {S(ar.Scope)} · config {S(ar.ConfigPath ?? "none")}");
        }

        body.Add(_theme.Dim("  Relative paths use the current directory. Files are written atomically."));
    }
}
