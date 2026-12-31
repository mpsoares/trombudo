using Tromba.Engine;
using Tromba.Fix;
using Tromba.Model;
using Tromba.Render;
using Tromba.Scanning;

namespace Tromba.Cli.Tui;

public sealed partial class TuiApp
{
    private sealed record Panel(string Heading, List<string> Lines, string? Status = null);
    private sealed record MenuEntry(string Label, Action Run);

    private List<Panel> _diagnostics = [];
    private readonly List<MenuEntry> _menu = [];
    private int _menuIndex;
    private object? _menuItem;
    private TuiScreen _menuReturn;
    public bool BlockingOnly { get; private set; }

    private List<ResultsTab> AvailableTabs()
    {
        if (Mode == ResultMode.Feeds)
            return [ResultsTab.Feeds, ResultsTab.Coverage, ResultsTab.Diagnostics];
        if (Mode == ResultMode.Audit)
            return [ResultsTab.Decisions, ResultsTab.Coverage, ResultsTab.Diagnostics];
        var tabs = LicensesOnlyResults ? new List<ResultsTab> { ResultsTab.Coverage } : [ResultsTab.Findings, ResultsTab.Coverage];
        if (HasLicensesTab) tabs.Add(ResultsTab.Licenses);
        if (Outcome?.Report.Health is not null) tabs.Add(ResultsTab.Health);
        tabs.Add(ResultsTab.Diagnostics);
        if (HasManagedTab) tabs.Add(ResultsTab.Managed);
        return tabs;
    }

    private bool Blocks(Finding f) => Outcome?.Report.Metadata.PolicyDecision?.Blocks(f) == true;

    private bool BlocksManaged(ManagedFinding f) => Outcome?.Report.Metadata.PolicyDecision?.BlocksManaged(f) == true;

    private void ToggleBlockers()
    {
        var enable = !BlockingOnly;
        ResetTriage();
        BlockingOnly = enable;
        SwitchTab(ResultsTab.Findings);
        if (enable) GroupBy = "finding";
        Recompute();
        if (enable && Filtered.Count == 0 && FilteredManaged.Count > 0)
        {
            SwitchTab(ResultsTab.Managed);
        }

        if (enable)
        {
            var totalBlock = Filtered.Count + FilteredManaged.Count;
            SetToast(totalBlock == 0 ? "No blocking findings. Check policy, coverage and diagnostics."
                : $"Showing all {totalBlock} blocking findings. Display filters cleared.", error: false);
        }
    }

    private static List<Panel> Diagnostics(ScanOutcome outcome)
    {
        var report = outcome.Report;
        var rows = new List<Panel>();
        if (report.Feeds is { } feeds)
        {
            rows.Add(new Panel("Private feeds", [feeds.Summary()], feeds.ExitCode switch { 0 => "available", 1 => "missing", _ => "unknown" }));
            foreach (var i in feeds.Issues) rows.Add(new Panel("Incomplete", [i.Project, i.Reason], "unknown"));
            foreach (var p in feeds.Packages)
                rows.Add(new Panel(p.Status, [$"{p.Ecosystem} {p.Name}@{p.Version}", p.Reason,
                    .. p.Locations.Select(l => $"{l.Project}  {l.Context}  {l.Relationship}  {string.Join(" > ", l.Path ?? [])}")], p.Status));
            foreach (var skip in feeds.Skipped) rows.Add(new Panel("Skipped", [skip.Project, skip.Reason], "skipped"));
            foreach (var f in feeds.Fixes)
            {
                var lines = new List<string>
                {
                    $"{f.Name}@{f.Installed}  {f.Reason}",
                    $"Published {f.Published ?? "-"}  Feed {f.Target ?? "-"}",
                };
                if (!string.IsNullOrEmpty(f.Detail)) lines.Add(f.Detail);
                var status = f.Target is not null ? "available" : f.Reason switch
                {
                    "approval-required" => "missing",
                    "verification-required" => "unknown",
                    _ => "warning",
                };
                if (f.Reason == "no-common-published-fix")
                    lines.Add("No common fix is listed. Review individual advisories.");
                if (f.Reason == "candidate-limit")
                    lines.Add("Candidate limit reached. Review additional feed versions manually.");
                rows.Add(new Panel("Feed fix", lines, status));
            }
        }
        foreach (var e in report.OperationalErrors)
            rows.Add(new Panel(e.Code, [e.Scope ?? "", e.Message], "failed"));
        foreach (var warning in outcome.Warnings)
        {
            var expired = report.Licenses?.ExpiredExceptions?.Any(e => e.Message == warning) == true;
            rows.Add(new Panel(expired ? "Expired exception" : "Warning", [warning], "warning"));
        }
        foreach (var gap in report.Coverage.Items.Where(i => i.Status is not (CoverageStatuses.Assessed or CoverageStatuses.Excluded)))
            rows.Add(new Panel(gap.Status, [gap.ProjectPath, gap.Reason ?? "", gap.Instructions ?? ""], gap.Status));
        foreach (var s in report.SuppressedFindings ?? [])
            rows.Add(new Panel("Suppressed", [$"{s.RuleId} · {s.Package ?? "all packages"}", s.Reason, $"Owner {s.Author ?? "unspecified"} · expires {s.Expires}"]));
        if (report.Managed is { } managed)
        {
            foreach (var run in managed.Runs)
            {
                var detail = run.Status == ManagedRunStatuses.Failed
                    ? $"{run.ProblemCode}: {run.ProblemMessage}"
                    : run.CoverageNote ?? $"{run.FindingCount} finding(s)";
                rows.Add(new Panel($"Managed {run.Category}", [$"{run.Engine} {run.EngineVersion ?? ""} · {run.Status}", detail], run.Status));
            }

            foreach (var ms in managed.SuppressedFindings ?? [])
            {
                rows.Add(new Panel("Managed suppressed", [$"trivy/{ms.Category} · {ms.RuleId} · {ms.Target}", ms.Reason, $"Owner {ms.Author ?? "unspecified"} · expires {ms.Expires}"]));
            }
        }

        rows.Add(new Panel("Policy and provider evidence", [.. ReportText.AssessmentLines(report.Metadata)]));
        return rows;
    }

    private void Inspect(object item)
    {
        DetailItem = item;
        DetailScroll = 0;
        Screen = TuiScreen.Detail;
    }

    private void OpenActions(object? item)
    {
        if (Screen != TuiScreen.Advisories) _menuReturn = Screen;
        _menuItem = item;
        _menu.Clear();
        _menuIndex = 0;
        if (item is not null) _menu.Add(new("Explain selected item", () => Inspect(item)));
        if (WhyTargetOf(item) is not null)
            _menu.Add(new("Dependency paths", () => OpenWhy(item, _menuReturn)));
        if (item is Finding or PackageGroup)
            _menu.Add(new("Preview fix · read only", () => PreviewFix(item)));
        if (item is PackageGroup or ProjectGroup)
            _menu.Add(new("Choose an advisory", () => ChooseAdvisory(item)));
        if (item is Finding || item is PackageGroup { Findings.Count: 1 })
            _menu.Add(new("Suppress advisory…", () => { Inspect(item); OpenSuppress(); }));
        if (item is LicenseInventoryItem licItem)
        {
            if (LicenseTiers.IsUnknownMarker(licItem.License))
                _menu.Add(new("Curate license override…", OpenCuration));
            else
                _menu.Add(new("Classify / edit license tier…", () => OpenTierEditForItem(licItem)));
            _menu.Add(new("Manage license tiers (T)…", OpenTiers));
        }
        else if (Tab == ResultsTab.Licenses && HasLicensesTab)
        {
            _menu.Add(new("Manage license tiers (T)…", OpenTiers));
        }
        if (Mode == ResultMode.Scan)
        {
            if (Outcome is not null)
            {
                _menu.Add(new("AI fix preview (dry-run)…", () => StartAiFix(verify: false)));
                _menu.Add(new("AI fix + verify (apply with rollback)…", () => StartAiFix(verify: true)));
            }
            _menu.Add(new(BlockingOnly ? "Show all findings" : "Find all blocking findings", () =>
            {
                Screen = TuiScreen.Results;
                ToggleBlockers();
            }));
            _menu.Add(new("Policy and sources", () => Inspect(ViewReport().Metadata)));
        }
        _menu.Add(new("Diagnostics", () => { Screen = TuiScreen.Results; SwitchTab(ResultsTab.Diagnostics); }));
        _menu.Add(new("Export report…", () => OpenExport(_menuReturn)));
        Screen = TuiScreen.Actions;
    }

    private void ChooseAdvisory(object group)
    {
        var findings = group is PackageGroup package ? package.Findings : ((ProjectGroup)group).Findings;
        _menuItem = group;
        _menu.Clear();
        _menuIndex = 0;
        foreach (var finding in findings)
        {
            var label = $"{(Blocks(finding) ? "BLOCK" : "     ")} {finding.Severity.Normalized}  {finding.Advisory.Id}  {finding.Package.Name}@{finding.Package.ResolvedVersion}";
            _menu.Add(new(label, () => OpenActions(finding)));
        }
        Screen = TuiScreen.Advisories;
    }

    private void MenuKey(ConsoleKeyInfo k)
    {
        switch (k.Key)
        {
            case ConsoleKey.Escape or ConsoleKey.LeftArrow: Screen = _menuReturn; break;
            case ConsoleKey.Tab or ConsoleKey.DownArrow: _menuIndex = (_menuIndex + 1) % _menu.Count; break;
            case ConsoleKey.UpArrow: _menuIndex = (_menuIndex + _menu.Count - 1) % _menu.Count; break;
            case ConsoleKey.Home: _menuIndex = 0; break;
            case ConsoleKey.End: _menuIndex = _menu.Count - 1; break;
            case ConsoleKey.Enter: _menu[_menuIndex].Run(); break;
        }
    }

    private void RenderMenu(List<string> body, int width, int height)
    {
        var title = _menuItem switch
        {
            Finding f => $"{f.Package.Name}@{f.Package.ResolvedVersion} · {f.Advisory.Id}",
            ManagedFinding mf => $"trivy/{mf.Category} · {mf.RuleId} · {mf.Target}",
            PackageGroup g => $"{g.Name}@{g.ResolvedVersion} · {g.AdvisoryCount} advisories",
            ProjectGroup g => g.ProjectPath,
            Feeds.FeedItem fi => $"{fi.Ecosystem} {fi.Name}@{fi.Version} · {fi.Status}",
            DecisionEntry de => $"[{de.Kind}] {de.Rule}",
            LicenseInventoryItem li => $"{li.Ecosystem}:{li.Name}@{li.ResolvedVersion} · {li.License}",
            _ => Tab.ToString(),
        };
        body.Add(_theme.Bold(" " + S(title)));
        body.Add("");
        var available = Math.Max(1, height - body.Count);
        var start = Math.Clamp(_menuIndex - available / 2, 0, Math.Max(0, _menu.Count - available));
        for (var i = start; i < Math.Min(start + available, _menu.Count); i++)
        {
            var text = S(_menu[i].Label);
            body.Add(i == _menuIndex ? Selection(text, width) : "  " + text);
        }
    }

    private void PreviewFix(object item)
    {
        var key = WhyTargetOf(item)!.Value;
        // A shared declaration must account for hidden advisories and locations of this version too.
        var findings = _active.Where(f => WhyTargetOf(f) == key).ToList();
        var report = ReportViews.Project(Outcome!.Report, findings, _active.Count, ["selected package version"]);
        var options = new FixOptions();
        try
        {
            var plan = FixPlanner.Build(report, Outcome.Occurrences, options, _active);
            Inspect(BuildPreview(key.Name, key.Version, findings.Count, options, plan,
                report.AssessmentStatus == AssessmentStatuses.Complete));
        }
        catch (Exception ex) when (ex is FixFileException or IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            Inspect(new Panel("Fix preview unavailable", [$"{key.Name}@{key.Version}", ex.Message, "Read only - no commands run"], "failed"));
        }
    }
}
