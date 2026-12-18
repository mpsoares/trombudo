using System.Text.Json;
using Tromba.Cli.Tui;
using Tromba.Config;
using Tromba.Model;
using Tromba.Scanning;

namespace Tromba.Tests.Tui;

/// <summary>Interactive UI driven through its state machine and a scripted terminal (offline: local: source, no cache).</summary>
public sealed partial class TuiTests
{
    private static string Src => "local:" + TestSupport.Advisories;

    private static string CleanRepo()
    {
        var dir = TestSupport.CopyToTemp(TestSupport.Mixed);
        Directory.Delete(Path.Combine(dir, "broken"), recursive: true);
        return dir;
    }

    private static ConsoleKeyInfo K(ConsoleKey key, char ch = '\0', ConsoleModifiers mods = 0) =>
        new(ch, key, (mods & ConsoleModifiers.Shift) != 0, (mods & ConsoleModifiers.Alt) != 0, (mods & ConsoleModifiers.Control) != 0);

    private static ConsoleKeyInfo C(char c) => K(char.IsLetter(c) ? Enum.Parse<ConsoleKey>(char.ToUpperInvariant(c).ToString()) : ConsoleKey.Oem1, c);

    private static void Type(TuiApp app, string text)
    {
        foreach (var c in text)
        {
            app.HandleKey(C(c));
        }
    }

    private static TuiApp App(params string[] args) => TuiRunner.CreateApp([.. args, "--no-cache"], TestSupport.Deps, color: false, autoRun: false);

    private static async Task<TuiApp> Scanned(params string[] args)
    {
        var app = App(args);
        app.HandleKey(K(ConsoleKey.F5));
        Assert.Equal(TuiScreen.Scanning, app.Screen);
        await app.PendingScan!;
        app.Poll();
        Assert.Equal(TuiScreen.Results, app.Screen);
        return app;
    }

    [Fact]
    public async Task Suppressing_malicious_advisory_refreshes_health_and_policy_in_both_views()
    {
        var repo = HealthTests.Repo();
        var app = await Scanned(repo, "--source", "local:" + Path.Combine(repo, "adv"), "--enrich", "none",
            "--health", "malicious,typosquat", "--fail-on-health", "malicious", "--fail-on", "none");
        Assert.Equal(1, app.ExitCode);
        Assert.Equal(HealthKinds.Malicious, Assert.Single(app.ViewReport().Health!.PolicyViolations!).Kind);
        app.HandleKey(K(ConsoleKey.Enter, '\r'));
        Assert.True(app.OpenSuppress());
        app.SuppressValues[2] = "Offline fixture";
        app.PerformSuppress();

        static void Check(AssessmentReport report)
        {
            Assert.Empty(report.Findings);
            Assert.Single(report.SuppressedFindings!);
            Assert.Equal(0, report.Health!.Counts.Malicious);
            Assert.Equal(1, report.Health.Counts.Typosquat);
            Assert.Equal(HealthKinds.Typosquat, Assert.Single(report.Health.Signals).Kind);
            Assert.Null(report.Health.PolicyViolations);
            Assert.Equal("pass", report.PolicyStatus);
        }

        Check(app.ViewReport());
        Check(app.Outcome!.FullReport());
        Assert.Equal(0, app.ExitCode);
        app.StartScan();
        await app.PendingScan!;
        app.Poll();
        Check(app.ViewReport());
        Assert.Equal(0, app.ExitCode);
    }

    private static void Focus(TuiApp app, string fieldId) =>
        app.Form.Cursor = ConfigForm.Fields.Select((f, i) => (f, i)).Single(x => x.f.Id == fieldId).i;

    [Fact]
    public void Config_is_prepopulated_from_flags_and_repository_config_with_tui_defaults()
    {
        var repo = CleanRepo();
        File.WriteAllText(TestSupport.ProjectFile(repo), """
            # team config
            filters:
              min_severity: medium
              prod_only: true
            policy:
              fail_on: critical
            timeout: 45
            """);
        var app = App(repo, "--source", Src, "--fail-on", "low");
        var form = app.Form;
        Assert.Equal(Path.GetFullPath(repo), form[ConfigForm.Target]);
        Assert.Equal("medium", form["min-severity"]);
        Assert.True(form.Bool("prod-only"));
        Assert.Equal("low", form["fail-on"]); // explicit flag beats config
        Assert.Equal("45", form["timeout"]);
        Assert.Equal("package", form["group-by"]); // TUI default grouping
        Assert.Equal(Src, form["source"]);
        Assert.Equal("", form[ConfigForm.CacheDir]); // --no-cache
        Assert.Equal(TestSupport.ProjectFile(Path.GetFullPath(repo)), form.LoadedConfigPath);
        Assert.Empty(form.Modified);
    }

    [Fact]
    public void Tui_enables_the_per_user_cache_by_default_unless_it_would_live_inside_the_target()
    {
        var repo = CleanRepo();
        var home = TestSupport.NewTempDir();
        string? Env(string n) => n switch { "XDG_CACHE_HOME" => Path.Combine(home, "cache"), "HOME" => home, _ => null };
        var (form, error, _) = ConfigForm.Create([repo, "--source", Src], Env);
        Assert.Null(error);
        Assert.Equal(Tromba.Cache.DiskCache.ResolveDefaultDir(repo, Env), form[ConfigForm.CacheDir]);

        var (inside, _, _) = ConfigForm.Create([home, "--source", Src], Env);
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal("", inside[ConfigForm.CacheDir]); // per-user dir would sit inside the scanned target
        }
    }

    [Fact]
    public void Text_inputs_ignore_control_nul_and_modifier_chords()
    {
        var app = App(CleanRepo(), "--source", Src);
        Focus(app, "timeout");
        app.HandleKey(K(ConsoleKey.Backspace));
        app.HandleKey(K(ConsoleKey.Backspace));
        Type(app, "12");
        app.HandleKey(K(ConsoleKey.S, '\u0013', ConsoleModifiers.Control)); // Windows Ctrl+S
        Assert.True(app.ConfirmSave);
        app.HandleKey(C('n'));
        app.HandleKey(K(ConsoleKey.NoName, '\0'));
        app.HandleKey(K(ConsoleKey.X, 'x', ConsoleModifiers.Alt));
        app.HandleKey(K(ConsoleKey.D, '\u0004', ConsoleModifiers.Control));
        app.HandleKey(K(ConsoleKey.Escape, '\u001b'));
        Assert.Equal("12", app.Form["timeout"]);
        Assert.True(TuiApp.IsPrintable(C('a')));
        Assert.False(TuiApp.IsPrintable(K(ConsoleKey.Tab, '\t')));
    }

    [Theory]
    [InlineData("timeout", "abc", "Timeout (s)")]
    [InlineData("min-epss", "2", "Min EPSS")]
    [InlineData("exclude-package", "pypi:x", "Exclude packages")]
    [InlineData("cache-ttl", "-1h", "Cache TTL")]
    public void Invalid_inputs_show_inline_errors_and_never_start_a_scan(string field, string value, string label)
    {
        var app = App(CleanRepo(), "--source", Src);
        Focus(app, field);
        app.HandleKey(K(ConsoleKey.U, '\u0015', ConsoleModifiers.Control));
        Type(app, value);
        app.HandleKey(K(ConsoleKey.Enter, '\r'));
        Assert.Equal(TuiScreen.Config, app.Screen);
        Assert.Null(app.PendingScan);
        Assert.StartsWith(label, app.ConfigError, StringComparison.Ordinal);
        Assert.Contains("Error: " + label, string.Join("\n", app.Render(140, 40).Select(Ansi.Strip)), StringComparison.Ordinal);
    }

    [Fact]
    public void Contradictory_toggles_are_rejected()
    {
        var app = App(CleanRepo(), "--source", Src);
        Focus(app, "fixable-only");
        app.HandleKey(K(ConsoleKey.Spacebar, ' '));
        Focus(app, "unfixable-only");
        app.HandleKey(K(ConsoleKey.Spacebar, ' '));
        app.HandleKey(K(ConsoleKey.F5));
        Assert.Contains("cannot both be enabled", app.ConfigError, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Scan_opens_explorer_and_client_side_triage_is_instant()
    {
        var app = await Scanned(CleanRepo(), "--source", Src, "--enrich", "none");
        Assert.Equal(8, app.Filtered.Count);
        Assert.Equal(8, app.PackageGroups.Count);
        Assert.Equal(1, app.ExitCode);

        app.HandleKey(C('v')); // LOW+
        app.HandleKey(C('v')); // MED+
        app.HandleKey(C('v')); // HIGH+
        Assert.Equal("HIGH+", TuiApp.SeverityThresholdLabels[app.SeverityIndex]);
        Assert.Equal(4, app.Filtered.Count);
        app.HandleKey(C('p')); // prod only drops dev-only @babel/traverse
        Assert.Equal(3, app.Filtered.Count);
        app.HandleKey(C('d')); // direct only
        Assert.Equal(["Newtonsoft.Json", "lodash"], app.Filtered.Select(f => f.Package.Name).Order(StringComparer.Ordinal));
        app.HandleKey(C('x'));
        Assert.Equal(8, app.Filtered.Count);

        app.HandleKey(C('f'));
        Assert.All(app.Filtered, f => Assert.True(f.IsFixable));
        app.HandleKey(C('u')); // switches fixable off
        Assert.False(app.FixableOnly);
        Assert.All(app.Filtered, f => Assert.False(f.IsFixable));
        app.HandleKey(C('x'));
        app.HandleKey(C('w'));
        Assert.All(app.Filtered, f => Assert.Contains(f.UpgradeType, new[] { "patch", "minor" }));
        app.HandleKey(C('x'));
        app.HandleKey(C('t'));
        Assert.DoesNotContain(app.Filtered, f => f.Package.Name == "FluentAssertions");
        app.HandleKey(C('x'));

        app.HandleKey(C('g'));
        Assert.Equal("finding", app.GroupBy);
        app.HandleKey(C('g'));
        Assert.Equal("project", app.GroupBy);
        Assert.Equal(app.ProjectGroups.Count, app.RowCount);
        app.HandleKey(C('s'));
        Assert.Equal("epss", app.Sort);
        app.HandleKey(C('s'));
        app.HandleKey(C('s'));
        Assert.Equal("package", app.Sort);
    }

    [Fact]
    public async Task Live_search_matches_packages_ids_aliases_and_paths()
    {
        var app = await Scanned(CleanRepo(), "--source", Src, "--enrich", "none");
        app.HandleKey(C('/'));
        Type(app, "lodash");
        Assert.Single(app.Filtered);
        app.HandleKey(K(ConsoleKey.Escape, '\u001b'));
        Assert.Equal(8, app.Filtered.Count);

        app.HandleKey(C('/'));
        Type(app, "cve-2024-21907");
        Assert.Equal("Newtonsoft.Json", Assert.Single(app.Filtered).Package.Name);
        app.HandleKey(K(ConsoleKey.Enter, '\r'));
        Assert.False(app.Searching);
        Assert.Contains("search \"cve-2024-21907\"", string.Join("\n", app.Render(140, 40).Select(Ansi.Strip)), StringComparison.Ordinal);
        app.HandleKey(C('x'));

        app.HandleKey(C('/'));
        Type(app, "tests/Api.Tests");
        Assert.All(app.Filtered, f => Assert.Contains(f.Locations, l => l.ProjectPath.StartsWith("tests/", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task Coverage_and_license_tabs_filter_instantly()
    {
        var app = await Scanned(CleanRepo(), "--source", Src, "--enrich", "none", "--licenses");
        app.HandleKey(C('2'));
        Assert.Equal(ResultsTab.Coverage, app.Tab);
        Assert.Equal(9, app.RowCount);
        app.HandleKey(C('a'));
        Assert.Equal(2, app.RowCount);
        Assert.All(app.VisibleCoverage(), i => Assert.NotEqual(CoverageStatuses.Assessed, i.Status));
        app.HandleKey(K(ConsoleKey.Enter, '\r'));
        Assert.Contains(app.DetailLines(app.DetailItem, 120), l => l.StartsWith("Reason:", StringComparison.Ordinal));
        app.HandleKey(K(ConsoleKey.Escape, '\u001b'));

        app.HandleKey(C('3'));
        Assert.Equal(ResultsTab.Licenses, app.Tab);
        var all = app.RowCount;
        Assert.True(all > 0);
        app.HandleKey(C('l')); // strong-copyleft
        Assert.All(app.VisibleLicenses(), l => Assert.Equal("strong-copyleft", l.Tier));
        for (var i = 1; i < TuiApp.LicenseTierFilters.Length; i++)
        {
            app.HandleKey(C('l'));
        }

        Assert.Equal(all, app.RowCount);
    }

    [Fact]
    public async Task Detail_shows_scores_chains_locations_and_remediation()
    {
        var app = await Scanned(CleanRepo(), "--source", Src, "--enrich", "none");
        app.HandleKey(C('g')); // finding view
        var idx = app.Filtered.FindIndex(f => f.Package.Name == "Newtonsoft.Json");
        for (var i = 0; i < idx; i++)
        {
            app.HandleKey(K(ConsoleKey.DownArrow));
        }

        app.HandleKey(K(ConsoleKey.Enter, '\r'));
        Assert.Equal(TuiScreen.Detail, app.Screen);
        var text = string.Join("\n", app.DetailLines(app.DetailItem, 160).Select(Ansi.Strip));
        Assert.Contains("Advisory: GHSA-5crp-9r3c-p9vr", text, StringComparison.Ordinal);
        Assert.Contains("CVE-2024-21907", text, StringComparison.Ordinal);
        Assert.Contains("Severity: HIGH 7.5", text, StringComparison.Ordinal);
        Assert.Contains("Vector: CVSS:3", text, StringComparison.Ordinal);
        Assert.Contains("Recommended fix: >= 13.0.1 (major)", text, StringComparison.Ordinal);
        Assert.Contains("[prod] src/Api/Api.csproj", text, StringComparison.Ordinal);
        Assert.Contains("[test] tests/Api.Tests/Api.Tests.csproj", text, StringComparison.Ordinal);
        Assert.Contains("Remediation candidates:", text, StringComparison.Ordinal);
        Assert.Contains("References:", text, StringComparison.Ordinal);

        app.HandleKey(K(ConsoleKey.Escape, '\u001b'));
        Assert.Equal(TuiScreen.Results, app.Screen);
    }

    [Fact]
    public async Task Suppression_form_persists_with_comments_and_hides_the_finding()
    {
        var repo = CleanRepo();
        var cfgPath = TestSupport.ProjectFile(repo);
        File.WriteAllText(cfgPath, "# keep me\npolicy:\n  fail_on: high # inline\n");
        var app = await Scanned(repo, "--source", Src, "--enrich", "none");
        app.HandleKey(C('g')); // finding view
        var idx = app.Filtered.FindIndex(f => f.Package.Name == "lodash");
        for (var i = 0; i < idx; i++)
        {
            app.HandleKey(K(ConsoleKey.DownArrow));
        }

        app.HandleKey(K(ConsoleKey.Enter, '\r'));
        app.HandleKey(C('s'));
        Assert.Equal(TuiScreen.Suppress, app.Screen);
        Assert.Equal(["CVE-2021-23337", "npm:lodash", "", "", "2026-02-02"], app.SuppressValues);

        app.HandleKey(K(ConsoleKey.S, '\u0013', ConsoleModifiers.Control));
        Assert.Equal("reason is required", app.SuppressError);
        Assert.Contains("reason is required", Frame(app, 20, 8), StringComparison.Ordinal);
        Assert.Contains("Reason", Frame(app, 20, 8), StringComparison.Ordinal);
        Type(app, "not reachable");
        app.HandleKey(K(ConsoleKey.S, '\u0013', ConsoleModifiers.Control));

        Assert.Equal(TuiScreen.Results, app.Screen);
        Assert.DoesNotContain(app.Filtered, f => f.Package.Name == "lodash");
        Assert.Equal(7, app.Filtered.Count);
        Assert.Equal(7, app.Outcome!.FullReport().Findings.Count);
        Assert.Equal(7, app.Outcome.Report.Metadata.PolicyDecision!.InputFindings);
        Assert.Equal(3, app.Outcome.Report.Metadata.PolicyDecision.BlockingFindings);
        Assert.Contains("Suppressed CVE-2021-23337", app.Toast, StringComparison.Ordinal);
        var decision = Assert.Single(app.Outcome.FullReport().SuppressionDecisions);
        Assert.Equal(("CVE-2021-23337", "Applied", 1), (decision.Id, decision.Status, decision.Matches.Count));
        var yaml = File.ReadAllText(cfgPath);
        Assert.StartsWith("# keep me\npolicy:\n  fail_on: high # inline\n", yaml, StringComparison.Ordinal);
        var rule = Assert.Single(RepoConfig.ParseSuppressions(File.ReadAllText(TestSupport.ProjectFile(repo, "suppressions.yaml"))).Suppressions);
        Assert.Equal(("CVE-2021-23337", "npm:lodash", "not reachable", "2026-02-02"), (rule.Id, rule.Package, rule.Reason, rule.Expires));

        // A rescan honours the persisted suppression.
        app.HandleKey(C('r'));
        await app.PendingScan!;
        app.Poll();
        Assert.Equal(7, app.Filtered.Count);
        Assert.Single(app.Outcome!.Report.SuppressedFindings!);
    }

    [Fact]
    public void Save_config_asks_first_and_preserves_comments()
    {
        var repo = CleanRepo();
        var cfgPath = TestSupport.ProjectFile(repo);
        File.WriteAllText(cfgPath, "# header comment\nfilters:\n  prod_only: false # why\n");
        var app = App(repo, "--source", Src);
        Focus(app, "prod-only");
        app.HandleKey(K(ConsoleKey.Spacebar, ' '));
        Focus(app, "fail-on");
        app.HandleKey(K(ConsoleKey.RightArrow)); // high -> critical
        app.HandleKey(K(ConsoleKey.S, '\u0013', ConsoleModifiers.Control));
        Assert.Contains("Enter/y: save", string.Join("\n", app.Render(160, 40).Select(Ansi.Strip)), StringComparison.Ordinal);
        app.HandleKey(C('y'));
        Assert.Null(app.ConfigError);
        Assert.StartsWith("Saved configuration to", app.ConfigNotice, StringComparison.Ordinal);

        var yaml = File.ReadAllText(cfgPath);
        Assert.StartsWith("# header comment\n", yaml, StringComparison.Ordinal);
        Assert.Contains("prod_only: true # why", yaml, StringComparison.Ordinal);
        var cfg = RepoConfig.Parse(yaml);
        Assert.Equal("critical", cfg.Policy.FailOn);
        Assert.Equal([Src], cfg.Sources);
        Assert.Null(cfg.CacheDir); // machine-specific cache paths are never written to the repository
    }

    [Fact]
    public void Save_config_declined_writes_nothing()
    {
        var repo = CleanRepo();
        var app = App(repo, "--source", Src);
        app.HandleKey(K(ConsoleKey.S, '\u0013', ConsoleModifiers.Control));
        app.HandleKey(C('n'));
        Assert.False(File.Exists(TestSupport.ProjectFile(repo)));
        Assert.Equal("Save cancelled", app.ConfigNotice);
    }

    [Theory]
    [InlineData(ConsoleKey.S, '\u0013', ConsoleModifiers.Control)]   // decoded chord (Windows console, .NET Unix key mapper)
    [InlineData(ConsoleKey.S, '\u0013', (ConsoleModifiers)0)]        // control char with the modifier lost
    [InlineData((ConsoleKey)0, '\u0013', (ConsoleModifiers)0)]       // raw control char, undecoded key (ConPTY / IME layers)
    [InlineData(ConsoleKey.F2, '\0', (ConsoleModifiers)0)]           // alternate save key for hosts that swallow Ctrl+S
    public void Save_chord_variants_open_the_save_prompt_and_enter_confirms(ConsoleKey key, char ch, ConsoleModifiers mods)
    {
        var repo = CleanRepo();
        var app = App(repo, "--source", Src);
        app.HandleKey(K(key, ch, mods));
        Assert.True(app.ConfirmSave);
        app.HandleKey(K(ConsoleKey.Enter, '\r'));
        Assert.Null(app.ConfigError);
        Assert.True(File.Exists(TestSupport.ProjectFile(repo)));
        Assert.StartsWith("Saved configuration to", app.ConfigNotice, StringComparison.Ordinal);
    }

    [Fact]
    public void Ctrl_letter_matching_does_not_confuse_tab_enter_backspace()
    {
        Assert.False(TuiApp.IsCtrl(K(ConsoleKey.Tab, '\t'), ConsoleKey.I));
        Assert.False(TuiApp.IsCtrl(K(ConsoleKey.Enter, '\r'), ConsoleKey.M));
        Assert.False(TuiApp.IsCtrl(K(ConsoleKey.Backspace, '\b'), ConsoleKey.H));
        Assert.False(TuiApp.IsSave(C('s')));
        Assert.True(TuiApp.IsCtrl(K((ConsoleKey)0, '\u0003'), ConsoleKey.C));
    }

    [Fact]
    public async Task Ctrl_s_on_results_opens_export_and_saves_the_report()
    {
        var app = await Scanned(CleanRepo(), "--source", Src, "--enrich", "none");
        var path = Path.Combine(TestSupport.NewTempDir(), "out.json");
        app.HandleKey(K(ConsoleKey.S, '\u0013', ConsoleModifiers.Control));
        Assert.Equal(TuiScreen.Export, app.Screen);
        app.HandleKey(K(ConsoleKey.U, '\u0015', ConsoleModifiers.Control));
        Type(app, path);
        app.HandleKey(K(ConsoleKey.S, '\u0013', ConsoleModifiers.Control));
        Assert.True(File.Exists(path), app.Toast);
    }

    [Fact]
    public async Task Assessment_details_and_export_preserve_gate_scope_across_search_and_overwrite()
    {
        var app = await Scanned(CleanRepo(), "--source", Src, "--enrich", "none", "--severity", "critical", "--filter-affects-policy");
        var original = app.Outcome!.Report.Metadata;
        app.HandleKey(C('x'));
        app.HandleKey(C('/'));
        Type(app, "lodash");
        app.HandleKey(K(ConsoleKey.Enter));
        var current = app.ViewReport();
        Assert.Equal("search=lodash", Assert.Single(current.Metadata.ReportView!.Filters));
        Assert.Single(current.Findings);
        Assert.Equal(2, original.ReportView!.Visible);
        Assert.Same(original.PolicyDecision, current.Metadata.PolicyDecision);
        app.HandleKey(C('i'));
        var info = string.Join('\n', app.DetailLines(app.DetailItem, 160));
        Assert.Contains("1 of 8 active findings", info, StringComparison.Ordinal);
        Assert.Contains("2 blocking out of 2", info, StringComparison.Ordinal);
        Assert.Contains("Severity high or higher (2)", info, StringComparison.Ordinal);
        Assert.Contains("severity=critical", info, StringComparison.Ordinal);
        Assert.Contains(original.AssessmentId!, info, StringComparison.Ordinal);
        app.HandleKey(K(ConsoleKey.Escape));
        app.HandleKey(C('e'));
        app.HandleKey(K(ConsoleKey.Tab));
        Assert.True(app.ExportFull);
        while (TuiApp.ExportFormats[app.ExportFormatIndex] != "json") app.HandleKey(K(ConsoleKey.RightArrow));
        var dest = Path.Combine(TestSupport.NewTempDir(), "existing.json");
        File.WriteAllText(dest, "original");
        app.HandleKey(K(ConsoleKey.U, '\u0015', ConsoleModifiers.Control));
        Type(app, dest);
        app.HandleKey(K(ConsoleKey.Enter));
        Assert.Equal("original", File.ReadAllText(dest));
        Assert.Contains("overwrite", app.ExportError, StringComparison.Ordinal);
        app.HandleKey(K(ConsoleKey.Enter));
        Assert.Equal(8, Engine.Baseline.Load(dest).Count);
        using var doc = JsonDocument.Parse(File.ReadAllText(dest));
        var meta = doc.RootElement.GetProperty("metadata");
        Assert.Equal(original.AssessmentId, meta.GetProperty("assessmentId").GetString());
        Assert.Equal(2, meta.GetProperty("policyDecision").GetProperty("inputFindings").GetInt32());
        Assert.Single(app.Filtered);
    }

    [Fact]
    public async Task Export_switching_an_edited_path_to_html_updates_the_display_and_overwrite_target()
    {
        var app = await Scanned(CleanRepo(), "--source", Src, "--enrich", "none");
        var stem = Path.Combine(TestSupport.NewTempDir(), "release.2026");
        File.WriteAllText(stem + ".md", "original markdown");
        File.WriteAllText(stem + ".html", "original html");
        app.HandleKey(C('e'));
        app.HandleKey(K(ConsoleKey.U, '\u0015', ConsoleModifiers.Control));
        Type(app, stem + ".md");
        app.HandleKey(K(ConsoleKey.Enter));
        Assert.Contains("overwrite", app.ExportError, StringComparison.Ordinal);

        app.HandleKey(K(ConsoleKey.DownArrow)); // pr-comment
        app.HandleKey(K(ConsoleKey.DownArrow)); // html
        Assert.Equal("html", TuiApp.ExportFormats[app.ExportFormatIndex]);
        Assert.Equal(stem + ".html", app.ExportPath);
        Assert.Contains("release.2026.html█", string.Join('\n', app.Render(80, 24)), StringComparison.Ordinal);
        app.HandleKey(K(ConsoleKey.Enter));
        Assert.Contains("overwrite", app.ExportError, StringComparison.Ordinal);
        Assert.Equal("original html", File.ReadAllText(stem + ".html"));
        app.HandleKey(K(ConsoleKey.Enter));
        Assert.Equal(TuiScreen.Results, app.Screen);
        Assert.StartsWith("<!DOCTYPE html>", File.ReadAllText(stem + ".html"), StringComparison.Ordinal);
        Assert.Equal("original markdown", File.ReadAllText(stem + ".md"));

        app.HandleKey(C('e'));
        app.HandleKey(K(ConsoleKey.LeftArrow));
        Assert.Equal(stem + ".md", app.ExportPath);
    }

    [Fact]
    public async Task Export_custom_filename_follows_every_format_without_accumulating_extensions()
    {
        var app = await Scanned(CleanRepo(), "--source", Src, "--enrich", "none");
        app.HandleKey(C('e'));
        app.HandleKey(K(ConsoleKey.U, '\u0015', ConsoleModifiers.Control));
        var stem = Path.Combine("reports.v2", "my report");
        Type(app, stem);
        for (var i = 0; i < TuiApp.ExportFormats.Length; i++)
        {
            app.HandleKey(K(ConsoleKey.UpArrow));
            var format = TuiApp.ExportFormats[app.ExportFormatIndex];
            Assert.Equal(stem + TuiApp.ExportExtension(format), app.ExportPath);
        }

        app.HandleKey(K(ConsoleKey.Home));
        Type(app, "new-");
        app.HandleKey(K(ConsoleKey.DownArrow));
        app.HandleKey(K(ConsoleKey.DownArrow));
        Type(app, "team-");
        Assert.Equal("new-team-" + stem + ".html", app.ExportPath);
    }

    [Fact]
    public async Task Export_default_name_follows_the_report_type_until_edited()
    {
        var app = await Scanned(CleanRepo(), "--source", Src, "--enrich", "none");
        app.HandleKey(C('e'));
        foreach (var expected in new[] { "tromba-pr-comment.md", "tromba-report.html", "tromba-report-interactive.html", "tromba-report.json" })
        {
            app.HandleKey(K(ConsoleKey.DownArrow));
            Assert.Equal(expected, app.ExportPath);
        }

        app.HandleKey(K(ConsoleKey.Home));
        Type(app, "q4-");
        app.HandleKey(K(ConsoleKey.DownArrow)); // markdown
        Assert.Equal("q4-tromba-report.md", app.ExportPath);
    }

    [Fact]
    public async Task Export_format_change_keeps_dotted_and_compound_stems()
    {
        var app = await Scanned(CleanRepo(), "--source", Src, "--enrich", "none");
        app.HandleKey(C('e'));
        app.HandleKey(K(ConsoleKey.U, '\u0015', ConsoleModifiers.Control));
        Type(app, "audit.cdx.md");
        foreach (var expected in new[] { "audit.cdx.md", "audit.cdx.html", "audit.cdx.html", "audit.cdx.json", "audit.cdx.md" })
        {
            app.HandleKey(K(ConsoleKey.DownArrow)); // pr-comment, html, html-interactive, json, markdown
            Assert.Equal(expected, app.ExportPath);
        }

        app.HandleKey(K(ConsoleKey.U, '\u0015', ConsoleModifiers.Control));
        Type(app, "release.2026");
        app.HandleKey(K(ConsoleKey.UpArrow)); // json
        Assert.Equal("release.2026.json", app.ExportPath);
    }

    [Fact]
    public async Task Export_format_change_preserves_empty_and_directory_only_input()
    {
        var app = await Scanned(CleanRepo(), "--source", Src, "--enrich", "none");
        app.HandleKey(C('e'));
        app.HandleKey(K(ConsoleKey.U, '\u0015', ConsoleModifiers.Control));
        app.HandleKey(K(ConsoleKey.UpArrow));
        Assert.Empty(app.ExportPath);
        var dir = TestSupport.NewTempDir() + Path.DirectorySeparatorChar;
        Type(app, dir);
        app.HandleKey(K(ConsoleKey.UpArrow));
        Assert.Equal(dir, app.ExportPath);
    }

    [Fact]
    public async Task Export_writes_the_filtered_view_atomically_in_any_format()
    {
        var app = await Scanned(CleanRepo(), "--source", Src, "--enrich", "none");
        app.HandleKey(C('v'));
        app.HandleKey(C('v'));
        app.HandleKey(C('v')); // HIGH+ => 4 findings
        app.HandleKey(C('e'));
        Assert.Equal(TuiScreen.Export, app.Screen);
        Assert.Equal("tromba-action-plan.md", app.ExportPath);
        while (TuiApp.ExportFormats[app.ExportFormatIndex] != "sarif")
        {
            app.HandleKey(K(ConsoleKey.RightArrow));
        }

        Assert.Equal("tromba-findings.sarif", app.ExportPath); // default name follows the report type
        var dest = Path.Combine(TestSupport.NewTempDir(), "out.sarif");
        app.HandleKey(K(ConsoleKey.U, '\u0015', ConsoleModifiers.Control));
        Type(app, dest);
        app.HandleKey(K(ConsoleKey.Enter, '\r'));

        Assert.Equal(TuiScreen.Results, app.Screen);
        Assert.Contains("Exported 4 finding(s) as sarif", app.Toast, StringComparison.Ordinal);
        var sarif = JsonDocument.Parse(File.ReadAllText(dest)).RootElement;
        Assert.Equal(4, sarif.GetProperty("runs")[0].GetProperty("results").GetArrayLength());

        foreach (var fmt in TuiApp.ExportFormats)
        {
            var p = Path.Combine(TestSupport.NewTempDir(), "r" + TuiApp.ExportExtension(fmt));
            app.HandleKey(C('e'));
            while (TuiApp.ExportFormats[app.ExportFormatIndex] != fmt)
            {
                app.HandleKey(K(ConsoleKey.RightArrow));
            }

            app.HandleKey(K(ConsoleKey.U, '\u0015', ConsoleModifiers.Control));
            Type(app, p);
            app.HandleKey(K(ConsoleKey.Enter, '\r'));
            Assert.True(File.Exists(p), fmt);
            Assert.Equal(fmt == TuiApp.InteractiveHtml, File.ReadAllText(p).Contains("<script>", StringComparison.Ordinal));
        }
    }

    [Fact]
    public async Task Cancelling_a_scan_returns_to_configuration_and_exit_code_stays_zero()
    {
        var started = new TaskCompletionSource();
        var form = ConfigForm.Create([CleanRepo(), "--source", Src, "--no-cache"], _ => null).Form;
        var app = new TuiApp(form, async (_, ct) =>
        {
            started.SetResult();
            await Task.Delay(Timeout.Infinite, ct);
            throw new InvalidOperationException("unreachable");
        }, () => TestSupport.FixedNow, color: false);

        app.HandleKey(K(ConsoleKey.F5));
        await started.Task;
        Assert.Equal(TuiScreen.Scanning, app.Screen);
        app.HandleKey(K(ConsoleKey.Escape, '\u001b'));
        Assert.True(app.CancelRequested);
        Assert.Contains("Cancelling", string.Join("\n", app.Render(120, 30).Select(Ansi.Strip)), StringComparison.Ordinal);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => app.PendingScan!);
        app.Poll();
        Assert.Equal(TuiScreen.Config, app.Screen);
        Assert.Equal("Scan cancelled", app.Toast);
        Assert.False(app.HasScanned);
        Assert.Equal(0, app.ExitCode);
    }

    [Fact]
    public async Task Fatal_scan_errors_return_to_configuration_with_exit_code_two()
    {
        var app = App(CleanRepo(), "--source", Src, "--baseline", Path.Combine(TestSupport.NewTempDir(), "missing.json"));
        app.HandleKey(K(ConsoleKey.F5));
        await app.PendingScan!;
        app.Poll();
        Assert.Equal(TuiScreen.Config, app.Screen);
        Assert.Contains("baseline", app.ConfigError, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(2, app.ExitCode);
    }

    [Fact]
    public async Task Every_frame_fits_the_terminal_and_untrusted_text_cannot_inject_escapes()
    {
        var adv = TestSupport.CopyToTemp(TestSupport.Advisories);
        var path = Path.Combine(adv, "npm", "lodash.json");
        File.WriteAllText(path, File.ReadAllText(path).Replace("Command injection in lodash", "evil \\u001b[2J\\u001b]0;pwned\\u0007 summary", StringComparison.Ordinal));
        var app = await Scanned(CleanRepo(), "--source", "local:" + adv, "--enrich", "none");
        app.HandleKey(C('g'));
        foreach (var (w, h) in new[] { (60, 12), (100, 24), (200, 60) })
        {
            foreach (var screen in new Action[] { () => { }, () => app.HandleKey(K(ConsoleKey.Enter, '\r')), () => app.HandleKey(C('?')) })
            {
                screen();
                var frame = app.Render(w, h);
                Assert.Equal(h, frame.Count);
                Assert.All(frame, l => Assert.Equal(w, Ansi.VisibleLength(l)));
                Assert.All(frame, l => Assert.DoesNotContain("\u001b]", l, StringComparison.Ordinal));
                Assert.All(frame, l => Assert.DoesNotContain("\u001b[2J", l, StringComparison.Ordinal));
            }

            app.HandleKey(K(ConsoleKey.Escape, '\u001b'));
            app.HandleKey(K(ConsoleKey.Escape, '\u001b'));
        }
    }

    [Fact]
    public async Task Runner_drives_a_full_session_and_always_restores_the_terminal()
    {
        var term = new FakeTerminal()
            .Key(ConsoleKey.F5)
            .WaitFor("1 Findings")
            .Char('v').Char('v').Char('v').Char('v')
            .WaitFor("severity CRITICAL")
            .Char('?')
            .WaitFor("Controls")
            .Key(ConsoleKey.Escape, '\u001b')
            .Char('q');
        var app = App(CleanRepo(), "--source", Src, "--enrich", "none");
        var code = await TuiRunner.RunAsync(app, term, TestContext.Current.CancellationToken, TimeSpan.FromMilliseconds(1));
        Assert.Equal(1, code);
        Assert.Equal((1, 1), (term.EnterCount, term.ExitCount));
        Assert.Contains(term.Frames, f => string.Join("\n", f.Select(Ansi.Strip)).Contains("Scanning", StringComparison.Ordinal));

        var crashing = new FakeTerminal { ThrowOnDraw = _ => new InvalidOperationException("boom") };
        await Assert.ThrowsAsync<InvalidOperationException>(() => TuiRunner.RunAsync(App(CleanRepo(), "--source", Src), crashing, TestContext.Current.CancellationToken));
        Assert.Equal(1, crashing.ExitCount);
    }

    [Fact]
    public async Task Quitting_before_any_scan_exits_zero()
    {
        var term = new FakeTerminal().WaitFor("Configuration").Key(ConsoleKey.C, '\u0003', ConsoleModifiers.Control);
        Assert.Equal(0, await TuiRunner.RunAsync(App(CleanRepo(), "--source", Src), term, TestContext.Current.CancellationToken, TimeSpan.FromMilliseconds(1)));
        Assert.Equal(1, term.ExitCount);
    }

    private static async Task<(int Code, string Stdout, string Stderr)> Cli(FakeTerminal? term, params string[] args)
    {
        var stdout = new StringWriter { NewLine = "\n" };
        var stderr = new StringWriter { NewLine = "\n" };
        var code = await Tromba.Cli.CliApp.RunAsync(args, stdout, stderr, stdoutIsTerminal: term is not null, TestSupport.Deps, TestContext.Current.CancellationToken, term);
        return (code, stdout.ToString(), stderr.ToString());
    }

    [Fact]
    public async Task Launch_modes_follow_terminal_and_explicit_flags()
    {
        var repo = CleanRepo();

        // `scan` on an interactive terminal opens the explorer and runs immediately.
        var term = new FakeTerminal().WaitFor("1 Findings").Char('q');
        var r = await Cli(term, "scan", repo, "--source", Src, "--enrich", "none", "--no-cache");
        Assert.Equal((1, ""), (r.Code, r.Stdout));
        Assert.Equal(1, term.ExitCount);

        // Default launch shows the configuration screen first.
        var cfg = new FakeTerminal().WaitFor("[ Run scan ]").Key(ConsoleKey.C, '\u0003', ConsoleModifiers.Control);
        Assert.Equal(0, (await Cli(cfg, repo, "--source", Src, "--no-cache")).Code);
        Assert.DoesNotContain(cfg.Frames, f => string.Join("\n", f.Select(Ansi.Strip)).Contains("Scanning", StringComparison.Ordinal));

        // --no-tui and explicit output flags keep plain CLI output even on a terminal.
        var noTui = new FakeTerminal();
        r = await Cli(noTui, "scan", repo, "--source", Src, "--enrich", "none", "--no-tui", "--format", "json", "--fail-on", "none");
        Assert.Equal(0, r.Code);
        Assert.StartsWith("{", r.Stdout, StringComparison.Ordinal);
        Assert.Equal(0, noTui.EnterCount);
        r = await Cli(new FakeTerminal(), "scan", repo, "--source", Src, "--enrich", "none", "--format", "csv");
        Assert.StartsWith("severity,", r.Stdout, StringComparison.Ordinal);

        // --tui wins over output flags; without a terminal it is an error.
        var forced = new FakeTerminal().WaitFor("1 Findings").Char('q');
        Assert.Equal(1, (await Cli(forced, "scan", repo, "--source", Src, "--enrich", "none", "--no-cache", "--format", "json", "--tui")).Code);
        r = await Cli(null, "scan", repo, "--source", Src, "--tui");
        Assert.Equal(2, r.Code);
        Assert.Contains("interactive terminal", r.Stderr, StringComparison.Ordinal);
        r = await Cli(null, "tui", repo);
        Assert.Equal(2, r.Code);

        // Piped default launch still runs the CLI scan.
        r = await Cli(null, repo, "--source", Src, "--enrich", "none", "--fail-on", "none");
        Assert.Equal(0, r.Code);
        Assert.Contains("GHSA-ghhp-997w-qr28", r.Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Why_screen_opens_from_results_and_detail_and_toggles_tree_and_paths()
    {
        var app = await Scanned(CleanRepo(), "--source", Src, "--enrich", "none");
        app.HandleKey(C('/'));
        Type(app, "System.Text.Encodings.Web");
        app.HandleKey(K(ConsoleKey.Enter));
        Assert.Single(app.PackageGroups);

        // Press 'y' directly on Results to inspect all paths introducing System.Text.Encodings.Web.
        app.HandleKey(C('y'));
        Assert.Equal(TuiScreen.Why, app.Screen);
        Assert.True(app.WhyTreeMode);
        Assert.NotNull(app.WhyReport);
        Assert.True(app.WhyReport!.Found);

        var treeText = string.Join("\n", app.WhyLines(120));
        Assert.Contains("System.Text.Encodings.Web@4.5.0", treeText, StringComparison.Ordinal);
        Assert.Contains("Direct introducers: Acme.Http@1.0.0", treeText, StringComparison.Ordinal);
        Assert.Contains("Cycle.A@1.0.0", treeText, StringComparison.Ordinal);
        Assert.Contains("Cycle.B@1.0.0", treeText, StringComparison.Ordinal);

        // Press 'm' to switch from tree to flat numbered paths.
        app.HandleKey(C('m'));
        Assert.False(app.WhyTreeMode);
        var pathsText = string.Join("\n", app.WhyLines(120));
        Assert.Contains("Api.csproj -> Acme.Http@1.0.0 -> System.Text.Encodings.Web@4.5.0", pathsText, StringComparison.Ordinal);
        Assert.Contains("Api.csproj -> Acme.Http@1.0.0 -> Cycle.A@1.0.0 -> Cycle.B@1.0.0 -> System.Text.Encodings.Web@4.5.0", pathsText, StringComparison.Ordinal);

        // Press 'a' to toggle all-versions scope, then Esc returns to Results.
        app.HandleKey(C('a'));
        Assert.True(app.WhyAllVersions);
        app.HandleKey(K(ConsoleKey.Escape));
        Assert.Equal(TuiScreen.Results, app.Screen);

        // Open Detail: should show the multi-path hint and open Why via 'y', returning to Detail on Esc.
        app.HandleKey(K(ConsoleKey.Enter));
        Assert.Equal(TuiScreen.Detail, app.Screen);
        var detailText = string.Join("\n", app.DetailLines(app.DetailItem, 120));
        Assert.Contains("press y for full tree", detailText, StringComparison.Ordinal);

        app.HandleKey(C('y'));
        Assert.Equal(TuiScreen.Why, app.Screen);
        app.HandleKey(K(ConsoleKey.Escape));
        Assert.Equal(TuiScreen.Detail, app.Screen);
    }

    [Fact]
    public async Task Cli_and_tui_filters_agree_on_severity_and_min_epss()
    {
        var repo = CleanRepo();

        // --severity critical: CLI and TUI must show the exact same 2 findings.
        var cliCrit = await TestSupport.RunCli("scan", repo, "--source", Src, "--enrich", "none", "--no-tui", "--no-cache", "--format", "json", "--severity", "critical", "--fail-on", "none");
        Assert.Equal(0, cliCrit.ExitCode);
        using var critDoc = JsonDocument.Parse(cliCrit.Stdout);
        var cliCritCount = critDoc.RootElement.GetProperty("findings").GetArrayLength();
        Assert.Equal(2, cliCritCount);

        var tuiCrit = await Scanned(repo, "--source", Src, "--enrich", "none", "--severity", "critical");
        Assert.Equal(cliCritCount, tuiCrit.Filtered.Count);
        Assert.Contains("severity CRITICAL", string.Join("\n", tuiCrit.Render(140, 40).Select(Ansi.Strip)), StringComparison.Ordinal);

        // Cycling 'v' clears the explicit --severity filter and expands findings.
        tuiCrit.HandleKey(C('v'));
        Assert.Empty(tuiCrit.SeveritiesFilter);
        Assert.True(tuiCrit.Filtered.Count > cliCritCount);

        // --min-epss: TUI preserves the initial --min-epss filter in Recompute and renders its chip.
        var h = new MockHttpHandler(r => r.Uri.Host switch
        {
            "www.cisa.gov" => MockHttpHandler.Json(EnricherTests.KevFeed),
            "api.first.org" => MockHttpHandler.Json("""{"data":[{"cve":"CVE-2021-23337","epss":"0.50","percentile":"0.90","date":"2026-01-01"}]}"""),
            _ => throw new InvalidOperationException("unexpected host " + r.Uri.Host),
        });
        var deps = new ScanDependencies { Clock = () => TestSupport.FixedNow, HttpHandler = h, Delay = (_, _) => Task.CompletedTask };
        var tuiEpss = TuiRunner.CreateApp([repo, "--source", Src, "--enrich", "all", "--min-epss", "0.4", "--no-cache"], deps, color: false, autoRun: false);
        tuiEpss.HandleKey(K(ConsoleKey.F5));
        await tuiEpss.PendingScan!;
        tuiEpss.Poll();
        Assert.Equal(TuiScreen.Results, tuiEpss.Screen);
        Assert.Equal(0.4, tuiEpss.MinEpss);
        Assert.Contains("epss>=0.4", string.Join("\n", tuiEpss.Render(140, 40).Select(Ansi.Strip)), StringComparison.Ordinal);
        Assert.Single(tuiEpss.Filtered);
        Assert.All(tuiEpss.Filtered, f => Assert.True(f.ThreatIntel?.EpssScore >= 0.4));
    }
}
