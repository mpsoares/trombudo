using System.Net;
using Tromba.Cli;
using Tromba.Cli.Tui;
using Tromba.Scanning;

namespace Tromba.Tests.Tui;

public sealed partial class TuiTests
{
    private static string Frame(TuiApp app, int width = 80, int height = 24)
    {
        var lines = app.Render(width, height);
        Assert.Equal(height, lines.Count);
        Assert.All(lines, line => Assert.Equal(width, Ansi.VisibleLength(line)));
        return string.Join("\n", lines.Select(Ansi.Strip));
    }

    private static void Choose(TuiApp app, string action)
    {
        for (var i = 0; i < 12; i++)
        {
            if (Frame(app).Contains("> " + action, StringComparison.Ordinal))
            {
                app.HandleKey(K(ConsoleKey.Enter));
                return;
            }
            app.HandleKey(K(ConsoleKey.DownArrow));
        }
        Assert.Fail($"Missing menu option {action}\n{Frame(app)}");
    }

    [Fact]
    public async Task Compact_entry_shows_effective_network_and_keeps_profiles_out_of_config()
    {
        var repo = CleanRepo();
        var app = App(repo, "--source", Src, "--enrich", "none");
        var entry = Frame(app);
        Assert.Contains("Quick scan", entry, StringComparison.Ordinal);
        Assert.Contains("package.json", entry, StringComparison.Ordinal);
        Assert.Contains("offline", entry, StringComparison.Ordinal);
        Assert.Contains("[ Run scan ]", entry, StringComparison.Ordinal);
        Assert.Contains("F3 Options", entry, StringComparison.Ordinal);
        app.HandleKey(K(ConsoleKey.Tab));
        app.HandleKey(K(ConsoleKey.RightArrow));
        Assert.Contains("Production triage", Frame(app), StringComparison.Ordinal);
        app.HandleKey(K(ConsoleKey.Enter));
        await app.PendingScan!;
        app.Poll();
        Assert.True(app.ProdOnly);
        Assert.True(app.ExcludeTestProjects);
        Assert.False(app.Form.Bool("prod-only"));
        app.HandleKey(C('c'));
        app.HandleKey(K(ConsoleKey.RightArrow));
        Assert.Contains("fail if unassessed", Frame(app), StringComparison.Ordinal);
        app.HandleKey(K(ConsoleKey.Enter));
        await app.PendingScan!;
        app.Poll();
        Assert.True(app.LastOptions!.FailOnUnassessed);
        Assert.False(app.ProdOnly);
        Assert.False(File.Exists(TestSupport.ProjectFile(repo)));

        var network = App(repo, "--source", Src, "--fail-on-kev", "--health", "deprecated");
        var text = Frame(network);
        Assert.Contains("kev", text, StringComparison.Ordinal);
        Assert.Contains("package registries", text, StringComparison.Ordinal);
        Assert.DoesNotContain("offline", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task F3_on_results_opens_advanced_options_and_reruns_with_them()
    {
        var repo = CleanRepo();
        var app = App(repo, "--source", Src, "--enrich", "none");
        app.HandleKey(K(ConsoleKey.Enter));
        await app.PendingScan!;
        app.Poll();
        Assert.Equal(TuiScreen.Results, app.Screen);
        Assert.Contains("F3 Options", Frame(app), StringComparison.Ordinal);
        Assert.False(app.LastOptions!.ProdOnly);

        app.HandleKey(K(ConsoleKey.F3));
        Assert.Equal(TuiScreen.Config, app.Screen);
        Assert.Contains("F3 Compact", Frame(app), StringComparison.Ordinal);
        Focus(app, "prod-only");
        app.HandleKey(K(ConsoleKey.Spacebar));
        app.HandleKey(K(ConsoleKey.F5));
        await app.PendingScan!;
        app.Poll();
        Assert.Equal(TuiScreen.Results, app.Screen);
        Assert.True(app.LastOptions!.ProdOnly);
    }

    [Fact]
    public async Task At_80_by_24_a_hidden_blocker_leads_to_paths_and_a_read_only_manifest_diff()
    {
        var repo = CleanRepo();
        var manifest = Path.Combine(repo, "web", "package.json");
        var original = File.ReadAllText(manifest);
        var app = await Scanned(repo, "--source", Src, "--enrich", "none", "--severity", "low");
        var frame = Frame(app);
        Assert.Contains("Assessment complete", frame, StringComparison.Ordinal);
        Assert.Contains("Policy FAIL", frame, StringComparison.Ordinal);
        Assert.Contains("Coverage 7/9", frame, StringComparison.Ordinal);
        Assert.Contains("Space Actions", frame, StringComparison.Ordinal);
        Assert.Contains("b Blockers", frame, StringComparison.Ordinal);
        Assert.Single(app.Filtered);
        app.HandleKey(C('b'));
        Assert.Equal(4, app.Filtered.Count);
        Assert.Contains("BLOCK", Frame(app), StringComparison.Ordinal);
        Assert.Contains("policy=blocking", app.ViewReport().Metadata.ReportView!.Filters);
        var index = app.Filtered.FindIndex(f => f.Package.Name == "lodash");
        Assert.True(index >= 0);
        for (var i = 0; i < index; i++) app.HandleKey(K(ConsoleKey.DownArrow));
        app.HandleKey(K(ConsoleKey.Spacebar));
        Choose(app, "Dependency paths");
        Assert.True(app.WhyReport!.Found);
        Assert.Contains("lodash", Frame(app), StringComparison.Ordinal);
        app.HandleKey(K(ConsoleKey.Escape));
        app.HandleKey(K(ConsoleKey.Spacebar));
        Choose(app, "Preview fix");
        var preview = Frame(app);
        Assert.Contains("Fix preview", preview, StringComparison.Ordinal);
        Assert.Contains("package.json", preview, StringComparison.Ordinal);
        Assert.Contains("4.17.21", preview, StringComparison.Ordinal);
        Assert.Contains("@@", preview, StringComparison.Ordinal);
        Assert.Contains("-    \"lodash\":", preview, StringComparison.Ordinal);
        Assert.Contains("+    \"lodash\":", preview, StringComparison.Ordinal);
        Assert.DoesNotContain("npm install", preview, StringComparison.Ordinal);
        app.HandleKey(C('v'));
        Assert.Contains("npm install", string.Join('\n', app.DetailLines(app.DetailItem, 80)), StringComparison.Ordinal);
        app.HandleKey(C('v'));
        Assert.Equal(preview, Frame(app));
        Assert.Equal(original, File.ReadAllText(manifest));
        Assert.Equal(1, app.ExitCode);
        app.HandleKey(K(ConsoleKey.Escape));
        app.HandleKey(C('x'));
        Assert.Equal(8, app.Filtered.Count);
    }

    [Fact]
    public async Task Blocker_membership_follows_the_original_scan_gate_after_display_changes()
    {
        var app = await Scanned(CleanRepo(), "--source", Src, "--enrich", "none", "--severity", "critical", "--filter-affects-policy");
        app.HandleKey(C('x'));
        app.HandleKey(C('t'));
        app.HandleKey(C('b'));
        Assert.Equal(2, app.Filtered.Count);
        Assert.All(app.Filtered, f => Assert.Equal("critical", f.Severity.Normalized));
        Assert.Equal(2, app.Outcome!.Report.Metadata.PolicyDecision!.BlockingFindings);
        app.HandleKey(C('t'));
        Assert.All(app.Filtered, f => Assert.True(app.Outcome.Report.Metadata.PolicyDecision.Blocks(f)));
        Assert.Contains("Policy FAIL", Frame(app, 48, 16), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Diagnostics_remain_after_toast_dismissal_and_health_has_an_explorer()
    {
        var app = await Scanned(TestSupport.Mixed, "--source", Src, "--enrich", "none");
        var code = app.Outcome!.Report.OperationalErrors.First().Code;
        app.HandleKey(C('5'));
        Assert.Equal(ResultsTab.Diagnostics, app.Tab);
        app.HandleKey(K(ConsoleKey.Enter));
        Assert.Contains(code, Frame(app), StringComparison.Ordinal);

        var repo = HealthTests.Repo();
        var health = await Scanned(repo, "--source", "local:" + Path.Combine(repo, "adv"), "--health", "malicious", "--fail-on-health", "malicious");
        health.HandleKey(C('4'));
        Assert.Contains("BLOCK", Frame(health), StringComparison.Ordinal);
        health.HandleKey(K(ConsoleKey.Enter));
        Assert.Contains("MAL-2026-0001", Frame(health), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Group_selection_targets_one_advisory_and_counts_the_whole_suppression()
    {
        var repo = CleanRepo();
        var source = TestSupport.CopyToTemp(TestSupport.Advisories);
        var original = File.ReadAllText(Path.Combine(source, "npm", "lodash.json"));
        File.WriteAllText(Path.Combine(source, "npm", "second.json"), original
            .Replace("GHSA-35jh-r3h4-6jhm", "GHSA-0000-0000-0001", StringComparison.Ordinal)
            .Replace("CVE-2021-23337", "CVE-2021-99999", StringComparison.Ordinal));
        var app = await Scanned(repo, "--source", "local:" + source, "--enrich", "none");
        app.HandleKey(C('/'));
        Type(app, "lodash");
        app.HandleKey(K(ConsoleKey.Enter));
        app.HandleKey(K(ConsoleKey.Spacebar));
        Choose(app, "Choose an advisory");
        Assert.Equal(TuiScreen.Advisories, app.Screen);
        app.HandleKey(K(ConsoleKey.DownArrow));
        var expected = app.PackageGroups[app.Cursor].Findings[1].Advisory;
        app.HandleKey(K(ConsoleKey.Enter));
        Choose(app, "Suppress advisory");
        Assert.Contains(app.SuppressValues[0], expected.Aliases);
        Assert.Contains("Impact · 1 finding(s)", Frame(app), StringComparison.Ordinal);
        app.SuppressValues[2] = "fixture";
        app.PerformSuppress();
        Assert.Single(app.Filtered);
        Assert.NotEqual(expected.Id, app.Filtered[0].Advisory.Id);
        app.HandleKey(C('5'));
        Assert.Contains("Suppressed", Frame(app), StringComparison.Ordinal);
    }

    [Fact]
    public void Text_editing_and_padding_respect_combining_marks_and_wide_graphemes()
    {
        var app = App(CleanRepo(), "--source", Src);
        app.Form[ConfigForm.Target] = "A界e\u0301B";
        app.HandleKey(K(ConsoleKey.Home));
        app.HandleKey(K(ConsoleKey.RightArrow));
        app.HandleKey(K(ConsoleKey.Delete));
        app.HandleKey(K(ConsoleKey.RightArrow));
        app.HandleKey(K(ConsoleKey.Backspace));
        app.HandleKey(K(ConsoleKey.End));
        Type(app, "C");
        Assert.Equal("ABC", app.Form[ConfigForm.Target]);
        Assert.Equal(5, Ansi.VisibleLength("界e\u0301👩‍💻"));
        Assert.Equal("界… ", Ansi.Fit("界👩‍💻AB", 4));
        Assert.Equal(5, Ansi.VisibleLength(Ansi.Fit("\u001b[31m界界界\u001b[0m", 5)));
    }

    [Fact]
    public async Task Production_defaults_are_visible_and_editing_them_restores_the_dev_blocker()
    {
        var repo = HealthTests.Repo();
        var app = App(repo, "--source", "local:" + Path.Combine(repo, "adv"), "--enrich", "none", "--filter-affects-policy");
        app.HandleKey(K(ConsoleKey.Tab));
        app.HandleKey(K(ConsoleKey.RightArrow));
        app.HandleKey(K(ConsoleKey.F3));
        Focus(app, "prod-only");
        Assert.Contains("Prod only .............. [x]", Frame(app), StringComparison.Ordinal);
        app.HandleKey(K(ConsoleKey.Spacebar));
        app.HandleKey(K(ConsoleKey.F5));
        await app.PendingScan!;
        app.Poll();
        Assert.False(app.ProdOnly);
        Assert.True(app.ExcludeTestProjects);
        Assert.Equal(1, app.ExitCode);
        Assert.Equal(1, app.Outcome!.Report.Metadata.PolicyDecision!.BlockingFindings);
        app.HandleKey(C('c'));
        Focus(app, "exclude-test-projects");
        app.HandleKey(K(ConsoleKey.Spacebar));
        app.HandleKey(K(ConsoleKey.F3));
        Assert.Contains("Filters    none", Frame(app), StringComparison.Ordinal);
        app.HandleKey(K(ConsoleKey.F5));
        await app.PendingScan!;
        app.Poll();
        Assert.False(app.ExcludeTestProjects);
        Assert.False(app.ProdOnly);
        Assert.Equal(1, app.ExitCode);
    }

    [Fact]
    public async Task Manual_CI_override_survives_return_to_the_compact_form()
    {
        var app = App(CleanRepo(), "--source", Src, "--fail-on", "none");
        app.HandleKey(K(ConsoleKey.Tab));
        app.HandleKey(K(ConsoleKey.RightArrow));
        app.HandleKey(K(ConsoleKey.RightArrow));
        app.HandleKey(K(ConsoleKey.PageDown));
        Focus(app, "fail-on-unassessed");
        app.HandleKey(K(ConsoleKey.Spacebar));
        app.HandleKey(K(ConsoleKey.F3));
        Assert.DoesNotContain("fail if unassessed", Frame(app), StringComparison.Ordinal);
        app.HandleKey(K(ConsoleKey.Enter));
        await app.PendingScan!;
        app.Poll();
        Assert.False(app.LastOptions!.FailOnUnassessed);
        Assert.True(app.Outcome!.Report.Coverage.Unassessed > 0);
        Assert.Equal(0, app.ExitCode);
    }

    private static void EditTarget(TuiApp app, string target)
    {
        app.HandleKey(K(ConsoleKey.U, '\u0015', ConsoleModifiers.Control));
        Type(app, target);
    }

    [Theory]
    [InlineData(ConsoleKey.PageDown)]
    [InlineData(ConsoleKey.F3)]
    [InlineData(ConsoleKey.Tab)]
    public async Task Advanced_entry_shows_the_new_repository_restore_setting(ConsoleKey entry)
    {
        var first = TestSupport.NewTempDir();
        var next = HealthTests.Repo();
        File.WriteAllText(TestSupport.ProjectFile(first), "allow_restore: false\n");
        File.WriteAllText(TestSupport.ProjectFile(next), "allow_restore: true\n");
        var app = App(first, "--source", "local:" + Path.Combine(next, "adv"), "--enrich", "none");
        if (entry == ConsoleKey.Tab) app.HandleKey(K(ConsoleKey.F3));
        EditTarget(app, next);
        app.HandleKey(K(entry));
        Assert.Contains("Allow dotnet restore ... [x]", Frame(app), StringComparison.Ordinal);
        Assert.Equal(TestSupport.ProjectFile(next), app.Form.LoadedConfigPath);
        // Explicitly turn it off before running.
        Focus(app, "allow-restore");
        app.HandleKey(K(ConsoleKey.Spacebar));
        app.HandleKey(K(ConsoleKey.F5));
        await app.PendingScan!;
        app.Poll();
        Assert.False(app.LastOptions!.AllowRestore);
        Assert.Equal(next, app.Outcome!.Report.Metadata.TargetPath);
    }

    [Theory]
    [InlineData(ConsoleKey.F5)]
    [InlineData(ConsoleKey.Enter)]
    [InlineData(ConsoleKey.F3)]
    public async Task Switching_targets_never_writes_to_the_previous_repository_cache(ConsoleKey key)
    {
        var first = TestSupport.NewTempDir();
        var next = TestSupport.NewTempDir();
        File.WriteAllText(TestSupport.ProjectFile(first), "cache_dir: .cache-a\n");
        File.WriteAllText(TestSupport.ProjectFile(next), "cache_dir: .cache-b\n");
        File.WriteAllText(Path.Combine(next, "packages.config"), """<packages><package id="Demo" version="1.0.0" /></packages>""");
        var deps = new ScanDependencies
        {
            GetEnvironmentVariable = _ => null,
            HttpHandler = new MockHttpHandler(_ => MockHttpHandler.Json("""{"results":[{}]}""")),
        };
        var app = TuiRunner.CreateApp([first, "--source", "osv", "--enrich", "none"], deps, color: false, autoRun: false);
        EditTarget(app, next);
        app.HandleKey(K(key));
        if (key == ConsoleKey.F3) app.HandleKey(K(ConsoleKey.F5));
        await app.PendingScan!;
        app.Poll();
        var expected = Path.Combine(next, ".tromba", ".cache-b");
        Assert.Equal(expected, app.LastOptions!.CacheDir);
        Assert.Equal(expected, app.Form[ConfigForm.CacheDir]);
        Assert.False(Directory.Exists(Path.Combine(first, ".tromba", ".cache-a")));
        Assert.NotEmpty(Directory.EnumerateFiles(expected, "*.json", SearchOption.AllDirectories));
    }

    [Theory]
    [InlineData("environment")]
    [InlineData("cli")]
    [InlineData("manual")]
    [InlineData("disabled")]
    [InlineData("default")]
    public void Cache_precedence_survives_switching_targets(string mode)
    {
        var first = TestSupport.NewTempDir();
        var next = TestSupport.NewTempDir();
        var chosen = TestSupport.NewTempDir();
        File.WriteAllText(TestSupport.ProjectFile(first), "cache_dir: .cache-a\n");
        if (mode != "default") File.WriteAllText(TestSupport.ProjectFile(next), "cache_dir: .cache-b\n");
        string? Env(string name) => mode == "environment" && name == "TROMBA_CACHE_DIR" ? chosen : null;
        string[] args = mode switch
        {
            "cli" => [first, "--cache-dir", chosen],
            "disabled" => [first, "--no-cache"],
            _ => [first],
        };
        var form = ConfigForm.Create(args, Env).Form;
        if (mode == "manual") form[ConfigForm.CacheDir] = chosen;
        form[ConfigForm.Target] = next;
        var o = form.BuildOptions();
        var expected = mode switch
        {
            "disabled" => null,
            "default" => Tromba.Cache.DiskCache.ResolveDefaultDir(next, Env),
            _ => chosen,
        };
        Assert.Equal(expected, o.CacheDir);
        Assert.Equal(expected is null, o.NoCache);
    }

    [Fact]
    public void Form_remembers_that_the_cache_directory_comes_from_the_repository()
    {
        var first = TestSupport.NewTempDir();
        var next = TestSupport.NewTempDir();
        File.WriteAllText(TestSupport.ProjectFile(first), "cache_dir: .cache-a\n");
        var form = ConfigForm.Create([first], _ => null).Form;
        Assert.True(form.BuildOptions().CacheDirFromConfig);

        form[ConfigForm.Target] = next;
        Assert.False(form.BuildOptions().CacheDirFromConfig);

        form[ConfigForm.Target] = first;
        Assert.True(form.BuildOptions().CacheDirFromConfig);

        form[ConfigForm.CacheDir] = next;
        Assert.False(form.BuildOptions().CacheDirFromConfig);
    }

    [Fact]
    public void Changing_target_refreshes_advanced_settings_and_saves_to_the_selected_repository()
    {
        var first = CleanRepo();
        var second = CleanRepo();
        var original = TestSupport.ProjectFile(first);
        var destination = TestSupport.ProjectFile(second);
        const string firstYaml = "policy:\n  fail_on: critical\n";
        File.WriteAllText(original, firstYaml);
        File.WriteAllText(destination, "policy:\n  fail_on: medium\n");
        var app = App(first, "--source", Src, "--enrich", "none");
        Assert.Equal("critical", app.Form["fail-on"]);
        app.Form[ConfigForm.Target] = second;
        app.HandleKey(K(ConsoleKey.F3));
        Assert.Equal("medium", app.Form["fail-on"]);
        Assert.Equal(destination, app.Form.ResolveSavePath());
        app.Form["fail-on"] = "high";
        app.HandleKey(K(ConsoleKey.F2));
        app.HandleKey(K(ConsoleKey.Enter));
        Assert.Null(app.ConfigError);
        Assert.Equal(firstYaml, File.ReadAllText(original));
        Assert.Contains("fail_on: high", File.ReadAllText(destination), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_pending_lookup_reports_activity_and_can_be_cancelled_from_the_terminal()
    {
        var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var deps = new ScanDependencies
        {
            Clock = () => TestSupport.FixedNow,
            HttpHandler = new MockHttpHandler(async request =>
            {
                ready.TrySetResult();
                await Task.Delay(Timeout.InfiniteTimeSpan, request.Ct);
                return MockHttpHandler.Json("{}");
            }),
        };
        var app = TuiRunner.CreateApp([CleanRepo(), "--source", "osv", "--no-cache"], deps, color: true, autoRun: true);
        await ready.Task.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
        var frame = Frame(app);
        Assert.Contains("Advisories · 0/", frame, StringComparison.Ordinal);
        Assert.Contains("Last activity", frame, StringComparison.Ordinal);
        Assert.Contains("Esc", frame, StringComparison.Ordinal);
        app.HandleKey(K(ConsoleKey.Escape));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => app.PendingScan!);
        app.Poll();
        Assert.Equal(TuiScreen.Config, app.Screen);
        Assert.False(app.HasScanned);
    }

    [Fact]
    public async Task Verbose_progress_stays_off_the_machine_readable_output()
    {
        var scan = await TestSupport.RunCli("scan", CleanRepo(), "--source", Src, "--enrich", "none",
            "--no-cache", "--verbose", "--format", "json");
        using var doc = System.Text.Json.JsonDocument.Parse(scan.Stdout);
        Assert.Equal(8, doc.RootElement.GetProperty("findings").GetArrayLength());
        Assert.Contains("[verbose] Inventory", scan.Stderr, StringComparison.Ordinal);
        Assert.Contains("[verbose] Rendering", scan.Stderr, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Progress_reports_real_phases_rate_limits_and_cached_coordinates()
    {
        var repo = TestSupport.NewTempDir();
        File.WriteAllText(Path.Combine(repo, "packages.config"), """<packages><package id="Demo" version="1.0.0" /></packages>""");
        var cache = TestSupport.NewTempDir();
        var calls = 0;
        var deps = new ScanDependencies
        {
            Clock = () => TestSupport.FixedNow,
            Delay = (_, _) => Task.CompletedTask,
            HttpHandler = new MockHttpHandler(_ => ++calls == 1
                ? MockHttpHandler.Status(HttpStatusCode.TooManyRequests)
                : MockHttpHandler.Json("""{"results":[{}]}""")),
        };
        var events = new List<ScanProgress>();
        Task<ScanOutcome> Scan() => ScanPipeline.ExecuteAsync(ArgParser.Parse(["scan", repo, "--source", "osv", "--enrich", "none",
            "--cache-dir", cache]).Options, deps, _ => { }, TestContext.Current.CancellationToken, events.Add);
        await Scan();
        Assert.Equal([ScanStage.Discovery, ScanStage.Inventory, ScanStage.Advisories, ScanStage.Analysis, ScanStage.Rendering],
            events.Select(p => p.Stage).Distinct());
        Assert.Contains(events, p => p is { Stage: ScanStage.Advisories, Total: 1, Processed: 1 });
        Assert.Equal(1, events[^1].RateLimits);
        Assert.Equal(1, events[^1].Retries);
        events.Clear();
        await Scan();
        Assert.Equal(2, calls);
        Assert.True(events[^1].CacheHits > 0);
        Assert.Equal(0, events[^1].Retries);
    }
}
