using Tromba.Cli.Tui;
using Tromba.Model;
using Tromba.Scanning;

namespace Tromba.Tests.Tui;

public sealed partial class TuiTests
{
    [Fact]
    public void Styled_detail_wraps_long_paths_without_clipping_or_escape_injection()
    {
        var path = new string('a', 78) + "e\u0301\u754c" + new string('x', 90) + "end.csproj";
        var item = new CoverageItem { ProjectPath = "\u001b[31m" + path + "\u001b]0;bad\a", Ecosystem = "NuGet", Status = "failed" };
        var app = TuiRunner.CreateApp([CleanRepo(), "--source", Src], TestSupport.Deps, color: true, autoRun: false);
        var lines = app.DetailLines(item, 80);
        Assert.All(lines, line => Assert.InRange(Ansi.VisibleLength(line), 0, 80));
        Assert.DoesNotContain(lines, l => l.Contains("\u001b[31m", StringComparison.Ordinal) || l.Contains("bad", StringComparison.Ordinal));
        Assert.StartsWith(path, string.Concat(lines.Select(l => Ansi.Strip(l).TrimStart())), StringComparison.Ordinal);
        Assert.Contains(lines, l => l.Contains("e\u0301", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Diff_context_keeps_marker_and_indentation()
    {
        var app = await Scanned(CleanRepo(), "--source", Src, "--enrich", "none");
        var index = app.Filtered.FindIndex(f => f.Package.Name == "lodash");
        Assert.True(index >= 0);
        for (var i = 0; i < index; i++) app.HandleKey(K(ConsoleKey.DownArrow));
        app.HandleKey(K(ConsoleKey.Spacebar));
        Choose(app, "Preview fix");
        Assert.Contains(app.DetailLines(app.DetailItem, 80), l => l.StartsWith("   \"dependencies\":", StringComparison.Ordinal));
    }

    [Fact]
    public void Code_sanitization_retains_layout_but_never_trusts_terminal_commands()
    {
        Assert.Equal("     <Item />", Render.TerminalText.SanitizeCodeLine(" \t\u001b[33m<Item />\u001b[0m"));
        Assert.Equal("  ", Render.TerminalText.SanitizeCodeLine("  "));
        Assert.Equal("", Render.TerminalText.SanitizeCodeLine(""));
        Assert.Equal("<Item />", Render.TerminalText.Sanitize(" \t<Item />  "));
    }


    private static (string Dir, string Source) PinFixture(string fix = "17.8.29", int projects = 1)
    {
        var repo = TestSupport.NewTempDir();
        var adv = TestSupport.NewTempDir();
        for (var i = 1; i <= projects; i++)
        {
            var dir = Directory.CreateDirectory(Path.Combine(repo, $"Generator{i}")).FullName;
            File.WriteAllText(Path.Combine(dir, "Generator.csproj"), """
                <Project Sdk="Microsoft.NET.Sdk">
                  <PropertyGroup>
                    <TargetFramework>net8.0</TargetFramework>
                  </PropertyGroup>
                  <ItemGroup>
                    <PackageReference Include="Example.Core" Version="1.7.8" />
                  </ItemGroup>
                </Project>
                """);
            File.WriteAllText(Path.Combine(dir, "packages.lock.json"), """
                {"version":1,"dependencies":{"net8.0":{
                  "Example.Core":{"type":"Direct","requested":"[1.7.8, )","resolved":"1.7.8","dependencies":{"Microsoft.Build.Tasks.Core":"17.7.2"}},
                  "Microsoft.Build.Tasks.Core":{"type":"Transitive","resolved":"17.7.2"}}}}
                """);
        }
        File.WriteAllText(Path.Combine(adv, "tasks.json"), """
            {"id":"GHSA-EXAMPLE","summary":"Synthetic pin","affected":[{"package":{"ecosystem":"NuGet","name":"Microsoft.Build.Tasks.Core"},
            "ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"FIX"}]}]}]}
            """.Replace("FIX", fix, StringComparison.Ordinal));
        return (repo, "local:" + adv);
    }

    private static async Task<TuiApp> OpenPreview(string repo, string source, bool color)
    {
        var app = TuiRunner.CreateApp([repo, "--source", source, "--enrich", "none", "--no-cache"], TestSupport.Deps, color, false);
        app.HandleKey(K(ConsoleKey.F5));
        await app.PendingScan!;
        app.Poll();
        Assert.Equal(TuiScreen.Results, app.Screen);
        app.HandleKey(K(ConsoleKey.Spacebar));
        Choose(app, "Preview fix");
        return app;
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Pin_preview_survives_resize_and_toggle_without_writing(bool color)
    {
        var (repo, source) = PinFixture();
        var file = Path.Combine(repo, "Generator1", "Generator.csproj");
        var before = File.ReadAllBytes(file);
        var app = await OpenPreview(repo, source, color);
        var first = Frame(app);
        Assert.Contains("17.7.2 -> 17.8.29", first, StringComparison.Ordinal);
        Assert.Contains("Read only", first, StringComparison.Ordinal);
        Assert.Contains("Generator1/Generator.csproj", first, StringComparison.Ordinal);
        Assert.Contains("+1 / -0", first, StringComparison.Ordinal);
        Assert.Contains("transitive pin", first, StringComparison.Ordinal);
        Assert.Contains("Not run", first, StringComparison.Ordinal);
        Assert.DoesNotContain("dotnet restore", first, StringComparison.Ordinal);
        var rows = app.DetailLines(app.DetailItem, 80);
        var addition = Assert.Single(rows, r => Ansi.Strip(r).StartsWith('+'));
        Assert.Equal(color, addition.Contains("\u001b[1;92m", StringComparison.Ordinal));
        if (!color) Assert.All(rows, row => Assert.DoesNotContain('\u001b', row));

        var exit = app.ExitCode;
        var cursor = app.Cursor;
        app.HandleKey(C('v'));
        var expanded = Frame(app, 80, 14);
        Assert.Contains("dotnet restore", expanded, StringComparison.Ordinal);
        Assert.Contains("dotnet build", expanded, StringComparison.Ordinal);
        foreach (var (w, h) in new[] { (20, 8), (40, 12), (120, 40), (80, 24) })
        {
            app.HandleKey(K(ConsoleKey.PageDown));
            Frame(app, w, h);
            Assert.All(app.DetailLines(app.DetailItem, w), l => Assert.InRange(Ansi.VisibleLength(l), 0, w));
        }
        app.HandleKey(C('v'));
        Assert.Equal(first, Frame(app));
        app.HandleKey(K(ConsoleKey.Escape));
        Assert.Equal(cursor, app.Cursor);
        Assert.Equal(exit, app.ExitCode);
        app.HandleKey(K(ConsoleKey.Spacebar));
        Choose(app, "Preview fix");
        Assert.Equal(first, Frame(app));
        Assert.Equal(before, File.ReadAllBytes(file));
    }

    [Fact]
    public async Task Preview_distinguishes_files_and_skipped_major_upgrade()
    {
        var (repo, source) = PinFixture(projects: 2);
        var app = await OpenPreview(repo, source, false);
        var text = string.Join('\n', app.DetailLines(app.DetailItem, 120));
        Assert.Contains("Generator1/Generator.csproj", text, StringComparison.Ordinal);
        Assert.Contains("Generator2/Generator.csproj", text, StringComparison.Ordinal);
        Assert.Contains("2 files", text, StringComparison.Ordinal);

        (repo, source) = PinFixture("18.0.0");
        var skipped = await OpenPreview(repo, source, false);
        var before = Frame(skipped);
        Assert.Contains("Skipped", before, StringComparison.Ordinal);
        Assert.Contains("No automatic edit", before, StringComparison.Ordinal);
        Assert.DoesNotContain("Verification", before, StringComparison.Ordinal);
        skipped.HandleKey(C('v'));
        Assert.Equal(before, Frame(skipped));
    }

    [Fact]
    public async Task Finding_and_paths_keep_action_and_policy_in_both_modes()
    {
        var (repo, source) = PinFixture();
        var plain = await OpenPreview(repo, source, false);
        var color = await OpenPreview(repo, source, true);
        foreach (var app in new[] { plain, color })
        {
            app.HandleKey(K(ConsoleKey.Escape));
            app.HandleKey(K(ConsoleKey.Enter));
            var detail = Frame(app);
            Assert.Contains("Upgrade target: >= 17.8.29", detail, StringComparison.Ordinal);
            Assert.Contains("Recommended fix: >= 17.8.29", detail, StringComparison.Ordinal);
            Assert.Contains("Advisory evidence", detail, StringComparison.Ordinal);
            app.HandleKey(C('y'));
            foreach (var width in new[] { 40, 80, 120 })
            {
                var paths = Frame(app, width, 40);
                Assert.Contains("Target  Microsoft.Build.Tasks.Core", paths, StringComparison.Ordinal);
                Assert.Contains("17.8.29", paths, StringComparison.Ordinal);
                Assert.All(app.WhyLines(width), line => Assert.InRange(Ansi.VisibleLength(line), 0, width));
                app.HandleKey(C('m'));
            }
            app.HandleKey(K(ConsoleKey.Escape));
            Assert.Equal(TuiScreen.Detail, app.Screen);
        }
        Assert.Equal(plain.ExitCode, color.ExitCode);
        Assert.Equal(plain.Filtered.Count, color.Filtered.Count);
        Assert.Equal(Frame(plain), Frame(color));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Short_results_keep_failed_policy_with_zero_advisories_and_feed_summary(bool color)
    {
        var repo = LicenseCurationTests.Fixture();
        var app = TuiRunner.CreateApp([repo, "--source", Src, "--licenses", "--no-cache", "--enrich", "none"],
            TestSupport.Deps, color, true);
        await app.PendingScan!;
        app.Poll();
        var report = app.Outcome!.Report;
        Assert.Empty(report.Findings);
        Assert.Equal(PolicyStatuses.Fail, report.PolicyStatus);
        report.Feeds = new Feeds.FeedReport();
        report.Feeds.Packages.Add(new("npm", "other", "1.0.0", "available", "listed", []));
        foreach (var (w, h) in new[] { (40, 12), (20, 8), (80, 10), (80, 24) })
        {
            var frame = Frame(app, w, h);
            Assert.Contains("Assessment complete", frame, StringComparison.Ordinal);
            Assert.Contains("Policy FAIL", frame, StringComparison.Ordinal);
            Assert.Contains("No active", frame, StringComparison.Ordinal);
        }
        app.HandleKey(C('3'));
        Assert.Contains("Policy FAIL", Frame(app, 20, 8), StringComparison.Ordinal);
        app.HandleKey(K(ConsoleKey.Enter));
        Assert.Equal(TuiScreen.Detail, app.Screen);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Diagnostic_detail_distinguishes_feed_and_exception_statuses(bool color)
    {
        var repo = CleanRepo();
        var result = await ScanPipeline.ExecuteAsync(new ScanOptions { Target = repo, Sources = [Src] }, TestSupport.Deps, _ => { }, TestContext.Current.CancellationToken);
        var report = result.Report;
        report.Findings.Clear();
        result.AllActiveFindings.Clear();
        report.Feeds = new Feeds.FeedReport();
        foreach (var state in new[] { "available", "missing", "unknown" })
            report.Feeds.Packages.Add(new("npm", "@org/" + state, "1.2.3", state, "reason", [new("web", "lock", ".", "direct", null)]));
        report.Feeds.Fixes.Add(new("npm", "abc", "1.0.0", "1.1.0", null, "verification-required", "unlisted"));
        report.Feeds.Fixes.Add(new("npm", "def", "1.0.0", "1.1.0", null, "approval-required"));
        report.Feeds.Fixes.Add(new("npm", "ghi", "1.0.0", null, null, "no-common-published-fix"));
        report.Feeds.Fixes.Add(new("npm", "jkl", "1.0.0", "1.1.0", null, "candidate-limit"));
        report.Feeds.Fixes.Add(new("npm", "mno", "1.0.0", "1.1.0", "1.2.0", "approved"));
        const string expiry = "License exception has expired";
        report.Licenses = new LicenseSummary { ExpiredExceptions = [new() { Package = "alpha", Expires = "2001-01-01", Message = expiry }] };
        var form = ConfigForm.Create([repo, "--source", Src, "--no-cache"], _ => null).Form;
        var app = new TuiApp(form, (_, _) => Task.FromResult(new ScanOutcome { Report = report, Warnings = [expiry] }),
            () => TestSupport.FixedNow, color);
        app.HandleKey(K(ConsoleKey.F5));
        await app.PendingScan!;
        app.Poll();
        app.HandleKey(C('5'));
        var text = Frame(app);
        Assert.Contains("1 missing", text, StringComparison.Ordinal);
        Assert.Contains("Expired exception", text, StringComparison.Ordinal);
        foreach (var state in new[] { "available", "missing", "unknown", "verification-required", "approval-required", "no-common-published-fix", "candidate-limit", "approved" })
        {
            app.HandleKey(K(ConsoleKey.DownArrow));
            app.HandleKey(K(ConsoleKey.Enter));
            var detail = Frame(app);
            Assert.Contains(state, detail, StringComparison.Ordinal);
            if (state is "missing" or "approval-required") Assert.Contains("Request approval", detail, StringComparison.Ordinal);
            if (state is "unknown" or "verification-required") Assert.Contains("retry", detail, StringComparison.Ordinal);
            else Assert.DoesNotContain("retry", detail, StringComparison.OrdinalIgnoreCase);
            if (state == "verification-required") Assert.Contains("Published 1.1.0  Feed -", detail, StringComparison.Ordinal);
            if (state == "no-common-published-fix") Assert.Contains("advisories", detail, StringComparison.Ordinal);
            if (state == "candidate-limit") Assert.Contains("manual", detail, StringComparison.OrdinalIgnoreCase);
            if (state == "approved") Assert.Contains("Published 1.1.0  Feed 1.2.0", detail, StringComparison.Ordinal);
            if (!color) Assert.All(app.Render(80, 24), line => Assert.DoesNotContain('\u001b', line));
            app.HandleKey(K(ConsoleKey.Escape));
        }
        var license = new LicenseInventoryItem
        {
            Name = "abc", ResolvedVersion = "1.0.0", Ecosystem = "npm", Relationship = "direct",
            Tier = "unknown", License = "UNKNOWN", Allowed = true, AllowAuthor = "owner", AllowReason = "reviewed", AllowExpires = "2099-01-01"
        };
        var audit = string.Join('\n', app.DetailLines(license, 80).Select(Ansi.Strip));
        Assert.Contains("Allowed by exception", audit, StringComparison.Ordinal);
        Assert.Contains("Expires  2099-01-01", audit, StringComparison.Ordinal);
        Assert.Contains("Owner  owner", audit, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Narrow_export_keeps_selected_format_extension_scope_and_overwrite_visible()
    {
        var app = await Scanned(CleanRepo(), "--source", Src, "--enrich", "none");
        app.HandleKey(C('e'));
        for (var i = 0; i < TuiApp.ExportFormats.Length; i++)
        {
            app.HandleKey(K(ConsoleKey.UpArrow));
            var format = TuiApp.ExportFormats[app.ExportFormatIndex];
            var frame = Frame(app, 40, 12);
            Assert.Contains(format, frame, StringComparison.Ordinal);
            Assert.Contains(TuiApp.ExportExtension(format), frame, StringComparison.Ordinal);
            Assert.Contains("Current view", frame, StringComparison.Ordinal);
        }
        app.HandleKey(K(ConsoleKey.Tab));
        Assert.Contains("Full assessment", Frame(app, 40, 12), StringComparison.Ordinal);
        var dest = Path.Combine(TestSupport.NewTempDir(), "sample.md");
        File.WriteAllText(dest, "keep");
        app.HandleKey(K(ConsoleKey.U, '\u0015', ConsoleModifiers.Control));
        Type(app, dest);
        app.HandleKey(K(ConsoleKey.Enter));
        Assert.Contains("overwrite", Frame(app, 40, 12), StringComparison.Ordinal);
        Assert.Contains("sample.md", Frame(app, 40, 12), StringComparison.Ordinal);
        app.HandleKey(K(ConsoleKey.Escape));
        Assert.Equal("keep", File.ReadAllText(dest));
    }

    [Fact]
    public void Save_prompt_keeps_destination_and_cancel_keys_on_small_screens()
    {
        var repo = CleanRepo();
        var app = App(repo, "--source", Src);
        app.HandleKey(K(ConsoleKey.F3));
        app.HandleKey(K(ConsoleKey.F2));
        var screen = Frame(app, 40, 12);
        Assert.Contains("Enter/y: save", screen, StringComparison.Ordinal);
        Assert.Contains("Esc/n: cancel", screen, StringComparison.Ordinal);
        Assert.Contains("config.yaml", screen, StringComparison.Ordinal);
        app.HandleKey(K(ConsoleKey.Escape));
        Assert.False(File.Exists(TestSupport.ProjectFile(repo)));
    }

    [Fact]
    public async Task Shared_pin_has_one_patch_and_a_separate_property_change()
    {
        var (repo, source) = PinFixture(projects: 2);
        File.WriteAllText(Path.Combine(repo, "Directory.Packages.props"), """
            <Project>
              <PropertyGroup>
                <ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally>
              </PropertyGroup>
              <ItemGroup>
                <PackageVersion Include="Example.Core" Version="1.7.8" />
              </ItemGroup>
            </Project>
            """);
        var app = await OpenPreview(repo, source, false);
        var lines = app.DetailLines(app.DetailItem, 120);
        Assert.Single(lines, line => line == "Directory.Packages.props");
        Assert.Single(lines, line => line.Contains("Proposed change", StringComparison.Ordinal));
        Assert.Contains(lines, line => line.Contains("enable CentralPackageTransitivePinningEnabled  true", StringComparison.Ordinal));
        Assert.Contains(lines, line => line.Contains("17.7.2 -> 17.8.29", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Preview_explains_manual_and_unavailable_edits()
    {
        var (repo, source) = PinFixture();
        var app = await Scanned(repo, "--source", source, "--enrich", "none");
        var project = Path.Combine(repo, "Generator1", "Generator.csproj");
        File.WriteAllText(project, "<Project><ItemGroup>");
        app.HandleKey(K(ConsoleKey.Spacebar));
        Choose(app, "Preview fix");
        Assert.Contains("Manual review", Frame(app), StringComparison.Ordinal);
        app.HandleKey(K(ConsoleKey.Escape));
        Directory.Move(repo, repo + "-moved");
        app.HandleKey(K(ConsoleKey.Spacebar));
        Choose(app, "Preview fix");
        Assert.Contains("Fix preview unavailable", Frame(app), StringComparison.Ordinal);
        Assert.Contains("no commands run", Frame(app), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Incomplete_scan_and_no_published_fix_remain_explicit()
    {
        var (repo, source) = PinFixture();
        var file = Path.Combine(source["local:".Length..], "tasks.json");
        File.WriteAllText(file, File.ReadAllText(file).Replace("\"fixed\"", "\"last_affected\"", StringComparison.Ordinal));
        var broken = Directory.CreateDirectory(Path.Combine(repo, "broken")).FullName;
        File.WriteAllText(Path.Combine(broken, "package.json"), "{}");
        File.WriteAllText(Path.Combine(broken, "package-lock.json"), "{");
        var app = await OpenPreview(repo, source, true);
        var frame = Frame(app);
        Assert.Contains("Incomplete assessment", frame, StringComparison.Ordinal);
        Assert.Contains("No automatic edit", frame, StringComparison.Ordinal);
        Assert.Contains("Skipped", frame, StringComparison.Ordinal);
        Assert.DoesNotContain("Verification", frame, StringComparison.Ordinal);
    }
}
