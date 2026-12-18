using System.Net;
using System.Text.Json;
using Tromba.Cli.Tui;
using Tromba.Config;
using Tromba.Scanning;

namespace Tromba.Tests.Tui;

public sealed partial class TuiTests
{
    private static void SelectProfile(TuiApp app, string profileName)
    {
        // From Compact Profile screen (Target row 0 -> Profile row 1), cycle until profileName is shown.
        app.HandleKey(K(ConsoleKey.Tab));
        for (var i = 0; i < 10; i++)
        {
            if (Frame(app, 120, 30).Contains($"‹ {profileName} ›", StringComparison.Ordinal))
                return;
            app.HandleKey(K(ConsoleKey.RightArrow));
        }
        Assert.Fail($"Profile \"{profileName}\" not found in entry screen:\n{Frame(app, 120, 30)}");
    }

    [Fact]
    public async Task Esc_backs_up_every_screen_until_initial_compact_profile_screen_without_looping()
    {
        var repo = CleanRepo();
        var app = App(repo, "--source", Src, "--enrich", "none");

        // Compact -> F3 Advanced -> Esc -> back to Compact (even before any scan)
        app.HandleKey(K(ConsoleKey.F3));
        Assert.Contains("── Scan", Frame(app, 120, 30), StringComparison.Ordinal);
        app.HandleKey(K(ConsoleKey.Escape));
        Assert.Equal(TuiScreen.Config, app.Screen);
        Assert.Contains("Profile   ‹ Quick scan ›", Frame(app, 120, 30), StringComparison.Ordinal);

        // Run scan -> Results -> Detail -> Why -> Esc -> Detail -> Esc -> Results -> Esc -> Compact Profile -> Esc stays on Compact Profile
        app.HandleKey(K(ConsoleKey.Enter));
        await app.PendingScan!;
        app.Poll();
        Assert.Equal(TuiScreen.Results, app.Screen);

        // Searching: first Esc cancels search, second Esc backs up to Compact Profile
        app.HandleKey(C('/'));
        Type(app, "lodash");
        Assert.True(app.Searching);
        app.HandleKey(K(ConsoleKey.Escape));
        Assert.False(app.Searching);
        Assert.Equal(TuiScreen.Results, app.Screen);

        // Detail -> Why -> Esc chain
        app.HandleKey(K(ConsoleKey.Enter));
        Assert.Equal(TuiScreen.Detail, app.Screen);
        app.HandleKey(C('y'));
        Assert.Equal(TuiScreen.Why, app.Screen);
        app.HandleKey(K(ConsoleKey.Escape));
        Assert.Equal(TuiScreen.Detail, app.Screen);
        app.HandleKey(K(ConsoleKey.Escape));
        Assert.Equal(TuiScreen.Results, app.Screen);

        // Results -> Esc jumps straight back to Compact Profile screen (even when a toast is present)
        Assert.NotNull(app.Toast);
        app.HandleKey(K(ConsoleKey.Escape));
        Assert.Equal(TuiScreen.Config, app.Screen);
        Assert.Contains("Profile   ‹ Quick scan ›", Frame(app, 120, 30), StringComparison.Ordinal);

        // Esc on Compact Profile screen stays put (never loops back to Results or quits)
        app.HandleKey(K(ConsoleKey.Escape));
        Assert.Equal(TuiScreen.Config, app.Screen);
        Assert.False(app.Quit);
    }

    [Fact]
    public void F3_options_and_config_save_match_selected_profile()
    {
        var repo = CleanRepo();

        // Licenses only: F3 shows license options only, never scan-only fields, and Ctrl+S/F2 is disabled
        var licApp = App(repo, "--source", Src, "--enrich", "none");
        SelectProfile(licApp, "Licenses only");
        Assert.False(licApp.CanSaveConfig);
        licApp.HandleKey(K(ConsoleKey.F3));
        var licFrame = Frame(licApp, 120, 40);
        Assert.Contains("Fail on license tiers", licFrame, StringComparison.Ordinal);
        Assert.Contains("saving to .tromba/config.yaml disabled", licFrame, StringComparison.Ordinal);
        Assert.DoesNotContain("Advisory sources", licFrame, StringComparison.Ordinal);
        Assert.DoesNotContain("Trivy categories", licFrame, StringComparison.Ordinal);
        Assert.DoesNotContain("save config", licFrame, StringComparison.Ordinal);
        licApp.HandleKey(K(ConsoleKey.F2));
        Assert.False(licApp.ConfirmSave);
        Assert.False(File.Exists(TestSupport.ProjectFile(repo)));

        // Private feeds: F3 shows feed check options only and save is disabled
        var feedApp = App(repo, "--source", Src, "--enrich", "none");
        SelectProfile(feedApp, "Private feeds");
        Assert.False(feedApp.CanSaveConfig);
        feedApp.HandleKey(K(ConsoleKey.F3));
        var feedFrame = Frame(feedApp, 120, 40);
        Assert.Contains("Baseline report", feedFrame, StringComparison.Ordinal);
        Assert.Contains("Exclude paths", feedFrame, StringComparison.Ordinal);
        Assert.DoesNotContain("Fail on license tiers", feedFrame, StringComparison.Ordinal);
        Assert.DoesNotContain("Advisory sources", feedFrame, StringComparison.Ordinal);
        feedApp.HandleKey(K(ConsoleKey.F2));
        Assert.False(feedApp.ConfirmSave);

        // Decision audit: F3 shows audit-specific options and save is disabled
        var auditApp = App(repo, "--source", Src, "--enrich", "none");
        SelectProfile(auditApp, "Decision audit");
        Assert.False(auditApp.CanSaveConfig);
        auditApp.HandleKey(K(ConsoleKey.F3));
        var auditFrame = Frame(auditApp, 120, 40);
        Assert.Contains("Decision scope", auditFrame, StringComparison.Ordinal);
        Assert.Contains("Fail on expired", auditFrame, StringComparison.Ordinal);
        Assert.DoesNotContain("Advisory sources", auditFrame, StringComparison.Ordinal);
        auditApp.HandleKey(K(ConsoleKey.F2));
        Assert.False(auditApp.ConfirmSave);
    }

    [Fact]
    public async Task Licenses_only_e_exports_all_supported_license_report_formats()
    {
        var dir = LicensesOnlyRepo();
        var app = await LicensesOnlyScan(dir);
        var outDir = TestSupport.NewTempDir();

        foreach (var (format, expectedSnippet) in new[]
        {
            ("html", "<html"),
            ("html-interactive", "<html"),
            ("markdown", "# "),
            ("csv", "ecosystem"),
            ("json", "\"summary\""),
            ("notices", "THIRD-PARTY"),
            ("table", "license"),
        })
        {
            app.HandleKey(C('e'));
            Assert.Equal(TuiScreen.Export, app.Screen);
            while (app.ActiveExportFormats[app.ExportFormatIndex] != format)
                app.HandleKey(K(ConsoleKey.DownArrow));
            var dest = Path.Combine(outDir, $"out-{format}{Path.GetExtension(app.ExportPath)}");
            app.HandleKey(K(ConsoleKey.U, '\u0015', ConsoleModifiers.Control));
            Type(app, dest);
            app.HandleKey(K(ConsoleKey.Enter));
            Assert.Equal(TuiScreen.Results, app.Screen);
            Assert.True(File.Exists(dest), $"Missing exported file for {format}: {dest}");
            Assert.Contains(expectedSnippet, File.ReadAllText(dest), StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public async Task Decision_audit_profile_runs_filters_inspects_and_exports_reports()
    {
        var dir = LicensesOnlyRepo();
        File.WriteAllText(TestSupport.ProjectFile(dir, RepoConfig.CatalogName), """
            tiers:
              LicenseRef-DevExpress: proprietary
            overrides:
              - package: "npm:@acme/*"
                version: "1.2.*"
                license: LicenseRef-DevExpress
                reason: Commercial agreement
                author: alice
                review_by: "2026-06-01"
            """);
        File.WriteAllText(TestSupport.ProjectFile(dir, RepoConfig.SuppressionName), """
            suppressions:
              - id: GHSA-1111-2222-3333
                package: "npm:other"
                reason: Old waiver
                author: bob
                expires: "2020-06-01"
            """);

        var app = App(dir, "--source", Src);
        SelectProfile(app, "Decision audit");
        app.HandleKey(K(ConsoleKey.F3));
        // Move to "Fail on expired" and enable it
        for (var i = 0; i < 5; i++) app.HandleKey(K(ConsoleKey.DownArrow));
        app.HandleKey(K(ConsoleKey.Spacebar));
        Assert.True(app.AuditFailOnExpired);
        app.HandleKey(K(ConsoleKey.F5));
        await app.PendingScan!;
        app.Poll();

        Assert.Equal(TuiScreen.Results, app.Screen);
        Assert.Equal(ResultMode.Audit, app.Mode);
        Assert.Equal(ResultsTab.Decisions, app.Tab);
        Assert.Equal(1, app.ExitCode); // expired suppression with fail_on_expired
        Assert.Equal(3, app.VisibleDecisions().Count);

        var frame = Frame(app, 130, 30);
        Assert.Contains("Decision audit", frame, StringComparison.Ordinal);
        Assert.Contains("LicenseRef-DevExpress", frame, StringComparison.Ordinal);
        Assert.Contains("GHSA-1111-2222-3333", frame, StringComparison.Ordinal);

        // Filter by flag ('f': all -> flagged -> expired)
        app.HandleKey(C('f')); // flagged
        Assert.Single(app.VisibleDecisions());
        Assert.Contains("GHSA-1111-2222-3333", app.VisibleDecisions()[0].Rule, StringComparison.Ordinal);
        app.HandleKey(C('f')); // expired
        Assert.Single(app.VisibleDecisions());
        Assert.Contains("GHSA-1111-2222-3333", app.VisibleDecisions()[0].Rule, StringComparison.Ordinal);

        // Detail inspection & Esc back
        app.HandleKey(K(ConsoleKey.Enter));
        Assert.Equal(TuiScreen.Detail, app.Screen);
        var detail = string.Join("\n", app.DetailLines(app.DetailItem, 120));
        Assert.Contains("Old waiver", detail, StringComparison.Ordinal);
        app.HandleKey(K(ConsoleKey.Escape));
        Assert.Equal(TuiScreen.Results, app.Screen);

        // Export supported audit formats (html, markdown, json, table)
        var outDir = TestSupport.NewTempDir();
        foreach (var (format, snippet) in new[] { ("html", "Decision audit"), ("markdown", "# Decision audit"), ("json", "\"entries\""), ("table", "decision audit") })
        {
            app.HandleKey(C('e'));
            Assert.Equal(TuiScreen.Export, app.Screen);
            while (app.ActiveExportFormats[app.ExportFormatIndex] != format)
                app.HandleKey(K(ConsoleKey.DownArrow));
            var dest = Path.Combine(outDir, $"audit-{format}{Path.GetExtension(app.ExportPath)}");
            app.HandleKey(K(ConsoleKey.U, '\u0015', ConsoleModifiers.Control));
            Type(app, dest);
            app.HandleKey(K(ConsoleKey.Enter));
            Assert.Equal(TuiScreen.Results, app.Screen);
            Assert.Contains(snippet, File.ReadAllText(dest), StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task Private_feeds_profile_checks_feeds_and_exports_approval_request_markdown()
    {
        var dir = TestSupport.NewTempDir();
        File.WriteAllText(Path.Combine(dir, "package.json"), """
            {"name":"app","version":"1.0.0","dependencies":{"approved-pkg":"1.0.0","missing-pkg":"2.3.4"}}
            """);
        File.WriteAllText(Path.Combine(dir, "package-lock.json"), """
            {"name":"app","lockfileVersion":3,"packages":{
              "":{"name":"app","dependencies":{"approved-pkg":"1.0.0","missing-pkg":"2.3.4"}},
              "node_modules/approved-pkg":{"version":"1.0.0","license":"MIT"},
              "node_modules/missing-pkg":{"version":"2.3.4","license":"MIT"}}}
            """);

        var http = new MockHttpHandler(req => req.Path switch
        {
            "/org/_packaging/feed/npm/registry/approved-pkg" => MockHttpHandler.Json("""{"name":"approved-pkg","versions":{"1.0.0":{"name":"approved-pkg","version":"1.0.0"}}}"""),
            "/org/_packaging/feed/npm/registry/missing-pkg" => MockHttpHandler.Json("""{"name":"missing-pkg","versions":{"1.0.0":{"name":"missing-pkg","version":"1.0.0"}}}"""),
            _ => MockHttpHandler.Status(HttpStatusCode.NotFound),
        });
        string? Env(string k) => k switch
        {
            "TROMBA_NPM_FEED" => "https://pkgs.dev.azure.com/org/_packaging/feed/npm/registry/",
            "TROMBA_NPM_TOKEN" => "dummy-token",
            _ => null,
        };
        var deps = new ScanDependencies
        {
            Clock = () => TestSupport.FixedNow,
            HttpHandler = http,
            GetEnvironmentVariable = Env,
            Delay = (_, _) => Task.CompletedTask,
            RestoreRunnerFactory = TestSupport.Deps.RestoreRunnerFactory,
            ToolRunnerFactory = TestSupport.Deps.ToolRunnerFactory,
            ManagedScannerFactory = TestSupport.Deps.ManagedScannerFactory,
        };

        var app = TuiRunner.CreateApp([dir, "--no-cache"], deps, color: false, autoRun: false);
        SelectProfile(app, "Private feeds");
        Assert.Contains("TROMBA_NPM_FEED", Frame(app, 120, 30), StringComparison.Ordinal);
        app.HandleKey(K(ConsoleKey.Enter));
        await app.PendingScan!;
        app.Poll();

        Assert.Equal(TuiScreen.Results, app.Screen);
        Assert.Equal(ResultMode.Feeds, app.Mode);
        Assert.Equal(ResultsTab.Feeds, app.Tab);
        Assert.Equal(1, app.ExitCode); // 1 missing package
        Assert.Equal(2, app.VisibleFeedItems().Count);
        Assert.Equal("missing", app.VisibleFeedItems()[0].Status);
        Assert.Equal("missing-pkg", app.VisibleFeedItems()[0].Name);

        // Filter to missing only ('f') and inspect dependency paths ('y')
        app.HandleKey(C('f'));
        Assert.Single(app.VisibleFeedItems());
        app.HandleKey(C('y'));
        Assert.Equal(TuiScreen.Why, app.Screen);
        Assert.True(app.WhyReport!.Found);
        app.HandleKey(K(ConsoleKey.Escape));
        Assert.Equal(TuiScreen.Results, app.Screen);

        // Export approval request Markdown (default format 0 = requests-md) + JSON + CSV
        var outDir = TestSupport.NewTempDir();
        app.HandleKey(C('e'));
        Assert.Equal(TuiScreen.Export, app.Screen);
        Assert.Equal(TuiApp.FeedRequestsMarkdown, app.ActiveExportFormats[app.ExportFormatIndex]);
        var reqPath = Path.Combine(outDir, "requests.md");
        app.HandleKey(K(ConsoleKey.U, '\u0015', ConsoleModifiers.Control));
        Type(app, reqPath);
        app.HandleKey(K(ConsoleKey.Enter));
        Assert.Equal(TuiScreen.Results, app.Screen);
        var md = File.ReadAllText(reqPath);
        Assert.Contains("missing-pkg", md, StringComparison.Ordinal);
        Assert.Contains("2.3.4", md, StringComparison.Ordinal);
        Assert.DoesNotContain("approved-pkg", md, StringComparison.Ordinal);

        // Also verify feeds JSON and feeds CSV export
        foreach (var (fmt, expected) in new[] { ("json", "\"missing\""), ("feeds-csv", "missing-pkg") })
        {
            app.HandleKey(C('e'));
            while (app.ActiveExportFormats[app.ExportFormatIndex] != fmt)
                app.HandleKey(K(ConsoleKey.DownArrow));
            var p = Path.Combine(outDir, $"feeds-{fmt}{Path.GetExtension(app.ExportPath)}");
            app.HandleKey(K(ConsoleKey.U, '\u0015', ConsoleModifiers.Control));
            Type(app, p);
            app.HandleKey(K(ConsoleKey.Enter));
            Assert.Contains(expected, File.ReadAllText(p), StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task Licenses_tab_o_on_declared_license_and_T_tier_manager_edit_and_add_tiers()
    {
        var dir = TestSupport.NewTempDir();
        File.WriteAllText(Path.Combine(dir, "package.json"), """
            {"name":"demo","version":"1.0.0","dependencies":{"ms-lib":"1.0.0","devex":"24.1.0"}}
            """);
        File.WriteAllText(Path.Combine(dir, "package-lock.json"), """
            {"name":"demo","lockfileVersion":3,"packages":{
              "":{"name":"demo","dependencies":{"ms-lib":"1.0.0","devex":"24.1.0"}},
              "node_modules/ms-lib":{"version":"1.0.0","license":"MS-NET-LIBRARY"},
              "node_modules/devex":{"version":"24.1.0"}}}
            """);
        File.WriteAllText(TestSupport.ProjectFile(dir), """
            licenses:
              fail_on: [unknown]
            """);

        var app = await LicensesOnlyScan(dir);
        Assert.Equal(1, app.ExitCode); // both packages unknown tier

        // 1. Press 'o' on package that ALREADY declares MS-NET-LIBRARY -> opens Tier editor directly!
        Type(app, "/ms-lib");
        app.HandleKey(K(ConsoleKey.Enter));
        app.HandleKey(C('o'));
        Assert.Equal(TuiScreen.Tiers, app.Screen);
        var tierForm = Frame(app, 120, 30);
        Assert.Contains("MS-NET-LIBRARY", tierForm, StringComparison.Ordinal);
        Assert.Contains("‹ permissive ›", tierForm, StringComparison.Ordinal);
        // Enter -> preview -> Enter -> saves & rescans!
        app.HandleKey(K(ConsoleKey.Enter));
        Assert.Contains("MS-NET-LIBRARY: permissive", Frame(app, 120, 30), StringComparison.Ordinal);
        app.HandleKey(K(ConsoleKey.Enter));
        await app.PendingScan!;
        app.Poll();
        var msPkg = app.Outcome!.Report.Licenses!.Packages.Single(p => p.Name == "ms-lib");
        Assert.Equal("permissive", msPkg.Tier);

        // 2. Press 'T' on Licenses tab -> opens Tier Manager list, add LicenseRef-DevExpress: proprietary
        app.HandleKey(C('T'));
        Assert.Equal(TuiScreen.Tiers, app.Screen);
        Assert.Contains("MS-NET-LIBRARY", Frame(app, 120, 30), StringComparison.Ordinal);
        app.HandleKey(C('a')); // Add new tier
        Type(app, "LicenseRef-DevExpress");
        app.HandleKey(K(ConsoleKey.Tab));
        for (var i = 0; i < 3; i++) app.HandleKey(K(ConsoleKey.RightArrow)); // permissive -> weak -> strong -> proprietary
        Assert.Contains("‹ proprietary ›", Frame(app, 120, 30), StringComparison.Ordinal);
        app.HandleKey(K(ConsoleKey.Enter)); // preview
        Assert.Contains("LicenseRef-DevExpress: proprietary", Frame(app, 120, 30), StringComparison.Ordinal);
        app.HandleKey(K(ConsoleKey.Enter)); // save & rescan
        await app.PendingScan!;
        app.Poll();

        var tiers = RepoConfig.LoadFile(TestSupport.ProjectFile(dir)).Licenses.Tiers!;
        Assert.Contains(new KeyValuePair<string, string>("MS-NET-LIBRARY", "permissive"), tiers);
        Assert.Contains(new KeyValuePair<string, string>("LicenseRef-DevExpress", "proprietary"), tiers);
    }
}
