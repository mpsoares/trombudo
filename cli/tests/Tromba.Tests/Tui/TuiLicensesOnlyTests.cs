using Tromba.Cli.Tui;
using Tromba.Config;

namespace Tromba.Tests.Tui;

public sealed partial class TuiTests
{
    private static string LicensesOnlyRepo()
    {
        var dir = TestSupport.NewTempDir();
        File.WriteAllText(Path.Combine(dir, "package.json"), """
            {"name":"demo","version":"1.0.0","dependencies":{"@acme/a":"1.2.3","@acme/b":"1.2.5","other":"1.0.0"}}
            """);
        File.WriteAllText(Path.Combine(dir, "package-lock.json"), """
            {"name":"demo","lockfileVersion":3,"packages":{
              "":{"name":"demo","dependencies":{"@acme/a":"1.2.3","@acme/b":"1.2.5","other":"1.0.0"}},
              "node_modules/@acme/a":{"version":"1.2.3"},
              "node_modules/@acme/b":{"version":"1.2.5"},
              "node_modules/other":{"version":"1.0.0"}}}
            """);
        // Settings that would hit the network or run analysis in a full scan.
        File.WriteAllText(TestSupport.ProjectFile(dir), """
            enrich: [kev, epss]
            health:
              checks: [all]
            reachability:
              enabled: true
            licenses:
              fail_on: [unknown]
            """);
        return dir;
    }

    private static async Task<TuiApp> LicensesOnlyScan(string dir)
    {
        // A missing local source fails any advisory lookup, so a clean run proves none happened.
        var app = App(dir, "--source", "local:" + Path.Combine(dir, "no-such-advisories"));
        app.HandleKey(K(ConsoleKey.Tab));
        for (var i = 0; i < 3; i++) app.HandleKey(K(ConsoleKey.RightArrow));
        var entry = Frame(app, 100, 30);
        Assert.Contains("Licenses only", entry, StringComparison.Ordinal);
        Assert.Contains("offline", entry, StringComparison.Ordinal);
        Assert.Contains("licenses only", entry, StringComparison.Ordinal);
        app.HandleKey(K(ConsoleKey.Enter));
        await app.PendingScan!;
        app.Poll();
        Assert.Equal(TuiScreen.Results, app.Screen);
        return app;
    }

    [Fact]
    public async Task Licenses_only_profile_skips_advisory_health_and_reachability()
    {
        var app = await LicensesOnlyScan(LicensesOnlyRepo());
        var o = app.LastOptions!;
        Assert.True(o.LicensesOnly);
        Assert.True(o.Licenses);
        Assert.Empty(o.Enrichments);
        Assert.Empty(o.Health);
        Assert.False(o.Reachability);
        var report = app.Outcome!.Report;
        Assert.Empty(report.Metadata.Providers);
        Assert.Empty(report.OperationalErrors);
        Assert.Null(report.Health);
        Assert.Equal("", report.Metadata.AdvisorySource);
        Assert.Equal(ResultsTab.Licenses, app.Tab);
        Assert.Equal(1, app.ExitCode); // fail_on: [unknown]
        var frame = Frame(app, 120, 30);
        Assert.Contains("no vulnerability lookups", frame, StringComparison.Ordinal);
        Assert.DoesNotContain("1 Findings", frame, StringComparison.Ordinal);
        app.HandleKey(C('1'));
        Assert.Equal(ResultsTab.Licenses, app.Tab);
        app.HandleKey(C('e'));
        Assert.Equal(TuiScreen.Export, app.Screen);
        Assert.Equal(TuiApp.LicenseExportFormats, app.ActiveExportFormats);
        app.HandleKey(K(ConsoleKey.Escape));
        Assert.Equal(TuiScreen.Results, app.Screen);
    }

    [Fact]
    public async Task Suggested_family_override_is_written_and_applied_on_rescan()
    {
        var dir = LicensesOnlyRepo();
        var app = await LicensesOnlyScan(dir);
        Type(app, "/@acme/a");
        app.HandleKey(K(ConsoleKey.Enter));
        app.HandleKey(C('o'));
        Assert.Equal(TuiScreen.Curate, app.Screen);
        var form = Frame(app, 120, 30);
        Assert.Contains("npm:@acme/*", form, StringComparison.Ordinal);
        Assert.Contains("1.2.*", form, StringComparison.Ordinal);
        Assert.Contains("covers 2 unresolved packages", form, StringComparison.Ordinal);
        Type(app, "MIT");
        app.HandleKey(K(ConsoleKey.Tab));
        app.HandleKey(K(ConsoleKey.Tab)); // past Tier
        Type(app, "vendor terms reviewed");
        app.HandleKey(K(ConsoleKey.Enter));
        Assert.Contains("2 packages", Frame(app, 120, 30), StringComparison.Ordinal);
        app.HandleKey(K(ConsoleKey.Enter));
        Assert.Equal(TuiScreen.Scanning, app.Screen);
        await app.PendingScan!;
        app.Poll();
        var rule = Assert.Single(RepoConfig.LoadFile(TestSupport.ProjectFile(dir)).Licenses.Overrides);
        Assert.Equal(("npm:@acme/*", "1.2.*", "unknown-only"), (rule.Package, rule.Version, rule.When));
        Assert.True(File.Exists(TestSupport.ProjectFile(dir, RepoConfig.CatalogName)));
        Assert.True(app.LastOptions!.LicensesOnly);
        var packages = app.Outcome!.Report.Licenses!.Packages;
        Assert.All(packages.Where(p => p.Name.StartsWith("@acme/", StringComparison.Ordinal)), p => Assert.Equal("MIT", p.License));
        Assert.Equal("UNKNOWN", packages.Single(p => p.Name == "other").License);
    }

    [Fact]
    public async Task Narrowed_suggestion_that_misses_the_selected_package_is_rejected()
    {
        var dir = LicensesOnlyRepo();
        var app = await LicensesOnlyScan(dir);
        Type(app, "/@acme/a");
        app.HandleKey(K(ConsoleKey.Enter));
        app.HandleKey(C('o'));
        app.HandleKey(K(ConsoleKey.UpArrow)); // Version
        app.HandleKey(K(ConsoleKey.Backspace));
        Type(app, "5"); // 1.2.5 matches @acme/b only
        app.HandleKey(K(ConsoleKey.DownArrow));
        Type(app, "MIT");
        app.HandleKey(K(ConsoleKey.Tab));
        app.HandleKey(K(ConsoleKey.Tab)); // past Tier
        Type(app, "reviewed");
        app.HandleKey(K(ConsoleKey.Enter));
        Assert.Equal(TuiScreen.Curate, app.Screen);
        Assert.Contains("cannot apply", Frame(app, 120, 30), StringComparison.Ordinal);
        Assert.False(File.Exists(TestSupport.ProjectFile(dir, RepoConfig.CatalogName)));
    }

    [Fact]
    public async Task Curate_shows_field_hints_and_saves_a_tier_for_a_custom_license()
    {
        var dir = LicensesOnlyRepo();
        var app = await LicensesOnlyScan(dir);
        Type(app, "/@acme/a");
        app.HandleKey(K(ConsoleKey.Enter));
        app.HandleKey(C('o'));
        Assert.Contains("LicenseRef-<Name>", Frame(app, 120, 30), StringComparison.Ordinal);
        Type(app, "LicenseRef-Acme");
        app.HandleKey(K(ConsoleKey.Tab));
        var frame = Frame(app, 120, 30);
        Assert.Contains("‹ auto ›", frame, StringComparison.Ordinal);
        Assert.Contains("auto keeps the built-in or catalog tier", frame, StringComparison.Ordinal);
        for (var i = 0; i < 4; i++) app.HandleKey(K(ConsoleKey.RightArrow));
        Assert.Contains("‹ proprietary ›", Frame(app, 120, 30), StringComparison.Ordinal);
        app.HandleKey(K(ConsoleKey.Tab));
        Assert.Contains("Evidence you checked", Frame(app, 120, 30), StringComparison.Ordinal);
        Type(app, "vendor EULA");
        app.HandleKey(K(ConsoleKey.Enter));
        Assert.Contains("proprietary", Frame(app, 120, 30), StringComparison.Ordinal);
        app.HandleKey(K(ConsoleKey.Enter));
        await app.PendingScan!;
        app.Poll();
        var tiers = RepoConfig.LoadFile(TestSupport.ProjectFile(dir)).Licenses.Tiers!;
        Assert.Contains(new KeyValuePair<string, string>("LicenseRef-Acme", "proprietary"), tiers);
        Assert.All(app.Outcome!.Report.Licenses!.Packages.Where(p => p.Name.StartsWith("@acme/", StringComparison.Ordinal)),
            p => Assert.Equal(("LicenseRef-Acme", "proprietary"), (p.License, p.Tier)));
    }

    [Fact]
    public async Task Curate_refuses_to_remap_the_tier_of_a_known_license()
    {
        var dir = LicensesOnlyRepo();
        var app = await LicensesOnlyScan(dir);
        Type(app, "/other");
        app.HandleKey(K(ConsoleKey.Enter));
        app.HandleKey(C('o'));
        Type(app, "MIT");
        app.HandleKey(K(ConsoleKey.Tab));
        app.HandleKey(K(ConsoleKey.LeftArrow)); // proprietary
        app.HandleKey(K(ConsoleKey.Tab));
        Type(app, "reviewed");
        app.HandleKey(K(ConsoleKey.Enter));
        Assert.Equal(TuiScreen.Curate, app.Screen);
        Assert.Contains("MIT is already permissive", Frame(app, 120, 30), StringComparison.Ordinal);
        Assert.False(File.Exists(TestSupport.ProjectFile(dir, RepoConfig.CatalogName)));
    }
}
