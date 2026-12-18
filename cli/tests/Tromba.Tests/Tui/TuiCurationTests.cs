using Tromba.Cli.Tui;
using Tromba.Config;

namespace Tromba.Tests.Tui;

public sealed partial class TuiTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Preview_reloads_policy_and_respects_explicit_flags(bool explicitDeny)
    {
        var dir = LicenseCurationTests.Fixture();
        var path = TestSupport.ProjectFile(dir);
        string[] flags = explicitDeny ? ["--deny-license", "ISC"] : [];
        var app = await Scanned([dir, "--source", Src, "--enrich", "none", "--licenses", .. flags]);
        Type(app, "3/other");
        app.HandleKey(K(ConsoleKey.Enter));
        Type(app, "oMIT");
        app.HandleKey(K(ConsoleKey.Tab));
        app.HandleKey(K(ConsoleKey.Tab)); // past Tier
        Type(app, "reviewed");
        File.WriteAllText(path, File.ReadAllText(path).Replace("proprietary, unknown", "proprietary", StringComparison.Ordinal)
            + "\n  deny_licenses: [MIT]\n");
        app.HandleKey(K(ConsoleKey.Enter));
        var preview = string.Join("\n", app.Render(150, 40));
        Assert.Contains("no violation ->", preview, StringComparison.Ordinal);
        Assert.Contains(explicitDeny ? "-> compliant" : "MIT is listed in deny_licenses", preview, StringComparison.Ordinal);
        app.HandleKey(K(ConsoleKey.Enter));
        Assert.Equal(TuiScreen.Scanning, app.Screen);
        await app.PendingScan!;
        app.Poll();
        Assert.Equal(!explicitDeny, app.Outcome!.Report.Licenses!.PolicyViolations!.Any(v => v.Package == "other"));
    }

    [Theory]
    [InlineData(true, true)]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task Override_confirmation_keeps_mode_verdict_and_actions_on_resize(bool always, bool color)
    {
        var dir = LicenseCurationTests.Fixture();
        var path = TestSupport.ProjectFile(dir);
        if (always)
        {
            var inventory = Path.Combine(dir, "package-lock.json");
            File.WriteAllText(inventory, File.ReadAllText(inventory).Replace("\"node_modules/other\":{",
                "\"node_modules/other\":{\"license\":\"SEE LICENSE IN terms.txt\",", StringComparison.Ordinal));
            File.AppendAllText(path, "\n  deny_licenses: [MIT]\n");
        }
        var original = File.ReadAllText(path);
        var app = TuiRunner.CreateApp([dir, "--source", Src, "--enrich", "none", "--licenses", "--no-cache"],
            TestSupport.Deps, color, true);
        await app.PendingScan!;
        app.Poll();
        Type(app, "3/other");
        app.HandleKey(K(ConsoleKey.Enter));
        Type(app, "oMIT");
        app.HandleKey(K(ConsoleKey.Tab));
        app.HandleKey(K(ConsoleKey.Tab)); // past Tier
        Type(app, "Reviewed");
        app.HandleKey(K(ConsoleKey.Tab));
        Type(app, "Owner");
        app.HandleKey(K(ConsoleKey.Tab));
        Type(app, "Contract");
        app.HandleKey(K(ConsoleKey.Enter));
        foreach (var (w, h) in new[] { (80, 15), (40, 12), (20, 8) })
        {
            var frame = Frame(app, w, h);
            Assert.Contains(always ? "always" : "unknown-only", frame, StringComparison.Ordinal);
            Assert.Contains(always ? "BLOCK" : "compliant", frame, StringComparison.Ordinal);
            Assert.Contains("Enter Save", frame, StringComparison.Ordinal);
            Assert.Contains("Esc Edit", frame, StringComparison.Ordinal);
            Assert.DoesNotContain("Tab Field", frame, StringComparison.Ordinal);
        }
        var pages = Frame(app, 20, 8);
        for (var i = 0; i < 10; i++)
        {
            app.HandleKey(K(ConsoleKey.PageDown));
            pages += Frame(app, 20, 8);
        }
        Assert.Contains("Contract", pages, StringComparison.Ordinal);
        Assert.Contains(always ? "BLOCK" : "compliant", Frame(app, 20, 8), StringComparison.Ordinal);
        app.HandleKey(K(ConsoleKey.Home));
        Assert.Contains("npm:other@1.0.0", Frame(app, 20, 8), StringComparison.Ordinal);
        if (always) Assert.Contains("deny_licenses", pages, StringComparison.Ordinal);
        Assert.Contains("Esc Edit", Frame(app, 80, 24), StringComparison.Ordinal);
        app.HandleKey(K(ConsoleKey.Escape));
        Assert.Equal(TuiScreen.Curate, app.Screen);
        app.HandleKey(K(ConsoleKey.Escape));
        Assert.Equal(TuiScreen.Results, app.Screen);
        Assert.Equal(original, File.ReadAllText(path));
    }

    [Fact]
    public async Task Curating_previews_exact_version_before_saving_and_rescans()
    {
        var dir = LicenseCurationTests.Fixture();
        var path = TestSupport.ProjectFile(dir);
        var original = File.ReadAllText(path);
        var app = await Scanned(dir, "--source", Src, "--enrich", "none", "--licenses");
        app.HandleKey(C('3'));
        Type(app, "/other");
        app.HandleKey(K(ConsoleKey.Enter));
        Assert.Single(app.VisibleLicenses());
        app.HandleKey(C('o'));
        Assert.Equal(TuiScreen.Curate, app.Screen);
        Type(app, "MIT");
        app.HandleKey(K(ConsoleKey.Tab));
        app.HandleKey(K(ConsoleKey.Tab)); // past Tier
        Type(app, "verified: #42");
        app.HandleKey(K(ConsoleKey.Enter));
        Assert.Contains("violation -> compliant", string.Join("\n", app.Render(150, 40)), StringComparison.Ordinal);
        Assert.Contains("Enter Save", Frame(app, 40, 12), StringComparison.Ordinal);
        Assert.Contains("compliant", Frame(app, 40, 12), StringComparison.Ordinal);
        Assert.Equal(original, File.ReadAllText(path));
        app.HandleKey(K(ConsoleKey.Escape));
        app.HandleKey(K(ConsoleKey.Enter));
        File.AppendAllText(path, "\n# concurrent edit\n");
        app.HandleKey(K(ConsoleKey.Enter));
        Assert.Contains("changed", string.Join("\n", app.Render(150, 40)), StringComparison.Ordinal);
        app.HandleKey(K(ConsoleKey.Enter));
        app.HandleKey(K(ConsoleKey.Enter));
        Assert.Equal(TuiScreen.Scanning, app.Screen);
        await app.PendingScan!;
        app.Poll();
        var rule = Assert.Single(RepoConfig.LoadFile(path).Licenses.Overrides, r => r.Catalog == "shared.yaml" && r.Package == "npm:other");
        Assert.Equal("1.0.0", rule.Version);
        Assert.Equal("npm:other", rule.Package);
        Assert.Equal("verified: #42", rule.Reason);
        Assert.Contains("# keep me", File.ReadAllText(path), StringComparison.Ordinal);
        Assert.Contains("# concurrent edit", File.ReadAllText(path), StringComparison.Ordinal);
        Assert.Equal("MIT", app.Outcome!.Report.Licenses!.Packages.Single(p => p.Name == "other").License);
    }
}
