using System.Text.RegularExpressions;
using Tromba.Model;
using Tromba.Org;
using Tromba.Render;
using Tromba.Scanning;

namespace Tromba.Tests;

/// <summary>A report file lists everything. Only the terminal view, --limit and the pull request comment shorten lists.</summary>
public sealed class ReportCompletenessTests
{
    private const int Many = 130;
    private static readonly string LongSummary = "Start " + new string('x', 300) + " summary-end";

    private static async Task<AssessmentReport> LargeReport()
    {
        var scan = await ScanPipeline.ExecuteAsync(new ScanOptions { Target = TestSupport.Mixed, Sources = ["local:" + TestSupport.Advisories] },
            TestSupport.Deps, _ => { }, TestContext.Current.CancellationToken);
        var r = scan.Report!;
        r.Findings = [.. Enumerable.Range(0, 12).Select(i => new Finding
        {
            Package = new() { Name = "large", ResolvedVersion = "1.0.0", Ecosystem = "npm" },
            Severity = SeverityInfo.Unknown,
            Advisory = new() { Id = $"ADV-{i:000}", Summary = LongSummary },
            DependencyContext = new() { Relationship = "direct" },
            RecommendedFix = "1.0.1", IsFixable = true,
            Locations = [.. Enumerable.Range(0, Many).Select(n => new FindingLocation
            {
                ProjectPath = $"{(n % 2 == 0 ? "app" : "test")}{n:000}/package.json", InventoryPath = $"p{n:000}/package-lock.json",
                Context = ".", DependencyContext = "direct", IsTestProject = n % 2 == 1,
            })],
        })];
        r.Health = new()
        {
            Checks = ["deprecated"],
            Signals = [.. Enumerable.Range(0, Many).Select(n => new HealthSignal
            {
                Kind = "deprecated", Ecosystem = "npm", Package = $"signal{n:000}", ResolvedVersion = "1", Severity = "low", Message = "m",
                Projects = ["one", "two", "three", "four", $"project-of-signal{n:000}"],
            })],
        };
        r.OperationalErrors = [.. Enumerable.Range(0, Many).Select(n => new OperationalError { Code = "E", Message = $"error{n:000}" })];
        r.Coverage.ExcludedPackages = [.. Enumerable.Range(0, Many).Select(n => new ExcludedPackageItem
        {
            Ecosystem = "npm", Name = $"excluded{n:000}", ResolvedVersion = "1", Pattern = "e*", ProjectPath = "p", Context = ".",
        })];
        for (var n = 0; n < Many; n++)
            r.Coverage.Add(new CoverageItem { ProjectPath = $"gap{n:000}", Ecosystem = "npm", Status = CoverageStatuses.Unassessed });
        return r;
    }

    private static void AssertAll(string text, string prefix, int count = Many) =>
        Assert.Equal(count, Regex.Matches(text, Regex.Escape(prefix) + @"(\d{3})").Select(m => m.Groups[1].Value).Distinct().Count());

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Html_lists_everything(bool interactive)
    {
        var html = HtmlRenderer.Render(await LargeReport(), interactive: interactive);
        AssertAll(html, "ADV-", 12);
        AssertAll(html, "app", Many / 2);
        AssertAll(html, "test", Many / 2);
        AssertAll(html, "npm --prefix &quot;app", Many / 2);
        AssertAll(html, "signal");
        AssertAll(html, "error");
        AssertAll(html, "gap");
        Assert.Contains("summary-end", html, StringComparison.Ordinal);
        Assert.DoesNotContain("...and", html, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Markdown_action_plan_lists_everything()
    {
        var md = MarkdownRenderer.RenderAction(await LargeReport());
        AssertAll(md, "ADV-", 12);
        AssertAll(md, "`app", Many / 2);
        AssertAll(md, "`test", Many / 2);
        AssertAll(md, "npm --prefix \"app", Many / 2);
        AssertAll(md, "signal");
        AssertAll(md, "error");
        Assert.Contains("summary-end", md, StringComparison.Ordinal);
        Assert.DoesNotContain("...and", md, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Markdown_report_lists_everything()
    {
        var md = MarkdownRenderer.Render(await LargeReport(), new MarkdownOptions { GroupBy = "advisory", View = "detailed" });
        AssertAll(md, "ADV-", 12);
        AssertAll(md, "project-of-signal");
        AssertAll(md, "excluded");
        AssertAll(md, "error");
        Assert.Contains("summary-end", md, StringComparison.Ordinal);
        Assert.DoesNotContain("...and", md, StringComparison.Ordinal);
    }

    private static async Task<string> FixCommands(string relationship, string lockfile, string? alias, params string[] folders) =>
        string.Join('\n', (await FixItem(relationship, lockfile, alias, "npm", "large", "1.0.1", folders)).FixCommands);

    private static async Task<ActionItem> FixItem(string relationship, string lockfile, string? alias, string ecosystem, string name, string fix, params string[] folders) =>
        ActionPlan.Build(await FixReport(relationship, lockfile, alias, ecosystem, name, fix, folders)).Items.Single();

    private static async Task<AssessmentReport> FixReport(string relationship, string lockfile, string? alias, string ecosystem, string name, string fix, params string[] folders)
    {
        var r = await LargeReport();
        r.Findings = [new Finding
        {
            Package = new() { Name = name, ResolvedVersion = "1.0.0", Ecosystem = ecosystem, LocalAlias = alias },
            Severity = SeverityInfo.Unknown, Advisory = new() { Id = "ADV-1" }, DependencyContext = new() { Relationship = relationship },
            RecommendedFix = fix, IsFixable = true,
            Locations = [.. folders.Select(f => new FindingLocation
            {
                ProjectPath = $"{f}/package.json", InventoryPath = $"{f}/{lockfile}", Context = ".", DependencyContext = relationship,
            })],
        }];
        return r;
    }

    [Theory]
    [InlineData("package-lock.json", "npm --prefix \"one\" update large", "npm --prefix \"two\" update large")]
    [InlineData("pnpm-lock.yaml", "pnpm --dir \"one\" update --recursive large", "pnpm --dir \"two\" update --recursive large")]
    [InlineData("yarn.lock", "cd \"one\" && yarn up -R large", "cd \"two\" && yarn up -R large")]
    public async Task Transitive_fix_commands_cover_every_folder(string lockfile, string one, string two)
    {
        var commands = await FixCommands("transitive", lockfile, null, "one", "two");
        Assert.Contains(one, commands, StringComparison.Ordinal);
        Assert.Contains(two, commands, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("direct", "package-lock.json")]
    [InlineData("transitive", "package-lock.json")]
    [InlineData("direct", "yarn.lock")]
    [InlineData("transitive", "pnpm-lock.yaml")]
    public async Task Fix_commands_cannot_run_code_from_a_scanned_repository(string relationship, string lockfile)
    {
        var commands = await FixCommands(relationship, lockfile, "x;calc&", "a$(calc)`id`\"b", "c\u201D & calc & \u201C\u201Ed", "e\\");
        Assert.DoesNotMatch("[$`;\u201C\u201D\u201E\\\\]", commands);
        Assert.DoesNotContain("calc&", commands, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("npm", "package-lock.json", "large & calc", "1.0.1")]
    [InlineData("npm", "package-lock.json", "large", "1.0.1 & calc")]
    [InlineData("NuGet", "packages.lock.json", "large & calc", "1.0.1")]
    [InlineData("NuGet", "packages.config", "large", "1.0.1 & calc")]
    public async Task No_fix_command_is_given_for_a_name_or_version_that_is_not_plain(string ecosystem, string lockfile, string name, string fix)
    {
        var item = await FixItem("direct", lockfile, null, ecosystem, name, fix, "one");
        Assert.Empty(item.FixCommands);
        Assert.NotEmpty(item.Guidance);
    }

    [Theory]
    [InlineData("npm", "package-lock.json", "@scope/large.name_x", "1.0.1-beta.1+build.5")]
    [InlineData("NuGet", "packages.lock.json", "Large.Name_x-y", "1.0.1.2")]
    public async Task Ordinary_names_and_versions_keep_their_fix_command(string ecosystem, string lockfile, string name, string fix) =>
        Assert.Contains(fix, string.Join('\n', (await FixItem("direct", lockfile, null, ecosystem, name, fix, "one")).FixCommands), StringComparison.Ordinal);

    private sealed class CentralVersions(string path) : IManifestLocator
    {
        public ManifestHit? Declaration(string projectPath, string ecosystem, string name) => new(projectPath, 1);
        public bool DeclaresVersion(string projectPath, string name) => false;
        public string? CentralPackagesFile(string projectPath) => path;
        public ManifestHit? CentralVersion(string projectPath, string name) => new(path, 1);
        public ManifestHit? LockEntry(string lockPath, string name, string version) => null;
    }

    [Theory]
    [InlineData("direct")]
    [InlineData("transitive")]
    public async Task Central_package_file_is_quoted_in_fix_commands(string relationship)
    {
        const string path = "a & calc | b; c/Directory.Packages.props";
        var r = await FixReport(relationship, "packages.lock.json", null, "NuGet", "Large", "1.0.1", "one");
        var commands = ActionPlan.Build(r, new CentralVersions(path)).Items.Single().FixCommands;
        Assert.Contains(commands, c => c.StartsWith($"# \"{path}\" (Central", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Pull_request_comment_stays_short()
    {
        var md = MarkdownRenderer.RenderPrComment(await LargeReport());
        Assert.True(md.Length < 20_000, $"{md.Length} characters");
        Assert.Contains("`ADV-001` +10", md, StringComparison.Ordinal);
    }

    [Fact]
    public void Organization_index_lists_every_shared_package_and_repository()
    {
        var repos = Enumerable.Range(0, Many).Select(n => $"repository{n:000}").ToList();
        var none = new OrgCounts(0, 0, 0, 0, 0, 0, 0, 0);
        var html = OrgIndexRenderer.Render(new OrgSummary
        {
            GeneratedAt = "2026-12-25T00:00:00Z", Source = "s", Repos = [], Totals = none, History = [],
            Shared = [.. Enumerable.Range(0, Many).Select(n => new SharedPackage("npm", $"shared{n:000}", "1", "high", false, null, repos, 1))],
        });
        AssertAll(html, "shared");
        AssertAll(html, "repository");
    }
}
