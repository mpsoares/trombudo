using System.Text;
using System.Text.Json;
using Tromba.Org;

namespace Tromba.Tests.Org;

public sealed class OrgTests
{
    private static void W(string path, string content)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, content, new UTF8Encoding(false));
    }

    private static string Lock(string name, string ms, string lodash) => $$"""
        {
          "name": "{{name}}",
          "version": "1.0.0",
          "lockfileVersion": 3,
          "requires": true,
          "packages": {
            "": { "name": "{{name}}", "version": "1.0.0", "dependencies": { "ms": "^{{ms}}", "lodash": "^{{lodash}}" } },
            "node_modules/ms": { "version": "{{ms}}", "resolved": "https://registry.npmjs.org/ms/-/ms-{{ms}}.tgz" },
            "node_modules/lodash": { "version": "{{lodash}}", "resolved": "https://registry.npmjs.org/lodash/-/lodash-{{lodash}}.tgz" }
          }
        }
        """;

    private static void NpmRepo(string dir, string ms, string lodash)
    {
        var name = Path.GetFileName(dir);
        W(Path.Combine(dir, "package.json"), $$"""{ "name": "{{name}}", "version": "1.0.0", "dependencies": { "ms": "^{{ms}}", "lodash": "^{{lodash}}" } }""");
        W(Path.Combine(dir, "package-lock.json"), Lock(name, ms, lodash));
    }

    /// <summary>repos/alpha (ms + lodash vulnerable), repos/beta (lodash vulnerable), repos/docs (no inputs), plus advisories.</summary>
    private static (string Repos, string Adv, string Out) Setup()
    {
        var root = TestSupport.NewTempDir();
        var repos = Path.Combine(root, "repos");
        NpmRepo(Path.Combine(repos, "alpha"), "2.0.0", "4.17.20");
        NpmRepo(Path.Combine(repos, "beta"), "2.1.3", "4.17.20");
        W(Path.Combine(repos, "docs", "README.md"), "# docs");
        Directory.CreateDirectory(Path.Combine(repos, ".git"));
        var adv = Path.Combine(root, "adv");
        void A(string id, string name, string fixedIn, string vector) => W(Path.Combine(adv, id + ".json"),
            $$"""{"schema_version":"1.6.0","id":"{{id}}","modified":"2024-02-01T00:00:00Z","published":"2024-01-01T00:00:00Z","summary":"{{name}} issue","affected":[{"package":{"ecosystem":"npm","name":"{{name}}"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"{{fixedIn}}"}]}],"versions":[]}],"severity":[{"type":"CVSS_V3","score":"{{vector}}"}]}""");
        A("TEST-MS", "ms", "2.1.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L");
        A("TEST-LD", "lodash", "4.17.21", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H");
        return (repos, adv, Path.Combine(root, "out"));
    }

    private static Task<TestSupport.CliResult> Org(string repos, string adv, string outDir, params string[] extra) =>
        TestSupport.RunCli(["org", repos, "--output-dir", outDir, "--source", "local:" + adv, "--no-cache", .. extra]);

    [Fact]
    public async Task Filtered_org_output_keeps_a_full_baseline_for_the_next_run()
    {
        var (repos, adv, outDir) = Setup();
        var first = await Org(repos, adv, outDir, "--severity", "critical", "--fail-on", "none");
        Assert.True(first.ExitCode == 0, first.Stderr);
        var dir = Path.Combine(outDir, "repos", "alpha");
        Assert.False(Engine.Baseline.IsCompleteReport(Path.Combine(dir, "report.json")));
        var baseline = Path.Combine(dir, "last-complete-report.json");
        Assert.True(Engine.Baseline.IsCompleteReport(baseline));
        Assert.Equal(2, Engine.Baseline.Load(baseline).Count);
        await Org(repos, adv, outDir, "--fail-on", "none");
        using var doc = JsonDocument.Parse(File.ReadAllText(Path.Combine(dir, "report.json")));
        Assert.Equal(0, doc.RootElement.GetProperty("baselineSummary").GetProperty("new").GetInt32());
    }

    [Fact]
    public async Task First_run_writes_reports_summary_history_and_dashboard()
    {
        var (repos, adv, outDir) = Setup();
        var r = await Org(repos, adv, outDir, "--fail-on", "high");
        Assert.Equal(1, r.ExitCode);
        foreach (var f in new[] { "index.html", "org-summary.json", "history.json", "repos/alpha/report.json", "repos/alpha/report.html", "repos/beta/report.json", "repos/docs/report.json" })
        {
            Assert.True(File.Exists(Path.Combine(outDir, f)), f);
        }

        Assert.False(Directory.Exists(Path.Combine(outDir, "repos", ".git")));
        Assert.Contains("3 repositories, 3 findings", r.Stdout, StringComparison.Ordinal);

        using var doc = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(outDir, "org-summary.json")));
        var root = doc.RootElement;
        Assert.Equal(1, root.GetProperty("exitCode").GetInt32());
        Assert.Equal(3, root.GetProperty("totals").GetProperty("findings").GetInt32());
        var names = root.GetProperty("repos").EnumerateArray().Select(x => x.GetProperty("name").GetString()).ToList();
        Assert.Equal(["alpha", "beta", "docs"], names);
        Assert.Equal("empty", root.GetProperty("repos")[2].GetProperty("status").GetString());
        var shared = root.GetProperty("sharedPackages").EnumerateArray().Single();
        Assert.Equal("lodash", shared.GetProperty("name").GetString());
        Assert.Equal(["alpha", "beta"], shared.GetProperty("repos").EnumerateArray().Select(x => x.GetString()).ToList());

        var html = File.ReadAllText(Path.Combine(outDir, "index.html"));
        Assert.Contains("<a href=\"repos/alpha/report.html\">alpha</a>", html, StringComparison.Ordinal);
        Assert.Contains("Vulnerable packages shared across repositories", html, StringComparison.Ordinal);
        Assert.Contains("First run in this output folder", html, StringComparison.Ordinal);
        Assert.Contains(Tromba.Render.Brand.HeaderIcon(32), html, StringComparison.Ordinal);
        Assert.DoesNotContain("<script", html, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Second_run_diffs_against_previous_reports_and_draws_the_trend()
    {
        var (repos, adv, outDir) = Setup();
        Assert.Equal(1, (await Org(repos, adv, outDir, "--fail-on", "high")).ExitCode);
        NpmRepo(Path.Combine(repos, "alpha"), "2.1.1", "4.17.21");
        var r = await Org(repos, adv, outDir, "--fail-on", "high");
        Assert.Equal(1, r.ExitCode); // beta still fails
        Assert.Contains("1 findings (-2)", r.Stdout, StringComparison.Ordinal);

        using var doc = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(outDir, "org-summary.json")));
        var alpha = doc.RootElement.GetProperty("repos").EnumerateArray().Single(x => x.GetProperty("name").GetString() == "alpha");
        Assert.Equal("pass", alpha.GetProperty("status").GetString());
        Assert.Equal(2, alpha.GetProperty("resolved").GetInt32());
        Assert.Equal(0, alpha.GetProperty("new").GetInt32());
        Assert.Equal(3, doc.RootElement.GetProperty("previousTotals").GetProperty("findings").GetInt32());

        Assert.Equal(2, OrgHistory.Load(Path.Combine(outDir, "history.json")).Count);
        var html = File.ReadAllText(Path.Combine(outDir, "index.html"));
        Assert.Contains("Trend (last 2 runs)", html, StringComparison.Ordinal);
        Assert.Contains("-2 since last run", html, StringComparison.Ordinal);
        Assert.Contains("<polyline", html, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Keep_runs_caps_history_and_no_diff_skips_baselines()
    {
        var (repos, adv, outDir) = Setup();
        for (var i = 0; i < 3; i++)
        {
            await Org(repos, adv, outDir, "--keep-runs", "2", "--no-diff");
        }

        Assert.Equal(2, OrgHistory.Load(Path.Combine(outDir, "history.json")).Count);
        using var doc = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(outDir, "org-summary.json")));
        Assert.False(doc.RootElement.GetProperty("repos")[0].TryGetProperty("new", out _));
    }

    [Fact]
    public async Task One_broken_repository_does_not_stop_the_others()
    {
        var (repos, adv, outDir) = Setup();
        W(Path.Combine(repos, "beta", ".tromba/config.yaml"), "fail_on: [\n");
        var r = await Org(repos, adv, outDir);
        Assert.Equal(2, r.ExitCode);
        Assert.Contains("beta: error:", r.Stderr, StringComparison.Ordinal);
        Assert.True(File.Exists(Path.Combine(outDir, "repos/alpha/report.json")));
        using var doc = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(outDir, "org-summary.json")));
        var first = doc.RootElement.GetProperty("repos")[0];
        Assert.Equal("beta", first.GetProperty("name").GetString());
        Assert.Equal("error", first.GetProperty("status").GetString());
    }

    [Fact]
    public async Task Unreadable_history_is_an_error_and_is_left_untouched()
    {
        var (repos, adv, outDir) = Setup();
        W(Path.Combine(outDir, "history.json"), "{ not json");
        var r = await Org(repos, adv, outDir);
        Assert.Equal(2, r.ExitCode);
        Assert.Contains("unreadable history", r.Stderr, StringComparison.Ordinal);
        Assert.Equal("{ not json", File.ReadAllText(Path.Combine(outDir, "history.json")));
    }

    [Fact]
    public void List_file_supports_names_comments_and_relative_paths_and_rejects_duplicates()
    {
        var (repos, _, _) = Setup();
        var list = Path.Combine(repos, "..", "repos.txt");
        File.WriteAllText(list, "# org\nrepos/alpha\n\nB <x>=repos/beta\n");
        var r = OrgRepos.Resolve(list);
        Assert.Equal(["alpha", "B <x>"], r.Select(x => x.Name).ToList());
        Assert.Equal(["alpha", "b-x"], r.Select(x => x.Slug).ToList());

        File.WriteAllText(list, "repos/alpha\nALPHA=repos/beta\n");
        Assert.Throws<OrgInputException>(() => OrgRepos.Resolve(list));
        File.WriteAllText(list, "repos/missing\n");
        Assert.Throws<OrgInputException>(() => OrgRepos.Resolve(list));
    }

    [Fact]
    public async Task Names_are_escaped_in_the_dashboard()
    {
        var (repos, adv, outDir) = Setup();
        var list = Path.Combine(repos, "..", "repos.txt");
        File.WriteAllText(list, "<script>alert(1)</script>=repos/alpha\n");
        var r = await Org(list, adv, outDir, "--fail-on", "none");
        Assert.Equal(0, r.ExitCode);
        var html = File.ReadAllText(Path.Combine(outDir, "index.html"));
        Assert.DoesNotContain("<script", html, StringComparison.Ordinal);
        Assert.Contains("&lt;script&gt;alert(1)&lt;/script&gt;", html, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Output_dir_inside_the_repos_dir_is_not_scanned_as_a_repository()
    {
        var (repos, adv, _) = Setup();
        var outDir = Path.Combine(repos, "zz-report");
        await Org(repos, adv, outDir);
        var r = await Org(repos, adv, outDir, "--json");
        using var doc = JsonDocument.Parse(r.Stdout);
        Assert.DoesNotContain(doc.RootElement.GetProperty("repos").EnumerateArray(), x => x.GetProperty("name").GetString() == "zz-report");
    }

    [Theory]
    [InlineData("--baseline", "x.json")]
    [InlineData("--format", "json")]
    [InlineData("--parallel", "0")]
    [InlineData("--keep-runs", "x")]
    public async Task Usage_errors_exit_2(string flag, string value)
    {
        var (repos, adv, outDir) = Setup();
        var r = await Org(repos, adv, outDir, flag, value);
        Assert.Equal(2, r.ExitCode);
        Assert.False(Directory.Exists(outDir));
    }

    [Fact]
    public async Task Output_dir_is_required()
    {
        var (repos, _, _) = Setup();
        var r = await TestSupport.RunCli("org", repos);
        Assert.Equal(2, r.ExitCode);
        Assert.Contains("--output-dir is required", r.Stderr, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Failed_run_preserves_last_complete_baseline_for_subsequent_runs()
    {
        var (repos, adv, outDir) = Setup();

        // Run 1: complete scan establishes last-complete-report.json.
        var r1 = await Org(repos, adv, outDir, "--fail-on", "none");
        Assert.Equal(0, r1.ExitCode);
        var lastComplete = Path.Combine(outDir, "repos", "alpha", "last-complete-report.json");
        Assert.True(File.Exists(lastComplete));
        var completeSnapshot = File.ReadAllText(lastComplete);

        // Run 2: broken advisory source fails; baseline must record unconfirmed (not resolved) and preserve last-complete-report.json.
        var missingAdv = Path.Combine(TestSupport.NewTempDir(), "missing.json");
        var r2 = await Org(repos, missingAdv, outDir, "--fail-on", "none");
        Assert.Equal(2, r2.ExitCode);
        Assert.Equal(completeSnapshot, File.ReadAllText(lastComplete));
        using (var failedDoc = JsonDocument.Parse(File.ReadAllText(Path.Combine(outDir, "repos", "alpha", "report.json"))))
        {
            var bs = failedDoc.RootElement.GetProperty("baselineSummary");
            Assert.Equal(0, bs.GetProperty("resolved").GetInt32());
            Assert.True(bs.GetProperty("unconfirmed").GetInt32() > 0);
        }

        // Run 3: complete scan recovers and still diffs against Run 1 (0 new findings, not every finding marked new).
        var r3 = await Org(repos, adv, outDir, "--fail-on", "none", "--json");
        Assert.Equal(0, r3.ExitCode);
        using var recoveredDoc = JsonDocument.Parse(File.ReadAllText(Path.Combine(outDir, "repos", "alpha", "report.json")));
        var rbs = recoveredDoc.RootElement.GetProperty("baselineSummary");
        Assert.Equal(0, rbs.GetProperty("new").GetInt32());
        Assert.True(rbs.GetProperty("existing").GetInt32() > 0);
    }

    [Fact]
    public async Task First_failed_run_after_upgrade_migrates_existing_complete_report_before_overwriting()
    {
        var (repos, adv, outDir) = Setup();

        // Simulate a pre-upgrade installation: complete report.json exists, last-complete-report.json does not.
        var r1 = await Org(repos, adv, outDir, "--fail-on", "none");
        Assert.Equal(0, r1.ExitCode);
        var lastComplete = Path.Combine(outDir, "repos", "alpha", "last-complete-report.json");
        var reportPath = Path.Combine(outDir, "repos", "alpha", "report.json");
        var legacyComplete = File.ReadAllText(reportPath);
        File.Delete(lastComplete);
        Assert.False(File.Exists(lastComplete));

        // First post-upgrade run fails: must migrate legacy complete report.json before overwriting it.
        var missingAdv = Path.Combine(TestSupport.NewTempDir(), "missing.json");
        var r2 = await Org(repos, missingAdv, outDir, "--fail-on", "none");
        Assert.Equal(2, r2.ExitCode);
        Assert.True(File.Exists(lastComplete));
        Assert.Equal(legacyComplete, File.ReadAllText(lastComplete));

        // Recovery run must still receive the migrated complete baseline (not baseline=null).
        var r3 = await Org(repos, adv, outDir, "--fail-on", "none");
        Assert.Equal(0, r3.ExitCode);
        using var recoveredDoc = JsonDocument.Parse(File.ReadAllText(reportPath));
        Assert.True(recoveredDoc.RootElement.TryGetProperty("baselineSummary", out var bs));
        Assert.Equal(0, bs.GetProperty("new").GetInt32());
        Assert.True(bs.GetProperty("existing").GetInt32() > 0);
    }
}
