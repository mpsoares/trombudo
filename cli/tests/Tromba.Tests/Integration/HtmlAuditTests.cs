using System.Text.Json;
using Tromba.Config;
using Tromba.Render;
using Tromba.Engine;
using Tromba.Model;
using Tromba.Scanning;

namespace Tromba.Tests;

public sealed class HtmlAuditTests
{
    [Fact]
    public void Rule_attribution_preserves_aliases_first_match_locations_and_inclusive_utc_expiry()
    {
        var now = TestSupport.FixedNow.ToOffset(TimeSpan.FromHours(-8));
        var rules = new[] { -1, 0, 1, 30, 31 }.Select(days => new SuppressionRule
        {
            Id = "alias", Reason = "tested", Expires = TestSupport.FixedNow.AddDays(days).ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture),
        }).ToList();
        var f = new Finding
        {
            Package = new() { Name = "lib", ResolvedVersion = "1", Ecosystem = "npm" },
            Severity = SeverityInfo.Unknown,
            Advisory = new() { Id = "sample", Aliases = ["ALIAS"] },
            DependencyContext = new() { Relationship = "direct" },
            Locations = new[] { "a", "b" }.Select(path => new FindingLocation
            {
                ProjectPath = path, InventoryPath = path, Context = ".", DependencyContext = "direct",
            }).ToList(),
        };
        var outcome = Suppressions.Apply([f, f.ShallowClone()], rules, now);
        Assert.Empty(outcome.Active);
        Assert.Single(outcome.Expired);
        Assert.Equal(2, outcome.Suppressed.Count);
        Assert.Equal(["Expired", "Applied", "Unmatched", "Unmatched", "Unmatched"], outcome.Decisions.Select(d => d.Status));
        Assert.Equal([false, true, true, true, false], outcome.Decisions.Select(d => d.ExpiringSoon));
        Assert.Equal(4, outcome.Decisions[1].Matches.Sum(x => x.Locations.Count));
    }

    private static string ConfiguredRepo()
    {
        var repo = TestSupport.CopyToTemp(TestSupport.Mixed);
        File.WriteAllText(TestSupport.ProjectFile(repo, "suppressions.yaml"), """
            suppressions:
              - id: CVE-2021-23337
                package: npm:lodash
                kind: mitigated
                reason: "Risk <script>bad()</script> & ticket"
                author: "O'Brien"
                expires: "2026-02-01"
              - id: GHSA-35jh-r3h4-6jhm
                reason: "Second rule"
                expires: "2026-02-02"
              - id: OLD
                reason: "Retired"
                expires: "2026-01-01"
            """);
        return repo;
    }

    private static Task<TestSupport.CliResult> Scan(string path, params string[] args) =>
        TestSupport.RunCli(["scan", path, "--source", "local:" + TestSupport.Advisories, "--enrich", "none", .. args]);

    [Fact]
    public async Task Register_covers_whole_scan_and_escapes_metadata_even_with_display_filters()
    {
        var path = ConfiguredRepo();
        var output = Path.Combine(TestSupport.NewTempDir(), "audit.html");
        var audit = await Scan(path, "--format", "suppressions-html", "--severity", "critical");
        var scan = await Scan(path, "--format", "json", "--severity", "critical", "--emit", "suppressions-html=" + output);
        Assert.Equal(scan.ExitCode, audit.ExitCode);
        Assert.Equal(audit.Stdout, File.ReadAllText(output));
        Assert.DoesNotContain("suppressionDecisions", scan.Stdout, StringComparison.OrdinalIgnoreCase);
        foreach (var value in new[] { "Incomplete assessment", "Applied rules (1)", "Expired rules (1)", "Unmatched rules (1)",
            "npm:lodash", "lodash@4.17.20", "package-lock.json", "mitigated", "30 days left", "Not recorded",
            "my-lodash", "O&#39;Brien", "GHSA-35jh-r3h4-6jhm", "Risk &lt;script&gt;", "All packages", "Second rule", "Retired" })
            Assert.Contains(value, audit.Stdout, StringComparison.Ordinal);
        Assert.DoesNotContain("<script", audit.Stdout, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Failed_assessment_retains_config_and_empty_register_is_explicit()
    {
        var empty = TestSupport.NewTempDir();
        var report = await Scan(empty, "--format", "suppressions-html");
        Assert.Contains("No suppression rules configured", report.Stdout, StringComparison.Ordinal);
        File.Copy(TestSupport.ProjectFile(ConfiguredRepo(), "suppressions.yaml"), TestSupport.ProjectFile(empty, "suppressions.yaml"));
        var failed = await Scan(empty, "--format", "suppressions-html");
        Assert.Contains("Incomplete assessment", failed.Stdout, StringComparison.Ordinal);
        Assert.Contains("Unmatched rules (2)", failed.Stdout, StringComparison.Ordinal);
        Assert.Contains("Expired rules (1)", failed.Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Register_rejects_split_and_extra_json_retains_primary_format()
    {
        var repo = ConfiguredRepo();
        var invalid = await Scan(repo, "--split-by", "package", "--output-dir", TestSupport.NewTempDir(), "--format", "suppressions-html");
        Assert.Contains("--split-by does not support", invalid.Stderr, StringComparison.Ordinal);
        var path = Path.Combine(TestSupport.NewTempDir(), "scan.json");
        var audit = await Scan(repo, "--format", "suppressions-html", "--html-interactive", "--emit", "json=" + path);
        using var json = JsonDocument.Parse(File.ReadAllText(path));
        Assert.Equal("suppressions-html", json.RootElement.GetProperty("metadata").GetProperty("effectiveOptions").GetProperty("format").GetString());
        Assert.Contains("data-author='O&#39;Brien'", audit.Stdout, StringComparison.Ordinal);
        Assert.Contains("data-expiry='Due soon'", audit.Stdout, StringComparison.Ordinal);
        Assert.Contains("data-status='Unmatched'", audit.Stdout, StringComparison.Ordinal);
        Assert.Contains("data-scope='All packages'", audit.Stdout, StringComparison.Ordinal);
        Assert.DoesNotContain("<script>bad()", audit.Stdout, StringComparison.Ordinal);
        Assert.Contains("<script>", audit.Stdout, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("json")]
    [InlineData("sarif")]
    [InlineData("csv")]
    public async Task Interactive_extra_output_preserves_machine_results_and_exit_code(string format)
    {
        var path = Path.Combine(TestSupport.NewTempDir(), "findings.html");
        var repo = ConfiguredRepo();
        var normal = await Scan(repo, "--format", format);
        var mixed = await Scan(repo, "--format", format, "--html-interactive", "--emit", "html=" + path);
        Assert.Equal(normal.ExitCode, mixed.ExitCode);
        Assert.Equal(normal.Stdout, mixed.Stdout);
        var html = File.ReadAllText(path);
        foreach (var field in new[] { "<script>", "data-fact", "data-severity=", "data-kev='Not flagged'", "data-reachability='unknown'",
            "data-project=", "data-policy=", "data-mirror=", "data-baseline=", "data-fix=", "data-relationship=", "data-environment=" })
            Assert.Contains(field, html, StringComparison.Ordinal);
    }

    [Fact]
    public void License_filters_preserve_the_relationship_within_each_project()
    {
        var items = new[] { "production", "development" }.Select(project => new PackageOccurrence
        {
            Ecosystem = "npm", Name = "shared", ResolvedVersion = "1.0.0", ProjectPath = project,
            Context = ".", InventoryPath = "package-lock.json", IsDev = project == "development",
            DependencyContext = project == "production" ? "direct" : "transitive", RawLicense = "MIT",
        }).ToList();
        var summary = LicenseInventory.Build(items, [], false, null, captureLocations: true);
        var package = Assert.Single(summary.Packages);
        Assert.Equal(2, package.Locations.Count);
        Assert.Contains(new LicenseLocation("development", "transitive", true, false), package.Locations);
        Assert.Contains(new LicenseLocation("production", "direct", false, false), package.Locations);
    }

    [Fact]
    public void Combined_filters_have_distinct_evidence_per_location_and_advisory()
    {
        var b = new System.Text.StringBuilder();
        foreach (var severity in new[] { "critical", "low" })
        {
            var finding = new Finding
            {
                Package = new() { Ecosystem = "npm", Name = "package", ResolvedVersion = "1" },
                Severity = new() { Normalized = severity },
                Advisory = new() { Id = "id-" + severity },
                DependencyContext = new() { Relationship = "direct" },
                Locations = Enumerable.Range(1, 21).Select(i => new FindingLocation
                {
                    ProjectPath = "project-" + i, Context = ".", InventoryPath = "inventory",
                    IsDev = i == 21, DependencyContext = i == 21 ? "transitive" : "direct",
                }).ToList(),
            };
            HtmlUi.FindingFacts(b, finding, "");
        }

        var facts = b.ToString().Split("</span>", StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(42, facts.Length);
        Assert.Equal(2, facts.Count(row => row.Contains("data-project='project-21' data-alias='' data-relationship='transitive' data-environment='Development'", StringComparison.Ordinal)));
        Assert.Contains(facts, row => row.Contains("data-severity='low'", StringComparison.Ordinal) && row.Contains("id-low", StringComparison.Ordinal));
    }
    [Fact]
    public async Task Suppression_expiry_is_evaluated_after_midnight_like_the_license_exception()
    {
        var repo = TestSupport.CopyToTemp(TestSupport.Mixed);
        File.WriteAllText(TestSupport.ProjectFile(repo), """
            licenses:
              allow:
                - package: npm:lodash
                  expires: "2026-01-01"
            """);
        File.WriteAllText(TestSupport.ProjectFile(repo, "suppressions.yaml"), """
            suppressions:
              - id: CVE-2021-23337
                package: npm:lodash
                reason: "Accepted"
                expires: "2026-01-01"
            """);
        var calls = 0;
        var deps = new ScanDependencies
        {
            // The scan starts on the expiry day and evaluates on the next UTC day.
            Clock = () => calls++ == 0 ? new(2026, 1, 1, 23, 59, 59, TimeSpan.Zero) : new(2026, 1, 2, 0, 0, 1, TimeSpan.Zero),
            HttpHandler = TestSupport.Deps.HttpHandler,
            RestoreRunnerFactory = TestSupport.Deps.RestoreRunnerFactory,
        };
        var opts = Tromba.Cli.ArgParser.Parse(["scan", repo, "--source", "local:" + TestSupport.Advisories, "--enrich", "none", "--licenses", "--no-tui", "--no-cache"]).Options;
        var report = (await ScanPipeline.ExecuteAsync(opts, deps, _ => { }, TestContext.Current.CancellationToken)).Report;
        Assert.Null(report.SuppressedFindings);
        Assert.Single(report.ExpiredSuppressions!);
        Assert.Equal("Expired", Assert.Single(report.SuppressionDecisions).Status);
        Assert.Contains(report.Findings, f => f.Advisory.Id == "CVE-2021-23337" || f.Advisory.Aliases.Contains("CVE-2021-23337"));
        Assert.Single(report.Licenses!.ExpiredExceptions!);
    }

    [Fact]
    public void Ecosystem_filter_keeps_applied_expired_and_unmatched_scoped_rules()
    {
        var f = new Finding
        {
            Package = new() { Name = "lodash", ResolvedVersion = "4.17.20", Ecosystem = "npm" },
            Severity = SeverityInfo.Unknown,
            Advisory = new() { Id = "X" },
            DependencyContext = new() { Relationship = "direct" },
        };
        var rules = new[] { ("X", "2026-02-01"), ("X", "2026-01-01"), ("Y", "2026-02-01") }
            .Select(r => new SuppressionRule { Id = r.Item1, Package = "NPM:lodash", Reason = "r", Expires = r.Item2 }).ToList();
        var outcome = Suppressions.Apply([f], rules, TestSupport.FixedNow);
        Assert.Equal(["Applied", "Expired", "Unmatched"], outcome.Decisions.Select(d => d.Status));
        foreach (var decision in outcome.Decisions)
        {
            var b = new System.Text.StringBuilder();
            HtmlUi.RuleFacts(b, decision);
            Assert.Contains("data-ecosystem='npm'", b.ToString(), StringComparison.Ordinal);
        }
    }

    private static LicenseAuditReport LicenseReport(LicenseSummary summary, List<string> failOn) => new()
    {
        ToolVersion = "test", ScanTimestamp = "2026-01-02T03:04:05Z", TargetPath = ".", AssessmentStatus = "complete",
        PolicyStatus = "pass", Coverage = new(), Summary = summary, FailOnLicense = failOn,
    };

    private static PackageOccurrence Occurrence(string name, string project, string relationship, bool dev) => new()
    {
        Ecosystem = "npm", Name = name, ResolvedVersion = "1.0.0", ProjectPath = project, Context = ".",
        InventoryPath = "package-lock.json", IsDev = dev, DependencyContext = relationship, RawLicense = "MIT",
    };

    [Fact]
    public void License_html_lists_every_declaration_diagnostic()
    {
        var summary = LicenseInventory.Build([Occurrence("shared", "backend", "direct", false)], [], false, null, captureLocations: true);
        summary.CurationDiagnostics = [.. Enumerable.Range(0, 60).Select(i => $"diagnostic-{i:00}")];
        var html = LicenseReportRenderer.RenderHtml(LicenseReport(summary, []));
        Assert.All(summary.CurationDiagnostics, d => Assert.Contains($"<li>{d}</li>", html, StringComparison.Ordinal));
    }

    [Fact]
    public void License_html_shows_scope_per_project()
    {
        var summary = LicenseInventory.Build([Occurrence("shared", "backend", "direct", false), Occurrence("shared", "frontend", "transitive", true)],
            [], false, null, captureLocations: true);
        var html = LicenseReportRenderer.RenderHtml(LicenseReport(summary, []), interactive: true);
        Assert.Contains("backend · direct · Production", html, StringComparison.Ordinal);
        Assert.Contains("frontend · transitive · Development", html, StringComparison.Ordinal);
    }

    [Fact]
    public void Dev_packages_excluded_from_policy_are_not_reported_compliant_in_any_export()
    {
        var summary = LicenseInventory.Build([Occurrence("prod", "app", "direct", false), Occurrence("tool", "app", "direct", true)],
            ["strong-copyleft"], true, null, captureLocations: true);
        var report = LicenseReport(summary, ["strong-copyleft"]);
        var html = LicenseReportRenderer.RenderHtml(report, interactive: true);
        Assert.Single(System.Text.RegularExpressions.Regex.Matches(html, "data-status='compliant'"));
        Assert.Single(System.Text.RegularExpressions.Regex.Matches(html, "data-status='excluded'"));
        Assert.Contains("excluded (dev)", html, StringComparison.Ordinal);
        var csv = LicenseReportRenderer.Render(report, "csv");
        Assert.Equal(1, csv.Split('\n').Count(line => line.Contains(",compliant,", StringComparison.Ordinal)));
        Assert.Single(System.Text.RegularExpressions.Regex.Matches(LicenseReportRenderer.Render(report, "json"), "\"policyStatus\":\\s*\"compliant\""));
        Assert.Single(System.Text.RegularExpressions.Regex.Matches(LicenseReportRenderer.Render(report, "json"), "\"policyStatus\":\\s*\"excluded\""));
    }
}
