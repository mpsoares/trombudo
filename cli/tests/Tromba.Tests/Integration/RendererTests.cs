using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Web;
using Tromba.Cli;
using Tromba.Model;
using Tromba.Render;
using Tromba.Scanning;

namespace Tromba.Tests;

/// <summary>markdown, action-md, html, sarif, csv, cyclonedx-json and split work-item reports (offline: local: source, mocked intel).</summary>
public sealed class RendererTests
{
    private static string Src => "local:" + TestSupport.Advisories;

    private static readonly string[] Formats = ["markdown", "action-md", "html", "sarif", "csv", "cyclonedx-json"];

    private static string CleanRepo()
    {
        var dir = TestSupport.CopyToTemp(TestSupport.Mixed);
        Directory.Delete(Path.Combine(dir, "broken"), recursive: true);
        return dir;
    }

    /// <summary>Advisory copy whose lodash record carries markup, a formula payload and a javascript: reference.</summary>
    private static string HostileAdvisories()
    {
        var dir = TestSupport.CopyToTemp(TestSupport.Advisories);
        var path = Path.Combine(dir, "npm", "lodash.json");
        var node = JsonNode.Parse(File.ReadAllText(path))!;
        node["summary"] = "=HYPERLINK(\"x\") <script>alert(1)</script> | *bold* `tick`";
        node["references"] = new JsonArray(new JsonObject { ["type"] = "ADVISORY", ["url"] = "javascript:alert(1)" });
        File.WriteAllText(path, node.ToJsonString());
        return dir;
    }

    private static MockHttpHandler Intel() => new(r => r.Uri.Host switch
    {
        "www.cisa.gov" => MockHttpHandler.Json(EnricherTests.KevFeed),
        "api.first.org" => MockHttpHandler.Json(EnricherTests.Epss(HttpUtility.ParseQueryString(r.Uri.Query)["cve"]!.Split(',').Select(c => (c, (object)"0.5", (object)"0.9")).ToArray())),
        _ => throw new InvalidOperationException("unexpected host " + r.Uri.Host),
    });

    private static async Task<TestSupport.CliResult> Run(MockHttpHandler? h, params string[] args)
    {
        var deps = h is null ? TestSupport.Deps : new ScanDependencies { Clock = () => TestSupport.FixedNow, HttpHandler = h, Delay = (_, _) => Task.CompletedTask };
        var stdout = new StringWriter { NewLine = "\n" };
        var stderr = new StringWriter { NewLine = "\n" };
        var code = await CliApp.RunAsync(args, stdout, stderr, stdoutIsTerminal: false, deps, TestContext.Current.CancellationToken);
        return new TestSupport.CliResult(code, stdout.ToString(), stderr.ToString());
    }

    private static Task<TestSupport.CliResult> Offline(string repo, string format, params string[] extra) =>
        Run(null, ["scan", repo, "--source", Src, "--enrich", "none", "--format", format, .. extra]);

    private static async Task<ScanOutcome> Scan(string repo, string src, params string[] extra)
    {
        var p = ArgParser.Parse(["scan", repo, "--source", src, "--enrich", "none", .. extra]);
        return await ScanPipeline.ExecuteAsync(p.Options, TestSupport.Deps, _ => { }, TestContext.Current.CancellationToken);
    }

    [Theory]
    [InlineData("partial")]
    [InlineData("failed")]
    public async Task Incomplete_full_reports_cannot_be_used_for_new_only_gates(string status)
    {
        var path = Path.Combine(TestSupport.NewTempDir(), "baseline.json");
        var scan = status == "partial"
            ? await Offline(TestSupport.Mixed, "json", "--report-scope", "full")
            : await Run(null, "scan", CleanRepo(), "--source", "local:" + path, "--enrich", "none", "--report-scope", "full", "--format", "json");
        Assert.Equal(2, scan.ExitCode);
        using var doc = JsonDocument.Parse(scan.Stdout);
        Assert.Equal(status, doc.RootElement.GetProperty("assessmentStatus").GetString());
        Assert.Equal("full", doc.RootElement.GetProperty("metadata").GetProperty("reportView").GetProperty("kind").GetString());
        File.WriteAllText(path, scan.Stdout);
        Assert.False(Engine.Baseline.IsCompleteReport(path));
        var rejected = await Offline(CleanRepo(), "json", "--baseline", path, "--fail-on-new-only");
        Assert.Equal(2, rejected.ExitCode);
        Assert.Empty(rejected.Stdout);
        Assert.Contains("assessmentStatus must be complete", rejected.Stderr, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Current_and_full_exports_share_a_gate_and_only_full_can_be_a_baseline()
    {
        var repo = CleanRepo();
        var path = Path.Combine(TestSupport.NewTempDir(), "baseline.json");
        var current = await Offline(repo, "json", "--severity", "low", "--filter-affects-policy");
        Assert.Equal(0, current.ExitCode);
        using var filtered = JsonDocument.Parse(current.Stdout);
        var meta = filtered.RootElement.GetProperty("metadata");
        var view = meta.GetProperty("reportView");
        Assert.Equal("filtered", view.GetProperty("kind").GetString());
        Assert.Equal(1, view.GetProperty("visible").GetInt32());
        Assert.Equal(8, view.GetProperty("total").GetInt32());
        Assert.Equal("severity=low", view.GetProperty("filters")[0].GetString());
        var gate = meta.GetProperty("policyDecision");
        Assert.Equal("scan-filters", gate.GetProperty("scope").GetString());
        Assert.Equal(1, gate.GetProperty("inputFindings").GetInt32());
        File.WriteAllText(path, current.Stdout);
        Assert.False(Engine.Baseline.IsCompleteReport(path));
        var rejected = await Offline(repo, "json", "--baseline", path);
        Assert.Equal(2, rejected.ExitCode);
        Assert.Contains("--report-scope full", rejected.Stderr, StringComparison.Ordinal);

        var full = await Offline(repo, "json", "--severity", "low", "--filter-affects-policy", "--report-scope", "full");
        Assert.Equal(0, full.ExitCode);
        using var all = JsonDocument.Parse(full.Stdout);
        var fullMeta = all.RootElement.GetProperty("metadata");
        Assert.Equal("full", fullMeta.GetProperty("reportView").GetProperty("kind").GetString());
        Assert.Equal(8, all.RootElement.GetProperty("findings").GetArrayLength());
        Assert.Equal(gate.GetRawText(), fullMeta.GetProperty("policyDecision").GetRawText());
        Assert.Equal(meta.GetProperty("assessmentId").GetString(), fullMeta.GetProperty("assessmentId").GetString());
        File.WriteAllText(path, full.Stdout);
        Assert.True(Engine.Baseline.IsCompleteReport(path));
        Assert.Equal(8, Engine.Baseline.Load(path).Count);
        Assert.Equal(2, (await Offline(repo, "json", "--report-scope", "bogus")).ExitCode);
    }

    [Fact]
    public async Task Policy_reasons_and_scope_reconcile_across_reports_and_splits()
    {
        var repo = CleanRepo();
        // The two blocking highs bypass the critical-only view so every cause of the failure is listed.
        var outcome = await Scan(repo, Src, "--severity", "critical", "--min-coverage", "100");
        var report = outcome.Report;
        var gate = report.Metadata.PolicyDecision!;
        Assert.Equal("all-active", gate.Scope);
        Assert.Equal(4, gate.BlockingFindings);
        Assert.Equal(8, gate.InputFindings);
        Assert.Equal(report.PolicyStatus, gate.Status);
        Assert.Contains(gate.Reasons, r => r.Code == "coverage" && r.Count == 1);
        Assert.Contains(gate.Reasons, r => r.Code == "severity" && r.Count == 4);
        foreach (var fmt in new[] { "table", "markdown", "action-md", "pr-comment", "html" })
        {
            var text = Encoding.UTF8.GetString(ReportFormats.Render(report, fmt, new RenderSettings { MaxWidth = 0 }));
            Assert.Contains("4 of 8 active findings", text, StringComparison.Ordinal);
            Assert.Contains("4 blocking out of 8", text, StringComparison.Ordinal);
            Assert.Contains("Severity high or higher (4)", text, StringComparison.Ordinal);
            Assert.Contains("below 100%", text, StringComparison.Ordinal);
            Assert.Contains(report.Metadata.AssessmentId!, text, StringComparison.Ordinal);
            if (fmt == "pr-comment") Assert.Contains("**4 findings** in 4 packages", text, StringComparison.Ordinal);
            if (fmt == "action-md") Assert.Contains("| 4 | 2 | 2 | 0 | 0 | 0 |", text, StringComparison.Ordinal);
        }

        var split = SplitReports.Scoped(report, "web", [report.Findings[0]]);
        Assert.Equal("split", split.Metadata.ReportView!.Kind);
        Assert.Equal(8, split.Metrics.TotalFindings);
        Assert.Equal("filtered", report.Metadata.ReportView!.Kind);
        Assert.Same(gate, split.Metadata.PolicyDecision);
        var path = Path.Combine(TestSupport.NewTempDir(), "split.json");
        File.WriteAllBytes(path, JsonReport.Serialize(split));
        Assert.Throws<Engine.BaselineException>(() => Engine.Baseline.Load(path));
    }

    [Fact]
    public async Task Provider_evidence_preserves_individual_failures_and_zero_result_lookups()
    {
        var valid = TestSupport.NewTempDir();
        File.WriteAllText(Path.Combine(valid, "empty.json"), "[]");
        var invalid = Path.Combine(TestSupport.NewTempDir(), "missing.json");
        var scan = await Scan(CleanRepo(), "local:" + valid, "--source", "local:" + invalid);
        Assert.Equal(AssessmentStatuses.Partial, scan.Report.AssessmentStatus);
        var sources = scan.Report.Metadata.Providers;
        Assert.Equal(2, sources.Count);
        Assert.Contains(sources, s => s.Status == "complete" && s.CacheHits == 0);
        Assert.Contains(sources, s => s.Status == "failed" && s.Name.Contains("missing.json", StringComparison.Ordinal));
        Assert.All(sources, s => Assert.Equal(scan.Report.Metadata.ScanTimestamp, s.CheckedAt));
    }

    [Fact]
    public async Task Every_format_is_deterministic_and_output_file_matches_stdout()
    {
        var repo = CleanRepo();
        var outDir = TestSupport.NewTempDir();
        foreach (var f in Formats)
        {
            var a = await Offline(repo, f);
            var b = await Offline(repo, f);
            Assert.Equal(1, a.ExitCode); // high findings fail the default policy
            Assert.DoesNotContain("error:", a.Stderr, StringComparison.Ordinal);
            Assert.False(string.IsNullOrWhiteSpace(a.Stdout), f);
            Assert.Equal(a.Stdout, b.Stdout);

            var file = Path.Combine(outDir, "r." + f);
            var c = await Offline(repo, f, "--output", file);
            Assert.Equal("", c.Stdout);
            var bytes = File.ReadAllBytes(file);
            Assert.False(bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF, f + " must not have a BOM");
            Assert.Equal(a.Stdout, Encoding.UTF8.GetString(bytes));
        }
    }

    [Theory]
    [InlineData("md", "markdown")]
    [InlineData("cyclonedx", "cyclonedx-json")]
    [InlineData("SARIF", "sarif")]
    public void Format_aliases_normalize(string given, string expected)
    {
        Assert.Equal(expected, ArgParser.Parse(["scan", "--format", given]).Options.Format);
    }

    [Fact]
    public async Task Sarif_is_valid_2_1_0_with_indexed_rules_levels_and_hashed_artifacts()
    {
        var r = await Offline(CleanRepo(), "sarif");
        var root = JsonDocument.Parse(r.Stdout).RootElement;
        Assert.Equal("2.1.0", root.GetProperty("version").GetString());
        var run = root.GetProperty("runs")[0];
        var rules = run.GetProperty("tool").GetProperty("driver").GetProperty("rules").EnumerateArray().Select(x => x.GetProperty("id").GetString()!).ToList();
        Assert.Equal(rules.Order(StringComparer.Ordinal), rules);
        Assert.Equal(rules.Count, rules.Distinct(StringComparer.Ordinal).Count());

        var results = run.GetProperty("results").EnumerateArray().ToList();
        Assert.Equal(8, results.Count);
        foreach (var res in results)
        {
            Assert.Equal(res.GetProperty("ruleId").GetString(), rules[res.GetProperty("ruleIndex").GetInt32()]);
            Assert.NotEmpty(res.GetProperty("locations").EnumerateArray());
            Assert.StartsWith(res.GetProperty("ruleId").GetString()! + "|", res.GetProperty("partialFingerprints").GetProperty("trombaFinding/v1").GetString(), StringComparison.Ordinal);
        }

        string Level(string id) => results.First(x => x.GetProperty("ruleId").GetString() == id).GetProperty("level").GetString()!;
        Assert.Equal("error", Level("GHSA-ghhp-997w-qr28"));
        Assert.Equal("error", Level("GHSA-5crp-9r3c-p9vr"));
        Assert.Equal("warning", Level("GHSA-sqlc-0000-0000"));
        Assert.Equal("note", Level("GHSA-fa00-0000-0000"));
        Assert.Equal("note", Level("GHSA-legacy-0000-0000"));

        var rule = run.GetProperty("tool").GetProperty("driver").GetProperty("rules").EnumerateArray().Single(x => x.GetProperty("id").GetString() == "GHSA-ghhp-997w-qr28");
        Assert.Equal("9.8", rule.GetProperty("properties").GetProperty("security-severity").GetString());

        var artifacts = run.GetProperty("artifacts").EnumerateArray().ToList();
        Assert.Equal(7, artifacts.Count);
        Assert.All(artifacts, a => Assert.Matches("^[0-9a-f]{64}$", a.GetProperty("hashes").GetProperty("sha-256").GetString()));
    }

    [Fact]
    public async Task Csv_has_stable_columns_crlf_quoting_and_formula_guard()
    {
        var clean = await Offline(CleanRepo(), "csv");
        var lines = clean.Stdout.Split("\r\n");
        Assert.Equal("", lines[^1]); // CRLF-terminated
        Assert.StartsWith("severity,cvss_score,ecosystem,package,version,", lines[0], StringComparison.Ordinal);
        Assert.Equal(1 + 8, lines.Length - 1);
        Assert.DoesNotContain('\n', clean.Stdout.Replace("\r\n", "", StringComparison.Ordinal));
        Assert.Contains(",npm,@babel/traverse,7.22.0,", clean.Stdout, StringComparison.Ordinal); // scoped npm names are not mangled

        var hostile = await Run(null, "scan", CleanRepo(), "--source", "local:" + HostileAdvisories(), "--enrich", "none", "--format", "csv");
        var row = hostile.Stdout.Split("\r\n").Single(l => l.Contains(",lodash,", StringComparison.Ordinal));
        Assert.EndsWith(",\"'=HYPERLINK(\"\"x\"\") <script>alert(1)</script> | *bold* `tick`\"", row, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("=1+1", "'=1+1")]
    [InlineData("-5", "-5")]
    [InlineData("+cmd", "'+cmd")]
    [InlineData("@SUM(A1)", "'@SUM(A1)")]
    [InlineData("@scope/pkg", "@scope/pkg")]
    [InlineData("a,b", "\"a,b\"")]
    [InlineData("say \"hi\"", "\"say \"\"hi\"\"\"")]
    [InlineData("\tx", "'\tx")]
    public void Csv_field_encoding(string input, string expected) => Assert.Equal(expected, CsvRenderer.Field(input));

    [Theory]
    [InlineData("npm", "@babel/traverse", "7.22.0", "pkg:npm/%40babel/traverse@7.22.0")]
    [InlineData("npm", "lodash", "4.17.20", "pkg:npm/lodash@4.17.20")]
    [InlineData("NuGet", "Newtonsoft.Json", "13.0.1", "pkg:nuget/Newtonsoft.Json@13.0.1")]
    [InlineData("NuGet", "Pkg", "1.0.0-beta+build", "pkg:nuget/Pkg@1.0.0-beta%2Bbuild")]
    public void Purls_follow_package_url_spec(string eco, string name, string version, string expected) =>
        Assert.Equal(expected, CycloneDxRenderer.Purl(eco, name, version));

    [Fact]
    public async Task CycloneDx_serial_number_is_schema_valid_deterministic_and_content_bound()
    {
        // actions/attest (SBOM attestation) requires bomFormat + specVersion + serialNumber.
        var repo = CleanRepo();
        var a = await Offline(repo, "cyclonedx");
        var b = await Offline(repo, "cyclonedx");
        var serial = JsonDocument.Parse(a.Stdout).RootElement.GetProperty("serialNumber").GetString()!;
        Assert.Matches("^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$", serial); // CycloneDX pattern
        Assert.Equal(a.Stdout, b.Stdout);
        Assert.NotEqual(CycloneDxRenderer.ContentSerial("x"), CycloneDxRenderer.ContentSerial("y"));

        var other = await Offline(repo, "cyclonedx", "--ecosystem", "npm");
        Assert.NotEqual(serial, JsonDocument.Parse(other.Stdout).RootElement.GetProperty("serialNumber").GetString());
    }

    [Fact]
    public async Task CycloneDx_lists_sorted_unique_components_with_resolvable_edges()
    {
        var r = await Offline(CleanRepo(), "cyclonedx");
        var root = JsonDocument.Parse(r.Stdout).RootElement;
        Assert.Equal("CycloneDX", root.GetProperty("bomFormat").GetString());
        Assert.Equal("1.6", root.GetProperty("specVersion").GetString());
        var purls = root.GetProperty("components").EnumerateArray().Select(c => c.GetProperty("purl").GetString()!).ToList();
        Assert.Equal(purls.Order(StringComparer.Ordinal), purls);
        Assert.Equal(purls.Count, purls.Distinct(StringComparer.Ordinal).Count());
        Assert.Contains("pkg:npm/%40babel/traverse@7.22.0", purls);
        Assert.Contains("pkg:nuget/System.Text.Encodings.Web@4.5.0", purls);

        var refs = root.GetProperty("components").EnumerateArray().Select(c => c.GetProperty("bom-ref").GetString()!).Append("root").ToHashSet(StringComparer.Ordinal);
        var deps = root.GetProperty("dependencies").EnumerateArray().ToList();
        Assert.Contains(deps, d => d.GetProperty("ref").GetString() == "root");
        foreach (var d in deps)
        {
            Assert.Contains(d.GetProperty("ref").GetString()!, refs);
            if (d.TryGetProperty("dependsOn", out var on))
            {
                Assert.All(on.EnumerateArray(), x => Assert.Contains(x.GetString()!, refs));
            }
        }

        var dev = root.GetProperty("components").EnumerateArray().Single(c => c.GetProperty("purl").GetString() == "pkg:npm/%40babel/traverse@7.22.0");
        Assert.Contains(dev.GetProperty("properties").EnumerateArray(), p => p.GetProperty("name").GetString() == "tromba:dev" && p.GetProperty("value").GetString() == "true");
    }

    [Fact]
    public async Task Human_formats_escape_untrusted_text_and_drop_unsafe_urls()
    {
        var repo = CleanRepo();
        var src = "local:" + HostileAdvisories();
        foreach (var f in new[] { "markdown", "action-md", "html" })
        {
            var r = await Run(null, "scan", repo, "--source", src, "--enrich", "none", "--format", f);
            Assert.Equal(1, r.ExitCode);
            Assert.DoesNotContain("javascript:", r.Stdout, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotMatch(@"(?i)(?<!\\)<script", r.Stdout); // markdown shows it escaped (\<script\>)
        }

        var html = (await Run(null, "scan", repo, "--source", src, "--enrich", "none", "--format", "html")).Stdout;
        Assert.Contains("&lt;script&gt;alert(1)&lt;/script&gt;", html, StringComparison.Ordinal);
        var interactive = (await Run(null, "scan", repo, "--source", src, "--enrich", "none", "--format", "html", "--html-interactive")).Stdout;
        Assert.Contains("All advisories and locations", interactive, StringComparison.Ordinal);
        Assert.Contains("<p class=\"note\">Filters match individual findings", interactive, StringComparison.Ordinal); // inside the JS-revealed #tools
        Assert.DoesNotContain("javascript:", interactive, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("<script>alert", interactive, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("&lt;script&gt;alert(1)&lt;/script&gt;", interactive, StringComparison.Ordinal);
        Assert.StartsWith("<!DOCTYPE html>", html, StringComparison.Ordinal);
        Assert.Contains("<summary>Remediation Queue", html, StringComparison.Ordinal);
        Assert.Contains(Tromba.Render.Brand.HeaderIcon(32), html, StringComparison.Ordinal);
        Assert.Contains(Tromba.Render.Brand.FaviconLink, html, StringComparison.Ordinal);

        var md = (await Run(null, "scan", repo, "--source", src, "--enrich", "none", "--format", "markdown")).Stdout;
        Assert.Contains("\\<script\\>", md, StringComparison.Ordinal);
        Assert.Contains("\\| \\*bold\\*", md, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Html_leads_with_the_verdict_links_the_queue_and_names_coverage_gaps()
    {
        var html = (await Offline(TestSupport.CopyToTemp(TestSupport.Mixed), "html")).Stdout;
        Assert.Contains(">POLICY FAIL</span>", html, StringComparison.Ordinal);
        Assert.Contains("href=\"#item-1\"", html, StringComparison.Ordinal);
        Assert.Contains("id=\"item-1\"", html, StringComparison.Ordinal);
        Assert.Contains("<code>broken/package.json</code> (failed)", html, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Action_md_is_one_risk_ordered_queue_with_global_ranks()
    {
        var r = await Run(Intel(), "scan", CleanRepo(), "--source", Src, "--enrich", "kev", "--format", "action-md");
        var md = r.Stdout;
        Assert.DoesNotContain("Quick Wins —", md, StringComparison.Ordinal); // no fix-type sections any more
        Assert.Contains("## Remediation Queue (highest risk first)", md, StringComparison.Ordinal);
        Assert.Contains("[P0 · CRITICAL 9.8] `System.Text.Encodings.Web` `4.5.0` → `>= 4.5.1` (PATCH PIN)", md, StringComparison.Ordinal); // transitive fixable: a tagged pin, not "unfixable"
        // KEV lifts a high to P0 and above a non-KEV critical.
        var lodashRank = int.Parse(System.Text.RegularExpressions.Regex.Match(md, @"### #(\d+) \[P0 · HIGH 7\.2 · CISA KEV\] `lodash`").Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture);
        var stewRank = int.Parse(System.Text.RegularExpressions.Regex.Match(md, @"### #(\d+) \[P0 · CRITICAL 9\.8\] `System\.Text\.Encodings\.Web`").Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture);
        Assert.True(lodashRank < stewRank);
        Assert.Contains("[P1 · HIGH 7.5] `Newtonsoft.Json` `12.0.1` → `>= 13.0.1` (MAJOR UPGRADE)", md, StringComparison.Ordinal);
        Assert.Contains("[P2 · MEDIUM 5.3] `Microsoft.Data.SqlClient`", md, StringComparison.Ordinal);
        Assert.Contains("no published fix", md, StringComparison.Ordinal);
        Assert.Contains("**1 advisory**", md, StringComparison.Ordinal);
        Assert.Contains("dotnet add \"src/Api/Api.csproj\" package Newtonsoft.Json --version 13.0.1", md, StringComparison.Ordinal);
        Assert.Contains("Definition of Done", md, StringComparison.Ordinal);

        // Ranks are global and strictly increasing down the document; priorities never go back up.
        var heads = System.Text.RegularExpressions.Regex.Matches(md, @"^### #(\d+) \[(P\d)", System.Text.RegularExpressions.RegexOptions.Multiline);
        Assert.Equal(Enumerable.Range(1, heads.Count), heads.Select(h => int.Parse(h.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture)));
        var pri = heads.Select(h => h.Groups[2].Value).ToList();
        Assert.Equal(pri.Order(StringComparer.Ordinal), pri);
    }

    [Fact]
    public async Task Quick_win_counts_agree_across_table_action_md_and_json()
    {
        var repo = CleanRepo();
        var json = await Run(null, "scan", repo, "--source", Src, "--enrich", "none", "--format", "json", "--fail-on", "none");
        using var doc = System.Text.Json.JsonDocument.Parse(json.Stdout);
        var quickWinFindings = doc.RootElement.GetProperty("metrics").GetProperty("quickWinFindings").GetInt32();
        var md = (await Run(null, "scan", repo, "--source", Src, "--enrich", "none", "--format", "action-md", "--fail-on", "none")).Stdout;
        var table = (await Run(null, "scan", repo, "--source", Src, "--enrich", "none", "--format", "table", "--fail-on", "none", "--no-color")).Stdout;

        // The clean fixture has one finding per package, so package and finding counts must coincide.
        Assert.Equal(5, quickWinFindings);
        Assert.Contains("`5` quick wins (patch/minor), `1` major upgrade, `2` without a published fix; `3` of the fixable ones are transitive", md, StringComparison.Ordinal);
        Assert.Contains("quick-wins 5", table, StringComparison.Ordinal);
        Assert.Equal(5, System.Text.RegularExpressions.Regex.Matches(md, @"\| (patch|minor) (upgrade|pin) \|").Count);
    }

    [Fact]
    public async Task Gate_blockers_below_min_severity_stay_visible_in_every_format()
    {
        // lodash is a KEV-listed high: --min-severity critical hides it, yet --fail-on-kev fails the gate on it.
        var repo = CleanRepo();
        string[] args = ["scan", repo, "--source", Src, "--enrich", "kev", "--min-severity", "critical", "--fail-on", "none", "--fail-on-kev"];
        var json = await Run(Intel(), [.. args, "--format", "json"]);
        Assert.Equal(1, json.ExitCode);
        using var doc = System.Text.Json.JsonDocument.Parse(json.Stdout);
        var findings = doc.RootElement.GetProperty("findings").EnumerateArray().ToList();
        var lodash = Assert.Single(findings, f => f.GetProperty("package").GetProperty("name").GetString() == "lodash");
        Assert.True(lodash.GetProperty("belowSeverityFilter").GetBoolean());
        Assert.DoesNotContain(findings, f => f.GetProperty("package").GetProperty("name").GetString() == "Newtonsoft.Json"); // non-blocking high stays filtered
        Assert.All(findings.Where(f => f.GetProperty("severity").GetProperty("normalized").GetString() == "critical"), f => Assert.False(f.TryGetProperty("belowSeverityFilter", out _)));
        var kev = findings.Count(f => f.TryGetProperty("threatIntel", out var ti) && ti.GetProperty("knownExploited").GetBoolean());
        Assert.Equal(kev, doc.RootElement.GetProperty("metrics").GetProperty("knownExploitedFindings").GetInt32());

        var md = (await Run(Intel(), [.. args, "--format", "markdown"])).Stdout;
        Assert.Contains("`lodash`", md, StringComparison.Ordinal);
        Assert.Contains("BELOW FILTER, FAILS GATE", md, StringComparison.Ordinal);
        var pr = (await Run(Intel(), [.. args, "--format", "pr-comment"])).Stdout;
        Assert.Contains($"**{kev} CISA KEV**", pr, StringComparison.Ordinal);
        Assert.Contains("BELOW FILTER, FAILS GATE", pr, StringComparison.Ordinal);
        var html = (await Run(Intel(), [.. args, "--format", "html"])).Stdout;
        Assert.Contains("BELOW FILTER, FAILS GATE", html, StringComparison.Ordinal);
        Assert.Contains(">lodash</a>", html, StringComparison.Ordinal);
        using var sarif = System.Text.Json.JsonDocument.Parse((await Run(Intel(), [.. args, "--format", "sarif"])).Stdout);
        Assert.Contains(sarif.RootElement.GetProperty("runs")[0].GetProperty("results").EnumerateArray(),
            r => r.GetProperty("properties").GetProperty("package").GetString() == "lodash" && r.GetProperty("properties").GetProperty("belowSeverityFilter").GetBoolean());
    }

    [Fact]
    public async Task Pr_comment_leads_with_verdict_and_caps_the_queue()
    {
        var r = await Run(Intel(), "scan", CleanRepo(), "--source", Src, "--enrich", "kev", "--format", "pr-comment");
        Assert.Equal(1, r.ExitCode);
        var md = r.Stdout;
        Assert.StartsWith("### tromba: policy **FAIL** (fail-on `high`)", md, StringComparison.Ordinal);
        Assert.Matches(@"\*\*8 findings\*\* in 8 packages: 2 critical · 2 high · 2 medium · 1 low · 1 unknown · \*\*\d+ CISA KEV\*\*", md);
        Assert.Contains("#### Top actions", md, StringComparison.Ordinal);
        Assert.Contains("<details><summary>Remaining 3 actions</summary>", md, StringComparison.Ordinal);
        Assert.DoesNotContain("Baseline:", md, StringComparison.Ordinal);
        Assert.DoesNotContain("...and", md, StringComparison.Ordinal);
        var top = md[..md.IndexOf("<details>", StringComparison.Ordinal)];
        Assert.Equal(5, System.Text.RegularExpressions.Regex.Matches(top, @"^\| \d+ \|", System.Text.RegularExpressions.RegexOptions.Multiline).Count);
        Assert.True(md.Split('\n').Length <= 60, "PR comment must stay within its line budget");
    }

    [Fact]
    public async Task Pr_comment_shows_baseline_new_and_resolved()
    {
        var repo = CleanRepo();
        var first = await Run(null, "scan", repo, "--source", Src, "--enrich", "none", "--format", "json", "--fail-on", "none");
        var baseline = System.Text.Json.Nodes.JsonNode.Parse(first.Stdout)!.AsObject();
        var findings = baseline["findings"]!.AsArray();
        findings.Remove(findings.Single(f => f!["advisory"]!["id"]!.GetValue<string>() == "GHSA-35jh-r3h4-6jhm"));
        var gone = System.Text.Json.Nodes.JsonNode.Parse(findings[0]!.ToJsonString())!;
        gone["advisory"]!["id"] = "GHSA-gone-0000-0000";
        gone["advisory"]!["aliases"] = new System.Text.Json.Nodes.JsonArray();
        findings.Add(gone);
        var basePath = Path.Combine(TestSupport.NewTempDir(), "base.json");
        File.WriteAllText(basePath, baseline.ToJsonString());

        var md = (await Run(null, "scan", repo, "--source", Src, "--enrich", "none", "--format", "pr-comment", "--baseline", basePath, "--fail-on", "none")).Stdout;
        Assert.StartsWith("### tromba: policy **PASS** (fail-on `none`)", md, StringComparison.Ordinal);
        Assert.Contains("Baseline: **1 new** · 7 existing · 1 resolved", md, StringComparison.Ordinal);
        Assert.Contains("#### New in this change (1)", md, StringComparison.Ordinal);
        Assert.Contains("| HIGH 7.2 | `lodash@4.17.20` (npm) | `GHSA-35jh-r3h4-6jhm` | `>= 4.17.21` |", md, StringComparison.Ordinal);
        Assert.Contains("#### Resolved (1)", md, StringComparison.Ordinal);
        Assert.Contains("~~`GHSA-gone-0000-0000`", md, StringComparison.Ordinal);
        Assert.Contains("| 4 | **P1** HIGH 7.2 · NEW | `lodash`", md, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Pr_comment_with_no_findings_and_split_rejection()
    {
        var filteredMd = (await Run(null, "scan", CleanRepo(), "--source", Src, "--enrich", "none", "--format", "pr-comment", "--min-severity", "critical", "--exclude-advisory", "GHSA-ghhp-997w-qr28,CVE-2023-45133", "--fail-on", "none")).Stdout;
        Assert.Contains("**No findings matched the active filters**", filteredMd, StringComparison.Ordinal);
        Assert.DoesNotContain("**No vulnerable package versions**", filteredMd, StringComparison.Ordinal);
        Assert.DoesNotContain("Top actions", filteredMd, StringComparison.Ordinal);

        var emptyAdv = Path.Combine(TestSupport.NewTempDir(), "empty.json");
        File.WriteAllText(emptyAdv, "[]");
        var cleanMd = (await Run(null, "scan", CleanRepo(), "--source", "local:" + emptyAdv, "--enrich", "none", "--format", "pr-comment", "--fail-on", "none")).Stdout;
        Assert.Contains("**No vulnerable package versions** in the assessed scope.", cleanMd, StringComparison.Ordinal);

        var split = await Run(null, "scan", CleanRepo(), "--source", Src, "--format", "pr-comment", "--split-by", "service", "--output-dir", TestSupport.NewTempDir());
        Assert.Equal(2, split.ExitCode);
        Assert.Contains("--split-by does not support --format pr-comment", split.Stderr, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Sarif_points_at_the_manifest_line_to_edit()
    {
        var r = await Offline(CleanRepo(), "sarif");
        var results = JsonDocument.Parse(r.Stdout).RootElement.GetProperty("runs")[0].GetProperty("results").EnumerateArray().ToList();
        List<(string Uri, int Line)> Locs(string id) => results.Single(x => x.GetProperty("ruleId").GetString() == id).GetProperty("locations").EnumerateArray()
            .Select(l => l.GetProperty("physicalLocation"))
            .Select(p => (p.GetProperty("artifactLocation").GetProperty("uri").GetString()!, p.TryGetProperty("region", out var reg) ? reg.GetProperty("startLine").GetInt32() : 0))
            .ToList();

        Assert.Equal([("src/Api/Api.csproj", 6), ("tests/Api.Tests/Api.Tests.csproj", 6)], Locs("GHSA-5crp-9r3c-p9vr"));     // direct PackageReference lines
        Assert.Equal([("src/Shared/Shared.csproj", 3)], Locs("GHSA-sqlc-0000-0000"));                                           // declaring project only, not the inheritor
        Assert.Equal([("src/Worker/packages.lock.json", 14)], Locs("GHSA-ghhp-997w-qr28"));                                    // transitive: committed lock entry
        Assert.Equal([("web/package.json", 8), ("web/package.json", 9)], Locs("GHSA-35jh-r3h4-6jhm"));                           // lodash + my-lodash alias
        Assert.Equal([("web/package-lock.json", 56)], Locs("GHSA-67hx-6x53-jw92"));                                             // transitive npm: lockfile entry
        Assert.DoesNotContain(results.SelectMany(x => x.GetProperty("locations").EnumerateArray()),
            l => l.GetProperty("physicalLocation").GetProperty("artifactLocation").GetProperty("uri").GetString()!.Contains("/obj/", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Fix_commands_follow_cpm_and_declaring_projects()
    {
        var md = (await Offline(CleanRepo(), "action-md")).Stdout;
        // Direct reference declared only in Shared; Api inherits it through a ProjectReference.
        Assert.Contains("dotnet add \"src/Shared/Shared.csproj\" package Microsoft.Data.SqlClient --version 1.1.4", md, StringComparison.Ordinal);
        Assert.DoesNotContain("dotnet add \"src/Api/Api.csproj\" package Microsoft.Data.SqlClient", md, StringComparison.Ordinal);
        Assert.Contains("Inherited through a project reference (no edit needed): src/Api/Api.csproj.", md, StringComparison.Ordinal);
        // Transitive under CPM: central pin with transitive pinning, plus the "why" query.
        Assert.Contains("dotnet nuget why \"src/Api/Api.csproj\" System.Text.Encodings.Web", md, StringComparison.Ordinal);
        Assert.Contains("# \"src/Directory.Packages.props\" (Central Package Management): pin the transitive version", md, StringComparison.Ordinal);
        Assert.Contains("<CentralPackageTransitivePinningEnabled>true</CentralPackageTransitivePinningEnabled>", md, StringComparison.Ordinal);
    }

    [Fact]
    public void Version_less_reference_under_cpm_is_fixed_in_directory_packages_props()
    {
        var root = TestSupport.NewTempDir();
        Directory.CreateDirectory(Path.Combine(root, "src", "App"));
        File.WriteAllText(Path.Combine(root, "Directory.Packages.props"),
            "<Project>\n  <PropertyGroup><ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally></PropertyGroup>\n  <ItemGroup>\n    <PackageVersion Include=\"Foo\" Version=\"1.0.0\" />\n  </ItemGroup>\n</Project>\n");
        File.WriteAllText(Path.Combine(root, "src", "App", "App.csproj"),
            "<Project Sdk=\"Microsoft.NET.Sdk\">\n  <ItemGroup>\n    <PackageReference Include=\"Foo\" />\n    <PackageReference Include=\"Bar\" VersionOverride=\"2.0.0\" />\n    <PackageReference Include=\"Baz\">\n      <Version>3.0.0</Version>\n    </PackageReference>\n  </ItemGroup>\n</Project>\n");
        var m = FileManifestLocator.ForTarget(root)!;
        Assert.Equal(new ManifestHit("src/App/App.csproj", 3), m.Declaration("src/App/App.csproj", "NuGet", "foo")); // NuGet ids are case-insensitive
        Assert.False(m.DeclaresVersion("src/App/App.csproj", "Foo"));
        Assert.True(m.DeclaresVersion("src/App/App.csproj", "Bar"));
        Assert.True(m.DeclaresVersion("src/App/App.csproj", "Baz"));
        Assert.Equal("Directory.Packages.props", m.CentralPackagesFile("src/App/App.csproj"));
        Assert.Equal(new ManifestHit("Directory.Packages.props", 4), m.CentralVersion("src/App/App.csproj", "Foo"));

        var f = new Finding
        {
            Package = new FindingPackage { Ecosystem = "NuGet", Name = "Foo", ResolvedVersion = "1.0.0" },
            Locations = [new FindingLocation { ProjectPath = "src/App/App.csproj", Context = "net8.0", InventoryPath = "src/App/obj/project.assets.json", DependencyContext = "direct" }],
            DependencyContext = new FindingDependencyContext { Relationship = "direct" },
            Advisory = new FindingAdvisory { Id = "GHSA-x" },
            Severity = SeverityInfo.Unknown,
        };
        Assert.Equal(("Directory.Packages.props", 4), SarifRenderer.Where(f, f.Locations[0], m));
    }

    [Fact]
    public void Manifest_locator_stays_inside_the_target_and_tolerates_missing_files()
    {
        var parent = TestSupport.NewTempDir();
        var root = Path.Combine(parent, "repo");
        Directory.CreateDirectory(root);
        File.WriteAllText(Path.Combine(parent, "outside.csproj"), "<Project><ItemGroup><PackageReference Include=\"Foo\" Version=\"1\" /></ItemGroup></Project>");
        var m = FileManifestLocator.ForTarget(root)!;
        Assert.Null(m.Declaration("../outside.csproj", "NuGet", "Foo"));
        Assert.Null(m.Declaration("missing/App.csproj", "NuGet", "Foo"));
        Assert.Null(m.LockEntry("missing/package-lock.json", "npm", "foo"));
        Assert.Null(m.LockEntry("src/obj/project.assets.json", "NuGet", "Foo")); // only committed lock files
        Assert.Null(m.CentralPackagesFile("src/App/App.csproj"));
        Assert.Null(FileManifestLocator.ForTarget(Path.Combine(parent, "does-not-exist")));
    }

    [Theory]
    [InlineData("Services/Billing/Billing.Api/Billing.Api.csproj", "Services/Billing")]
    [InlineData("NugetPackages/Platform/Core/Core.csproj", "NugetPackages/Platform")]
    [InlineData("Connectors/Plugins/Foo/Foo.csproj", "Connectors")]
    [InlineData("src/Api.csproj", "src")]
    [InlineData("./src\\Api\\Api.csproj", "src/Api")]
    [InlineData("App.csproj", "root")]
    public void Service_group_derivation(string path, string expected) => Assert.Equal(expected, SplitReports.DeriveServiceGroup(path));

    [Theory]
    [InlineData("Services/Billing", "services-billing")]
    [InlineData("npm/@babel/traverse@7.22.0", "npm-babel-traverse-7.22.0")]
    [InlineData("  ..//  ", "item")]
    [InlineData("A b\\C", "a-b-c")]
    public void File_slugs_are_safe(string key, string expected) => Assert.Equal(expected, SplitReports.SafeFileSlug(key));

    [Fact]
    public void File_slugs_are_capped_at_90_chars() => Assert.Equal(90, SplitReports.SafeFileSlug(new string('a', 200)).Length);

    [Fact]
    public async Task Split_by_service_writes_scoped_work_items_and_priority_ordered_index()
    {
        var repo = CleanRepo();
        var outDir = Path.Combine(TestSupport.NewTempDir(), "nested", "out");
        var r = await Run(null, "scan", repo, "--source", Src, "--enrich", "none", "--split-by", "service", "--output-dir", outDir);
        Assert.Equal(1, r.ExitCode);
        Assert.Equal($"Generated 5 action-md work-item report(s) in {outDir} (index: {Path.Combine(outDir, "index.md")})\n", r.Stdout);
        Assert.Equal(["index.md", "src-api.md", "src-shared.md", "src-worker.md", "tests.md", "web.md"], Directory.GetFiles(outDir).Select(Path.GetFileName).Order(StringComparer.Ordinal));

        var index = File.ReadAllText(Path.Combine(outDir, "index.md"));
        var rows = index.Split('\n').Where(l => l.StartsWith("| **P", StringComparison.Ordinal)).ToList();
        Assert.Equal(5, rows.Count);
        Assert.StartsWith("| **P0** | `src/Api` |", rows[0], StringComparison.Ordinal);
        Assert.StartsWith("| **P2** | `src/Shared` |", rows[^1], StringComparison.Ordinal);
        Assert.Contains("[tests.md](tests.md)", index, StringComparison.Ordinal);

        Assert.Contains("- **Scope:** `src/Shared`", File.ReadAllText(Path.Combine(outDir, "src-shared.md")), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Split_json_scopes_locations_metrics_and_test_only_per_service()
    {
        var outDir = TestSupport.NewTempDir();
        var r = await Run(null, "scan", CleanRepo(), "--source", Src, "--enrich", "none", "--split-by", "service", "--output-dir", outDir, "--format", "json", "--fail-on", "none");
        Assert.Equal(0, r.ExitCode);
        var tests = JsonDocument.Parse(File.ReadAllText(Path.Combine(outDir, "tests.json"))).RootElement;
        Assert.Equal("tests", tests.GetProperty("metadata").GetProperty("targetPath").GetString());
        var findings = tests.GetProperty("findings").EnumerateArray().ToList();
        Assert.Equal(findings.Count, tests.GetProperty("metrics").GetProperty("displayedFindings").GetInt32());
        Assert.All(findings, f =>
        {
            Assert.True(f.GetProperty("testOnly").GetBoolean());
            Assert.All(f.GetProperty("locations").EnumerateArray(), l => Assert.StartsWith("tests/", l.GetProperty("projectPath").GetString(), StringComparison.Ordinal));
        });

        // Newtonsoft.Json is used by src/Api and tests: the src/Api copy is not test-only.
        var api = JsonDocument.Parse(File.ReadAllText(Path.Combine(outDir, "src-api.json"))).RootElement;
        var nj = api.GetProperty("findings").EnumerateArray().Single(f => f.GetProperty("package").GetProperty("name").GetString() == "Newtonsoft.Json");
        Assert.False(nj.TryGetProperty("testOnly", out _));
        Assert.All(nj.GetProperty("locations").EnumerateArray(), l => Assert.StartsWith("src/Api/", l.GetProperty("projectPath").GetString(), StringComparison.Ordinal));
    }

    [Fact]
    public async Task Split_by_package_html_writes_one_file_per_version_and_html_index()
    {
        var outDir = TestSupport.NewTempDir();
        var r = await Run(null, "scan", CleanRepo(), "--source", Src, "--enrich", "none", "--split-by", "package", "--output-dir", outDir, "--format", "html");
        Assert.Equal(1, r.ExitCode);
        var files = Directory.GetFiles(outDir).Select(Path.GetFileName).ToList();
        Assert.Equal(9, files.Count);
        Assert.Contains("index.html", files);
        Assert.Contains("npm-babel-traverse-7.22.0.html", files);
        Assert.Contains("nuget-newtonsoft.json-12.0.1.html", files);
        var index = File.ReadAllText(Path.Combine(outDir, "index.html"));
        Assert.Contains(Tromba.Render.Brand.HeaderIcon(32), index, StringComparison.Ordinal);
        Assert.Contains("href=\"nuget-newtonsoft.json-12.0.1.html\"", index, StringComparison.Ordinal);
        Assert.DoesNotContain("<script", index, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Split_never_overwrites_the_index_and_disambiguates_colliding_slugs()
    {
        var outcome = await Scan(CleanRepo(), Src);
        var report = outcome.Report;
        // Force service keys "index", "Index" and "index-2" (case-insensitive collisions on Windows/macOS).
        var paths = new[] { "index/A/A.csproj", "Index/B/B.csproj", "index-2/C.csproj" };
        for (var i = 0; i < report.Findings.Count; i++)
        {
            foreach (var l in report.Findings[i].Locations)
            {
                l.ProjectPath = paths[i % paths.Length];
            }
        }

        var outDir = TestSupport.NewTempDir();
        var summary = SplitReports.Write(report, SplitReports.ByService, ReportFormats.ActionMarkdown, outDir, new RenderSettings());
        var names = summary.Entries.Select(e => e.FileName).ToList();
        Assert.Equal(3, names.Count);
        Assert.Equal(3, names.Distinct(StringComparer.OrdinalIgnoreCase).Count());
        Assert.DoesNotContain("index.md", names, StringComparer.OrdinalIgnoreCase);
        Assert.StartsWith("# tromba Remediation Work-Item Index", File.ReadAllText(Path.Combine(outDir, "index.md")), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Split_with_no_findings_writes_only_an_index()
    {
        var outDir = TestSupport.NewTempDir();
        var r = await Run(null, "scan", CleanRepo(), "--source", Src, "--enrich", "none", "--split-by", "service", "--output-dir", outDir, "--min-severity", "critical", "--severity", "low", "--fail-on", "none");
        Assert.Equal(0, r.ExitCode);
        Assert.StartsWith("Generated 0 action-md", r.Stdout, StringComparison.Ordinal);
        Assert.Equal(["index.md"], Directory.GetFiles(outDir).Select(Path.GetFileName));
        Assert.Contains("zero work items generated", File.ReadAllText(Path.Combine(outDir, "index.md")), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("--split-by", "service")]
    [InlineData("--output-dir", "OUT")]
    [InlineData("--split-by", "service", "--output-dir", "OUT", "--output", "r.md")]
    [InlineData("--split-by", "service", "--output-dir", "OUT", "--format", "cyclonedx")]
    [InlineData("--split-by", "team", "--output-dir", "OUT")]
    [InlineData("--output-dir", "")]
    public async Task Split_usage_errors_exit_two(params string[] extra)
    {
        var dir = TestSupport.NewTempDir();
        var args = extra.Select(a => a == "OUT" ? Path.Combine(dir, "out") : a).ToArray();
        var r = await Run(null, ["scan", CleanRepo(), "--source", Src, "--enrich", "none", .. args]);
        Assert.Equal(2, r.ExitCode);
        Assert.Equal("", r.Stdout);
        Assert.StartsWith("error:", r.Stderr, StringComparison.Ordinal);
        Assert.False(Directory.Exists(Path.Combine(dir, "out")));
    }

    [Fact]
    public async Task Output_dir_that_is_a_file_fails_fast()
    {
        var file = Path.Combine(TestSupport.NewTempDir(), "taken");
        File.WriteAllText(file, "keep");
        var r = await Run(null, "scan", CleanRepo(), "--source", Src, "--enrich", "none", "--split-by", "package", "--output-dir", file);
        Assert.Equal(2, r.ExitCode);
        Assert.Contains("existing file", r.Stderr, StringComparison.Ordinal);
        Assert.Equal("keep", File.ReadAllText(file));
    }

    [Fact]
    public void Split_defaults_to_action_md_and_keeps_explicit_format()
    {
        Assert.Equal("action-md", ArgParser.Parse(["scan", "--split-by", "service", "--output-dir", "x"]).Options.Format);
        Assert.Equal("table", ArgParser.Parse(["scan", "--split-by", "service", "--output-dir", "x", "--format", "table"]).Options.Format);
        var eff = ArgParser.Parse(["scan", "--split-by", "package", "--output-dir", "x"]).Options.ToEffectiveOptions();
        Assert.Equal(("x", "package"), (eff.OutputDir, eff.SplitBy));
    }

    [Fact]
    public async Task CycloneDx_emits_validated_component_hashes_across_lockfiles()
    {
        var sha512Bytes = Enumerable.Range(0, 64).Select(i => (byte)i).ToArray();
        var sha512B64 = Convert.ToBase64String(sha512Bytes);
        var sha512Hex = Convert.ToHexStringLower(sha512Bytes);
        var sha256Bytes = Enumerable.Range(100, 32).Select(i => (byte)i).ToArray();
        var sha256B64 = Convert.ToBase64String(sha256Bytes);
        var sha256Hex = Convert.ToHexStringLower(sha256Bytes);

        // Unit checks for PackageHashes validation.
        Assert.Null(Tromba.Inventory.PackageHashes.FromNuGetSha512("x")); // placeholder rejected
        Assert.Null(Tromba.Inventory.PackageHashes.FromSri("sha512-notvalid!!"));
        Assert.Equal(
            [new ComponentHash("SHA-256", sha256Hex), new ComponentHash("SHA-512", sha512Hex)],
            Tromba.Inventory.PackageHashes.FromSri($"sha512-{sha512B64}?opt=1 sha256-{sha256B64}"));

        // Integration: NuGet project.assets.json sha512, npm SRI integrity, pnpm integrity, Yarn classic #sha1 fragment.
        var dir = TestSupport.NewTempDir();
        Directory.CreateDirectory(Path.Combine(dir, "dotnet", "obj"));
        File.WriteAllText(Path.Combine(dir, "dotnet", "App.csproj"), """<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup></Project>""");
        File.WriteAllText(Path.Combine(dir, "dotnet", "obj", "project.assets.json"), $$"""
            {
              "version": 3,
              "targets": { ".NETCoreApp,Version=v10.0": { "Foo/1.0.0": { "type": "package" } } },
              "libraries": { "Foo/1.0.0": { "type": "package", "sha512": "{{sha512B64}}" } },
              "projectFileDependencyGroups": { "net10.0": ["Foo >= 1.0.0"] },
              "project": { "frameworks": { "net10.0": { "targetAlias": "net10.0", "dependencies": { "Foo": {} } } } }
            }
            """);

        Directory.CreateDirectory(Path.Combine(dir, "npm-app"));
        File.WriteAllText(Path.Combine(dir, "npm-app", "package.json"), """{"name":"a","dependencies":{"bar":"1.0.0"}}""");
        File.WriteAllText(Path.Combine(dir, "npm-app", "package-lock.json"), $$"""
            {
              "lockfileVersion": 3,
              "packages": {
                "": { "dependencies": { "bar": "1.0.0" } },
                "node_modules/bar": { "version": "1.0.0", "integrity": "sha512-{{sha512B64}} sha256-{{sha256B64}}" }
              }
            }
            """);

        Directory.CreateDirectory(Path.Combine(dir, "pnpm-app"));
        File.WriteAllText(Path.Combine(dir, "pnpm-app", "package.json"), """{"name":"p","dependencies":{"baz":"2.0.0"}}""");
        File.WriteAllText(Path.Combine(dir, "pnpm-app", "pnpm-lock.yaml"), $$"""
            lockfileVersion: '9.0'
            importers:
              .:
                dependencies:
                  baz: { specifier: 2.0.0, version: 2.0.0 }
            packages:
              baz@2.0.0:
                resolution: { integrity: sha512-{{sha512B64}} }
            snapshots:
              baz@2.0.0: {}
            """);

        Directory.CreateDirectory(Path.Combine(dir, "yarn-app"));
        File.WriteAllText(Path.Combine(dir, "yarn-app", "package.json"), """{"name":"y","dependencies":{"is-number":"7.0.0"}}""");
        File.WriteAllText(Path.Combine(dir, "yarn-app", "yarn.lock"), """
            # yarn lockfile v1

            is-number@7.0.0:
              version "7.0.0"
              resolved "https://registry.yarnpkg.com/is-number/-/is-number-7.0.0.tgz#7535345b896734d5f80c4d06c50955527a14f12b"
            """);

        var r = await Run(null, "scan", dir, "--source", Src, "--enrich", "none", "--format", "cyclonedx", "--fail-on", "none");
        Assert.Equal(0, r.ExitCode);
        using var doc = JsonDocument.Parse(r.Stdout);
        var root = doc.RootElement;
        Assert.False(root.TryGetProperty("vulnerabilities", out _)); // clean scan omits vulnerabilities

        var comps = root.GetProperty("components").EnumerateArray().ToDictionary(c => c.GetProperty("purl").GetString()!);
        var fooHashes = comps["pkg:nuget/Foo@1.0.0"].GetProperty("hashes").EnumerateArray().Select(h => (h.GetProperty("alg").GetString(), h.GetProperty("content").GetString())).ToList();
        Assert.Equal([( "SHA-512", sha512Hex )], fooHashes);

        var barHashes = comps["pkg:npm/bar@1.0.0"].GetProperty("hashes").EnumerateArray().Select(h => (h.GetProperty("alg").GetString(), h.GetProperty("content").GetString())).ToList();
        Assert.Equal([( "SHA-256", sha256Hex ), ( "SHA-512", sha512Hex )], barHashes);

        var bazHashes = comps["pkg:npm/baz@2.0.0"].GetProperty("hashes").EnumerateArray().Select(h => (h.GetProperty("alg").GetString(), h.GetProperty("content").GetString())).ToList();
        Assert.Equal([( "SHA-512", sha512Hex )], bazHashes);

        var yarnHashes = comps["pkg:npm/is-number@7.0.0"].GetProperty("hashes").EnumerateArray().Select(h => (h.GetProperty("alg").GetString(), h.GetProperty("content").GetString())).ToList();
        Assert.Equal([( "SHA-1", "7535345b896734d5f80c4d06c50955527a14f12b" )], yarnHashes);

        // Mixed fixture: synthetic Worker/packages.lock.json contentHash="x" is ignored, while yarn-app SHA-1 is emitted.
        var mixed = await Offline(CleanRepo(), "cyclonedx");
        using var mdoc = JsonDocument.Parse(mixed.Stdout);
        var mComps = mdoc.RootElement.GetProperty("components").EnumerateArray().ToDictionary(c => c.GetProperty("purl").GetString()!);
        Assert.False(mComps["pkg:nuget/Acme.Http@1.0.0"].TryGetProperty("hashes", out _));
        Assert.True(mComps["pkg:npm/is-number@7.0.0"].TryGetProperty("hashes", out _));
    }

    [Fact]
    public async Task CycloneDx_emits_vex_vulnerabilities_for_active_suppressed_and_reachability_states()
    {
        var repo = CleanRepo();
        File.WriteAllText(TestSupport.ProjectFile(repo, "suppressions.yaml"), """
            suppressions:
              - id: GHSA-5crp-9r3c-p9vr
                package: nuget:Newtonsoft.Json
                reason: "Mitigated by input size limits"
                author: "sec@example.com"
                expires: "2027-01-01"
            """);

        var r = await Run(Intel(), "scan", repo, "--source", Src, "--enrich", "all", "--format", "cyclonedx", "--fail-on", "none");
        Assert.Equal(0, r.ExitCode);
        using var doc = JsonDocument.Parse(r.Stdout);
        var root = doc.RootElement;
        var compRefs = root.GetProperty("components").EnumerateArray().Select(c => c.GetProperty("bom-ref").GetString()!).ToHashSet(StringComparer.Ordinal);
        var vulns = root.GetProperty("vulnerabilities").EnumerateArray().ToList();
        Assert.Equal(8, vulns.Count); // 7 active + 1 suppressed

        // Every affects[].ref resolves to a component bom-ref and carries version status.
        foreach (var v in vulns)
        {
            foreach (var a in v.GetProperty("affects").EnumerateArray())
            {
                Assert.Contains(a.GetProperty("ref").GetString()!, compRefs);
                Assert.Equal("affected", a.GetProperty("versions")[0].GetProperty("status").GetString());
            }
        }

        // Plain suppression (default risk-accepted) gets in_triage + will_not_fix, never factual not_affected.
        var suppressed = vulns.Single(v => v.GetProperty("id").GetString() == "GHSA-5crp-9r3c-p9vr");
        var supAnalysis = suppressed.GetProperty("analysis");
        Assert.Equal("in_triage", supAnalysis.GetProperty("state").GetString());
        Assert.False(supAnalysis.TryGetProperty("justification", out _));
        Assert.Equal(["will_not_fix"], supAnalysis.GetProperty("response").EnumerateArray().Select(x => x.GetString()).ToList());
        Assert.Contains("2027-01-01", supAnalysis.GetProperty("detail").GetString(), StringComparison.Ordinal);
        Assert.Contains("sec@example.com", supAnalysis.GetProperty("detail").GetString(), StringComparison.Ordinal);
        Assert.Contains("Mitigated by input size limits", supAnalysis.GetProperty("detail").GetString(), StringComparison.Ordinal);
        Assert.Contains(suppressed.GetProperty("properties").EnumerateArray(), p => p.GetProperty("name").GetString() == "tromba:suppressed" && p.GetProperty("value").GetString() == "true");
        Assert.Contains(suppressed.GetProperty("properties").EnumerateArray(), p => p.GetProperty("name").GetString() == "tromba:suppression-kind" && p.GetProperty("value").GetString() == "risk-accepted");

        // Explicit suppression kinds map to their distinct CycloneDX VEX states and justifications.
        var kindRepo = CleanRepo();
        File.WriteAllText(TestSupport.ProjectFile(kindRepo, "suppressions.yaml"), """
            suppressions:
              - id: GHSA-5crp-9r3c-p9vr
                kind: mitigated
                reason: "WAF blocks oversized JSON payloads"
                expires: "2027-01-01"
              - id: GHSA-35jh-r3h4-6jhm
                kind: false-positive
                reason: "Backported vendor patch verified"
                expires: "2027-01-01"
              - id: GHSA-ghhp-997w-qr28
                kind: not-affected
                reason: "Vulnerable encoder path is never invoked"
                expires: "2027-01-01"
            """);
        var kr = await Run(null, "scan", kindRepo, "--source", Src, "--enrich", "none", "--format", "cyclonedx", "--fail-on", "none");
        Assert.Equal(0, kr.ExitCode);
        using var kdoc = JsonDocument.Parse(kr.Stdout);
        var kById = kdoc.RootElement.GetProperty("vulnerabilities").EnumerateArray().ToDictionary(v => v.GetProperty("id").GetString()!);

        var mitigatedAnalysis = kById["GHSA-5crp-9r3c-p9vr"].GetProperty("analysis");
        Assert.Equal("not_affected", mitigatedAnalysis.GetProperty("state").GetString());
        Assert.Equal("protected_by_mitigating_control", mitigatedAnalysis.GetProperty("justification").GetString());
        Assert.Equal(["workaround_available"], mitigatedAnalysis.GetProperty("response").EnumerateArray().Select(x => x.GetString()).ToList());

        var fpAnalysis = kById["GHSA-35jh-r3h4-6jhm"].GetProperty("analysis");
        Assert.Equal("false_positive", fpAnalysis.GetProperty("state").GetString());
        Assert.False(fpAnalysis.TryGetProperty("justification", out _));

        var naAnalysis = kById["GHSA-ghhp-997w-qr28"].GetProperty("analysis");
        Assert.Equal("not_affected", naAnalysis.GetProperty("state").GetString());
        Assert.Equal("code_not_reachable", naAnalysis.GetProperty("justification").GetString());

        // Active KEV + EPSS finding gets rating, recommendation, and threat-intel properties.
        var lodash = vulns.Single(v => v.GetProperty("id").GetString() == "GHSA-35jh-r3h4-6jhm");
        Assert.Equal("Upgrade to >= 4.17.21", lodash.GetProperty("recommendation").GetString());
        Assert.Contains(lodash.GetProperty("properties").EnumerateArray(), p => p.GetProperty("name").GetString() == "tromba:kev" && p.GetProperty("value").GetString() == "true");
        Assert.Contains(lodash.GetProperty("properties").EnumerateArray(), p => p.GetProperty("name").GetString() == "tromba:epss" && p.GetProperty("value").GetString() == "0.5");

        // Reachability VEX mapping: unreachable -> not_affected/code_not_reachable, reachable -> exploitable,
        // package-reachable -> in_triage, unreachable+KEV -> conservative in_triage.
        var outcome = await Scan(CleanRepo(), Src);
        outcome.Report.Metadata.EffectiveOptions = new EffectiveOptions { Ecosystem = "all", Format = "cyclonedx-json", FailOn = "none", Enrichments = ["kev"] };
        var findings = outcome.Report.Findings;
        findings[0].Reachability = new ReachabilityInfo { Status = ReachabilityStatuses.Unreachable, Level = ReachabilityLevels.Package, Evidence = ["no IL ref"] };
        findings[1].Reachability = new ReachabilityInfo { Status = ReachabilityStatuses.Unreachable, Level = ReachabilityLevels.Package, Evidence = ["no IL ref"] };
        findings[1].ThreatIntel = new ThreatIntel { KnownExploited = true };
        findings[2].Reachability = new ReachabilityInfo { Status = ReachabilityStatuses.Reachable, Level = ReachabilityLevels.Symbol, Evidence = ["App.Main -> Vuln.Call"] };
        findings[3].Reachability = new ReachabilityInfo { Status = ReachabilityStatuses.PackageReachable, Level = ReachabilityLevels.Package, Evidence = ["App.Main -> Pkg.Use"] };

        var vexJson = CycloneDxRenderer.Render(outcome.Report, outcome.Occurrences);
        using var vdoc = JsonDocument.Parse(vexJson);
        var byId = vdoc.RootElement.GetProperty("vulnerabilities").EnumerateArray().ToDictionary(v => v.GetProperty("id").GetString()!);

        var a0 = byId[findings[0].Advisory.Id].GetProperty("analysis");
        Assert.Equal("not_affected", a0.GetProperty("state").GetString());
        Assert.Equal("code_not_reachable", a0.GetProperty("justification").GetString());

        var a1 = byId[findings[1].Advisory.Id].GetProperty("analysis");
        Assert.Equal("in_triage", a1.GetProperty("state").GetString());
        Assert.False(a1.TryGetProperty("justification", out _));

        var a2 = byId[findings[2].Advisory.Id].GetProperty("analysis");
        Assert.Equal("exploitable", a2.GetProperty("state").GetString());

        var a3 = byId[findings[3].Advisory.Id].GetProperty("analysis");
        Assert.Equal("in_triage", a3.GetProperty("state").GetString());
    }

    [Fact]
    public async Task Empty_states_never_show_clean_banners_when_failed_partial_or_filtered()
    {
        var repo = CleanRepo();
        var missingAdv = Path.Combine(TestSupport.NewTempDir(), "does-not-exist.json");

        // 1. Failed advisory source: HTML, Markdown, Action-MD, PR-Comment, Table must report failure.
        foreach (var fmt in new[] { "html", "markdown", "action-md", "pr-comment", "table" })
        {
            var r = await Run(null, "scan", repo, "--source", "local:" + missingAdv, "--enrich", "none", "--format", fmt, "--fail-on", "none");
            Assert.Equal(2, r.ExitCode);
            Assert.DoesNotContain("No actionable vulnerabilities found", r.Stdout, StringComparison.Ordinal);
            Assert.DoesNotContain("No vulnerable package versions", r.Stdout, StringComparison.Ordinal);
            Assert.Contains("failed", r.Stdout, StringComparison.OrdinalIgnoreCase);
        }

        // 2. Partial scan (unparseable project in mixed fixture + empty advisories): must warn about incomplete coverage.
        var emptyAdv = Path.Combine(TestSupport.NewTempDir(), "empty.json");
        File.WriteAllText(emptyAdv, "[]");
        var partialRepo = TestSupport.CopyToTemp(TestSupport.Mixed);
        foreach (var fmt in new[] { "html", "markdown", "action-md", "pr-comment", "table" })
        {
            var r = await Run(null, "scan", partialRepo, "--source", "local:" + emptyAdv, "--enrich", "none", "--format", fmt, "--fail-on", "none");
            Assert.Equal(2, r.ExitCode);
            Assert.DoesNotContain("No actionable vulnerabilities found", r.Stdout, StringComparison.Ordinal);
            Assert.DoesNotContain("No vulnerable package versions", r.Stdout, StringComparison.Ordinal);
            Assert.Contains("partial", r.Stdout, StringComparison.OrdinalIgnoreCase);
        }

        // 3. Complete scan filtered to zero findings: must report filtered-out findings instead of a clean banner.
        foreach (var fmt in new[] { "html", "markdown", "action-md", "pr-comment", "table" })
        {
            var r = await Run(null, "scan", repo, "--source", Src, "--enrich", "none", "--format", fmt, "--min-severity", "critical", "--exclude-advisory", "GHSA-ghhp-997w-qr28,CVE-2023-45133", "--fail-on", "none");
            Assert.Equal(0, r.ExitCode);
            Assert.DoesNotContain("No actionable vulnerabilities found", r.Stdout, StringComparison.Ordinal);
            Assert.DoesNotContain("No vulnerable package versions", r.Stdout, StringComparison.Ordinal);
            Assert.Contains("filter", r.Stdout, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public async Task Failed_scan_marks_baseline_findings_unconfirmed_instead_of_resolved()
    {
        var repo = CleanRepo();
        var baseJson = (await Offline(repo, "json")).Stdout;
        var basePath = Path.Combine(TestSupport.NewTempDir(), "base.json");
        File.WriteAllText(basePath, baseJson);

        var missingAdv = Path.Combine(TestSupport.NewTempDir(), "missing.json");
        var failed = await Run(null, "scan", repo, "--source", "local:" + missingAdv, "--enrich", "none", "--format", "json", "--baseline", basePath, "--fail-on", "none");
        Assert.Equal(2, failed.ExitCode);

        using var doc = JsonDocument.Parse(failed.Stdout);
        var bs = doc.RootElement.GetProperty("baselineSummary");
        Assert.Equal(0, bs.GetProperty("resolved").GetInt32());
        Assert.Equal(8, bs.GetProperty("unconfirmed").GetInt32());
        Assert.False(string.IsNullOrWhiteSpace(bs.GetProperty("unconfirmedReason").GetString()));
    }

    [Fact]
    public async Task Newly_suppressed_or_excluded_baseline_findings_are_not_reported_as_resolved()
    {
        var repo = CleanRepo();
        var baseJson = (await Offline(repo, "json")).Stdout;
        var basePath = Path.Combine(TestSupport.NewTempDir(), "base.json");
        File.WriteAllText(basePath, baseJson);

        // Add a suppression on an unchanged fixture: must report suppressed=1, resolved=0, unconfirmed=0.
        File.WriteAllText(TestSupport.ProjectFile(repo, "suppressions.yaml"), """
            suppressions:
              - id: GHSA-5crp-9r3c-p9vr
                reason: "Accepted risk pending upgrade"
                expires: "2027-01-01"
            """);
        var supRun = await Run(null, "scan", repo, "--source", Src, "--enrich", "none", "--format", "json", "--baseline", basePath, "--fail-on", "none");
        Assert.Equal(0, supRun.ExitCode);
        using (var supDoc = JsonDocument.Parse(supRun.Stdout))
        {
            var bs = supDoc.RootElement.GetProperty("baselineSummary");
            Assert.Equal(0, bs.GetProperty("new").GetInt32());
            Assert.Equal(7, bs.GetProperty("existing").GetInt32());
            Assert.Equal(0, bs.GetProperty("resolved").GetInt32());
            Assert.Equal(1, bs.GetProperty("suppressed").GetInt32());
            Assert.False(bs.TryGetProperty("unconfirmed", out _));
        }

        // Excluding an advisory from scope must mark it unconfirmed, never resolved.
        File.Delete(TestSupport.ProjectFile(repo, "suppressions.yaml"));
        var exRun = await Run(null, "scan", repo, "--source", Src, "--enrich", "none", "--format", "json", "--baseline", basePath, "--exclude-advisory", "GHSA-35jh-r3h4-6jhm", "--fail-on", "none");
        Assert.Equal(0, exRun.ExitCode);
        using var exDoc = JsonDocument.Parse(exRun.Stdout);
        var ebs = exDoc.RootElement.GetProperty("baselineSummary");
        Assert.Equal(0, ebs.GetProperty("resolved").GetInt32());
        Assert.Equal(1, ebs.GetProperty("unconfirmed").GetInt32());
        Assert.Contains("excluded", ebs.GetProperty("unconfirmedReason").GetString(), StringComparison.OrdinalIgnoreCase);
    }
}
