using System.Text.Json;
using System.Text.Json.Nodes;
using Tromba.Tests.Unit;

namespace Tromba.Tests;

/// <summary>Config, suppressions, baseline, group-by, licenses and init end to end through the CLI (offline: local: source only).</summary>
public sealed class Slice4CliTests
{
    private static string Src => "local:" + TestSupport.Advisories;

    private static string CleanRepo()
    {
        var dir = TestSupport.CopyToTemp(TestSupport.Mixed);
        Directory.Delete(Path.Combine(dir, "broken"), recursive: true);
        return dir;
    }

    private static JsonElement Root(string json) => JsonDocument.Parse(json).RootElement;

    private static List<string> Ids(JsonElement root) =>
        root.GetProperty("findings").EnumerateArray().Select(f => f.GetProperty("advisory").GetProperty("id").GetString()!).ToList();

    private static void AssertSchemaValid(string json)
    {
        using var schema = JsonDocument.Parse(File.ReadAllText(TestSupport.SchemaPath));
        Assert.Empty(JsonSchemaValidator.Validate(schema.RootElement, Root(json)));
    }

    [Fact]
    public async Task Automatic_baseline_compares_only_the_original_scope_and_never_activates_new_only()
    {
        var repo = CleanRepo();
        Task<TestSupport.CliResult> Scan(params string[] args) =>
            TestSupport.RunCli(["scan", repo, "--source", Src, "--format", "json", "--fail-on", "high", .. args]);
        var first = await Scan();
        Assert.Equal(1, first.ExitCode);
        Assert.False(Directory.Exists(Path.Combine(repo, ".tromba")));
        var path = TestSupport.ProjectFile(repo, "baseline.json");
        File.WriteAllText(path, first.Stdout);
        var compared = await Scan();
        Assert.True(compared.ExitCode == 1, compared.Stderr);
        var report = Root(compared.Stdout);
        Assert.True(report.TryGetProperty("baselineSummary", out _), compared.Stderr);
        Assert.True(report.GetProperty("metadata").GetProperty("effectiveOptions").GetProperty("automaticBaseline").GetBoolean());
        Assert.Equal(0, (await Scan("--fail-on-new-only")).ExitCode);
        Assert.Equal(first.Stdout, File.ReadAllText(path));
        foreach (var flag in new[] { "--no-config", "--no-baseline" })
            Assert.False(Root((await Scan(flag)).Stdout).TryGetProperty("baselineSummary", out _));

        var mismatch = JsonNode.Parse(first.Stdout)!;
        mismatch["coverage"]!["items"]![0]!["projectPath"] = "other.csproj";
        File.WriteAllText(path, mismatch.ToJsonString());
        var skipped = await Scan();
        Assert.Contains("Skipped comparison", skipped.Stderr, StringComparison.Ordinal);
        Assert.False(Root(skipped.Stdout).TryGetProperty("baselineSummary", out _));
        Assert.Equal(2, (await Scan("--fail-on-new-only")).ExitCode);
        File.WriteAllText(path, "{}");
        Assert.Equal(2, (await Scan()).ExitCode);
        var explicitFile = Path.Combine(repo, "trusted.json");
        File.WriteAllText(explicitFile, first.Stdout);
        Assert.Equal(0, (await Scan("--baseline", explicitFile, "--fail-on-new-only")).ExitCode);
    }

    [Fact]
    public async Task Standalone_reviewed_catalog_loads_and_suggestions_cannot_become_trusted()
    {
        var repo = LicenseCurationTests.Fixture();
        File.Delete(TestSupport.ProjectFile(repo));
        var catalog = TestSupport.ProjectFile(repo, "licenses.yaml");
        var suggested = TestSupport.ProjectFile(repo, "licenses.suggested.yaml");
        File.Move(TestSupport.ProjectFile(repo, "shared.yaml"), suggested);
        Task<TestSupport.CliResult> Run(params string[] args) =>
            TestSupport.RunCli(["licenses", repo, "--format", "json", .. args]);
        Assert.DoesNotContain("LicenseRef-Vendor", (await Run()).Stdout, StringComparison.Ordinal);
        var denied = await TestSupport.RunCli("licenses", repo, "--suggest-overrides", "--output", catalog);
        Assert.Equal(2, denied.ExitCode);
        Assert.False(File.Exists(catalog));
        File.Copy(suggested, catalog);
        Assert.Contains("LicenseRef-Vendor", (await Run()).Stdout, StringComparison.Ordinal);
        Assert.DoesNotContain("LicenseRef-Vendor", (await Run("--no-license-overrides")).Stdout, StringComparison.Ordinal);
        Assert.DoesNotContain("LicenseRef-Vendor", (await Run("--no-config")).Stdout, StringComparison.Ordinal);
        File.WriteAllText(catalog, "policy: {}");
        Assert.Equal(2, (await Run()).ExitCode);
    }

    [Fact]
    public async Task Custom_suppressions_replace_convention_and_do_not_mix_with_config()
    {
        var repo = CleanRepo();
        var config = TestSupport.ProjectFile(repo);
        File.WriteAllText(TestSupport.ProjectFile(repo, "suppressions.yaml"), "invalid: true");
        File.WriteAllText(config, "suppressions_file: reviewed.yaml");
        var rules = TestSupport.ProjectFile(repo, "reviewed.yaml");
        File.WriteAllText(rules, """
            suppressions:
              - id: CVE-2021-23337
                package: npm:lodash
                reason: verified
                expires: 2099-01-01
            """);
        Task<TestSupport.CliResult> Scan() => TestSupport.RunCli("scan", repo, "--source", Src, "--format", "json");
        Assert.Single(Root((await Scan()).Stdout).GetProperty("suppressedFindings").EnumerateArray());
        File.Delete(rules);
        Assert.Equal(2, (await Scan()).ExitCode);
        File.WriteAllText(config, "suppressions_file: ../other.yaml");
        Assert.Equal(2, (await Scan()).ExitCode);
        File.WriteAllText(config, "suppressions: []");
        Assert.Contains("suppressions.yaml", (await Scan()).Stderr, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Discovered_config_applies_and_cli_flags_override()
    {
        var repo = CleanRepo();
        File.WriteAllText(TestSupport.ProjectFile(repo), $"""
            sources: ["local:{TestSupport.Advisories.Replace('\\', '/')}"]
            filters:
              min_severity: high
            policy:
              fail_on: none
            """);

        var r = await TestSupport.RunCli("scan", repo, "--format", "json");
        Assert.Equal(0, r.ExitCode);
        var root = Root(r.Stdout);
        Assert.Equal(["GHSA-ghhp-997w-qr28", "GHSA-67hx-6x53-jw92", "GHSA-5crp-9r3c-p9vr", "GHSA-35jh-r3h4-6jhm"], Ids(root));
        var eff = root.GetProperty("metadata").GetProperty("effectiveOptions");
        Assert.Equal(TestSupport.ProjectFile(repo), eff.GetProperty("configPath").GetString());
        AssertSchemaValid(r.Stdout);

        var over = await TestSupport.RunCli("scan", repo, "--format", "json", "--min-severity", "critical", "--fail-on", "high");
        Assert.Equal(1, over.ExitCode);
        Assert.Equal(4, Ids(Root(over.Stdout)).Count); // blocking highs stay visible below --min-severity
    }

    [Fact]
    public async Task Invalid_config_is_a_config_error_with_exit_2()
    {
        var repo = CleanRepo();
        File.WriteAllText(TestSupport.ProjectFile(repo), "policy:\n  fail_on: sometimes\n");
        var r = await TestSupport.RunCli("scan", repo, "--source", Src, "--format", "json");
        Assert.Equal(2, r.ExitCode);
        Assert.Equal("", r.Stdout);
        Assert.Contains("invalid config", r.Stderr, StringComparison.Ordinal);
        Assert.Contains("policy.fail_on", r.Stderr, StringComparison.Ordinal);

        var missing = await TestSupport.RunCli("scan", repo, "--source", Src, "--config", Path.Combine(repo, "nope.yaml"));
        Assert.Equal(2, missing.ExitCode);
    }

    [Fact]
    public async Task Suppressions_hide_matching_findings_until_expiry_and_warn_when_expired()
    {
        // TestSupport.FixedNow is 2026-01-02.
        var repo = CleanRepo();
        File.WriteAllText(TestSupport.ProjectFile(repo, "suppressions.yaml"), """
            suppressions:
              - id: cve-2021-23337
                package: npm:lodash
                reason: not reachable
                author: sec-team
                expires: 2026-01-02
              - id: GHSA-ghhp-997w-qr28
                package: nuget:Some.Other.Package
                reason: wrong package, no effect
                expires: 2027-01-01
              - id: GHSA-sqlc-0000-0000
                reason: old waiver
                expires: 2026-01-01
            """);

        var r = await TestSupport.RunCli("scan", repo, "--source", Src, "--format", "json", "--fail-on", "none");
        Assert.Equal(0, r.ExitCode);
        var root = Root(r.Stdout);
        Assert.DoesNotContain("GHSA-35jh-r3h4-6jhm", Ids(root));
        Assert.Contains("GHSA-ghhp-997w-qr28", Ids(root));
        Assert.Contains("GHSA-sqlc-0000-0000", Ids(root));
        var sup = Assert.Single(root.GetProperty("suppressedFindings").EnumerateArray());
        Assert.Equal("not reachable", sup.GetProperty("reason").GetString());
        Assert.Equal("GHSA-35jh-r3h4-6jhm", sup.GetProperty("finding").GetProperty("advisory").GetProperty("id").GetString());
        var exp = Assert.Single(root.GetProperty("expiredSuppressions").EnumerateArray());
        Assert.Equal("GHSA-sqlc-0000-0000", exp.GetProperty("id").GetString());
        Assert.Contains("GHSA-sqlc-0000-0000", r.Stderr, StringComparison.Ordinal);
        AssertSchemaValid(r.Stdout);

        var table = await TestSupport.RunCli("scan", repo, "--source", Src, "--fail-on", "none");
        Assert.Contains("Suppressions: 1 finding(s) suppressed, 1 expired rule(s)", table.Stdout, StringComparison.Ordinal);
        Assert.Contains("Suppressed findings (1):", table.Stdout, StringComparison.Ordinal);
        Assert.Contains("Expired suppressions (1):", table.Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Baseline_classifies_new_existing_resolved_and_gates_on_new_only()
    {
        var repo = CleanRepo();
        var first = await TestSupport.RunCli("scan", repo, "--source", Src, "--format", "json", "--fail-on", "none");
        var baseline = JsonNode.Parse(first.Stdout)!.AsObject();
        var findings = baseline["findings"]!.AsArray();

        // Drop lodash (=> new now) and add a finding that no longer exists (=> resolved).
        var lodash = findings.Single(f => f!["advisory"]!["id"]!.GetValue<string>() == "GHSA-35jh-r3h4-6jhm")!;
        findings.Remove(lodash);
        var gone = JsonNode.Parse(findings[0]!.ToJsonString())!;
        gone["advisory"]!["id"] = "GHSA-gone-0000-0000";
        gone["advisory"]!["aliases"] = new JsonArray();
        findings.Add(gone);
        var basePath = Path.Combine(TestSupport.NewTempDir(), "base.json");
        File.WriteAllText(basePath, baseline.ToJsonString());

        var r = await TestSupport.RunCli("scan", repo, "--source", Src, "--format", "json", "--baseline", basePath, "--fail-on", "none");
        Assert.Equal(0, r.ExitCode);
        var root = Root(r.Stdout);
        var bs = root.GetProperty("baselineSummary");
        Assert.Equal(1, bs.GetProperty("new").GetInt32());
        Assert.Equal(7, bs.GetProperty("existing").GetInt32());
        Assert.Equal(1, bs.GetProperty("resolved").GetInt32());
        Assert.Equal("GHSA-gone-0000-0000", Assert.Single(bs.GetProperty("resolvedFindings").EnumerateArray()).GetProperty("advisoryId").GetString());
        var statuses = root.GetProperty("findings").EnumerateArray().ToDictionary(f => f.GetProperty("advisory").GetProperty("id").GetString()!, f => f.GetProperty("baselineStatus").GetString());
        Assert.Equal("new", statuses["GHSA-35jh-r3h4-6jhm"]);
        Assert.Equal("existing", statuses["GHSA-ghhp-997w-qr28"]);
        AssertSchemaValid(r.Stdout);

        // Only the new lodash (high) counts: fail-on critical passes, fail-on high fails.
        Assert.Equal(0, (await TestSupport.RunCli("scan", repo, "--source", Src, "--baseline", basePath, "--fail-on-new-only", "--fail-on", "critical")).ExitCode);
        Assert.Equal(1, (await TestSupport.RunCli("scan", repo, "--source", Src, "--baseline", basePath, "--fail-on-new-only", "--fail-on", "high")).ExitCode);
        // Without new-only, the existing critical findings fail.
        Assert.Equal(1, (await TestSupport.RunCli("scan", repo, "--source", Src, "--baseline", basePath, "--fail-on", "critical")).ExitCode);

        var table = await TestSupport.RunCli("scan", repo, "--source", Src, "--baseline", basePath, "--fail-on", "none", "--view", "detailed");
        Assert.Contains("Baseline: new 1  existing 7  resolved 1", table.Stdout, StringComparison.Ordinal);
        Assert.Contains("BASELINE", table.Stdout, StringComparison.Ordinal);
        Assert.Contains("Resolved since baseline (1):", table.Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Baseline_matches_on_aliases_when_the_primary_id_changes()
    {
        var repo = CleanRepo();
        var first = await TestSupport.RunCli("scan", repo, "--source", Src, "--format", "json", "--fail-on", "none");
        var baseline = JsonNode.Parse(first.Stdout)!.AsObject();
        var findings = baseline["findings"]!.AsArray();

        // Simulate another source that keys every finding by a different primary ID and lists the current one as an alias.
        foreach (var f in findings)
        {
            var adv = f!["advisory"]!;
            var id = adv["id"]!.GetValue<string>();
            adv["id"] = "ALT-" + id;
            adv["aliases"] = new JsonArray(id);
        }

        var basePath = Path.Combine(TestSupport.NewTempDir(), "base.json");
        File.WriteAllText(basePath, baseline.ToJsonString());

        var r = await TestSupport.RunCli("scan", repo, "--source", Src, "--format", "json", "--baseline", basePath, "--fail-on", "none");
        var bs = Root(r.Stdout).GetProperty("baselineSummary");
        Assert.Equal(0, bs.GetProperty("new").GetInt32());
        Assert.Equal(findings.Count, bs.GetProperty("existing").GetInt32());
        Assert.Equal(0, bs.GetProperty("resolved").GetInt32());
    }

    [Theory]
    [InlineData("not json", "malformed baseline")]
    [InlineData("{\"metadata\":{}}", "findings")]
    [InlineData("{\"findings\":[]}", "metadata")]
    public async Task Bad_baseline_is_a_baseline_error(string content, string expected)
    {
        var p = Path.Combine(TestSupport.NewTempDir(), "b.json");
        File.WriteAllText(p, content);
        var r = await TestSupport.RunCli("scan", CleanRepo(), "--source", Src, "--format", "json", "--baseline", p);
        Assert.Equal(2, r.ExitCode);
        Assert.Equal("", r.Stdout);
        Assert.Contains(expected, r.Stderr, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Fail_on_new_only_without_baseline_is_an_error()
    {
        var r = await TestSupport.RunCli("scan", CleanRepo(), "--source", Src, "--format", "json", "--fail-on-new-only");
        Assert.Equal(2, r.ExitCode);
        Assert.Contains("--baseline", r.Stderr, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("package", "Affected packages (8 packages, 8 findings):")]
    [InlineData("project", "src/Api/Api.csproj  (4 findings across 4 packages | 1C 1H 1M 1U)")]
    public async Task Group_by_renders_grouped_tables(string mode, string expectedHeader)
    {
        var r = await TestSupport.RunCli("scan", CleanRepo(), "--source", Src, "--fail-on", "none", "--group-by", mode);
        Assert.Equal(0, r.ExitCode);
        Assert.Contains(expectedHeader, r.Stdout, StringComparison.Ordinal);
        Assert.Contains("NuGet:System.Text.Encodings.Web", r.Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Init_creates_validated_template_refuses_overwrite_and_forces()
    {
        var repo = CleanRepo();
        var r = await TestSupport.RunCli("init", repo);
        Assert.Equal(0, r.ExitCode);
        var path = TestSupport.ProjectFile(repo);
        Assert.Contains("Created", r.Stdout, StringComparison.Ordinal);
        Assert.Contains("detected ecosystem: all", r.Stdout, StringComparison.Ordinal);
        var text = File.ReadAllText(path);
        Assert.StartsWith("# yaml-language-server: $schema=", text, StringComparison.Ordinal);
        Assert.NotNull(Tromba.Config.RepoConfig.LoadFile(path));

        var again = await TestSupport.RunCli("init", repo);
        Assert.Equal(2, again.ExitCode);
        Assert.Contains("--force", again.Stderr, StringComparison.Ordinal);

        File.WriteAllText(path, "junk: true\n");
        Assert.Equal(0, (await TestSupport.RunCli("init", repo, "--force")).ExitCode);
        Assert.NotNull(Tromba.Config.RepoConfig.LoadFile(path));

        // The generated config is consumed by the next scan without errors.
        var scan = await TestSupport.RunCli("scan", repo, "--source", Src, "--format", "json", "--fail-on", "none");
        Assert.Equal(0, scan.ExitCode);

        var custom = Path.Combine(TestSupport.NewTempDir(), "custom.yaml");
        Assert.Equal(0, (await TestSupport.RunCli("init", repo, "-o", custom)).ExitCode);
        Assert.True(File.Exists(custom));
        Assert.Equal(2, (await TestSupport.RunCli("init", repo, "--bogus")).ExitCode);
    }

    // ---- Licenses ----

    private static string LicenseRepo()
    {
        var dir = TestSupport.NewTempDir();
        File.WriteAllText(Path.Combine(dir, "package.json"), """
            {"name":"lic","dependencies":{"a-mit":"1.0.0","c-lgpl":"1.0.0","d-none":"1.0.0","e-dual":"1.0.0"},"devDependencies":{"b-gpl":"1.0.0"}}
            """);
        File.WriteAllText(Path.Combine(dir, "package-lock.json"), """
            {
              "name": "lic", "lockfileVersion": 3, "requires": true,
              "packages": {
                "": {"name":"lic","dependencies":{"a-mit":"1.0.0","c-lgpl":"1.0.0","d-none":"1.0.0","e-dual":"1.0.0"},"devDependencies":{"b-gpl":"1.0.0"}},
                "node_modules/a-mit": {"version":"1.0.0","license":"MIT"},
                "node_modules/b-gpl": {"version":"1.0.0","license":"GPL-3.0-only","dev":true},
                "node_modules/c-lgpl": {"version":"1.0.0","license":{"type":"LGPL-2.1"}},
                "node_modules/d-none": {"version":"1.0.0"},
                "node_modules/e-dual": {"version":"1.0.0","license":"(GPL-2.0 OR MIT)"}
              }
            }
            """);

        // NuGet project with a local package folder holding the .nuspec files (zero network).
        var proj = Path.Combine(dir, "App");
        var pkgs = Path.Combine(dir, "pkgs");
        Directory.CreateDirectory(Path.Combine(proj, "obj"));
        File.WriteAllText(Path.Combine(proj, "App.csproj"), "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>");
        WriteNuspec(pkgs, "Foo.Expr", "1.0.0", "<license type=\"expression\">Apache-2.0</license>");
        WriteNuspec(pkgs, "Bar.Url", "2.0.0", "<licenseUrl>https://www.gnu.org/licenses/gpl-3.0.html</licenseUrl>");
        WriteNuspec(pkgs, "Corp.Lib", "3.0.0", "<license type=\"expression\">LicenseRef-Corp</license>");
        var folder = JsonSerializer.Serialize(pkgs + Path.DirectorySeparatorChar);
        File.WriteAllText(Path.Combine(proj, "obj", "project.assets.json"), """
            {
              "version": 3,
              "targets": {"net8.0": {
                "Foo.Expr/1.0.0": {"type":"package"},
                "Bar.Url/2.0.0": {"type":"package"},
                "Corp.Lib/3.0.0": {"type":"package"}
              }},
              "libraries": {
                "Foo.Expr/1.0.0": {"type":"package","path":"foo.expr/1.0.0"},
                "Bar.Url/2.0.0": {"type":"package","path":"bar.url/2.0.0"},
                "Corp.Lib/3.0.0": {"type":"package","path":"corp.lib/3.0.0"}
              },
              "packageFolders": { FOLDER: {} },
              "project": {"frameworks": {"net8.0": {"targetAlias":"net8.0","dependencies": {"Foo.Expr":{},"Bar.Url":{},"Corp.Lib":{}}}}}
            }
            """.Replace("FOLDER", folder, StringComparison.Ordinal));
        return dir;
    }

    private static void WriteNuspec(string root, string id, string version, string licenseXml)
    {
        var d = Path.Combine(root, id.ToLowerInvariant(), version);
        Directory.CreateDirectory(d);
        File.WriteAllText(Path.Combine(d, id.ToLowerInvariant() + ".nuspec"),
            $"<?xml version=\"1.0\"?><package xmlns=\"http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd\"><metadata><id>{id}</id><version>{version}</version>{licenseXml}</metadata></package>");
    }

    private static Dictionary<string, JsonElement> Packages(JsonElement root) =>
        root.GetProperty("licenses").GetProperty("packages").EnumerateArray().ToDictionary(p => p.GetProperty("name").GetString()!, p => p);

    [Fact]
    public async Task Licenses_inventory_classifies_npm_and_nuspec_without_network()
    {
        var r = await TestSupport.RunCli("scan", LicenseRepo(), "--source", Src, "--format", "json", "--licenses");
        Assert.Equal(0, r.ExitCode);
        var root = Root(r.Stdout);
        var lic = root.GetProperty("licenses");
        Assert.Equal(8, lic.GetProperty("totalPackages").GetInt32());
        var p = Packages(root);
        Assert.Equal("permissive", p["a-mit"].GetProperty("tier").GetString());
        Assert.Equal("strong-copyleft", p["b-gpl"].GetProperty("tier").GetString());
        Assert.Equal("LGPL-2.1", p["c-lgpl"].GetProperty("license").GetString());
        Assert.Equal("weak-copyleft", p["c-lgpl"].GetProperty("tier").GetString());
        Assert.Equal("unknown", p["d-none"].GetProperty("tier").GetString());
        Assert.Equal("permissive", p["e-dual"].GetProperty("tier").GetString());
        Assert.Equal("Apache-2.0", p["Foo.Expr"].GetProperty("license").GetString());
        Assert.Equal("GPL-3.0-only", p["Bar.Url"].GetProperty("license").GetString());
        Assert.Equal("unknown", p["Corp.Lib"].GetProperty("tier").GetString());
        Assert.False(lic.TryGetProperty("policyViolations", out _));
        var eff = root.GetProperty("metadata").GetProperty("effectiveOptions");
        Assert.True(eff.GetProperty("licenses").GetBoolean());
        AssertSchemaValid(r.Stdout);

        var table = await TestSupport.RunCli("scan", LicenseRepo(), "--source", Src, "--licenses", "--view", "detailed");
        Assert.Contains("Licenses: 8 unique packages", table.Stdout, StringComparison.Ordinal);
        Assert.Contains("License inventory (8):", table.Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Fail_on_license_fails_policy_honours_dev_ignore_tier_overrides_and_allow_rules()
    {
        var repo = LicenseRepo();
        var r = await TestSupport.RunCli("scan", repo, "--source", Src, "--format", "json", "--fail-on-license", "strong-copyleft,unknown");
        Assert.Equal(1, r.ExitCode);
        var root = Root(r.Stdout);
        Assert.Equal("fail", root.GetProperty("policyStatus").GetString());
        var viol = root.GetProperty("licenses").GetProperty("policyViolations").EnumerateArray().Select(v => v.GetProperty("package").GetString()).Order(StringComparer.Ordinal).ToList();
        Assert.Equal(["Bar.Url", "Corp.Lib", "b-gpl", "d-none"], viol);
        Assert.Equal(["strong-copyleft", "unknown"], root.GetProperty("metadata").GetProperty("effectiveOptions").GetProperty("failOnLicense").EnumerateArray().Select(e => e.GetString()));

        File.WriteAllText(TestSupport.ProjectFile(repo), """
            policy:
              ignore_dev_in_policy: true
            licenses:
              fail_on: [strong-copyleft, unknown]
              tiers:
                LicenseRef-Corp: permissive
              allow:
                - package: npm:d-none
                  reason: vendored, reviewed
                - package: nuget:Bar.Url
            """);
        var cfg = await TestSupport.RunCli("scan", repo, "--source", Src, "--format", "json");
        Assert.Equal(0, cfg.ExitCode);
        var croot = Root(cfg.Stdout);
        Assert.False(croot.GetProperty("licenses").TryGetProperty("policyViolations", out _));
        var p = Packages(croot);
        Assert.Equal("permissive", p["Corp.Lib"].GetProperty("tier").GetString());
        Assert.True(p["d-none"].GetProperty("allowed").GetBoolean());
        Assert.Equal("vendored, reviewed", p["d-none"].GetProperty("allowReason").GetString());

        var table = await TestSupport.RunCli("scan", LicenseRepo(), "--source", Src, "--fail-on-license", "strong-copyleft");
        Assert.Contains("License policy violations (2):", table.Stdout, StringComparison.Ordinal);
        Assert.Contains("[STRONG-COPYLEFT]", table.Stdout, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("viral")]
    [InlineData(",")]
    public async Task Fail_on_license_rejects_bad_tiers(string tiers)
    {
        var r = await TestSupport.RunCli("scan", LicenseRepo(), "--source", Src, "--fail-on-license", tiers);
        Assert.Equal(2, r.ExitCode);
        Assert.Contains("--fail-on-license", r.Stderr, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Deny_license_flag_fails_policy_but_or_branches_can_comply()
    {
        var r = await TestSupport.RunCli("scan", LicenseRepo(), "--source", Src, "--format", "json", "--deny-license", "mit");
        Assert.Equal(1, r.ExitCode);
        var root = Root(r.Stdout);
        AssertSchemaValid(r.Stdout);
        var viol = root.GetProperty("licenses").GetProperty("policyViolations").EnumerateArray().ToList();
        var v = Assert.Single(viol); // e-dual is "(GPL-2.0 OR MIT)": the GPL branch complies
        Assert.Equal("a-mit", v.GetProperty("package").GetString());
        Assert.Equal("deny-license", v.GetProperty("rule").GetString());
        Assert.Equal("MIT", v.GetProperty("matchedLicense").GetString());
        Assert.Equal(["mit"], root.GetProperty("metadata").GetProperty("effectiveOptions").GetProperty("denyLicenses").EnumerateArray().Select(e => e.GetString()));
    }

    private const string PolicyYaml = """
        licenses:
          fail_on: [strong-copyleft, unknown]
          deny_licenses: [LGPL-2.1-only]
          allow_licenses: [LicenseRef-Corp, GPL-3.0]
          allow:
            - package: npm:d-none
              reason: vendored
              author: sec@example.com
              expires: "2000-01-01"
            - package: npm:e-dual
              reason: dual-licensed, MIT elected
              expires: "2999-12-31"
        """;

    [Fact]
    public async Task License_policy_config_combines_deny_allow_tiers_and_expiring_exceptions()
    {
        var repo = LicenseRepo();
        File.WriteAllText(TestSupport.ProjectFile(repo), PolicyYaml);
        var r = await TestSupport.RunCli("scan", repo, "--source", Src, "--format", "json");
        Assert.Equal(1, r.ExitCode);
        AssertSchemaValid(r.Stdout);
        var root = Root(r.Stdout);
        var lic = root.GetProperty("licenses");
        var viol = lic.GetProperty("policyViolations").EnumerateArray().ToDictionary(v => v.GetProperty("package").GetString()!, v => v.GetProperty("rule").GetString());
        // c-lgpl "LGPL-2.1" is denied (canonical LGPL-2.1-only); d-none's exception expired so unknown still fails;
        // GPL-3.0-only packages and LicenseRef-Corp are allow-listed.
        Assert.Equal(new Dictionary<string, string?> { ["c-lgpl"] = "deny-license", ["d-none"] = "fail-on-tier" }, viol);
        var expired = Assert.Single(lic.GetProperty("expiredExceptions").EnumerateArray().ToList());
        Assert.Equal("npm:d-none", expired.GetProperty("package").GetString());
        Assert.Contains("license exception for npm:d-none expired on 2000-01-01", r.Stderr, StringComparison.Ordinal);
        var p = Packages(root);
        Assert.False(p["d-none"].TryGetProperty("allowed", out _));
        Assert.True(p["e-dual"].GetProperty("allowed").GetBoolean());
        Assert.Equal("2999-12-31", p["e-dual"].GetProperty("allowExpires").GetString());

        var md = await TestSupport.RunCli("scan", repo, "--source", Src, "--format", "markdown");
        Assert.Contains("`deny-license`", md.Stdout, StringComparison.Ordinal);
        Assert.Contains("Expired license exceptions (1)", md.Stdout, StringComparison.Ordinal);

        var table = await TestSupport.RunCli("scan", repo, "--source", Src);
        Assert.Contains("LGPL-2.1 is listed in deny_licenses", table.Stdout, StringComparison.Ordinal);
        Assert.Contains("Expired license exceptions (1):", table.Stdout, StringComparison.Ordinal);

        // CLI lists replace the config lists.
        var cli = await TestSupport.RunCli("scan", repo, "--source", Src, "--format", "json", "--deny-license", "SSPL-1.0", "--allow-license", "LGPL-2.1,LicenseRef-Corp,GPL-3.0-only");
        var cliViol = Root(cli.Stdout).GetProperty("licenses").GetProperty("policyViolations").EnumerateArray().Select(v => v.GetProperty("package").GetString()).ToList();
        Assert.Equal(["d-none"], cliViol);
    }

    [Fact]
    public async Task CycloneDx_carries_license_tier_and_policy_status()
    {
        var repo = LicenseRepo();
        File.WriteAllText(TestSupport.ProjectFile(repo), PolicyYaml);
        var r = await TestSupport.RunCli("scan", repo, "--source", Src, "--format", "cyclonedx-json");
        Assert.Equal(1, r.ExitCode);
        var comps = Root(r.Stdout).GetProperty("components").EnumerateArray().ToDictionary(
            c => c.GetProperty("name").GetString()!,
            c => c.GetProperty("properties").EnumerateArray().ToDictionary(x => x.GetProperty("name").GetString()!, x => x.GetProperty("value").GetString()));
        Assert.Equal("violation", comps["c-lgpl"]["tromba:license-policy"]);
        Assert.Equal("deny-license", comps["c-lgpl"]["tromba:license-policy-rule"]);
        Assert.Equal("weak-copyleft", comps["c-lgpl"]["tromba:license-tier"]);
        Assert.Equal("compliant", comps["a-mit"]["tromba:license-policy"]);
        Assert.Equal("excepted", comps["e-dual"]["tromba:license-policy"]);
        Assert.Equal("unknown", comps["Corp.Lib"]["tromba:license-tier"]);
        Assert.Equal("compliant", comps["Corp.Lib"]["tromba:license-policy"]); // unknown tier, but allow_licenses lists LicenseRef-Corp

        // No gate configured: tier only, no policy status.
        var plain = await TestSupport.RunCli("scan", LicenseRepo(), "--source", Src, "--format", "cyclonedx-json", "--licenses");
        Assert.DoesNotContain("tromba:license-policy", plain.Stdout, StringComparison.Ordinal);
        Assert.Contains("tromba:license-tier", plain.Stdout, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("MIT OR GPL-3.0")]
    [InlineData("(MIT)")]
    [InlineData(",")]
    public async Task Deny_license_rejects_expressions(string ids)
    {
        var r = await TestSupport.RunCli("scan", LicenseRepo(), "--source", Src, "--deny-license", ids);
        Assert.Equal(2, r.ExitCode);
        Assert.Contains("--deny-license", r.Stderr, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("licenses:\n  deny_licenses: [\"MIT OR GPL-3.0\"]\n", "licenses.deny_licenses[0]")]
    [InlineData("licenses:\n  deny_licenses: [GPL-3.0-only]\n  allow_licenses: [gpl-3.0]\n", "also listed in licenses.deny_licenses")]
    [InlineData("licenses:\n  allow:\n    - package: npm:x\n      expires: soon\n", "licenses.allow[0].expires")]
    public async Task License_policy_config_is_validated(string yaml, string expected)
    {
        var repo = LicenseRepo();
        File.WriteAllText(TestSupport.ProjectFile(repo), yaml);
        var r = await TestSupport.RunCli("scan", repo, "--source", Src);
        Assert.Equal(2, r.ExitCode);
        Assert.Contains(expected, r.Stderr, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Sarif_and_pr_comment_report_license_violations()
    {
        var repo = LicenseRepo();
        File.WriteAllText(TestSupport.ProjectFile(repo), PolicyYaml);
        var sarif = await TestSupport.RunCli("scan", repo, "--source", Src, "--format", "sarif");
        Assert.Equal(1, sarif.ExitCode);
        var run = Root(sarif.Stdout).GetProperty("runs")[0];
        var rules = run.GetProperty("tool").GetProperty("driver").GetProperty("rules").EnumerateArray().Select(x => x.GetProperty("id").GetString()).ToList();
        Assert.Equal(["tromba/license/deny-license", "tromba/license/fail-on-tier"], rules.Where(id => id!.StartsWith("tromba/license/", StringComparison.Ordinal)));
        var lic = run.GetProperty("results").EnumerateArray().Where(x => x.GetProperty("ruleId").GetString()!.StartsWith("tromba/license/", StringComparison.Ordinal)).ToList();
        Assert.Equal(2, lic.Count);
        foreach (var res in lic)
        {
            Assert.Equal("error", res.GetProperty("level").GetString());
            Assert.Equal(res.GetProperty("ruleId").GetString(), rules[res.GetProperty("ruleIndex").GetInt32()]);
            Assert.NotEmpty(res.GetProperty("locations").EnumerateArray());
            Assert.True(res.GetProperty("partialFingerprints").TryGetProperty("trombaLicense/v1", out _));
        }

        var deny = lic.Single(x => x.GetProperty("ruleId").GetString() == "tromba/license/deny-license");
        Assert.Equal("c-lgpl", deny.GetProperty("properties").GetProperty("package").GetString());
        Assert.Contains("deny_licenses", deny.GetProperty("message").GetProperty("text").GetString(), StringComparison.Ordinal);

        var pr = await TestSupport.RunCli("scan", repo, "--source", Src, "--format", "pr-comment");
        Assert.Contains("Licenses: 8 packages · **2 policy violations** · :warning: 1 expired exception", pr.Stdout, StringComparison.Ordinal);
        Assert.Contains("#### License policy violations (2)", pr.Stdout, StringComparison.Ordinal);
        Assert.Contains("| `c-lgpl@1.0.0` (npm) | `LGPL-2.1` | `deny-license` |", pr.Stdout, StringComparison.Ordinal);

        var clean = await TestSupport.RunCli("scan", LicenseRepo(), "--source", Src, "--format", "pr-comment", "--licenses");
        Assert.Contains("no policy violations", clean.Stdout, StringComparison.Ordinal);
        Assert.DoesNotContain("#### License policy violations", clean.Stdout, StringComparison.Ordinal);
        var plainSarif = await TestSupport.RunCli("scan", LicenseRepo(), "--source", Src, "--format", "sarif", "--licenses");
        Assert.DoesNotContain("tromba/license/", plainSarif.Stdout, StringComparison.Ordinal);
    }
}

