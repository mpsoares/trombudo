using System.Text.Json;
using Tromba.Config;
using Tromba.Engine;
using Tromba.Model;

namespace Tromba.Tests;

public sealed class LicenseCurationTests
{
    private const string Vendor = "LicenseRef-Vendor";
    private static readonly LicenseOverride Rule = new("nuget:DevExpress.*", Vendor, "Reviewed terms", "24.1.*");
    private static PackageOccurrence Pkg(string? raw = null, string name = "devexpress.core", string version = "24.1.3") =>
        new() { Ecosystem = Ecosystems.NuGet, Name = name, ResolvedVersion = version, RawLicense = raw,
            InventoryPath = "lock", ProjectPath = "app", Context = "", DependencyContext = "direct" };

    private static LicenseConfig Rules(params LicenseOverride[] rules) => new()
    {
        Tiers = [new(Vendor, "proprietary")], Overrides = [.. rules],
    };

    private static LicenseSummary Build(LicenseConfig cfg, params PackageOccurrence[] pkgs) =>
        LicenseInventory.Build(pkgs, ["strong-copyleft", "proprietary", "unknown"], false, cfg, now: TestSupport.FixedNow);

    [Fact]
    public void Curating_does_not_exempt_the_package_and_preserves_four_tier_gates()
    {
        var cfg = Rules(Rule);
        var pkg = Pkg();
        var summary = Build(cfg, pkg);
        var item = Assert.Single(summary.Packages);
        Assert.Equal("proprietary", pkg.LicenseTier);
        Assert.Equal(Vendor, pkg.License);
        Assert.Equal("config", item.LicenseSource);
        Assert.Equal("UNKNOWN", item.Curation!.DetectedLicense);
        Assert.Equal(1, summary.ByTier.Proprietary);
        Assert.False(item.Allowed);
        Assert.Contains("commercial-review", item.Obligations!);
        Assert.Equal("fail-on-tier", Assert.Single(summary.PolicyViolations!).Rule);
        Assert.NotNull(LicenseInventory.Build([pkg], ["permissive", "weak-copyleft", "strong-copyleft", "unknown"], false, cfg).PolicyViolations);
        cfg.AllowLicenses = [Vendor];
        Assert.Null(Build(cfg, pkg).PolicyViolations);
        cfg.AllowLicenses = [];
        cfg.DenyLicenses = [Vendor];
        Assert.Equal("deny-license", Assert.Single(Build(cfg, pkg).PolicyViolations!).Rule);
        Assert.Null(Assert.Single(Build(cfg, Pkg(version: "24.10.3")).Packages).Curation);
    }

    [Fact]
    public void A_later_restricted_declaration_cannot_be_hidden_by_the_first_project()
    {
        var mit = Pkg("MIT");
        var gpl = Pkg("GPL-3.0-only");
        var summary = Build(Rules(Rule), mit, gpl);
        Assert.Equal("GPL-3.0-only", Assert.Single(summary.PolicyViolations!).License);
        Assert.Equal("MIT", mit.License);
        Assert.Equal("GPL-3.0-only", gpl.License);
        Assert.Contains(summary.CurationDiagnostics!, s => s.Contains("conflicting declarations", StringComparison.Ordinal));
    }

    [Fact]
    public void Local_tiers_and_rules_win_ties_but_a_pinned_catalog_rule_beats_a_glob()
    {
        var dir = Fixture();
        var path = TestSupport.ProjectFile(dir);
        var cfg = RepoConfig.ParseFile("""
            licenses:
              overrides_file: shared.yaml
              tiers:
                LicenseRef-Vendor: unknown
              overrides:
                - package: "npm:@vendor/*"
                  license: MIT
                  reason: local
            """, path).Licenses;
        var pkg = Pkg(name: "@vendor/core", version: "1.2.3");
        pkg.Ecosystem = Ecosystems.Npm;
        Assert.Equal("unknown", Assert.Single(cfg.Tiers!).Value);
        Assert.Equal("MIT", Assert.Single(Build(cfg, pkg).Packages).License);
        cfg.Overrides.Add(new("npm:@vendor/core", "ISC", "narrow", "1.2.3", Catalog: "shared.yaml"));
        Assert.Equal("ISC", Assert.Single(Build(cfg, pkg).Packages).License);
        Assert.Throws<ConfigException>(() => RepoConfig.ParseFile("licenses:\n  allow:\n    - package: 'npm:@vendor/*'", path));
    }

    [Fact]
    public void Appending_creates_a_new_config_and_preserves_a_block_sequence()
    {
        var path = TestSupport.ProjectFile(TestSupport.NewTempDir());
        var first = YamlEditor.Load(path).AppendLicenseOverride(Rule).Save(path);
        Assert.Equal(Rule, Assert.Single(first.Licenses.Overrides));
        var second = YamlEditor.Load(path).AppendLicenseOverride(Rule with { Package = "npm:@vendor/*" }).Save(path);
        Assert.Equal(2, second.Licenses.Overrides.Count);
    }

    [Theory]
    [InlineData("UNLICENSED")]
    [InlineData("SEE LICENSE IN license.txt")]
    [InlineData("GPL-3.0-only")]
    [InlineData("VendorCustom")]
    public void Unknown_only_respects_declarations_across_projects(string declared)
    {
        var first = Pkg("UNKNOWN");
        var second = Pkg(declared, "DevExpress.Core");
        var result = Build(Rules(Rule), first, second);
        var item = Assert.Single(result.Packages);
        Assert.Equal("conflict", item.Curation!.Status);
        Assert.Equal(declared, item.License);
        Assert.Equal(declared, first.License);
        Assert.Equal("lockfile", item.LicenseSource);
        Assert.NotNull(result.PolicyViolations);
        var verified = Rule with { Package = "nuget:DevExpress.Core", Version = "24.1.3", When = "always", Author = "reviewer", Reference = "PO-123" };
        verified.Validate(0);
        var reviewed = Assert.Single(Build(Rules(verified), first, second).Packages);
        Assert.Equal(LicenseTiers.IsUnknownMarker(declared) ? Vendor : declared, reviewed.License);
    }

    [Fact]
    public void Specificity_conflicts_and_inclusive_dates_prevent_broad_fallback()
    {
        var exact = Rule with { Package = "nuget:DevExpress.Core", Version = null, License = "MIT", ReviewBy = "2026-01-02" };
        Assert.Equal("MIT", Assert.Single(Build(Rules(Rule, exact), Pkg()).Packages).License);
        var tied = Build(Rules(exact, exact with { License = "ISC" }), Pkg());
        Assert.Equal("conflict", Assert.Single(tied.Packages).Curation!.Status);
        Assert.NotNull(tied.PolicyViolations);
        foreach (var stale in new[] { exact with { ReviewBy = "2026-01-01" }, exact with { Expires = "2026-01-01" } })
        {
            var result = Build(Rules(Rule, stale), Pkg());
            var item = Assert.Single(result.Packages);
            Assert.Equal("UNKNOWN", item.License);
            Assert.Equal(stale.Expires is null ? "overdue" : "expired", item.Curation!.Status);
            Assert.NotNull(result.CurationDiagnostics);
        }
    }

    [Theory]
    [InlineData("https://example.org/a.yaml")]
    [InlineData("../out.yaml")]
    [InlineData("/tmp/other.yaml")]
    [InlineData("missing.yaml")]
    public void Rejects_unsafe_or_missing_catalogs(string file)
    {
        var path = TestSupport.ProjectFile(TestSupport.NewTempDir());
        Assert.Throws<ConfigException>(() => RepoConfig.ParseFile($"licenses:\n  overrides_file: '{file}'", path));
    }

    [Fact]
    public void Rejects_incomplete_or_unverified_overrides_and_catalog_policy_keys()
    {
        foreach (var rule in new[] { Rule with { Reason = "" }, Rule with { When = "always" }, Rule with { License = "UNKNOWN" },
            Rule with { Version = "24.*.*" }, Rule with { ReviewBy = "2026-02-31" }, Rule with { Package = "npm:*" } })
            Assert.Throws<ConfigException>(() => rule.Validate(0));
        var dir = TestSupport.NewTempDir();
        File.WriteAllText(TestSupport.ProjectFile(dir, "shared.yaml"), "allow_licenses: [MIT]\n");
        Assert.Throws<ConfigException>(() => RepoConfig.ParseFile("licenses:\n  overrides_file: shared.yaml", TestSupport.ProjectFile(dir)));
    }

    [Theory]
    [InlineData("LicenseRef-Vendor AND Apache-2.0")]
    [InlineData("Apache-2.0 AND LicenseRef-Vendor")]
    [InlineData("(LicenseRef-Vendor AND Apache-2.0)")]
    [InlineData("LicenseRef-Vendor AND (Apache-2.0 OR GPL-3.0-only)")]
    public void Compound_terms_retain_all_obligations_in_either_order(string expression)
    {
        var item = Assert.Single(Build(Rules(), Pkg(expression)).Packages);
        Assert.Equal(["commercial-review", "include-notice", "attribution"], item.Obligations);
    }

    [Fact]
    public void Commercial_review_follows_the_selected_expression_branch()
    {
        var cfg = Rules();
        Assert.Equal(["attribution"], Assert.Single(Build(cfg, Pkg("LicenseRef-Vendor OR MIT")).Packages).Obligations);
        Assert.Equal(["disclose-source", "commercial-review", "attribution"],
            Assert.Single(Build(cfg, Pkg("GPL-3.0-only AND LicenseRef-Vendor")).Packages).Obligations);
    }

    private static async Task<JsonElement> SingleComponent(string dir)
    {
        var result = await TestSupport.RunCli("scan", dir, "--source", "local:" + TestSupport.Advisories,
            "--enrich", "none", "--format", "cyclonedx-json");
        Assert.Equal(1, result.ExitCode);
        using var doc = JsonDocument.Parse(result.Stdout);
        var component = Assert.Single(doc.RootElement.GetProperty("components").EnumerateArray());
        var root = doc.RootElement.GetProperty("dependencies")[0];
        Assert.Equal(component.GetProperty("bom-ref").GetString(), Assert.Single(root.GetProperty("dependsOn").EnumerateArray()).GetString());
        return component.Clone();
    }

    private static string? Property(JsonElement component, string name) =>
        component.GetProperty("properties").EnumerateArray()
            .Single(p => p.GetProperty("name").GetString() == "tromba:" + name).GetProperty("value").GetString();

    [Fact]
    public async Task CycloneDx_unifies_NuGet_casing_and_uses_the_inventory_policy()
    {
        var dir = TestSupport.NewTempDir();
        foreach (var (project, name) in new[] { ("a", "DevExpress.Example"), ("b", "devexpress.example") })
        {
            var path = Directory.CreateDirectory(Path.Combine(dir, project)).FullName;
            File.WriteAllText(Path.Combine(path, "Demo.csproj"),
                $"""<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup><ItemGroup><PackageReference Include="{name}" Version="24.1.3"/></ItemGroup></Project>""");
            File.WriteAllText(Path.Combine(path, "packages.lock.json"), $$"""
                {"version":1,"dependencies":{"net10.0":{"{{name}}":{"type":"Direct","requested":"[24.1.3, )","resolved":"24.1.3","contentHash":"test"} } } }
                """);
        }
        File.WriteAllText(TestSupport.ProjectFile(dir), """
            licenses:
              fail_on: [proprietary]
              tiers:
                LicenseRef-Vendor: proprietary
              overrides:
                - package: "nuget:DevExpress.*"
                  license: LicenseRef-Vendor
                  reason: reviewed
            """);
        var component = await SingleComponent(dir);
        Assert.Equal(Vendor, component.GetProperty("licenses")[0].GetProperty("license").GetProperty("name").GetString());
        Assert.Equal("violation", Property(component, "license-policy"));
        Assert.Equal("curated", Property(component, "license-curation"));
        Assert.Equal("proprietary", Property(component, "license-tier"));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Conflicting_declarations_keep_their_own_text_and_export_the_evaluated_license(bool reverse)
    {
        var dir = TestSupport.NewTempDir();
        var ids = reverse ? new[] { "GPL-3.0-only", "MIT" } : ["MIT", "GPL-3.0-only"];
        foreach (var (index, id) in ids.Index())
        {
            var path = Path.Combine(dir, index == 0 ? "a" : "b");
            var module = Directory.CreateDirectory(Path.Combine(path, "node_modules", "vendor-pkg")).FullName;
            File.WriteAllText(Path.Combine(path, "package.json"), """{"name":"demo","version":"1.0.0","dependencies":{"vendor-pkg":"1.2.3"}}""");
            File.WriteAllText(Path.Combine(path, "package-lock.json"), $$"""
                {"name":"demo","lockfileVersion":3,"packages":{"":{"name":"demo","dependencies":{"vendor-pkg":"1.2.3"} },
                "node_modules/vendor-pkg":{"version":"1.2.3","license":"{{id}}"} } }
                """);
            File.WriteAllText(Path.Combine(module, "package.json"), $$"""{"name":"vendor-pkg","version":"1.2.3","license":"{{id}}"}""");
            File.WriteAllText(Path.Combine(module, "LICENSE"), id + " license body");
            File.WriteAllText(Path.Combine(module, "NOTICE"), id + " upstream notice");
        }
        File.WriteAllText(TestSupport.ProjectFile(dir), "licenses:\n  fail_on: [strong-copyleft]\n");
        var result = await TestSupport.RunCli("licenses", dir, "--format", "notices", "--include-license-texts",
            "--emit", "json=" + Path.Combine(dir, "report.json"));
        Assert.Equal(1, result.ExitCode);
        Assert.Contains("conflicting declarations", result.Stderr, StringComparison.Ordinal);
        foreach (var id in ids)
        {
            Assert.Contains($"({id}) ---\n\n{id} license body", result.Stdout, StringComparison.Ordinal);
            Assert.Contains($"{id} upstream notice", result.Stdout, StringComparison.Ordinal);
        }
        using var report = JsonDocument.Parse(File.ReadAllText(Path.Combine(dir, "report.json")));
        var item = Assert.Single(report.RootElement.GetProperty("packages").EnumerateArray());
        Assert.Equal("GPL-3.0-only license body", item.GetProperty("licenseText").GetString());
        Assert.Equal("GPL-3.0-only upstream notice", item.GetProperty("noticeText").GetString());
        var other = Assert.Single(item.GetProperty("additionalEvidence").EnumerateArray());
        Assert.Equal("MIT", other.GetProperty("license").GetString());
        Assert.Equal("MIT license body", other.GetProperty("licenseText").GetString());
        Assert.Equal("MIT upstream notice", other.GetProperty("noticeText").GetString());
        var component = await SingleComponent(dir);
        Assert.Equal("GPL-3.0-only", component.GetProperty("licenses")[0].GetProperty("license").GetProperty("id").GetString());
        Assert.Equal("strong-copyleft", Property(component, "license-tier"));
        Assert.Equal("violation", Property(component, "license-policy"));
    }

    [Fact]
    public async Task Bundled_text_does_not_inherit_a_conflicting_lockfile_declaration()
    {
        var dir = Fixture();
        var module = Directory.CreateDirectory(Path.Combine(dir, "node_modules", "@vendor", "widget")).FullName;
        File.WriteAllText(Path.Combine(module, "package.json"), """{"name":"@vendor/widget","version":"1.2.3","license":"MIT"}""");
        File.WriteAllText(Path.Combine(module, "LICENSE"), "Text for the bundled MIT declaration");
        var result = await TestSupport.RunCli("licenses", dir, "--format", "json", "--include-license-texts");
        Assert.Equal(1, result.ExitCode);
        Assert.Contains("conflicting declarations", result.Stderr, StringComparison.Ordinal);
        using var doc = JsonDocument.Parse(result.Stdout);
        var item = Assert.Single(doc.RootElement.GetProperty("packages").EnumerateArray(),
            p => p.GetProperty("license").GetString() == "GPL-3.0-only");
        Assert.False(item.TryGetProperty("licenseText", out _));
        var evidence = Assert.Single(item.GetProperty("additionalEvidence").EnumerateArray());
        Assert.Equal("MIT", evidence.GetProperty("license").GetString());
        Assert.Equal("Text for the bundled MIT declaration", evidence.GetProperty("licenseText").GetString());
    }

    internal static string Fixture()
    {
        var dir = TestSupport.NewTempDir();
        File.WriteAllText(Path.Combine(dir, "package.json"), """
            {"name":"demo","version":"1.0.0","dependencies":{"@vendor/core":"1.2.3","@vendor/widget":"1.2.3","other":"1.0.0"}}
            """);
        File.WriteAllText(Path.Combine(dir, "package-lock.json"), """
            {"name":"demo","lockfileVersion":3,"packages":{
              "":{"name":"demo","dependencies":{"@vendor/core":"1.2.3","@vendor/widget":"1.2.3","other":"1.0.0"}},
              "node_modules/@vendor/core":{"version":"1.2.3"},
              "node_modules/@vendor/widget":{"version":"1.2.3","license":"GPL-3.0-only"},
              "node_modules/other":{"version":"1.0.0"}}}
            """);
        File.WriteAllText(TestSupport.ProjectFile(dir), """
            # keep me
            licenses:
              enabled: true
              fail_on: [strong-copyleft, proprietary, unknown]
              allow_licenses: [LicenseRef-Vendor]
              overrides_file: shared.yaml
            """);
        File.WriteAllText(TestSupport.ProjectFile(dir, "shared.yaml"), """
            tiers:
              LicenseRef-Vendor: proprietary
            overrides:
              - package: "npm:@vendor/*"
                license: LicenseRef-Vendor
                reason: "contract <script>bad()</script>"
                author: reviewer
                reference: PO-123
                review_by: "2099-01-01"
              - package: "npm:Other"
                license: ISC
                reason: case sensitive
            """);
        return dir;
    }

    [Fact]
    public async Task Catalog_reports_preserve_evidence_and_policy_and_escape_authored_text()
    {
        var dir = Fixture();
        var module = Directory.CreateDirectory(Path.Combine(dir, "node_modules", "@vendor", "core")).FullName;
        File.WriteAllText(Path.Combine(module, "package.json"), """{"name":"@vendor/core","version":"1.2.3"}""");
        File.WriteAllText(Path.Combine(module, "LICENSE"), "Original vendor contract X");
        File.WriteAllText(Path.Combine(module, "NOTICE"), "Original vendor notice Y");
        string Out(string ext) => Path.Combine(dir, "audit." + ext);
        var result = await TestSupport.RunCli("licenses", dir, "--format", "json", "--html-interactive",
            "--emit", "html=" + Out("html"), "--emit", "csv=" + Out("csv"), "--emit", "markdown=" + Out("md"), "--emit", "notices=" + Out("txt"));
        Assert.Equal(1, result.ExitCode);
        Assert.Contains("unused license override", result.Stderr, StringComparison.Ordinal);
        Assert.Contains("preserved GPL", result.Stderr, StringComparison.Ordinal);
        using var doc = JsonDocument.Parse(result.Stdout);
        Assert.Equal(1, doc.RootElement.GetProperty("summary").GetProperty("byTier").GetProperty("proprietary").GetInt32());
        var curated = Assert.Single(doc.RootElement.GetProperty("packages").EnumerateArray(), p => p.GetProperty("license").GetString() == Vendor);
        Assert.Equal("compliant", curated.GetProperty("policyStatus").GetString());
        Assert.Equal("shared.yaml", curated.GetProperty("curation").GetProperty("catalog").GetString());
        foreach (var ext in new[] { "html", "csv", "md" })
        {
            var report = File.ReadAllText(Out(ext));
            foreach (var field in new[] { "reviewer", "PO-123", "shared.yaml", "2099-01-01", "curated", "conflict", "config" })
                Assert.Contains(field, report, StringComparison.Ordinal);
        }
        var html = File.ReadAllText(Out("html"));
        Assert.DoesNotContain("<script>bad()", html, StringComparison.Ordinal);
        Assert.Contains("data-source='config'", html, StringComparison.Ordinal);
        var notices = File.ReadAllText(Out("txt"));
        Assert.Contains("Original vendor contract X", notices, StringComparison.Ordinal);
        Assert.Contains("Original vendor notice Y", notices, StringComparison.Ordinal);
        Assert.DoesNotContain("PO-123", notices, StringComparison.Ordinal);
        var scan = await TestSupport.RunCli("scan", dir, "--source", "local:" + TestSupport.Advisories, "--enrich", "none", "--format", "json",
            "--emit", "cyclonedx-json=" + Out("sbom"));
        Assert.Contains("\"detectedLicense\"", scan.Stdout, StringComparison.Ordinal);
        Assert.Contains("tromba:license-curation", File.ReadAllText(Out("sbom")), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Suggestions_are_inactive_exact_and_do_not_overwrite_catalog()
    {
        var dir = Fixture();
        var path = Path.Combine(dir, "suggestions.yaml");
        var result = await TestSupport.RunCli("licenses", dir, "--suggest-overrides", "--output", path);
        Assert.Equal(1, result.ExitCode);
        var yaml = File.ReadAllText(path);
        Assert.All(File.ReadLines(path), line => Assert.StartsWith("#", line, StringComparison.Ordinal));
        Assert.Contains("npm:other", yaml, StringComparison.Ordinal);
        Assert.DoesNotContain("@vendor", yaml, StringComparison.Ordinal);
        Assert.Empty(RepoConfig.Parse(yaml).Licenses.Overrides);
        var denied = await TestSupport.RunCli("licenses", dir, "--suggest-overrides", "--output", TestSupport.ProjectFile(dir, "shared.yaml"));
        Assert.Contains("cannot overwrite", denied.Stderr, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Suggestions_group_a_scope_by_major_minor_and_keep_singletons_exact()
    {
        var dir = TestSupport.NewTempDir();
        File.WriteAllText(Path.Combine(dir, "package.json"), """
            {"name":"demo","version":"1.0.0","dependencies":{"@acme/a":"2.3.1","@acme/b":"2.3.4","@acme/c":"3.0.0","@acme/d":"2.3.0"}}
            """);
        File.WriteAllText(Path.Combine(dir, "package-lock.json"), """
            {"name":"demo","lockfileVersion":3,"packages":{
              "":{"name":"demo","dependencies":{"@acme/a":"2.3.1","@acme/b":"2.3.4","@acme/c":"3.0.0","@acme/d":"2.3.0"}},
              "node_modules/@acme/a":{"version":"2.3.1"},
              "node_modules/@acme/b":{"version":"2.3.4"},
              "node_modules/@acme/c":{"version":"3.0.0"},
              "node_modules/@acme/d":{"version":"2.3.0","license":"UNLICENSED"}}}
            """);
        var result = await TestSupport.RunCli("licenses", dir, "--suggest-overrides");
        var yaml = result.Stdout;
        Assert.Contains("# covers 2:\n#     #   @acme/a 2.3.1\n#     #   @acme/b 2.3.4\n", yaml, StringComparison.Ordinal);
        Assert.Contains("package: npm:@acme/*\n#       version: 2.3.*", yaml, StringComparison.Ordinal);
        Assert.Contains("package: npm:@acme/c\n#       version: 3.0.0", yaml, StringComparison.Ordinal);
        Assert.Contains("package: npm:@acme/d\n#       version: 2.3.0", yaml, StringComparison.Ordinal);
        Assert.Contains("Verify UNLICENSED", yaml, StringComparison.Ordinal);
        Assert.Equal(3, yaml.Split("- package:").Length - 1);
        var active = string.Join('\n', yaml.Split('\n').Skip(1).Select(l => l.StartsWith("# ", StringComparison.Ordinal) ? l[2..] : l)
            .Where(l => !l.TrimStart().StartsWith('#'))).Replace("<", "x").Replace(">", "x");
        foreach (var rule in RepoConfig.Parse(active).Licenses.Overrides) rule.Validate(0);
    }
    [Fact]
    public async Task Suggestions_collapse_a_NuGet_vendor_family_and_list_every_covered_package()
    {
        var dir = TestSupport.NewTempDir();
        var names = Enumerable.Range(1, 12).Select(i => $"Acme.Widgets.Part{i:D2}").ToList();
        File.WriteAllText(Path.Combine(dir, "Demo.csproj"), """<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup></Project>""");
        File.WriteAllText(Path.Combine(dir, "packages.lock.json"), "{\"version\":1,\"dependencies\":{\"net10.0\":{"
            + string.Join(',', names.Select(n => $"\"{n}\":{{\"type\":\"Direct\",\"requested\":\"[26.1.5, )\",\"resolved\":\"26.1.5\",\"contentHash\":\"t\"}}")) + "}}}");
        var path = Path.Combine(dir, "suggested-overrides.yaml");
        await TestSupport.RunCli("licenses", dir, "--suggest-overrides", "--output", path);
        var yaml = File.ReadAllText(path);
        Assert.Contains("# covers 12:\n", yaml, StringComparison.Ordinal);
        foreach (var n in names) Assert.Contains($"#     #   {n} 26.1.5\n", yaml, StringComparison.Ordinal);
        Assert.DoesNotContain("more", yaml, StringComparison.Ordinal);
        Assert.Contains("package: NuGet:Acme.Widgets.*\n#       version: 26.1.*", yaml, StringComparison.Ordinal);
        Assert.Equal(1, yaml.Split("- package:").Length - 1);
    }
}
