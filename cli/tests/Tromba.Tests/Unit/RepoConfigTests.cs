using Tromba.Config;
using Tromba.Scanning;

namespace Tromba.Tests.Unit;

public sealed class RepoConfigTests
{
    [Fact]
    public void Parses_every_section()
    {
        var cfg = RepoConfig.Parse("""
            ecosystem: npm
            sources: [osv, ghsa]
            enrich: [kev]
            exclude_paths: ["**/samples/**"]
            exclude_packages: ["npm:@types/*"]
            exclude_advisories: [GHSA-x]
            timeout: 60
            baseline: reports/base.json
            filters:
              min_severity: medium
              prod_only: true
              min_epss: 0.5
              group_by: package
              sort: epss
            policy:
              fail_on: critical
              fail_on_kev: true
              min_coverage: 90
            licenses:
              enabled: true
              fail_on: [strong-copyleft]
              tiers:
                LicenseRef-Corp: permissive
              allow:
                - package: npm:left-pad
                  reason: vetted
            """);
        cfg.Suppressions = RepoConfig.ParseSuppressions("""
            suppressions:
              - id: GHSA-1
                package: nuget:Foo
                reason: r
                author: a
                expires: 2030-12-31
            """).Suppressions;
        cfg.Validate();

        Assert.Equal("npm", cfg.Ecosystem);
        Assert.Equal(["osv", "ghsa"], cfg.Sources);
        Assert.Equal(60, cfg.Timeout);
        Assert.Equal("medium", cfg.Filters.MinSeverity);
        Assert.Equal(0.5, cfg.Filters.MinEpss);
        Assert.Equal("critical", cfg.Policy.FailOn);
        Assert.Equal(90, cfg.Policy.MinCoverage);
        Assert.Equal("nuget:Foo", Assert.Single(cfg.Suppressions).Package);
        Assert.Equal(["strong-copyleft"], cfg.Licenses.FailOn);
        Assert.Equal(new KeyValuePair<string, string>("LicenseRef-Corp", "permissive"), Assert.Single(cfg.Licenses.Tiers!));
        Assert.Equal("npm:left-pad", Assert.Single(cfg.Licenses.Allow!).Package);
    }

    [Theory]
    [InlineData("bogus: 1", "unknown key \"bogus\"")]
    [InlineData("filters:\n  nope: true", "unknown key \"filters.nope\"")]
    [InlineData("filters:\n  prod_only: \"true\"", "prod_only")]
    [InlineData("timeout: \"30\"", "timeout")]
    [InlineData("timeout: 0", "timeout")]
    [InlineData("policy:\n  fail_on: severe", "policy.fail_on")]
    [InlineData("ecosystem: pypi", "ecosystem")]
    [InlineData("filters:\n  min_epss: 2", "min_epss")]
    [InlineData("suppressions:\n  - id: X\n    reason: r\n    expires: 2030-13-01", "expires")]
    [InlineData("suppressions:\n  - id: X\n    expires: 2030-01-01", "reason")]
    [InlineData("licenses:\n  fail_on: [viral]", "viral")]
    [InlineData("cache_ttl: forever", "cache_ttl")]
    public void Strict_validation_reports_the_offending_key(string yaml, string expected)
    {
        var ex = Assert.ThrowsAny<Exception>(() => (yaml.StartsWith("suppressions:", StringComparison.Ordinal) ? RepoConfig.ParseSuppressions(yaml) : RepoConfig.Parse(yaml)).Validate());
        Assert.True(ex is ConfigException or YamlException, ex.GetType().Name);
        Assert.Contains(expected, ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Locate_walks_upward_uses_nearest_project_folder_and_stops_at_git_root()
    {
        var root = TestSupport.NewTempDir();
        var repo = Path.Combine(root, "repo");
        var deep = Path.Combine(repo, "src", "app");
        Directory.CreateDirectory(deep);
        Directory.CreateDirectory(Path.Combine(repo, ".git"));

        // Above the repository root: never picked up.
        File.WriteAllText(TestSupport.ProjectFile(root), "timeout: 5\n");
        Assert.Null(RepoConfig.Locate(deep, null).Path);
        // A pre-.tromba/ config is refused rather than silently ignored.
        foreach (var legacy in new[] { "tromba.yaml", ".tromba.yaml" })
        {
            var file = Path.Combine(repo, legacy);
            File.WriteAllText(file, "timeout: 6\n");
            Assert.Contains("no longer read", Assert.Throws<ConfigException>(() => RepoConfig.Locate(deep, null)).Message, StringComparison.Ordinal);
            Assert.Null(RepoConfig.Locate(deep, null, disabled: true).Path);
            File.Delete(file);
        }
        File.WriteAllText(TestSupport.ProjectFile(repo), "timeout: 8\n");
        Assert.Equal(8, RepoConfig.Locate(deep, null).Load().Timeout);
        File.WriteAllText(TestSupport.ProjectFile(deep, "suppressions.yaml"), "suppressions: []\n");
        Assert.Null(RepoConfig.Locate(deep, null).Load().Timeout);
        Assert.Null(RepoConfig.Locate(deep, null, disabled: true).Path);
        Assert.Equal("x.yaml", RepoConfig.Locate(deep, "x.yaml").Path);
    }

    [Fact]
    public void LoadFile_wraps_errors_with_path()
    {
        var dir = TestSupport.NewTempDir();
        var p = Path.Combine(dir, "custom.yaml");
        File.WriteAllText(p, "policy:\n  fail_on: nope\n");
        var ex = Assert.Throws<ConfigException>(() => RepoConfig.LoadFile(p));
        Assert.StartsWith($"invalid config \"{p}\"", ex.Message, StringComparison.Ordinal);
        Assert.Throws<ConfigException>(() => RepoConfig.LoadFile(Path.Combine(dir, "missing.yaml")));
    }

    [Fact]
    public void Merge_explicit_flags_win_lists_combine_and_paths_resolve_against_config_dir()
    {
        var dir = TestSupport.NewTempDir();
        var cfgPath = Path.Combine(dir, "custom.yaml");
        var cfg = RepoConfig.Parse("""
            sources: ["local:adv"]
            exclude_advisories: [GHSA-cfg]
            baseline: base.json
            filters:
              min_severity: high
            policy:
              fail_on: low
              fail_on_kev: true
            licenses:
              fail_on: [unknown]
            """);
        cfg.Validate();

        var o = Tromba.Cli.ArgParser.Parse(["scan", "--fail-on", "critical", "--exclude-advisory", "GHSA-cli"]).Options;
        ConfigMerger.Apply(o, cfg, cfgPath);

        Assert.Equal("critical", o.FailOn);
        Assert.Equal("high", o.MinSeverity);
        Assert.True(o.FailOnKev);
        Assert.Contains("kev", o.Enrichments);
        Assert.Equal(["GHSA-cfg", "GHSA-cli"], o.ExcludeAdvisories);
        Assert.Equal(["local:" + Path.Combine(dir, "adv")], o.Sources);
        Assert.Equal(Path.Combine(dir, "base.json"), o.Baseline);
        Assert.True(o.Licenses);
        Assert.Equal(["unknown"], o.FailOnLicense);
    }

    [Fact]
    public void Merge_license_fail_on_does_not_enable_inventory_when_explicitly_disabled()
    {
        var cfg = RepoConfig.Parse("licenses:\n  enabled: false\n  fail_on: [unknown]\n");
        cfg.Validate();
        var o = new ScanOptions();
        ConfigMerger.Apply(o, cfg, Path.Combine(TestSupport.NewTempDir(), "custom.yaml"));
        Assert.False(o.Licenses);

        var explicitOn = Tromba.Cli.ArgParser.Parse(["scan", "--licenses"]).Options;
        ConfigMerger.Apply(explicitOn, cfg, Path.Combine(TestSupport.NewTempDir(), "custom.yaml"));
        Assert.True(explicitOn.Licenses);
    }

    [Fact]
    public void Merge_rejects_fixable_and_unfixable_combined_across_sources()
    {
        var cfg = RepoConfig.Parse("filters:\n  unfixable_only: true\n");
        var o = Tromba.Cli.ArgParser.Parse(["scan", "--fixable-only"]).Options;
        Assert.Throws<ConfigException>(() => ConfigMerger.Apply(o, cfg, "custom.yaml"));
    }

    [Theory]
    [InlineData("24h", 24 * 3600)]
    [InlineData("1h30m", 5400)]
    [InlineData("90s", 90)]
    [InlineData("1.5h", 5400)]
    public void GoDuration_parses(string s, int seconds)
    {
        Assert.True(GoDuration.TryParse(s, out var t));
        Assert.Equal(TimeSpan.FromSeconds(seconds), t);
    }

    [Theory]
    [InlineData("")]
    [InlineData("1d")]
    [InlineData("h")]
    [InlineData("-")]
    public void GoDuration_rejects(string s) => Assert.False(GoDuration.TryParse(s, out _));
}
