namespace Tromba.Tests;

public sealed partial class FeedTests
{
    [Fact]
    public async Task Built_nuget_graph_requests_exact_missing_versions_once_across_frameworks()
    {
        var dir = TestSupport.NewTempDir();
        void Restore(string version, string graph)
        {
            File.WriteAllText(Path.Combine(dir, "App.csproj"), $"""
                <Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFrameworks>net8.0;net9.0</TargetFrameworks></PropertyGroup>
                <ItemGroup><PackageReference Include="ABC" Version="{version}" /></ItemGroup></Project>
                """);
            File.WriteAllText(Path.Combine(dir, "packages.lock.json"),
                """{"version":2,"dependencies":{"net8.0":GRAPH,"net9.0":GRAPH}}""".Replace("GRAPH", graph, StringComparison.Ordinal));
        }
        Restore("1.0.0", """
            {"ABC":{"type":"Direct","requested":"[1.0.0, )","resolved":"1.0.0","dependencies":{"Old":"1.0.0"}},
            "Old":{"type":"Transitive","resolved":"1.0.0"}}
            """);
        var http = new MockHttpHandler(r => MockHttpHandler.Json(r.Path.EndsWith("v3/index.json", StringComparison.Ordinal)
            ? Index.Replace("URL", Nuget, StringComparison.Ordinal) : """{"versions":["1.0.0"]}"""));
        var before = Path.Combine(TestSupport.NewTempDir(), "before.json");
        var scan = await Run(Deps(http), "scan", dir, "--no-tui", "--source", "local:" + TestSupport.Advisories,
            "--licenses", "--format", "json", "--report-scope", "full", "--output", before);
        Assert.True(scan.ExitCode != 2, scan.Stderr);
        Restore("1.0.3", """
            {"ABC":{"type":"Direct","requested":"[1.0.3, )","resolved":"1.0.3","dependencies":{"DEF":"1.0.3","OK":"1.0.0"}},
            "DEF":{"type":"Transitive","resolved":"1.0.3","dependencies":{"GHI":"2.1.0"}},
            "GHI":{"type":"Transitive","resolved":"2.1.0"},"OK":{"type":"Transitive","resolved":"1.0.0"}}
            """);
        File.WriteAllText(TestSupport.ProjectFile(dir), """
            licenses:
              overrides:
                - package: "nuget:DEF"
                  version: "1.0.3"
                  license: "MIT"
                  reason: "Reviewed license"
            """);
        var result = await Run(Deps(http), "feeds", "requests", dir, "--baseline", before);
        Assert.True(result.ExitCode == 1, result.Stderr + result.Stdout);
        Assert.Contains("Versions requested · 3", result.Stdout, StringComparison.Ordinal);
        Assert.Contains("| ABC | 1.0.0 | 1.0.3 |", result.Stdout, StringComparison.Ordinal);
        Assert.Contains("| DEF | New | 1.0.3 | MIT", result.Stdout, StringComparison.Ordinal);
        Assert.Contains("| GHI | New | 2.1.0 |", result.Stdout, StringComparison.Ordinal);
        Assert.Contains("net8.0", result.Stdout, StringComparison.Ordinal);
        Assert.Contains("net9.0", result.Stdout, StringComparison.Ordinal);
        Assert.Contains("ABC@1.0.3", result.Stdout, StringComparison.Ordinal);
        Assert.DoesNotContain("Old", result.Stdout, StringComparison.Ordinal);
        Assert.DoesNotContain("OK@", result.Stdout, StringComparison.Ordinal);
        Assert.DoesNotContain("NuGet-1", result.Stdout, StringComparison.Ordinal);
        Assert.Equal(3, result.Stdout.Split('\n').Count(s => s.StartsWith("## ", StringComparison.Ordinal)));
        Assert.All(http.Requests, r => Assert.Equal("pkgs.dev.azure.com", r.Uri.Host));
    }

    [Fact]
    public async Task Already_nested_target_does_not_hide_the_other_prior_version_or_its_advisory()
    {
        var (dir, source) = VulnerableProject();
        var before = Path.Combine(TestSupport.NewTempDir(), "before.json");
        File.WriteAllText(Path.Combine(dir, "package.json"), """{"name":"web","dependencies":{"abc":"^1.0.0","child":"1.0.0"}}""");
        void Restore(string direct) => File.WriteAllText(Path.Combine(dir, "package-lock.json"), """
            {"name":"web","lockfileVersion":3,"packages":{"":{"name":"web","dependencies":{"abc":"^1.0.0","child":"1.0.0"}},
            "node_modules/abc":{"version":"DIRECT","license":"LICENSE"},
            "node_modules/child":{"version":"1.0.0","dependencies":{"abc":"1.1.0"}},
            "node_modules/child/node_modules/abc":{"version":"1.1.0","license":"MIT"}}}
            """.Replace("DIRECT", direct, StringComparison.Ordinal)
            .Replace("LICENSE", direct == "1.0.0" ? "ISC" : "MIT", StringComparison.Ordinal));
        var http = new MockHttpHandler(r => r.Path.EndsWith("/child", StringComparison.Ordinal) ? Child(false) : Versions("1.0.0"));
        Restore("1.0.0");
        var scan = await Run(Deps(http), "scan", dir, "--no-tui", "--source", "local:" + source,
            "--licenses", "--format", "json", "--report-scope", "full", "--output", before);
        Assert.True(scan.ExitCode != 2, scan.Stderr);
        Restore("1.1.0");
        var result = await Run(Deps(http), "feeds", "requests", dir, "--baseline", before);
        Assert.Equal(1, result.ExitCode);
        Assert.Contains("| abc | 1.0.0, 1.1.0 | 1.1.0 |", result.Stdout, StringComparison.Ordinal);
        Assert.Contains("Multiple prior versions", result.Stdout, StringComparison.Ordinal);
        Assert.Contains("1.0.0 · ISC · UNKNOWN GHSA-abc", result.Stdout, StringComparison.Ordinal);
        Assert.DoesNotContain("Existing dependency", result.Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Conflicting_license_evidence_for_one_requested_version_requires_review()
    {
        var dir = TestSupport.NewTempDir();
        foreach (var license in new[] { "MIT", "BSD-3-Clause" })
        {
            var project = Directory.CreateDirectory(Path.Combine(dir, license)).FullName;
            File.WriteAllText(Path.Combine(project, "package.json"), """{"name":"web","dependencies":{"abc":"1.0.3"}}""");
            File.WriteAllText(Path.Combine(project, "package-lock.json"), """
                {"name":"web","lockfileVersion":3,"packages":{"":{"name":"web","dependencies":{"abc":"1.0.3"}},
                "node_modules/abc":{"version":"1.0.3","license":"LICENSE"}}}
                """.Replace("LICENSE", license, StringComparison.Ordinal));
        }
        var result = await Run(Deps(new MockHttpHandler(_ => Versions("1.0.0"))), "feeds", "requests", dir);
        Assert.Equal(1, result.ExitCode);
        Assert.Contains("| 1.0.3 | REVIEW", result.Stdout, StringComparison.Ordinal);
        Assert.Contains("conflicting declarations", result.Stdout, StringComparison.Ordinal);
        Assert.Contains("BSD-3-Clause, MIT", result.Stdout, StringComparison.Ordinal);
        Assert.Single(result.Stdout.Split('\n'), line => line.StartsWith("| npm |", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Unchanged_parent_is_not_a_remediation_and_conflicting_override_needs_review()
    {
        var (dir, source) = VulnerableProject();
        var before = Path.Combine(TestSupport.NewTempDir(), "before.json");
        var http = new MockHttpHandler(r => r.Path.EndsWith("/child", StringComparison.Ordinal) ? Child(false) : Versions("1.0.0"));
        var scan = await Run(Deps(http), "scan", dir, "--no-tui", "--source", "local:" + source,
            "--licenses", "--format", "json", "--report-scope", "full", "--output", before);
        Assert.True(scan.ExitCode != 2, scan.Stderr);
        File.WriteAllText(Path.Combine(dir, "package-lock.json"), """
            {"name":"web","lockfileVersion":3,"packages":{"":{"name":"web","dependencies":{"abc":"^1.0.0"}},
            "node_modules/abc":{"version":"1.0.0","dependencies":{"child":"1.1.0"}},
            "node_modules/child":{"version":"1.1.0","license":"ISC"}}}
            """);
        File.WriteAllText(TestSupport.ProjectFile(dir), """
            licenses:
              overrides:
                - package: "npm:child"
                  version: "1.1.0"
                  license: "MIT"
                  reason: "Previous review"
            """);
        var result = await Run(Deps(http), "feeds", "requests", dir, "--baseline", before);
        Assert.Equal(1, result.ExitCode);
        Assert.Contains("| child | New | 1.1.0 | REVIEW — override conflict · ISC", result.Stdout, StringComparison.Ordinal);
        Assert.DoesNotContain("Parent upgrade context", result.Stdout, StringComparison.Ordinal);
        Assert.DoesNotContain("GHSA-abc", result.Stdout, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Built_npm_graph_keeps_old_risks_separate_from_new_matches_and_licenses(bool parentApproved)
    {
        var (dir, source) = VulnerableProject();
        var before = Path.Combine(TestSupport.NewTempDir(), "before.json");
        var file = Path.Combine(dir, "package-lock.json");
        File.WriteAllText(file, File.ReadAllText(file).Replace("\"version\":\"1.0.0\"", "\"version\":\"1.0.0\",\"license\":\"ISC\"", StringComparison.Ordinal));
        var http = new MockHttpHandler(r => r.Path.EndsWith("/child", StringComparison.Ordinal) ? Child(false)
            : parentApproved ? Versions("1.0.0", "1.1.0") : Versions("1.0.0"));
        var scan = await Run(Deps(http), "scan", dir, "--no-tui", "--source", "local:" + source,
            "--licenses", "--format", "json", "--report-scope", "full", "--output", before);
        Assert.True(scan.ExitCode != 2, scan.Stderr);
        File.WriteAllText(file, """
            {"name":"web","lockfileVersion":3,"packages":{"":{"name":"web","dependencies":{"abc":"^1.0.0"}},
            "node_modules/abc":{"version":"1.1.0","license":"MIT","dependencies":{"child":"1.1.0"}},
            "node_modules/child":{"version":"1.1.0","license":"BSD-3-Clause"}}}
            """);
        File.WriteAllText(Path.Combine(source, "child.json"), """
            {"id":"GHSA-child","aliases":["CVE-2025-12345"],"affected":[{"package":{"ecosystem":"npm","name":"child"},"versions":["1.1.0"]}]}
            """);
        var snapshot = File.ReadAllText(file);
        var wrongProject = await Run(Deps(http), "feeds", "requests", Project(), "--baseline", before);
        Assert.Equal(2, wrongProject.ExitCode);
        Assert.Contains("same target path", wrongProject.Stderr, StringComparison.Ordinal);
        Assert.Empty(http.Requests);
        var result = await Run(Deps(http), "feeds", "requests", dir, "--baseline", before, "--source", "local:" + source);
        Assert.True(result.ExitCode == 1, result.Stderr + result.Stdout);
        if (parentApproved)
        {
            Assert.DoesNotContain("| abc |", result.Stdout, StringComparison.Ordinal);
            Assert.Contains("Versions requested · 1", result.Stdout, StringComparison.Ordinal);
        }
        else
        {
            Assert.Contains("| abc | 1.0.0 | 1.1.0 | MIT", result.Stdout, StringComparison.Ordinal);
            Assert.Contains("ISC", result.Stdout, StringComparison.Ordinal);
        }
        Assert.Contains("Parent upgrade context", result.Stdout, StringComparison.Ordinal);
        Assert.Contains("abc 1.0.0 → 1.1.0", result.Stdout, StringComparison.Ordinal);
        Assert.Contains("| child | New | 1.1.0 | BSD-3-Clause", result.Stdout, StringComparison.Ordinal);
        var sections = result.Stdout.Split("**Advisories in the rebuilt inventory**", StringSplitOptions.None);
        Assert.Equal(2, sections.Length);
        Assert.Contains("GHSA-abc", sections[0], StringComparison.Ordinal);
        Assert.Contains("GHSA-child", sections[1], StringComparison.Ordinal);
        Assert.Contains("CVE-2025-12345", sections[1], StringComparison.Ordinal);
        Assert.DoesNotContain("GHSA-abc", sections[1], StringComparison.Ordinal);
        Assert.Equal(snapshot, File.ReadAllText(file));
        Assert.DoesNotContain("synthetic", result.Stdout, StringComparison.Ordinal);
        Assert.DoesNotContain("pkgs.dev.azure.com", result.Stdout, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("""{"findings":[],"metadata":{},"assessmentStatus":"partial"}""")]
    [InlineData("""{"findings":[],"metadata":{"reportView":{"kind":"filtered"}},"assessmentStatus":"complete"}""")]
    [InlineData("""{"findings":[],"metadata":{},"assessmentStatus":"complete","coverage":{"items":[{"projectPath":"package.json","status":"assessed"}]}}""")]
    [InlineData("""{"findings":[],"metadata":{},"assessmentStatus":"complete","coverage":{"items":[{"projectPath":"other.json","status":"assessed"}]},"licenses":{"totalPackages":0,"packages":[]}}""")]
    public async Task Bad_request_baseline_stops_before_feed_access(string json)
    {
        var http = new MockHttpHandler(_ => MockHttpHandler.Json(Metadata));
        var path = Path.Combine(TestSupport.NewTempDir(), "before.json");
        var dir = Project();
        var metadata = "\"metadata\":{\"targetPath\":" + System.Text.Json.JsonSerializer.Serialize(dir) + "}";
        File.WriteAllText(path, json.Replace("\"metadata\":{}", metadata, StringComparison.Ordinal));
        var result = await Run(Deps(http), "feeds", "requests", dir, "--baseline", path);
        Assert.Equal(2, result.ExitCode);
        Assert.Empty(result.Stdout);
        Assert.Empty(http.Requests);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Kev_is_explicit_and_unavailable_catalog_is_incomplete(bool success)
    {
        var (dir, source) = VulnerableProject();
        var advisory = Path.Combine(source, "abc.json");
        File.WriteAllText(advisory, File.ReadAllText(advisory).Replace("\"summary\"", "\"aliases\":[\"CVE-2025-12345\"],\"summary\"", StringComparison.Ordinal));
        var http = new MockHttpHandler(r =>
        {
            if (r.Uri.Host == "pkgs.dev.azure.com") return Versions("1.0.0");
            Assert.Equal("www.cisa.gov", r.Uri.Host);
            Assert.False(r.Headers.ContainsKey("Authorization"));
            return MockHttpHandler.Json(success ? """{"vulnerabilities":[{"cveID":"CVE-2025-12345"}]}""" : "{}");
        });
        var result = await Run(Deps(http), "feeds", "requests", dir, "--include-fixes", "--source", "local:" + source, "--enrich", "kev");
        Assert.Equal(success ? 0 : 2, result.ExitCode);
        Assert.Contains(success ? "CISA KEV" : "Incomplete evidence", result.Stdout, StringComparison.Ordinal);
        Assert.Contains("CVE-2025-12345", result.Stdout, StringComparison.Ordinal);
        Assert.DoesNotContain("synthetic", result.Stdout + result.Stderr, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Request_options_reject_mixed_modes_and_unscoped_lookups()
    {
        var http = new MockHttpHandler(_ => MockHttpHandler.Json(Metadata));
        var dir = Project();
        Assert.Equal(2, (await Run(Deps(http), "feeds", "requests", dir, "--include-fixes", "--source", "osv", "--baseline", "x")).ExitCode);
        Assert.Equal(2, (await Run(Deps(http), "feeds", "check", dir, "--baseline", "x")).ExitCode);
        Assert.Equal(2, (await Run(Deps(http), "feeds", "requests", dir, "--enrich", "kev")).ExitCode);
        Assert.Equal(2, (await Run(Deps(http), "feeds", "requests", dir, "--baseline", "missing.json")).ExitCode);
        Assert.Empty(http.Requests);
    }

    [Fact]
    public void Legacy_license_requires_the_exact_publisher_notice()
    {
        const string url = "https://raw.githubusercontent.com/aspnet/AspNetCore/2.0.0/LICENSE.txt";
        Assert.Equal("Apache-2.0", Tromba.Engine.LicenseTiers.MapLicenseUrl(url));
        Assert.Null(Tromba.Engine.LicenseTiers.MapLicenseUrl(url.Replace("2.0.0", "master", StringComparison.Ordinal)));
        Assert.Null(Tromba.Engine.LicenseTiers.MapLicenseUrl("https://example.org/" + url));
    }
}
