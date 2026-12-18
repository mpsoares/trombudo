using System.Net;
using Tromba.Feeds;
using Tromba.Model;
using Tromba.Scanning;

namespace Tromba.Tests;

public sealed partial class FeedTests
{
    private const string Root = "https://pkgs.dev.azure.com/example/project/_packaging/private/";
    private const string Npm = Root + "npm/registry/";
    private const string Nuget = Root + "nuget/v3/";
    private const string Index = """{"resources":[{"@type":"PackageBaseAddress/3.0.0","@id":"URLflat2/"},{"@type":"RegistrationsBaseUrl/3.6.0","@id":"URLregistrations2-semver2/"}]}""";
    private const string Metadata = """{"name":"@a/b","versions":{"1.0.0":{"name":"@a/b","version":"1.0.0"},"1.1.0-beta":{"name":"@a/b","version":"1.1.0-beta"}},"dist-tags":{"latest":"2.0.0"}}""";
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static ScanDependencies Deps(MockHttpHandler http, string npm = Npm, string nuget = Nuget + "index.json", Tromba.Fix.IToolRunner? runner = null) => new()
    {
        HttpHandler = http,
        ToolRunnerFactory = runner is null ? null : () => runner,
        Delay = (_, _) => Task.CompletedTask,
        GetEnvironmentVariable = key => key switch
        {
            "TROMBA_NUGET_FEED" => nuget,
            "TROMBA_NPM_FEED" => npm,
            "TROMBA_NPM_PROBE" => "@a/b",
            "TROMBA_NUGET_PROBE" => "abc",
            "TROMBA_NUGET_TOKEN" or "TROMBA_NPM_TOKEN" => "synthetic",
            _ => null
        }
    };

    [Theory]
    [InlineData("http://pkgs.dev.azure.com/x/_packaging/a/npm/registry/")]
    [InlineData("https://pkgs.dev.azure.com.evil/x/_packaging/a/npm/registry/")]
    [InlineData("https://x@pkgs.dev.azure.com/x/_packaging/a/npm/registry/")]
    [InlineData("https://pkgs.dev.azure.com/../_packaging/a/npm/registry/")]
    [InlineData(Npm + "?secret")]
    public void Invalid_endpoint_never_reaches_transport(string url)
    {
        var http = new MockHttpHandler(_ => MockHttpHandler.Json(""));
        Assert.Throws<FeedException>(() => new FeedClient(Ecosystems.Npm, Deps(http, url)));
        Assert.Empty(http.Requests);
    }

    [Fact]
    public async Task Disabled_scan_does_not_read_feed_environment()
    {
        var deps = new ScanDependencies
        {
            GetEnvironmentVariable = key =>
            {
                Assert.False(key.StartsWith("TROMBA_NPM_", StringComparison.Ordinal) || key.StartsWith("TROMBA_NUGET_", StringComparison.Ordinal));
                return null;
            },
            HttpHandler = TestSupport.Deps.HttpHandler
        };
        var scan = await ScanPipeline.ExecuteAsync(new ScanOptions { Target = TestSupport.Mixed, Sources = ["local:" + TestSupport.Advisories] }, deps, _ => { }, Ct);
        Assert.Null(scan.FatalError);
    }

    [Theory]
    [InlineData(301, 1)]
    [InlineData(401, 1)]
    [InlineData(403, 1)]
    [InlineData(404, 1)]
    [InlineData(429, 2)]
    [InlineData(500, 2)]
    [InlineData(200, 1)]
    public async Task Bad_responses_are_safe_and_bounded(int code, int count)
    {
        var http = new MockHttpHandler(_ => MockHttpHandler.Json("<html>synthetic</html>", (HttpStatusCode)code));
        using var c = new FeedClient(Ecosystems.Npm, Deps(http));
        var error = await Assert.ThrowsAsync<FeedException>(() => c.VersionsAsync("abc", Ct));
        Assert.DoesNotContain("synthetic", error.ToString(), StringComparison.Ordinal);
        Assert.Equal(count, http.Requests.Count);
    }

    [Fact]
    public async Task Size_limit_timeout_cancellation_and_child_environment()
    {
        var http = new MockHttpHandler(_ =>
        {
            var response = MockHttpHandler.Json("{}");
            response.Content.Headers.ContentLength = 100_000_000;
            return response;
        });
        using var c = new FeedClient(Ecosystems.Npm, Deps(http));
        Assert.Equal("metadata-too-large", (await Assert.ThrowsAsync<FeedException>(() => c.VersionsAsync("abc", Ct))).Message);
        using var slow = new FeedClient(Ecosystems.Npm, Deps(new MockHttpHandler(_ => Task.FromException<HttpResponseMessage>(new TaskCanceledException()))));
        Assert.Equal("timeout", (await Assert.ThrowsAsync<FeedException>(() => slow.VersionsAsync("abc", Ct))).Message);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => slow.VersionsAsync("abc", new CancellationToken(true)));
        var psi = new System.Diagnostics.ProcessStartInfo();
        psi.Environment["TROMBA_NPM_TOKEN"] = psi.Environment["TROMBA_NUGET_TOKEN"] = "synthetic";
        FeedClient.StripSecrets(psi);
        Assert.False(psi.Environment.ContainsKey("TROMBA_NPM_TOKEN") || psi.Environment.ContainsKey("TROMBA_NUGET_TOKEN"));
    }

    [Fact]
    public async Task Npm_uses_exact_scoped_identity()
    {
        var http = new MockHttpHandler(_ => MockHttpHandler.Json(Metadata));
        using var c = new FeedClient(Ecosystems.Npm, Deps(http));
        Assert.Equal(["1.0.0", "1.1.0-beta"], await c.VersionsAsync("@a/b", Ct));
        Assert.Equal(Npm + "@a%2Fb", Assert.Single(http.Requests).Uri.AbsoluteUri);
        await Assert.ThrowsAsync<FeedException>(() => c.VersionsAsync("../escape", Ct));
        await Assert.ThrowsAsync<FeedException>(() => c.VersionsAsync("other", Ct));
        Assert.Equal(2, http.Requests.Count);
    }

    [Fact]
    public async Task Nuget_uses_index_and_separates_listing()
    {
        var http = new MockHttpHandler(r => MockHttpHandler.Json(r.Path.EndsWith("v3/index.json", StringComparison.Ordinal)
            ? Index.Replace("URL", Nuget, StringComparison.Ordinal) : r.Path.Contains("flat2", StringComparison.Ordinal)
            ? """{"versions":["1.0.0","2.0.0.4","3.0.0-beta"]}""" : """{"listed":false}"""));
        using var c = new FeedClient(Ecosystems.NuGet, Deps(http));
        await c.InitializeAsync(Ct);
        Assert.Equal(["1.0.0", "2.0.0.4", "3.0.0-beta"], await c.VersionsAsync("ABC", Ct));
        Assert.True(FeedClient.Equal(Ecosystems.NuGet, "1.0", "1.0.0"));
        Assert.False(await c.IsListedAsync("ABC", "1.0.0", Ct));
        Assert.Equal(Nuget + "flat2/abc/index.json", http.Requests.ElementAt(1).Uri.AbsoluteUri);
    }

    [Theory]
    [InlineData("https://evil.invalid/")]
    [InlineData("https://pkgs.dev.azure.com/example/project/_packaging/other/nuget/v3/")]
    [InlineData("")]
    public async Task Rejects_untrusted_resources(string url)
    {
        var http = new MockHttpHandler(_ => MockHttpHandler.Json(Index.Replace("URL", url, StringComparison.Ordinal)));
        using var c = new FeedClient(Ecosystems.NuGet, Deps(http));
        await Assert.ThrowsAsync<FeedException>(() => c.InitializeAsync(Ct));
        Assert.Single(http.Requests);
    }

    private static async Task<TestSupport.CliResult> Run(ScanDependencies deps, params string[] args)
    {
        using var output = new StringWriter();
        using var errors = new StringWriter();
        var exit = await Cli.CliApp.RunAsync(args, output, errors, false, deps, Ct);
        return new(exit, output.ToString(), errors.ToString());
    }

    private static string Project(string version = "1.0.0")
    {
        var dir = TestSupport.NewTempDir();
        File.WriteAllText(Path.Combine(dir, "package.json"), """{"name":"web","dependencies":{"alias":"npm:@a/b@VER"}}""".Replace("VER", version, StringComparison.Ordinal));
        File.WriteAllText(Path.Combine(dir, "package-lock.json"), """
            {"name":"web","lockfileVersion":3,"packages":{
              "":{"name":"web","dependencies":{"alias":"npm:@a/b@1.0.0"}},
              "node_modules/alias":{"name":"@a/b","version":"1.0.0","dependencies":{"child":"1.1.0"}},
              "node_modules/child":{"version":"1.1.0","resolved":"https://untrusted.invalid/package.tgz"}}}
            """);
        return dir;
    }

    private static HttpResponseMessage Child(bool approved) => MockHttpHandler.Json(
        """{"name":"child","versions":{"VER":{"name":"child","version":"VER"}}}"""
            .Replace("VER", approved ? "1.1.0" : "1.0.0", StringComparison.Ordinal));

    [Theory]
    [InlineData(true, 0)]
    [InlineData(false, 1)]
    public async Task Standalone_and_scan_check_transitive_without_cves(bool approved, int expected)
    {
        var dir = Project();
        var http = new MockHttpHandler(r => r.Path.EndsWith("/child", StringComparison.Ordinal) ? Child(approved) : MockHttpHandler.Json(Metadata));
        var standalone = await Run(Deps(http), "feeds", "check", dir, "--json");
        Assert.True(standalone.ExitCode == expected, standalone.Stdout + standalone.Stderr);
        Assert.Contains("transitive", standalone.Stdout, StringComparison.Ordinal);
        Assert.DoesNotContain("synthetic", standalone.Stdout, StringComparison.Ordinal);
        Assert.Equal(2, http.Requests.Count);
        Assert.All(http.Requests, r => Assert.Equal("pkgs.dev.azure.com", r.Uri.Host));
        var scan = await Run(Deps(http), "scan", dir, "--check-feeds", "--source", "local:" + TestSupport.Advisories, "--format", "json", "--min-severity", "critical");
        Assert.True(scan.ExitCode == expected, scan.Stderr + scan.Stdout);
        Assert.Contains("\"feeds\"", scan.Stdout, StringComparison.Ordinal);
        using var schema = System.Text.Json.JsonDocument.Parse(File.ReadAllText(TestSupport.SchemaPath));
        using var data = System.Text.Json.JsonDocument.Parse(scan.Stdout);
        Assert.Empty(Unit.JsonSchemaValidator.Validate(schema.RootElement, data.RootElement));
    }

    [Fact]
    public async Task Mixed_unknown_and_missing_stale_and_unlocked_all_exit_two()
    {
        var dir = Project();
        var http = new MockHttpHandler(r => r.Path.EndsWith("/child", StringComparison.Ordinal) ? Child(false) : MockHttpHandler.Status(HttpStatusCode.Forbidden));
        var result = await Run(Deps(http), "feeds", "check", dir);
        Assert.Equal(2, result.ExitCode);
        Assert.Contains("access-denied", result.Stdout, StringComparison.Ordinal);
        Assert.Contains("child@1.1.0", result.Stdout, StringComparison.Ordinal);
        var stale = Project("2.0.0");
        var good = new MockHttpHandler(r => r.Path.EndsWith("/child", StringComparison.Ordinal) ? Child(true) : MockHttpHandler.Json(Metadata));
        var check = await Run(Deps(good), "feeds", "check", stale);
        Assert.Equal(2, check.ExitCode);
        Assert.Contains("check-declaration", check.Stdout, StringComparison.Ordinal);
        File.Delete(Path.Combine(stale, "package-lock.json"));
        Assert.Equal(2, (await Run(Deps(good), "feeds", "check", stale)).ExitCode);
        Assert.Equal(2, (await Run(Deps(good), "feeds", "check", TestSupport.NewTempDir())).ExitCode);
        Assert.Equal(2, (await Run(Deps(good, ""), "feeds", "check", dir)).ExitCode);
    }

    [Fact]
    public async Task One_request_per_package_per_run_keeps_all_locations()
    {
        var occurrences = Enumerable.Range(0, 100).Select(i => new PackageOccurrence
        {
            Ecosystem = Ecosystems.Npm, Name = "@a/b", ResolvedVersion = "1." + (i % 3) + ".0",
            ProjectPath = "web", Context = ".", DependencyContext = "direct", InventoryPath = "package-lock.json"
        }).ToArray();
        var http = new MockHttpHandler(_ => MockHttpHandler.Json(Metadata));
        for (var i = 0; i < 2; i++)
        {
            var report = new FeedReport();
            await FeedCheck.EvaluateAsync(occurrences, report, Deps(http, Npm.Replace("private", "demo%40Local", StringComparison.Ordinal)), Ct);
            Assert.Equal(100, report.Packages.Sum(x => x.Locations.Count));
            Assert.Equal(2, report.Missing);
            Assert.Equal(i + 1, http.Requests.Count);
        }
    }


    [Fact]
    public async Task Nuget_central_pin_and_transitives_across_frameworks()
    {
        var dir = TestSupport.NewTempDir();
        File.WriteAllText(Path.Combine(dir, "App.csproj"), """
            <Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFrameworks>net8.0;net9.0</TargetFrameworks></PropertyGroup>
            <ItemGroup><PackageReference Include="ABC" /><ProjectReference Include="Lib.csproj" /></ItemGroup></Project>
            """);
        var props = Path.Combine(dir, "Directory.Packages.props");
        File.WriteAllText(props, """
            <Project><PropertyGroup><ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally></PropertyGroup>
            <ItemGroup><PackageVersion Include="ABC" Version="1.0.0" /></ItemGroup></Project>
            """);
        var graph = """{"ABC":{"type":"Direct","requested":"[1.0.0, )","resolved":"1.0.0","dependencies":{"XYZ":"1.1.0"}},"XYZ":{"type":"Transitive","resolved":"1.1.0"}}""";
        File.WriteAllText(Path.Combine(dir, "packages.lock.json"), """{"version":2,"dependencies":{"net8.0":GRAPH,"net9.0":GRAPH}}""".Replace("GRAPH", graph, StringComparison.Ordinal));
        var http = new MockHttpHandler(r => MockHttpHandler.Json(r.Path.EndsWith("v3/index.json", StringComparison.Ordinal) ?
            Index.Replace("URL", Nuget, StringComparison.Ordinal) : """{"versions":["1.0.0"]}"""));
        var result = await Run(Deps(http), "feeds", "check", dir);
        Assert.True(result.ExitCode == 1, result.Stdout + result.Stderr);
        Assert.Contains("XYZ@1.1.0", result.Stdout, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("net8.0", result.Stdout, StringComparison.Ordinal);
        Assert.Contains("net9.0", result.Stdout, StringComparison.Ordinal);
        Assert.Equal(3, http.Requests.Count);
        File.WriteAllText(props, File.ReadAllText(props).Replace("1.0.0", "1.1.0", StringComparison.Ordinal));
        var stale = await Run(Deps(http), "feeds", "check", dir);
        Assert.Equal(2, stale.ExitCode);
        Assert.Contains("check-declaration", stale.Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Git_dependency_cannot_be_approved_by_name()
    {
        var dir = Project();
        var file = Path.Combine(dir, "package.json");
        File.WriteAllText(file, """{"dependencies":{"alias":"git+https://example.invalid/repo.git"}}""");
        var http = new MockHttpHandler(r => r.Path.EndsWith("/child", StringComparison.Ordinal) ? Child(true) : MockHttpHandler.Json(Metadata));
        Assert.Equal(2, (await Run(Deps(http), "feeds", "check", dir)).ExitCode);
    }


    [Theory]
    [InlineData(true, false, 0)]
    [InlineData(true, true, 0)]
    [InlineData(false, false, 1)]
    [InlineData(false, true, 2)]
    public async Task Either_nuget_feed_can_supply_a_version(bool present, bool failure, int expected)
    {
        const string other = "https://pkgs.dev.azure.com/example/_packaging/second@Local/nuget/v3/";
        var http = new MockHttpHandler(r =>
        {
            var first = r.Path.Contains("/private/", StringComparison.Ordinal);
            if (first && failure) return MockHttpHandler.Status(HttpStatusCode.Forbidden);
            if (r.Path.EndsWith("v3/index.json", StringComparison.Ordinal))
                return MockHttpHandler.Json(Index.Replace("URL", first ? Nuget : other, StringComparison.Ordinal));
            return MockHttpHandler.Json(!first && present ? """{"versions":["2.0.0"]}""" : """{"versions":["1.0.0"]}""");
        });
        var deps = Deps(http, nuget: Nuget + "index.json," + other.Replace("@", "%40", StringComparison.Ordinal) + "index.json");
        var dir = TestSupport.NewTempDir();
        File.WriteAllText(Path.Combine(dir, "packages.config"), """<packages><package id="ABC" version="2.0.0" /></packages>""");
        var res = await Run(deps, "feeds", "check", dir, "--json");
        Assert.True(res.ExitCode == expected, res.Stdout + res.Stderr);
        Assert.DoesNotContain("pkgs.dev.azure.com", res.Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Workspace_link_skipped_but_member_alias_checked()
    {
        var dir = TestSupport.NewTempDir();
        Directory.CreateDirectory(Path.Combine(dir, "web"));
        File.WriteAllText(Path.Combine(dir, "package.json"), """{"name":"root","workspaces":["web"],"dependencies":{"web":"workspace:*"}}""");
        File.WriteAllText(Path.Combine(dir, "web", "package.json"), """{"name":"web","dependencies":{"alias":"npm:@a/b@1.0.0"}}""");
        File.WriteAllText(Path.Combine(dir, "package-lock.json"), """
            {"lockfileVersion":3,"packages":{"":{"name":"root","dependencies":{"web":"workspace:*"}},
            "web":{"name":"web","dependencies":{"alias":"npm:@a/b@1.0.0"}},
            "node_modules/web":{"resolved":"web","link":true},"node_modules/alias":{"name":"@a/b","version":"1.0.0"}}}
            """);
        var http = new MockHttpHandler(_ => MockHttpHandler.Json(Metadata));
        var result = await Run(Deps(http), "feeds", "check", dir);
        Assert.True(result.ExitCode == 0, result.Stdout);
        Assert.Single(http.Requests);
        Assert.Contains("local-workspace", result.Stdout, StringComparison.Ordinal);
    }


    private static (string Dir, string Source) VulnerableProject()
    {
        var dir = TestSupport.NewTempDir();
        File.WriteAllText(Path.Combine(dir, "package.json"), """{"name":"web","dependencies":{"abc":"^1.0.0"}}""");
        File.WriteAllText(Path.Combine(dir, "package-lock.json"), """
            {"name":"web","lockfileVersion":3,"packages":{"":{"name":"web","dependencies":{"abc":"^1.0.0"}},"node_modules/abc":{"version":"1.0.0"}}}
            """);
        var source = TestSupport.NewTempDir();
        File.WriteAllText(Path.Combine(source, "abc.json"), """
            {"id":"GHSA-abc","summary":"Test","affected":[{"package":{"ecosystem":"npm","name":"abc"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.1.0"}]}]}]}
            """);
        return (dir, source);
    }

    private static HttpResponseMessage Versions(params string[] versions) =>
        MockHttpHandler.Json("{\"name\":\"abc\",\"versions\":{" + string.Join(',', versions.Select(v =>
            "\"" + v + "\":{\"name\":\"abc\",\"version\":\"" + v + "\"}")) + "}}");

    [Theory]
    [InlineData("1.1.1", true)]
    [InlineData("2.0.0", false)]
    [InlineData("1.1.0-beta", false)]
    [InlineData("1.0.1", false)]
    public async Task Fix_selects_lowest_approved_eligible_alternative(string version, bool edited)
    {
        var (dir, source) = VulnerableProject();
        var http = new MockHttpHandler(_ => Versions("1.0.0", version));
        var result = await Run(Deps(http), "fix", dir, "--check-feeds", "--source", "local:" + source, "--apply");
        Assert.True(result.ExitCode == 0, result.Stdout + result.Stderr);
        var manifest = File.ReadAllText(Path.Combine(dir, "package.json"));
        Assert.True(manifest.Contains(edited ? "^1.1.1" : "^1.0.0", StringComparison.Ordinal), result.Stdout + result.Stderr);
        Assert.Equal(edited ? 2 : 1, http.Requests.Count);
        if (edited) return;
        var scan = await Run(Deps(http), "scan", dir, "--check-feeds", "--source", "local:" + source, "--format", "sarif", "--fail-on", "none");
        // Scan has no upgrade cap, so 2.0.0 is an approved target there. Otherwise the published fix stays visible.
        Assert.Contains("Recommended upgrade: >= " + (version == "2.0.0" ? version : "1.1.0"), scan.Stdout, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("html")]
    [InlineData("markdown")]
    [InlineData("table")]
    public async Task Published_fix_stays_visible_when_feed_lacks_it(string format)
    {
        var (dir, source) = VulnerableProject();
        var http = new MockHttpHandler(_ => Versions("1.0.0"));
        var result = await Run(Deps(http), "scan", dir, "--check-feeds", "--source", "local:" + source, "--format", format, "--fail-on", "none");
        Assert.Contains("1.1.0", result.Stdout, StringComparison.Ordinal);
        Assert.Contains("not in", result.Stdout, StringComparison.Ordinal);
        Assert.DoesNotContain("no published fix", result.Stdout, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("none listed", result.Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Feed_commands_honor_exclude_paths()
    {
        var dir = Project();
        var stale = Directory.CreateDirectory(Path.Combine(dir, "old")).FullName;
        File.WriteAllText(Path.Combine(stale, "package.json"), """{"name":"old","dependencies":{"zed":"1.0.0"}}""");
        File.WriteAllText(Path.Combine(stale, "package-lock.json"), """
            {"name":"old","lockfileVersion":3,"packages":{"":{"name":"old","dependencies":{"zed":"1.0.0"}},"node_modules/zed":{"version":"1.0.0"}}}
            """);
        var http = new MockHttpHandler(r => r.Path.EndsWith("/child", StringComparison.Ordinal) ? Child(true)
            : r.Path.EndsWith("/zed", StringComparison.Ordinal) ? MockHttpHandler.Status(HttpStatusCode.Forbidden) : MockHttpHandler.Json(Metadata));
        Assert.Equal(2, (await Run(Deps(http), "feeds", "check", dir)).ExitCode);
        Assert.Equal(0, (await Run(Deps(http), "feeds", "check", dir, "--exclude-path", "old")).ExitCode);
        File.WriteAllText(TestSupport.ProjectFile(dir), "exclude_paths:\n  - old\n");
        Assert.Equal(0, (await Run(Deps(http), "feeds", "check", dir)).ExitCode);
        Assert.Equal(0, (await Run(Deps(http), "feeds", "requests", dir)).ExitCode);
        Assert.Equal(2, (await Run(Deps(http), "feeds", "check", dir, "--no-config")).ExitCode);
    }

    [Fact]
    public async Task Unknown_package_does_not_block_another_packages_fix()
    {
        var (dir, source) = VulnerableProject();
        File.WriteAllText(Path.Combine(dir, "package.json"), """{"name":"web","dependencies":{"abc":"^1.0.0","zed":"1.0.0"}}""");
        File.WriteAllText(Path.Combine(dir, "package-lock.json"), """
            {"name":"web","lockfileVersion":3,"packages":{"":{"name":"web","dependencies":{"abc":"^1.0.0","zed":"1.0.0"}},"node_modules/abc":{"version":"1.0.0"},"node_modules/zed":{"version":"1.0.0"}}}
            """);
        var http = new MockHttpHandler(r => r.Path.EndsWith("/zed", StringComparison.Ordinal) ? MockHttpHandler.Status(HttpStatusCode.Forbidden) : Versions("1.0.0", "1.1.1"));
        var result = await Run(Deps(http), "fix", dir, "--check-feeds", "--source", "local:" + source, "--apply");
        Assert.True(result.ExitCode == 0, result.Stdout + result.Stderr);
        Assert.Contains("^1.1.1", File.ReadAllText(Path.Combine(dir, "package.json")), StringComparison.Ordinal);
        Assert.Equal(2, (await Run(Deps(http), "feeds", "check", dir)).ExitCode);
    }

    [Fact]
    public async Task Verification_required_names_the_missing_evidence()
    {
        var (dir, source) = VulnerableProject();
        var http = new MockHttpHandler(_ => MockHttpHandler.Status(HttpStatusCode.Forbidden));
        var result = await Run(Deps(http), "feeds", "requests", dir, "--include-fixes", "--source", "local:" + source);
        Assert.Equal(2, result.ExitCode);
        Assert.Contains("verification-required (feed status of this package is unknown)", result.Stderr, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(true, "missing", "package-absent")]
    [InlineData(false, "unknown", "unconfirmed-absence")]
    public async Task Nuget_404_is_absence_only_after_authenticated_index(bool indexOk, string status, string reason)
    {
        var http = new MockHttpHandler(r => r.Path.EndsWith("v3/index.json", StringComparison.Ordinal)
            ? (indexOk ? MockHttpHandler.Json(Index.Replace("URL", Nuget, StringComparison.Ordinal)) : MockHttpHandler.Status(HttpStatusCode.NotFound))
            : MockHttpHandler.Status(HttpStatusCode.NotFound));
        var occurrence = new PackageOccurrence { Ecosystem = Ecosystems.NuGet, Name = "Abc", ResolvedVersion = "1.0.0", ProjectPath = "a.csproj", InventoryPath = "obj/project.assets.json", Context = "net10.0", DependencyContext = "direct" };
        var report = new FeedReport();
        await FeedCheck.EvaluateAsync([occurrence], report, Deps(http), Ct);
        var item = Assert.Single(report.Packages);
        Assert.Equal((status, reason), (item.Status, item.Reason));
    }

    [Fact]
    public async Task Additional_advisory_and_disappearing_candidate_prevent_edits()
    {
        var (dir, source) = VulnerableProject();
        var calls = 0;
        var disappearing = new MockHttpHandler(_ => ++calls == 1 ? Versions("1.0.0", "1.1.1") : Versions("1.0.0"));
        var result = await Run(Deps(disappearing), "fix", dir, "--check-feeds", "--source", "local:" + source, "--apply");
        Assert.Equal(2, result.ExitCode);
        Assert.Contains("^1.0.0", File.ReadAllText(Path.Combine(dir, "package.json")), StringComparison.Ordinal);
        File.WriteAllText(Path.Combine(source, "second.json"), """
            {"id":"GHSA-second","summary":"Test","affected":[{"package":{"ecosystem":"npm","name":"abc"},"versions":["1.1.1"]}]}
            """);
        var http = new MockHttpHandler(_ => Versions("1.0.0", "1.1.1", "1.1.2"));
        result = await Run(Deps(http), "fix", dir, "--check-feeds", "--source", "local:" + source, "--apply");
        Assert.True(result.ExitCode == 0, result.Stdout + result.Stderr);
        Assert.Contains("^1.1.2", File.ReadAllText(Path.Combine(dir, "package.json")), StringComparison.Ordinal);
    }

    private sealed class DriftRunner(string file) : Tromba.Fix.IToolRunner
    {
        public Task<Tromba.Fix.ToolResult> RunAsync(string tool, IReadOnlyList<string> args, string workingDirectory, TimeSpan timeout, CancellationToken ct)
        {
            File.WriteAllText(file, File.ReadAllText(file).Replace("1.0.0", "1.2.0", StringComparison.Ordinal));
            return Task.FromResult(new Tromba.Fix.ToolResult(0, false, false, "", TimeSpan.Zero));
        }
    }

    [Fact]
    public async Task Verify_rolls_back_unapproved_range_drift()
    {
        var (dir, source) = VulnerableProject();
        var file = Path.Combine(dir, "package-lock.json");
        var manifest = Path.Combine(dir, "package.json");
        var before = File.ReadAllBytes(file);
        var original = File.ReadAllBytes(manifest);
        var http = new MockHttpHandler(_ => Versions("1.0.0", "1.1.1"));
        var res = await Run(Deps(http, runner: new DriftRunner(file)), "fix", dir, "--check-feeds", "--source", "local:" + source, "--verify");
        Assert.True(res.ExitCode == 1, res.Stdout + res.Stderr);
        Assert.Contains("Post-restore", res.Stderr, StringComparison.Ordinal);
        Assert.Equal(before, File.ReadAllBytes(file));
        Assert.Equal(original, File.ReadAllBytes(manifest));
    }


    [Fact]
    public async Task Html_csv_and_tui_export_are_consistent_without_findings()
    {
        var dir = Project();
        var http = new MockHttpHandler(r => r.Path.EndsWith("/child", StringComparison.Ordinal) ? Child(false) : MockHttpHandler.Json(Metadata));
        var scan = await ScanPipeline.ExecuteAsync(new ScanOptions { Target = dir, CheckFeeds = true, Sources = ["local:" + TestSupport.Advisories] }, Deps(http), _ => { }, Ct);
        var report = scan.Report;
        Assert.Empty(report.Findings);
        report.Feeds!.Issues.Add(new("=cmd", "<script>unsafe</script>"));
        var html = Render.HtmlRenderer.Render(report, null, true);
        Assert.Contains("data-status='missing'", html, StringComparison.Ordinal);
        Assert.Contains("id='tools'", html.Replace('"', '\''), StringComparison.Ordinal);
        Assert.DoesNotContain("<script>unsafe", html, StringComparison.Ordinal);
        var csv = Render.FeedRenderer.Csv(report.Feeds);
        Assert.Contains("npm,child,1.1.0,missing", csv, StringComparison.Ordinal);
        Assert.Contains("'=cmd", csv, StringComparison.Ordinal);
        var json = Render.JsonReport.SerializeFeeds(report.Feeds);
        using (var doc = System.Text.Json.JsonDocument.Parse(json))
            Assert.Equal(report.Feeds.Missing, doc.RootElement.GetProperty("missing").GetInt32());
        Assert.Contains(report.Feeds.Summary(), html, StringComparison.Ordinal);
        Assert.Contains("missing  npm child@1.1.0", report.Feeds.Render(), StringComparison.Ordinal);
        foreach (var output in new[] { html, csv, json, report.Feeds.Render() })
        {
            Assert.DoesNotContain("synthetic", output, StringComparison.Ordinal);
            Assert.DoesNotContain("pkgs.dev.azure.com", output, StringComparison.Ordinal);
        }
        var disabled = (await ScanPipeline.ExecuteAsync(new ScanOptions { Target = dir, Sources = ["local:" + TestSupport.Advisories] }, Deps(http), _ => { }, Ct)).Report;
        Assert.Null(disabled.Feeds);
        Assert.DoesNotContain("Private feeds", Render.HtmlRenderer.Render(disabled, null, true), StringComparison.Ordinal);
        Assert.DoesNotContain("\"feeds\"", Render.JsonReport.SerializeToString(disabled), StringComparison.Ordinal);
        Assert.Equal("tromba-feeds.csv", Cli.Tui.TuiApp.DefaultExportName("feeds-csv"));
        var form = Cli.Tui.ConfigForm.Create(["scan", dir, "--check-feeds"], _ => null).Form;
        Assert.True(form.BuildOptions().CheckFeeds);
        Assert.Equal(1, (await Run(Deps(http), "scan", dir, "--format", "feeds-csv", "--check-feeds", "--source", "local:" + TestSupport.Advisories)).ExitCode);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Doctor_probes_require_opt_in_and_never_report_secrets(bool allowed)
    {
        var dir = Project();
        var http = new MockHttpHandler(r => !allowed ? MockHttpHandler.Status(HttpStatusCode.Forbidden) :
            MockHttpHandler.Json(r.Path.EndsWith("v3/index.json", StringComparison.Ordinal) ? Index.Replace("URL", Nuget, StringComparison.Ordinal)
                : r.Path.Contains("/flat2/", StringComparison.Ordinal) ? """{"versions":["1.0.0"]}""" : Metadata));
        await Run(Deps(http), "doctor", dir, "--json");
        Assert.DoesNotContain(http.Requests, r => r.Uri.Host == "pkgs.dev.azure.com"); // feeds only with --feeds
        var probe = await Run(Deps(http), "doctor", dir, "--feeds", "--json");
        Assert.Contains(allowed ? "read-confirmed" : "access-denied", probe.Stdout, StringComparison.Ordinal);
        Assert.DoesNotContain("synthetic", probe.Stdout + probe.Stderr, StringComparison.Ordinal);
        Assert.DoesNotContain("pkgs.dev.azure.com", probe.Stdout + probe.Stderr, StringComparison.Ordinal);
        if (!allowed) Assert.Equal(2, probe.ExitCode);
    }

    [Fact]
    public async Task Approval_requests_separate_unknowns_and_proposed_fixes()
    {
        var http = new MockHttpHandler(r => r.Path.EndsWith("/child", StringComparison.Ordinal) ? Child(false) : MockHttpHandler.Status(HttpStatusCode.Forbidden));
        var result = await Run(Deps(http), "feeds", "requests", Project(), "--format", "markdown");
        Assert.Equal(2, result.ExitCode);
        Assert.Contains("child", result.Stdout, StringComparison.Ordinal);
        var heading = Assert.Single(result.Stdout.Split('\n'), line => line.StartsWith("## ", StringComparison.Ordinal));
        Assert.Contains("child", heading, StringComparison.Ordinal);
        Assert.DoesNotContain("@a/b", heading, StringComparison.Ordinal);
        Assert.Contains("@a/b", result.Stdout, StringComparison.Ordinal);
        Assert.Contains("access-denied", result.Stderr, StringComparison.Ordinal);
        var (dir, source) = VulnerableProject();
        var missing = new MockHttpHandler(_ => Versions("1.0.0"));
        var proposed = await Run(Deps(missing), "feeds", "requests", dir, "--include-fixes", "--source", "local:" + source);
        Assert.Equal(0, proposed.ExitCode);
        Assert.Contains("Proposed vulnerability fix", proposed.Stdout, StringComparison.Ordinal);
        Assert.Contains("1.1.0", proposed.Stdout, StringComparison.Ordinal);
        Assert.DoesNotContain("npm-1", proposed.Stdout, StringComparison.Ordinal);
        Assert.Contains("1.0.0", proposed.Stdout, StringComparison.Ordinal);
        Assert.Contains("Requested license", proposed.Stdout, StringComparison.Ordinal);
        Assert.Contains("GHSA-abc", proposed.Stdout, StringComparison.Ordinal);
        var items = proposed.Stdout.Split('\n').Where(l => l.StartsWith("- ", StringComparison.Ordinal)).ToList();
        Assert.Equal(items.Count, items.Distinct(StringComparer.Ordinal).Count());
        Assert.All(http.Requests.Concat(missing.Requests), r => Assert.Equal("pkgs.dev.azure.com", r.Uri.Host));
    }

    [Fact]
    public async Task Changed_checks_only_new_versions_and_falls_back_on_incomplete_base()
    {
        var dir = Project();
        var baseline = Project();
        var http = new MockHttpHandler(r => r.Path.EndsWith("/child", StringComparison.Ordinal) ? Child(false) : MockHttpHandler.Json(Metadata));
        var unchanged = await Run(Deps(http), "feeds", "check", dir, "--since", baseline);
        Assert.Equal(0, unchanged.ExitCode);
        Assert.Empty(http.Requests);
        var file = Path.Combine(baseline, "package-lock.json");
        File.WriteAllText(file, File.ReadAllText(file).Replace("1.1.0", "1.0.0", StringComparison.Ordinal));
        var change = await Run(Deps(http), "feeds", "check", dir, "--since", baseline);
        Assert.Equal(1, change.ExitCode);
        Assert.EndsWith("/child", Assert.Single(http.Requests).Path, StringComparison.Ordinal);
        File.Delete(file);
        var fallback = await Run(Deps(http), "feeds", "check", dir, "--since", baseline);
        Assert.Equal(1, fallback.ExitCode);
        Assert.Contains("full current", fallback.Stderr, StringComparison.Ordinal);
        Assert.Equal(3, http.Requests.Count);

        var removed = Project();
        var lockFile = Path.Combine(removed, "package-lock.json");
        File.WriteAllText(lockFile, File.ReadAllText(lockFile).Replace("}}}", "},\"node_modules/gone\":{\"version\":\"9.0.0\"}}}", StringComparison.Ordinal));
        Assert.Equal(0, (await Run(Deps(http), "feeds", "check", dir, "--since", removed)).ExitCode);
        Assert.Equal(3, http.Requests.Count);

        var unlocked = TestSupport.NewTempDir();
        File.WriteAllText(Path.Combine(unlocked, "package.json"), """{"name":"web","dependencies":{"abc":"^1.0.0"}}""");
        Assert.Equal(2, (await Run(Deps(http), "feeds", "check", unlocked, "--since", unlocked)).ExitCode);
    }


    [Theory]
    [InlineData(true, false)]
    [InlineData(false, false)]
    [InlineData(true, true)]
    public async Task Nuget_view_allows_only_the_authenticated_view_resource(bool qualified, bool orgScoped)
    {
        // Shape observed on Azure Artifacts: view-qualified GUID paths and a feedview-prefixed qualified id.
        var nuget = orgScoped ? Nuget.Replace("project/", "", StringComparison.Ordinal) : Nuget;
        const string feed = "00000000-0000-0000-0000-000000000001";
        const string view = "00000000-0000-0000-0000-000000000002";
        var url = nuget.Replace("private", "demo%40Local", StringComparison.Ordinal) + "index.json";
        var service = nuget.Replace("private", qualified ? feed + "%40" + view : feed, StringComparison.Ordinal);
        var index = Index.Replace("URL", service, StringComparison.Ordinal)
            .Replace("]}", ",{\"@type\":\"VssFeedId\",\"@id\":\"urn:uuid:" + feed +
                "\"},{\"@type\":\"VssQualifiedFeedViewId\",\"@id\":\"com.visualstudio.feeds.feedview:" + feed + "@" + view + "\"}]}", StringComparison.Ordinal);
        var http = new MockHttpHandler(r => MockHttpHandler.Json(r.Path.Contains("flat2", StringComparison.Ordinal)
            ? """{"versions":["1.2.3"]}""" : index));
        using var c = new FeedClient(Ecosystems.NuGet, Deps(http, nuget: url));
        if (qualified)
        {
            await c.InitializeAsync(Ct);
            Assert.Equal(["1.2.3"], await c.VersionsAsync("abc", Ct));
        }
        else await Assert.ThrowsAsync<FeedException>(() => c.InitializeAsync(Ct));
    }

}
