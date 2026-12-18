using System.Net;
using System.Text.Json;
using Tromba.Health;
using Tromba.Model;
using Tromba.Scanning;
using Tromba.Tests.Unit;

namespace Tromba.Tests;

public sealed class HealthTests
{
    private const string NuGetHost = "api.nuget.org";
    private const string NpmHost = "registry.npmjs.org";

    /// <summary>
    /// npm: left-pda (typosquat of left-pad), request (deprecated), old-lib (direct, abandoned), leaf (transitive, abandoned
    /// but not reported), evil-pkg (MAL- advisory). NuGet packages.config: Contoso.Old (unlisted), Contoso.Legacy (deprecated,
    /// out-of-line registration page, alternate package).
    /// </summary>
    internal static string Repo()
    {
        var dir = TestSupport.NewTempDir();
        File.WriteAllText(Path.Combine(dir, "package.json"), """{"name":"app","dependencies":{"left-pda":"1.0.0","request":"2.88.2","old-lib":"1.0.0"},"devDependencies":{"evil-pkg":"1.0.0"}}""");
        File.WriteAllText(Path.Combine(dir, "package-lock.json"), """
            {"lockfileVersion":3,"packages":{
              "":{"dependencies":{"left-pda":"1.0.0","request":"2.88.2","old-lib":"1.0.0"},"devDependencies":{"evil-pkg":"1.0.0"}},
              "node_modules/left-pda":{"version":"1.0.0"},
              "node_modules/request":{"version":"2.88.2"},
              "node_modules/old-lib":{"version":"1.0.0","dependencies":{"leaf":"1.0.0"}},
              "node_modules/leaf":{"version":"1.0.0"},
              "node_modules/evil-pkg":{"version":"1.0.0","dev":true}
            }}
            """);
        Directory.CreateDirectory(Path.Combine(dir, "Legacy"));
        File.WriteAllText(Path.Combine(dir, "Legacy", "packages.config"), """<packages><package id="Contoso.Old" version="1.0.0" /><package id="Contoso.Legacy" version="2.0.0" /></packages>""");
        Directory.CreateDirectory(Path.Combine(dir, "adv"));
        File.WriteAllText(Path.Combine(dir, "adv", "mal.json"), """{"id":"MAL-2026-0001","summary":"Malicious code in evil-pkg (npm)","affected":[{"package":{"ecosystem":"npm","name":"evil-pkg"},"versions":["1.0.0"]}]}""");
        return dir;
    }

    private static string Packument(string name, string latestTime, params (string Version, string? Deprecated)[] versions) => JsonSerializer.Serialize(new Dictionary<string, object>
    {
        ["name"] = name,
        ["dist-tags"] = new { latest = versions[^1].Version },
        ["versions"] = versions.ToDictionary(v => v.Version, v => v.Deprecated is null ? (object)new { } : new { deprecated = v.Deprecated }),
        ["time"] = new Dictionary<string, string>(versions.Select(v => KeyValuePair.Create(v.Version, latestTime))) { ["created"] = "2010-01-01T00:00:00Z", ["modified"] = "2026-01-01T00:00:00Z" },
    });

    internal static MockHttpHandler Registry() => new(Route);

    private static HttpResponseMessage Route(MockHttpHandler.Request r)
    {
        var p = r.Uri.AbsolutePath;
        if (r.Uri.Host == NpmHost)
        {
            return p switch
            {
                "/request" => MockHttpHandler.Json(Packument("request", "2020-02-11T00:00:00Z", ("2.88.2", "request has been deprecated, see https://github.com/request/request/issues/3142"))),
                "/old-lib" => MockHttpHandler.Json(Packument("old-lib", "2019-05-01T00:00:00Z", ("1.0.0", null))),
                "/leaf" => MockHttpHandler.Json(Packument("leaf", "2015-05-01T00:00:00Z", ("1.0.0", null))),
                "/left-pda" => MockHttpHandler.Json(Packument("left-pda", "2025-12-01T00:00:00Z", ("1.0.0", null))),
                _ => MockHttpHandler.Status(HttpStatusCode.NotFound),
            };
        }

        if (r.Uri.Host == NuGetHost)
        {
            return p switch
            {
                "/v3/registration5-gz-semver2/contoso.old/index.json" => MockHttpHandler.Json("""
                    {"items":[{"@id":"x","items":[
                      {"catalogEntry":{"version":"1.0.0","listed":false,"published":"1900-01-01T00:00:00Z"}},
                      {"catalogEntry":{"version":"1.1.0","published":"2025-11-01T00:00:00Z"}}]}]}
                    """),
                "/v3/registration5-gz-semver2/contoso.legacy/index.json" => MockHttpHandler.Json("""
                    {"items":[{"@id":"https://api.nuget.org/v3/registration5-gz-semver2/contoso.legacy/page/1.0.0/2.0.0.json","lower":"1.0.0","upper":"2.0.0"},
                              {"@id":"https://evil.example/page.json"}]}
                    """),
                "/v3/registration5-gz-semver2/contoso.legacy/page/1.0.0/2.0.0.json" => MockHttpHandler.Json("""
                    {"items":[{"catalogEntry":{"version":"2.0.0","published":"2025-10-01T00:00:00Z",
                      "deprecation":{"reasons":["Legacy","CriticalBugs"],"message":"Use Contoso.Modern","alternatePackage":{"id":"Contoso.Modern","range":"[1.0.0, )"}}}}]}
                    """),
                _ => MockHttpHandler.Status(HttpStatusCode.NotFound),
            };
        }

        throw new InvalidOperationException("unexpected host " + r.Uri.Host);
    }

    private static async Task<(TestSupport.CliResult R, MockHttpHandler H)> Run(MockHttpHandler h, params string[] args)
    {
        var deps = new ScanDependencies { Clock = () => TestSupport.FixedNow, HttpHandler = h, Delay = (_, _) => Task.CompletedTask };
        var stdout = new StringWriter { NewLine = "\n" };
        var stderr = new StringWriter { NewLine = "\n" };
        var code = await Tromba.Cli.CliApp.RunAsync(args, stdout, stderr, stdoutIsTerminal: false, deps, TestContext.Current.CancellationToken);
        return (new TestSupport.CliResult(code, stdout.ToString(), stderr.ToString()), h);
    }

    [Fact]
    public async Task Health_all_reports_every_signal_kind_and_validates_against_schema()
    {
        var repo = Repo();
        var (r, h) = await Run(Registry(), "scan", repo, "--source", "local:" + Path.Combine(repo, "adv"), "--health", "all", "--format", "json", "--no-cache");
        using var doc = JsonDocument.Parse(r.Stdout);
        var root = doc.RootElement;
        using var schema = JsonDocument.Parse(File.ReadAllText(TestSupport.SchemaPath));
        Assert.Empty(JsonSchemaValidator.Validate(schema.RootElement, root));

        var health = root.GetProperty("health");
        var signals = health.GetProperty("signals").EnumerateArray()
            .Select(s => $"{s.GetProperty("kind").GetString()}:{s.GetProperty("package").GetString()}").ToList();
        Assert.Equal(
            ["malicious:evil-pkg", "deprecated:Contoso.Legacy", "typosquat:left-pda", "deprecated:request", "unlisted:Contoso.Old", "abandoned:old-lib", "abandoned:request"],
            signals);
        Assert.DoesNotContain("abandoned:leaf", signals); // transitive
        var counts = health.GetProperty("counts");
        Assert.Equal((1, 2, 1, 2, 1), (counts.GetProperty("malicious").GetInt32(), counts.GetProperty("deprecated").GetInt32(), counts.GetProperty("unlisted").GetInt32(), counts.GetProperty("abandoned").GetInt32(), counts.GetProperty("typosquat").GetInt32()));

        var legacy = health.GetProperty("signals").EnumerateArray().Single(s => s.GetProperty("package").GetString() == "Contoso.Legacy");
        Assert.Equal(("high", "Contoso.Modern"), (legacy.GetProperty("severity").GetString(), legacy.GetProperty("alternative").GetString()));
        var squat = health.GetProperty("signals").EnumerateArray().Single(s => s.GetProperty("kind").GetString() == "typosquat");
        Assert.Equal("left-pad", squat.GetProperty("similarTo").GetString());
        var mal = health.GetProperty("signals").EnumerateArray().Single(s => s.GetProperty("kind").GetString() == "malicious");
        Assert.True(mal.GetProperty("devOnly").GetBoolean());

        // MAL- advisory is a critical finding even without CVSS; signals alone do not fail the policy.
        var evil = root.GetProperty("findings").EnumerateArray().Single(f => f.GetProperty("advisory").GetProperty("id").GetString() == "MAL-2026-0001");
        Assert.Equal("critical", evil.GetProperty("severity").GetProperty("normalized").GetString());
        Assert.False(health.TryGetProperty("policyViolations", out _));

        // Off-origin registration page is never fetched; leaf packument fetched (transitive still gets deprecation/unlisted).
        Assert.DoesNotContain(h.Requests, q => q.Uri.Host == "evil.example");
        Assert.Contains("NuGet/npm registry metadata", root.GetProperty("metadata").GetProperty("enrichmentSources").EnumerateArray().Select(e => e.GetString()));
    }

    [Fact]
    public async Task Fail_on_health_gates_policy_enables_checks_and_honours_ignore_dev()
    {
        var repo = Repo();
        var (r, h) = await Run(Registry(), "scan", repo, "--source", "local:" + Path.Combine(repo, "adv"), "--fail-on", "none", "--fail-on-health", "typosquat", "--format", "json");
        Assert.Equal(1, r.ExitCode);
        using var doc = JsonDocument.Parse(r.Stdout);
        var health = doc.RootElement.GetProperty("health");
        Assert.Equal(["typosquat"], health.GetProperty("checks").EnumerateArray().Select(c => c.GetString()));
        Assert.Equal("left-pda", Assert.Single(health.GetProperty("policyViolations").EnumerateArray()).GetProperty("package").GetString());
        Assert.Empty(h.Requests); // offline check: no registry traffic

        var (dev, _) = await Run(Registry(), "scan", repo, "--source", "local:" + Path.Combine(repo, "adv"), "--fail-on", "none", "--fail-on-health", "malicious", "--ignore-dev-in-policy", "--format", "json");
        Assert.True(dev.ExitCode == 0, dev.Stdout); // evil-pkg is dev-only
    }

    [Fact]
    public async Task Registry_failures_are_isolated_operational_errors()
    {
        var repo = Repo();
        var down = new MockHttpHandler(r => r.Uri.Host == NpmHost ? MockHttpHandler.Status(HttpStatusCode.InternalServerError) : Route(r));
        var (r, _) = await Run(down, "scan", repo, "--source", "local:" + Path.Combine(repo, "adv"), "--health", "deprecated", "--fail-on", "none", "--format", "json");
        Assert.Equal(2, r.ExitCode); // partial
        using var doc = JsonDocument.Parse(r.Stdout);
        var errs = doc.RootElement.GetProperty("operationalErrors").EnumerateArray().Where(e => e.GetProperty("code").GetString() == "REGISTRY_METADATA_ERROR").ToList();
        Assert.Equal(5, errs.Count); // five npm packages (registry 500), NuGet unaffected
        Assert.Contains(doc.RootElement.GetProperty("health").GetProperty("signals").EnumerateArray(), s => s.GetProperty("package").GetString() == "Contoso.Legacy");
    }

    [Fact]
    public async Task Renderers_show_health_signals()
    {
        var repo = Repo();
        var adv = "local:" + Path.Combine(repo, "adv");
        var table = (await Run(Registry(), "scan", repo, "--source", adv, "--health", "all", "--format", "table", "--fail-on", "none")).R.Stdout;
        Assert.Contains("Health:", table, StringComparison.Ordinal);
        Assert.Contains("[TYPOSQUAT] npm:left-pda@1.0.0", table, StringComparison.Ordinal);

        var md = (await Run(Registry(), "scan", repo, "--source", adv, "--health", "all", "--format", "md", "--fail-on", "none")).R.Stdout;
        Assert.Contains("## Package Health", md, StringComparison.Ordinal);

        var pr = (await Run(Registry(), "scan", repo, "--source", adv, "--fail-on-health", "deprecated", "--format", "pr-comment")).R.Stdout;
        Assert.Contains("#### Package health violations (2)", pr, StringComparison.Ordinal);

        var sarif = (await Run(Registry(), "scan", repo, "--source", adv, "--health", "all", "--format", "sarif", "--fail-on", "none")).R.Stdout;
        using var s = JsonDocument.Parse(sarif);
        var run = s.RootElement.GetProperty("runs")[0];
        var rules = run.GetProperty("tool").GetProperty("driver").GetProperty("rules").EnumerateArray().Select(x => x.GetProperty("id").GetString()).ToList();
        Assert.Contains("tromba/health/typosquat", rules);
        Assert.DoesNotContain("tromba/health/malicious", rules); // already an advisory result
        Assert.All(run.GetProperty("results").EnumerateArray(), res => Assert.Equal(res.GetProperty("ruleId").GetString(), rules[res.GetProperty("ruleIndex").GetInt32()]));

        var cdx = (await Run(Registry(), "scan", repo, "--source", adv, "--health", "all", "--format", "cyclonedx", "--fail-on", "none")).R.Stdout;
        Assert.Contains("\"tromba:health\"", cdx, StringComparison.Ordinal);

        var html = (await Run(Registry(), "scan", repo, "--source", adv, "--health", "all", "--format", "html", "--fail-on", "none")).R.Stdout;
        Assert.Contains("Package Health", html, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Usage_and_config_validation()
    {
        Assert.Equal(2, (await TestSupport.RunCli("scan", ".", "--health", "bogus")).ExitCode);
        Assert.Equal(2, (await TestSupport.RunCli("scan", ".", "--abandoned-after", "30")).ExitCode); // needs the abandoned check
        Assert.Equal(2, (await TestSupport.RunCli("scan", ".", "--health", "abandoned", "--abandoned-after", "0")).ExitCode);

        var repo = Repo();
        File.WriteAllText(TestSupport.ProjectFile(repo), "health:\n  fail_on: [typosquat]\n");
        var (r, _) = await Run(Registry(), "scan", repo, "--source", "local:" + Path.Combine(repo, "adv"), "--fail-on", "none", "--format", "json");
        Assert.Equal(1, r.ExitCode);
        File.WriteAllText(TestSupport.ProjectFile(repo), "health:\n  checks: [nope]\n");
        Assert.Equal(2, (await Run(Registry(), "scan", repo, "--source", "local:" + Path.Combine(repo, "adv"))).R.ExitCode);
    }

    [Fact]
    public async Task Npm_packument_is_streamed_past_the_response_cap_keeping_only_needed_fields()
    {
        var readme = new string('x', 64 * 1024);
        var packument = $$$"""
            {"name":"big","readme":"{{{readme}}}","dist-tags":{"latest":"2.0.0"},
             "versions":{"1.0.0":{"deprecated":"use 2","license":{"type":"MIT"},"readme":"{{{readme}}}","dependencies":{"a":"1"}},
                         "2.0.0":{"license":"ISC","author":{"name":"Ann"},"repository":{"url":"git+https://github.com/o/big.git"},"homepage":"https://big.example"}},
             "time":{"created":"2010-01-01T00:00:00Z","1.0.0":"2020-01-01T00:00:00Z","2.0.0":"2024-05-01T00:00:00Z","0.9.0":"2019-01-01T00:00:00Z"}}
            """;
        var h = new MockHttpHandler(r => r.Uri.AbsolutePath == "/big" ? MockHttpHandler.Json(packument) : MockHttpHandler.Status(HttpStatusCode.NotFound));
        var http = new Tromba.Advisory.AdvisoryHttp(new HttpClient(h) { Timeout = Timeout.InfiniteTimeSpan }, new Tromba.Advisory.HttpPolicy { MaxBytes = 16 * 1024, Delay = (_, _) => Task.CompletedTask });
        var (meta, errors) = await new RegistryMetadataClient(http).FetchAsync([(Ecosystems.Npm, "big"), (Ecosystems.Npm, "missing")], TestContext.Current.CancellationToken);

        Assert.Empty(errors);
        Assert.False(meta["npm/missing"].Found);
        var big = meta["npm/big"];
        Assert.Equal("2.0.0", big.LatestVersion);
        Assert.Equal("2024-05-01T00:00:00Z", big.LatestPublished);
        Assert.True(big.HasUnpublished);
        Assert.Equal("use 2", big.Versions["1.0.0"].Deprecated);
        Assert.Equal("MIT", big.Versions["1.0.0"].License);
        Assert.Equal("ISC", big.Versions["2.0.0"].License);
        Assert.Equal("Ann", big.Versions["2.0.0"].Authors);
        Assert.Equal("https://big.example", big.Versions["2.0.0"].ProjectUrl);
        Assert.NotNull(big.Versions["2.0.0"].RepositoryUrl);
    }

    [Fact]
    public async Task Npm_packument_stream_bound_and_malformed_body_are_operational_errors()
    {
        var h = new MockHttpHandler(r => MockHttpHandler.Json(r.Uri.AbsolutePath == "/bad" ? "[1,2" : """{"versions":{}}"""));
        var http = new Tromba.Advisory.AdvisoryHttp(new HttpClient(h) { Timeout = Timeout.InfiniteTimeSpan }, new Tromba.Advisory.HttpPolicy { Delay = (_, _) => Task.CompletedTask });
        var (meta, errors) = await new RegistryMetadataClient(http).FetchAsync([(Ecosystems.Npm, "bad"), (Ecosystems.Npm, "ok")], TestContext.Current.CancellationToken);
        Assert.True(meta["npm/ok"].Found);
        Assert.Contains("malformed npm packument", Assert.Single(errors).Message, StringComparison.Ordinal);

        using var limited = new Tromba.Advisory.LimitedReadStream(new MemoryStream(new byte[10]), 4, "https://x/y");
        var ex = await Assert.ThrowsAsync<Tromba.Advisory.AdvisoryHttpException>(async () => await limited.CopyToAsync(Stream.Null, TestContext.Current.CancellationToken));
        Assert.Contains("exceeds 4 byte limit", ex.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("npm", "lodahs", "lodash")]       // adjacent swap
    [InlineData("npm", "expresss", "express")]    // insertion
    [InlineData("npm", "react_dom", "react-dom")] // separator fold
    [InlineData("NuGet", "NewtonSoft.Jsno", "Newtonsoft.Json")]
    [InlineData("npm", "lodash", null)]           // popular itself
    [InlineData("npm", "chalk2", null)]           // digit suffix
    [InlineData("npm", "@acme/react", null)]      // scope imitation not flagged
    [InlineData("npm", "my-internal-lib", null)]
    public void Typosquat_heuristic(string eco, string name, string? expected) => Assert.Equal(expected, Typosquat.Match(eco, name));
}
