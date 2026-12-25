using System.Net;
using System.Text;
using System.Text.Json;
using Tromba.Cli;
using Tromba.Managed;
using Tromba.Model;
using Tromba.Scanning;

namespace Tromba.Tests;

public sealed class DoctorTests
{
    private const string TrivyVersionJson = """
        {
          "Version": "0.77.0",
          "VulnerabilityDB": { "UpdatedAt": "2026-01-01T00:00:00Z" }
        }
        """;

    private static async Task<TestSupport.CliResult> RunWith(ScanDependencies deps, params string[] args) =>
        await RunWithTerminal(deps, stdoutIsTerminal: false, args);

    private static async Task<TestSupport.CliResult> RunWithTerminal(ScanDependencies deps, bool stdoutIsTerminal, params string[] args)
    {
        var stdout = new StringWriter(new StringBuilder()) { NewLine = "\n" };
        var stderr = new StringWriter(new StringBuilder()) { NewLine = "\n" };
        var code = await CliApp.RunAsync(args, stdout, stderr, stdoutIsTerminal: stdoutIsTerminal, deps, TestContext.Current.CancellationToken);
        return new TestSupport.CliResult(code, stdout.ToString(), stderr.ToString());
    }

    private static string CreateCleanNpmRepo()
    {
        var dir = TestSupport.NewTempDir();
        File.WriteAllText(Path.Combine(dir, "package.json"), """
            {
              "name": "doctor-demo",
              "version": "1.0.0",
              "dependencies": { "left-pad": "1.3.0" }
            }
            """);
        File.WriteAllText(Path.Combine(dir, "package-lock.json"), """
            {
              "name": "doctor-demo",
              "version": "1.0.0",
              "lockfileVersion": 3,
              "packages": {
                "": { "name": "doctor-demo", "version": "1.0.0", "dependencies": { "left-pad": "1.3.0" } },
                "node_modules/left-pad": { "version": "1.3.0", "license": "WTFPL" }
              }
            }
            """);
        return dir;
    }

    [Theory]
    [InlineData("https://portal.test", "key", HttpStatusCode.OK, "portal")]
    [InlineData("https://portal.test", "key", HttpStatusCode.ServiceUnavailable, "portal")] // Still the mode of a scan. The portal check warns.
    [InlineData("https://portal.test", null, HttpStatusCode.OK, "offline + network")]
    [InlineData(null, "key", HttpStatusCode.OK, "offline + network")]
    [InlineData(null, null, HttpStatusCode.OK, "offline + network")]
    public async Task Mode_is_portal_when_a_scan_would_use_the_portal(string? url, string? key, HttpStatusCode status, string expected)
    {
        var deps = new ScanDependencies
        {
            HttpHandler = new MockHttpHandler(r => r.Uri.Host == "portal.test" && status == HttpStatusCode.OK
                ? MockHttpHandler.Json("""{"licenseRules":[],"suppressions":[]}""")
                : MockHttpHandler.Status(r.Uri.Host == "portal.test" ? status : HttpStatusCode.OK)),
            GetEnvironmentVariable = name => name switch { "TROMBA_PORTAL_URL" => url, "TROMBA_API_KEY" => key, "TROMBA_PORTAL_PROJECT" => "shop", _ => null },
            Delay = (_, _) => Task.CompletedTask,
        };

        var result = await RunWith(deps, "doctor", CreateCleanNpmRepo(), "--no-config", "--no-color");

        var mode = result.Stdout.Split('\n').Single(l => l.Contains("Mode:", StringComparison.Ordinal));
        Assert.Equal(expected, mode[(mode.IndexOf("Mode:", StringComparison.Ordinal) + 5)..].Trim());
    }

    [Fact]
    public async Task UnknownPortalProject_WarnsWithSlugSourceAndExplicitCreationSteps()
    {
        var http = new MockHttpHandler(r => r.PathAndQuery == "/api/v1/policy?project=demo-web"
            ? MockHttpHandler.Status(HttpStatusCode.NotFound)
            : MockHttpHandler.Status(HttpStatusCode.OK));
        var deps = OfflineDeps(key => key switch
        {
            "TROMBA_API_KEY" => "trmb_doctor_secret",
            "TROMBA_PORTAL_PROJECT" => "demo-web",
            "TROMBA_PORTAL_CREATE_PROJECT" => "true",
            _ => null,
        }, http);
        var result = await RunWith(deps, "doctor", Path.Combine(TestSupport.Mixed, "web"),
            "--portal-url", "https://portal.test", "--no-config", "--json");

        using var doc = JsonDocument.Parse(result.Stdout);
        var check = doc.RootElement.GetProperty("checks").EnumerateArray().Single(c => c.GetProperty("id").GetString() == "portal");
        Assert.Equal("warn", check.GetProperty("status").GetString());
        Assert.Equal("project \"demo-web\" not found on the portal (slug from TROMBA_PORTAL_PROJECT); scans will not upload until it exists",
            check.GetProperty("summary").GetString());
        Assert.Equal("Create it in the portal (Admin > Projects), pass --portal-project <existing-slug>, or run one scan with --portal-create-project using a global API key.",
            check.GetProperty("nextStep").GetString());
        Assert.Contains("TROMBA_PORTAL_CREATE_PROJECT", result.Stdout);
        Assert.DoesNotContain("will auto-register", result.Stdout);
        Assert.DoesNotContain("trmb_doctor_secret", result.Stdout + result.Stderr);
        Assert.DoesNotContain(http.Requests, r => r.Uri.Host == "portal.test" && r.Method == HttpMethod.Post);
    }

    /// <summary>A machine with no network: every request fails like an unreachable host.</summary>
    private static readonly MockHttpHandler Unreachable = new((Func<MockHttpHandler.Request, HttpResponseMessage>)(_ => throw new HttpRequestException("no route to host")));

    private static ScanDependencies OfflineDeps(Func<string, string?>? getEnv = null, HttpMessageHandler? http = null, Func<ScanOptions, Action<string>, IManagedScanner>? managed = null) => new()
    {
        Clock = () => TestSupport.FixedNow,
        GetEnvironmentVariable = getEnv ?? (_ => null),
        HttpHandler = http ?? Unreachable,
        Delay = (_, _) => Task.CompletedTask,
        RestoreRunnerFactory = TestSupport.Deps.RestoreRunnerFactory,
        ToolRunnerFactory = TestSupport.Deps.ToolRunnerFactory,
        ManagedScannerFactory = managed ?? TestSupport.Deps.ManagedScannerFactory,
        OsvBaseUrl = "https://osv.test/v1",
        GhsaBaseUrl = "https://ghsa.test",
        KevFeedUrl = "https://kev.test/kev.json",
        EpssBaseUrl = "https://epss.test/v1/epss",
        NuGetRegistrationBaseUrl = "https://nuget.test/v3/",
        NpmRegistryBaseUrl = "https://npm.test/",
    };

    [Theory]
    [InlineData("unset", "feed-not-configured", "error")]
    [InlineData("other-org", "untrusted-or-missing-resource", "error")]
    [InlineData("401", "authentication-failed", "error")]
    [InlineData("403", "access-denied", "error")]
    [InlineData("timeout", "timeout", "error")]
    [InlineData("no-probe", "set-TROMBA_NUGET_PROBE", "warn")]
    [InlineData("ok", "read-confirmed", "ok")]
    public async Task Feeds_probe_gives_distinct_safe_guidance(string scenario, string reason, string status)
    {
        const string feed = "https://pkgs.dev.azure.com/example/_packaging/private/nuget/v3/";
        var org = scenario == "other-org" ? feed.Replace("example", "other", StringComparison.Ordinal) : feed;
        var http = new MockHttpHandler(r => scenario switch
        {
            "401" => Task.FromResult(MockHttpHandler.Status(HttpStatusCode.Unauthorized)),
            "403" => Task.FromResult(MockHttpHandler.Status(HttpStatusCode.Forbidden)),
            "timeout" => Task.FromException<HttpResponseMessage>(new TaskCanceledException()),
            _ => Task.FromResult(MockHttpHandler.Json(r.Uri.AbsolutePath.EndsWith("index.json", StringComparison.Ordinal) && !r.Uri.AbsolutePath.Contains("flat2", StringComparison.Ordinal)
                ? """{"resources":[{"@type":"PackageBaseAddress/3.0.0","@id":"URLflat2/"}]}""".Replace("URL", org, StringComparison.Ordinal)
                : """{"versions":["1.0.0"]}""")),
        });
        var deps = OfflineDeps(key => key switch
        {
            "TROMBA_NUGET_FEED" when scenario != "unset" => feed + "index.json",
            "TROMBA_NUGET_TOKEN" => "synthetic-secret",
            "TROMBA_NUGET_PROBE" when scenario != "no-probe" => "abc",
            _ => null,
        }, http);
        var result = await RunWith(deps, "doctor", CreateCleanNpmRepo(), "--feeds", "--json");
        using var doc = JsonDocument.Parse(result.Stdout);
        var check = doc.RootElement.GetProperty("checks").EnumerateArray().Single(c => c.GetProperty("id").GetString()!.StartsWith("feeds:", StringComparison.Ordinal));
        Assert.Equal(status, check.GetProperty("status").GetString());
        Assert.Contains(reason, result.Stdout, StringComparison.Ordinal);
        Assert.DoesNotContain("synthetic-secret", result.Stdout + result.Stderr, StringComparison.Ordinal);
        Assert.DoesNotContain("pkgs.dev.azure.com", result.Stdout + result.Stderr, StringComparison.Ordinal);
        Assert.Equal(status == "error" ? 2 : 0, result.ExitCode);
        // --feeds implies --network: advisory endpoints are probed too, but feed credentials go only to the feed host.
        Assert.All(http.Requests.Where(r => r.Headers.ContainsKey("Authorization")), r => Assert.Equal("pkgs.dev.azure.com", r.Uri.Host));
        if (scenario == "ok") Assert.Contains(http.Requests, r => r.Headers.ContainsKey("Authorization"));
        Assert.DoesNotContain("offline mode", result.Stdout, StringComparison.Ordinal);
    }

    private static JsonElement GetCheck(JsonDocument doc, string id) =>
        doc.RootElement.GetProperty("checks").EnumerateArray().Single(c => c.GetProperty("id").GetString() == id);

    private sealed class FakeManagedRunner(Func<ManagedProcessSpec, CancellationToken, ManagedProcessResult> exec) : IManagedProcessRunner
    {
        public Task<ManagedProcessResult> RunAsync(ManagedProcessSpec spec, CancellationToken ct) => Task.FromResult(exec(spec, ct));
    }

    [Fact]
    public async Task Doctor_offline_clean_repo_warns_on_unreachable_network_and_json_schema()
    {
        var repo = CreateCleanNpmRepo();
        var cacheDir = Path.Combine(TestSupport.NewTempDir(), "cache-not-created");

        var text = await RunWith(OfflineDeps(), "doctor", repo, "--cache-dir", cacheDir);
        Assert.Equal(ExitCodes.Ok, text.ExitCode);
        Assert.Contains("tromba doctor", text.Stdout);
        Assert.Contains("[OK]", text.Stdout);
        Assert.Contains("unreachable", text.Stdout);
        Assert.False(Directory.Exists(cacheDir)); // read-only: never creates cache dir

        var json = await RunWith(OfflineDeps(), "doctor", repo, "--cache-dir", cacheDir, "--json");
        Assert.Equal(ExitCodes.Ok, json.ExitCode);
        using var doc = JsonDocument.Parse(json.Stdout);
        Assert.Equal("tromba-doctor/1", doc.RootElement.GetProperty("schema").GetString());
        Assert.Equal("warn", doc.RootElement.GetProperty("status").GetString());
        Assert.True(doc.RootElement.GetProperty("networkChecked").GetBoolean());
        Assert.Equal("ok", GetCheck(doc, "target").GetProperty("status").GetString());
        Assert.Equal("ok", GetCheck(doc, "inventories").GetProperty("status").GetString());
        Assert.Equal("ok", GetCheck(doc, "cache").GetProperty("status").GetString());
        Assert.Equal("warn", GetCheck(doc, "network:osv").GetProperty("status").GetString());
        Assert.Equal("warn", GetCheck(doc, "update").GetProperty("status").GetString());
    }

    [Fact]
    public async Task Doctor_inventories_warns_on_unrestored_csproj_without_running_restore()
    {
        var repo = TestSupport.NewTempDir();
        File.WriteAllText(Path.Combine(repo, "App.csproj"), """
            <Project Sdk="Microsoft.NET.Sdk">
              <PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup>
              <ItemGroup><PackageReference Include="Newtonsoft.Json" Version="13.0.1" /></ItemGroup>
            </Project>
            """);

        var res = await RunWith(OfflineDeps(), "doctor", repo, "--json");
        Assert.Equal(ExitCodes.Ok, res.ExitCode);
        using var doc = JsonDocument.Parse(res.Stdout);
        Assert.Equal("warn", doc.RootElement.GetProperty("status").GetString());
        var inv = GetCheck(doc, "inventories");
        Assert.Equal("warn", inv.GetProperty("status").GetString());
        Assert.Contains("1 unassessed", inv.GetProperty("summary").GetString());
        Assert.Contains("dotnet restore", inv.GetProperty("nextStep").GetString());
    }

    [Fact]
    public async Task Doctor_lists_companion_files_without_config_yaml()
    {
        var repo = CreateCleanNpmRepo();
        File.WriteAllText(TestSupport.ProjectFile(repo, "licenses.yaml"), "overrides: []\n");
        File.WriteAllText(TestSupport.ProjectFile(repo, "suppressions.yaml"), "suppressions: []\n");
        var result = await RunWith(OfflineDeps(), "doctor", repo, "--json");
        Assert.Equal(ExitCodes.Ok, result.ExitCode);
        Assert.Contains("licenses.yaml", result.Stdout, StringComparison.Ordinal);
        Assert.Contains("suppressions.yaml", result.Stdout, StringComparison.Ordinal);
        var disabled = await RunWith(OfflineDeps(), "doctor", repo, "--no-config", "--json");
        Assert.DoesNotContain("licenses.yaml", disabled.Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Doctor_config_reports_errors_and_warns_on_expired_rules()
    {
        var badRepo = CreateCleanNpmRepo();
        File.WriteAllText(TestSupport.ProjectFile(badRepo), "unknown_key: true\n");
        var bad = await RunWith(OfflineDeps(), "doctor", badRepo, "--json");
        Assert.Equal(ExitCodes.OperationalError, bad.ExitCode);
        using (var doc = JsonDocument.Parse(bad.Stdout))
        {
            Assert.Equal("error", GetCheck(doc, "config").GetProperty("status").GetString());
        }

        var expiredRepo = CreateCleanNpmRepo();
        File.WriteAllText(TestSupport.ProjectFile(expiredRepo), """
            licenses:
              allow:
                - package: npm:left-pad
                  reason: legacy
                  expires: "2025-06-01"
            """);
        File.WriteAllText(TestSupport.ProjectFile(expiredRepo, "suppressions.yaml"), """
            suppressions:
              - id: GHSA-1111-2222-3333
                reason: temporary waiver
                expires: "2025-01-01"
            trivy:
              suppressions:
                - category: iac
                  rule: DS-0002
                  target: Dockerfile
                  reason: old exception
                  expires: "2025-12-31"
            """);
        var exp = await RunWith(OfflineDeps(), "doctor", expiredRepo, "--json");
        Assert.Equal(ExitCodes.Ok, exp.ExitCode);
        using (var doc = JsonDocument.Parse(exp.Stdout))
        {
            var cfg = GetCheck(doc, "config");
            Assert.Equal("warn", cfg.GetProperty("status").GetString());
            Assert.Contains("3 expired rule(s)", cfg.GetProperty("summary").GetString());
        }
    }

    [Fact]
    public async Task Doctor_baseline_checks_completeness_and_managed_comparability()
    {
        var repo = CreateCleanNpmRepo();
        var validBaseline = Path.Combine(TestSupport.NewTempDir(), "baseline.json");
        File.WriteAllText(validBaseline, """
            {
              "assessmentStatus": "complete",
              "metadata": {
                "schemaVersion": "1.4.0",
                "toolVersion": "0.15.0",
                "scanTimestamp": "2026-01-01T00:00:00Z",
                "targetPath": ".",
                "effectiveOptions": { "ecosystem": "all", "format": "json", "failOn": "high" }
              },
              "findings": []
            }
            """);

        var ok = await RunWith(OfflineDeps(), "doctor", repo, "--baseline", validBaseline, "--json");
        Assert.Equal(ExitCodes.Ok, ok.ExitCode);
        using (var doc = JsonDocument.Parse(ok.Stdout))
        {
            Assert.Equal("ok", GetCheck(doc, "baseline").GetProperty("status").GetString());
        }

        // Partial baseline -> error (exit 2)
        var partialBaseline = Path.Combine(TestSupport.NewTempDir(), "partial.json");
        File.WriteAllText(partialBaseline, """
            {
              "assessmentStatus": "partial",
              "metadata": {
                "schemaVersion": "1.4.0",
                "toolVersion": "0.15.0",
                "scanTimestamp": "2026-01-01T00:00:00Z",
                "targetPath": ".",
                "effectiveOptions": { "ecosystem": "all", "format": "json", "failOn": "high" }
              },
              "findings": []
            }
            """);
        var bad = await RunWith(OfflineDeps(), "doctor", repo, "--baseline", partialBaseline, "--json");
        Assert.Equal(ExitCodes.OperationalError, bad.ExitCode);
        using (var doc = JsonDocument.Parse(bad.Stdout))
        {
            Assert.Equal("error", GetCheck(doc, "baseline").GetProperty("status").GetString());
        }

        // Required Trivy + fail_on_new_only against baseline without managed runs -> incomparable error (exit 2)
        var trustedBin = Path.Combine(TestSupport.NewTempDir(), OperatingSystem.IsWindows() ? "trivy.exe" : "trivy");
        var fakeTrivy = new TrivyScanner(
            new FakeManagedRunner((_, _) => new ManagedProcessResult(false, false, false, false, false, 0, Encoding.UTF8.GetBytes(TrivyVersionJson), "", TimeSpan.FromMilliseconds(1))),
            fileExists: p => p == trustedBin,
            controlledWorkingDir: TestSupport.NewTempDir());
        File.WriteAllText(TestSupport.ProjectFile(repo), """
            policy:
              fail_on_new_only: true
            integrations:
              trivy:
                required: [secrets]
            """);
        var incomp = await RunWith(OfflineDeps(managed: (_, _) => fakeTrivy), "doctor", repo, "--baseline", validBaseline, "--trivy-path", trustedBin, "--json");
        Assert.Equal(ExitCodes.OperationalError, incomp.ExitCode);
        using (var doc = JsonDocument.Parse(incomp.Stdout))
        {
            Assert.Equal("ok", GetCheck(doc, "trivy").GetProperty("status").GetString());
            var bl = GetCheck(doc, "baseline");
            Assert.Equal("error", bl.GetProperty("status").GetString());
            Assert.Contains("comparable", bl.GetProperty("summary").GetString());
        }
    }

    [Fact]
    public async Task Doctor_cache_rejects_path_inside_target()
    {
        var repo = CreateCleanNpmRepo();
        var inside = Path.Combine(repo, ".tromba-cache");

        var res = await RunWith(OfflineDeps(), "doctor", repo, "--cache-dir", inside, "--json");
        Assert.Equal(ExitCodes.OperationalError, res.ExitCode);
        using var doc = JsonDocument.Parse(res.Stdout);
        var cache = GetCheck(doc, "cache");
        Assert.Equal("error", cache.GetProperty("status").GetString());
        Assert.Contains("inside scanned target", cache.GetProperty("summary").GetString());
    }

    [Fact]
    public async Task Doctor_environment_redacts_secrets_and_warns_ghsa_without_token()
    {
        const string githubCanary = "ghp_CANARY_GITHUB_SECRET_98765";
        const string proxyCanary = "http://alice:CANARY_PROXY_PASS_4321@proxy.corp:8080";
        const string adoCanary = "CANARY_ADO_PAT_55555";
        var repo = CreateCleanNpmRepo();

        string? EnvWithSecrets(string name) => name switch
        {
            "GITHUB_TOKEN" => githubCanary,
            "HTTPS_PROXY" => proxyCanary,
            "TROMBA_ADO_TOKEN" => adoCanary,
            _ => null,
        };

        foreach (var args in new[] { new[] { "doctor", repo }, new[] { "doctor", repo, "--json" } })
        {
            var res = await RunWith(OfflineDeps(getEnv: EnvWithSecrets), args);
            Assert.Equal(ExitCodes.Ok, res.ExitCode);
            Assert.Contains("GITHUB_TOKEN", res.Stdout);
            Assert.Contains("HTTPS_PROXY", res.Stdout);
            Assert.Contains("TROMBA_ADO_TOKEN", res.Stdout);
            Assert.DoesNotContain(githubCanary, res.Stdout);
            Assert.DoesNotContain(proxyCanary, res.Stdout);
            Assert.DoesNotContain(adoCanary, res.Stdout);
            Assert.DoesNotContain(githubCanary, res.Stderr);
            Assert.DoesNotContain(proxyCanary, res.Stderr);
            Assert.DoesNotContain(adoCanary, res.Stderr);
        }

        // GHSA configured without GITHUB_TOKEN -> warn
        File.WriteAllText(TestSupport.ProjectFile(repo), "sources: [ghsa]\n");
        var noTok = await RunWith(OfflineDeps(), "doctor", repo, "--json");
        Assert.Equal(ExitCodes.Ok, noTok.ExitCode);
        using var doc = JsonDocument.Parse(noTok.Stdout);
        var envCheck = GetCheck(doc, "environment");
        Assert.Equal("warn", envCheck.GetProperty("status").GetString());
        Assert.Contains("GITHUB_TOKEN", envCheck.GetProperty("summary").GetString());
    }

    [Fact]
    public async Task Doctor_required_trivy_fails_when_missing_and_passes_when_compatible()
    {
        var repo = CreateCleanNpmRepo();
        File.WriteAllText(TestSupport.ProjectFile(repo), """
            integrations:
              trivy:
                required: [secrets]
            """);

        var missingScanner = new TrivyScanner(
            new FakeManagedRunner((_, _) => throw new InvalidOperationException("should not run")),
            fileExists: _ => false,
            controlledWorkingDir: TestSupport.NewTempDir());
        var missing = await RunWith(OfflineDeps(managed: (_, _) => missingScanner), "doctor", repo, "--json");
        Assert.Equal(ExitCodes.OperationalError, missing.ExitCode);
        using (var doc = JsonDocument.Parse(missing.Stdout))
        {
            Assert.Equal("error", GetCheck(doc, "trivy").GetProperty("status").GetString());
        }

        var trustedBin = Path.Combine(TestSupport.NewTempDir(), OperatingSystem.IsWindows() ? "trivy.exe" : "trivy");
        var okScanner = new TrivyScanner(
            new FakeManagedRunner((_, _) => new ManagedProcessResult(false, false, false, false, false, 0, Encoding.UTF8.GetBytes(TrivyVersionJson), "", TimeSpan.FromMilliseconds(2))),
            fileExists: p => p == trustedBin,
            controlledWorkingDir: TestSupport.NewTempDir());
        var ok = await RunWith(OfflineDeps(managed: (_, _) => okScanner), "doctor", repo, "--trivy-path", trustedBin, "--json");
        Assert.Equal(ExitCodes.Ok, ok.ExitCode);
        using (var doc = JsonDocument.Parse(ok.Stdout))
        {
            var trivy = GetCheck(doc, "trivy");
            Assert.Equal("ok", trivy.GetProperty("status").GetString());
            Assert.Contains("0.77.0", trivy.GetProperty("summary").GetString());
        }
    }

    [Fact]
    public async Task Doctor_network_probes_configured_endpoints_only_and_classifies_statuses()
    {
        var repo = CreateCleanNpmRepo();
        File.WriteAllText(TestSupport.ProjectFile(repo), """
            sources: [osv, ghsa]
            enrich: [kev, epss]
            health:
              checks: [deprecated]
            """);

        // 1. All 200 OK -> exit 0
        var okHttp = new MockHttpHandler(req => req.Uri.Host switch
        {
            "osv.test" => MockHttpHandler.Json("""{"results":[]}"""),
            "ghsa.test" => MockHttpHandler.Json("[]"),
            "kev.test" => MockHttpHandler.Status(HttpStatusCode.OK),
            "epss.test" => MockHttpHandler.Json("""{"data":[]}"""),
            "npm.test" => MockHttpHandler.Status(HttpStatusCode.OK),
            _ => MockHttpHandler.Status(HttpStatusCode.NotFound),
        });

        var ok = await RunWith(OfflineDeps(http: okHttp), "doctor", repo, "--network", "--json");
        Assert.Equal(ExitCodes.Ok, ok.ExitCode);
        Assert.Equal(6, okHttp.Requests.Count); // osv, ghsa, kev, epss, npm (no nuget: only an npm manifest), update check
        Assert.Single(okHttp.Requests, r => r.Uri.AbsoluteUri == "https://api.github.com/repos/mpsoares/tromba/releases/latest");
        var osvReq = Assert.Single(okHttp.Requests, r => r.Uri.Host == "osv.test");
        Assert.Equal(HttpMethod.Post, osvReq.Method);
        Assert.Equal("""{"queries":[]}""", osvReq.Body);
        using (var doc = JsonDocument.Parse(ok.Stdout))
        {
            Assert.True(doc.RootElement.GetProperty("networkChecked").GetBoolean());
            Assert.Equal("ok", GetCheck(doc, "network:osv").GetProperty("status").GetString());
            Assert.Equal("ok", GetCheck(doc, "network:ghsa").GetProperty("status").GetString());
            Assert.Equal("ok", GetCheck(doc, "network:kev").GetProperty("status").GetString());
            Assert.Equal("ok", GetCheck(doc, "network:epss").GetProperty("status").GetString());
            Assert.Equal("ok", GetCheck(doc, "network:npm").GetProperty("status").GetString());
            Assert.Equal("warn", GetCheck(doc, "update").GetProperty("status").GetString()); // 404: could not be checked
        }

        // 2. Rate-limited (429) -> warn, exit 0
        var warnHttp = new MockHttpHandler(req => req.Uri.Host == "ghsa.test"
            ? MockHttpHandler.Status(HttpStatusCode.TooManyRequests)
            : MockHttpHandler.Status(HttpStatusCode.OK));
        var warn = await RunWith(OfflineDeps(http: warnHttp), "doctor", repo, "--network", "--json");
        Assert.Equal(ExitCodes.Ok, warn.ExitCode);
        using (var doc = JsonDocument.Parse(warn.Stdout))
        {
            Assert.Equal("warn", GetCheck(doc, "network:ghsa").GetProperty("status").GetString());
        }

        // 3. Server error (503) -> error, exit 2
        var failHttp = new MockHttpHandler(req => req.Uri.Host == "osv.test"
            ? MockHttpHandler.Status(HttpStatusCode.ServiceUnavailable)
            : MockHttpHandler.Status(HttpStatusCode.OK));
        var fail = await RunWith(OfflineDeps(http: failHttp), "doctor", repo, "--network", "--json");
        Assert.Equal(ExitCodes.OperationalError, fail.ExitCode);
        using (var doc = JsonDocument.Parse(fail.Stdout))
        {
            Assert.Equal("error", GetCheck(doc, "network:osv").GetProperty("status").GetString());
        }

        // 4. Local-only source with --network -> zero HTTP calls, info status
        var localRepo = CreateCleanNpmRepo();
        File.WriteAllText(TestSupport.ProjectFile(localRepo), $"sources: [local:{TestSupport.Advisories.Replace('\\', '/')}]\n");
        var local = await RunWith(OfflineDeps(), "doctor", localRepo, "--network", "--json");
        Assert.Equal(ExitCodes.Ok, local.ExitCode);
        using (var doc = JsonDocument.Parse(local.Stdout))
        {
            Assert.Equal("info", GetCheck(doc, "network").GetProperty("status").GetString());
        }
    }

    [Fact]
    public async Task Doctor_color_and_ascii_logo_respect_terminal_no_color_env_and_json()
    {
        var repo = CreateCleanNpmRepo();

        // 1. Interactive terminal -> colored ASCII logo + colored status tags
        var tty = await RunWithTerminal(OfflineDeps(), stdoutIsTerminal: true, "doctor", repo);
        Assert.Equal(ExitCodes.Ok, tty.ExitCode);
        Assert.Contains("\u001b[1;36m", tty.Stdout); // teal shield/title
        Assert.Contains("\u001b[1;32m[OK]", tty.Stdout);
        Assert.Contains("___---___", tty.Stdout);
        Assert.Contains("o o", tty.Stdout);

        // 2. --no-color on interactive terminal -> zero ANSI escapes, plain ASCII logo preserved
        var noColor = await RunWithTerminal(OfflineDeps(), stdoutIsTerminal: true, "doctor", repo, "--no-color");
        Assert.Equal(ExitCodes.Ok, noColor.ExitCode);
        Assert.DoesNotContain("\u001b[", noColor.Stdout);
        Assert.Contains("___---___", noColor.Stdout);
        Assert.Contains("[OK]", noColor.Stdout);

        // 3. NO_COLOR env var on interactive terminal -> zero ANSI escapes
        var envNoColor = await RunWithTerminal(OfflineDeps(getEnv: k => k == "NO_COLOR" ? "1" : null), stdoutIsTerminal: true, "doctor", repo);
        Assert.Equal(ExitCodes.Ok, envNoColor.ExitCode);
        Assert.DoesNotContain("\u001b[", envNoColor.Stdout);

        // 4. Piped output (stdoutIsTerminal: false) -> zero ANSI escapes
        var piped = await RunWithTerminal(OfflineDeps(), stdoutIsTerminal: false, "doctor", repo);
        Assert.Equal(ExitCodes.Ok, piped.ExitCode);
        Assert.DoesNotContain("\u001b[", piped.Stdout);

        // 5. --json on interactive terminal -> valid JSON, no ANSI escapes, no logo
        var json = await RunWithTerminal(OfflineDeps(), stdoutIsTerminal: true, "doctor", repo, "--json");
        Assert.Equal(ExitCodes.Ok, json.ExitCode);
        Assert.DoesNotContain("\u001b[", json.Stdout);
        Assert.DoesNotContain("___---___", json.Stdout);
        using (var doc = JsonDocument.Parse(json.Stdout))
        {
            Assert.Equal("tromba-doctor/1", doc.RootElement.GetProperty("schema").GetString());
        }

        // 6. Focused `doctor --trivy` respects terminal color and --no-color
        var trustedBin = Path.Combine(TestSupport.NewTempDir(), OperatingSystem.IsWindows() ? "trivy.exe" : "trivy");
        var okScanner = new TrivyScanner(
            new FakeManagedRunner((_, _) => new ManagedProcessResult(false, false, false, false, false, 0, Encoding.UTF8.GetBytes(TrivyVersionJson), "", TimeSpan.FromMilliseconds(1))),
            fileExists: p => p == trustedBin,
            controlledWorkingDir: TestSupport.NewTempDir());
        var trivyColor = await RunWithTerminal(OfflineDeps(managed: (_, _) => okScanner), stdoutIsTerminal: true, "doctor", "--trivy", "--trivy-path", trustedBin);
        Assert.Equal(ExitCodes.Ok, trivyColor.ExitCode);
        Assert.Contains("\u001b[1;32mok (compatible)", trivyColor.Stdout);

        var trivyNoColor = await RunWithTerminal(OfflineDeps(managed: (_, _) => okScanner), stdoutIsTerminal: true, "doctor", "--trivy", "--trivy-path", trustedBin, "--no-color");
        Assert.Equal(ExitCodes.Ok, trivyNoColor.ExitCode);
        Assert.DoesNotContain("\u001b[", trivyNoColor.Stdout);
        Assert.Contains("ok (compatible)", trivyNoColor.Stdout);

        // 7. --no-color=value rejected
        Assert.Equal(ExitCodes.OperationalError, (await RunWith(OfflineDeps(), "doctor", "--no-color=1")).ExitCode);
    }

    [Fact]
    public async Task Doctor_usage_errors_and_missing_target_return_exit_2()
    {
        Assert.Equal(ExitCodes.OperationalError, (await RunWith(OfflineDeps(), "doctor", "--bogus")).ExitCode);
        Assert.Equal(ExitCodes.OperationalError, (await RunWith(OfflineDeps(), "doctor", "--timeout", "0")).ExitCode);
        Assert.Equal(ExitCodes.OperationalError, (await RunWith(OfflineDeps(), "doctor", "--network=true")).ExitCode);
        Assert.Equal(ExitCodes.OperationalError, (await RunWith(OfflineDeps(), "doctor", "one", "two")).ExitCode);

        var missingPath = Path.Combine(TestSupport.NewTempDir(), "does-not-exist");
        var missing = await RunWith(OfflineDeps(), "doctor", missingPath, "--json");
        Assert.Equal(ExitCodes.OperationalError, missing.ExitCode);
        using var doc = JsonDocument.Parse(missing.Stdout);
        Assert.Equal("error", GetCheck(doc, "target").GetProperty("status").GetString());
        Assert.Equal("skipped", GetCheck(doc, "inventories").GetProperty("status").GetString());
    }

    [Fact]
    public async Task Inventory_walk_is_bounded_and_doctor_still_reports()
    {
        var deps = new ScanDependencies { Clock = () => TestSupport.FixedNow, GetEnvironmentVariable = _ => null, HttpHandler = Unreachable, DoctorInventoryBudget = TimeSpan.Zero };
        var result = await RunWith(deps, "doctor", CreateCleanNpmRepo(), "--json");
        Assert.Contains("inventory discovery stopped after 0s", result.Stdout, StringComparison.Ordinal);
        Assert.Contains("\"toolchains\"", result.Stdout, StringComparison.Ordinal);
        Assert.Equal(0, result.ExitCode);
    }
}
