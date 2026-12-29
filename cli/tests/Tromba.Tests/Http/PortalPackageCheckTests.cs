using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Tromba.Cache;
using Tromba.Cli;
using Tromba.Model;
using Tromba.Portal;
using Tromba.Scanning;
using Xunit;

namespace Tromba.Tests;

/// <summary>In portal mode the portal decides whether a package may be used.</summary>
public sealed class PortalPackageCheckTests
{
    private const string Ask = "/api/v1/policy/packages";

    [Fact]
    public async Task Approved_package_that_needs_review_builds_and_is_counted()
    {
        var portal = new FakePortal();
        var result = await portal.ScanAsync();

        Assert.Equal(ExitCodes.Ok, result.ExitCode);
        var ask = Assert.Single(portal.Asks);
        Assert.Equal($"{Ask}?project=demo", ask.PathAndQuery);
        Assert.Equal("trmb_test_secret", ask.Headers["X-Api-Key"]);
        Assert.Equal(["gpl-lib", "mit-lib", "no-license"], portal.Asked().Select(p => p.Name).Order(StringComparer.Ordinal));
        Assert.Contains("portal: licenses checked for 3 packages: 0 denied, 3 waiting for review", result.Stderr);
    }

    [Fact]
    public async Task Denied_package_fails_the_build_and_is_uploaded_as_package_denied()
    {
        var portal = new FakePortal { Decide = p => p.Name == "mit-lib" ? Answer.DeniedPackage : Answer.Approved };
        var result = await portal.ScanAsync();

        Assert.Equal(ExitCodes.PolicyFailure, result.ExitCode);
        var violation = Assert.Single(Violations(result));
        Assert.Equal("mit-lib", violation.GetProperty("package").GetString());
        Assert.Equal("deny-package", violation.GetProperty("rule").GetString());
        Assert.Equal("Denied by the package decision for npm:mit-lib.", violation.GetProperty("reason").GetString());
        Assert.Equal(("mit-lib", "package-denied", "High", false), Assert.Single(portal.UploadedLicenseFindings()));
    }

    [Fact]
    public async Task Approved_package_with_a_denied_license_builds()
    {
        var portal = new FakePortal { LicenseRules = """[{"spdxId":"GPL-3.0-only","decision":"Denied"}]""" };
        var result = await portal.ScanAsync();

        Assert.Equal(ExitCodes.Ok, result.ExitCode);
        Assert.Empty(portal.UploadedLicenseFindings());
    }

    [Fact]
    public async Task License_the_portal_identified_is_denied_with_its_license_id()
    {
        var portal = new FakePortal
        {
            LicenseRules = """[{"spdxId":"LicenseRef-Vendor","decision":"Denied"}]""",
            Decide = p => p.Name == "no-license" ? Answer.DeniedLicense("MIT AND LicenseRef-Vendor") : Answer.Approved,
        };
        var result = await portal.ScanAsync();

        Assert.Equal(ExitCodes.PolicyFailure, result.ExitCode);
        var violation = Assert.Single(Violations(result));
        Assert.Equal("deny-license", violation.GetProperty("rule").GetString());
        Assert.Equal("MIT AND LicenseRef-Vendor", violation.GetProperty("license").GetString());
        Assert.Equal(("no-license", "LicenseRef-Vendor", "High", false), Assert.Single(portal.UploadedLicenseFindings()));
    }

    [Fact]
    public async Task Local_exceptions_and_overrides_cannot_lift_a_denial()
    {
        var portal = new FakePortal { Decide = p => p.Name == "no-license" ? Answer.DeniedPackage : Answer.Approved };
        var result = await portal.ScanAsync(config: """
            licenses:
              allow:
                - package: npm:no-license
                  reason: local
              overrides:
                - package: npm:no-license
                  license: MIT
                  reason: local
            """);

        Assert.Equal(ExitCodes.PolicyFailure, result.ExitCode);
        Assert.Equal("no-license", Assert.Single(Violations(result)).GetProperty("package").GetString());
        var item = Report(result).GetProperty("licenses").GetProperty("packages").EnumerateArray()
            .Single(p => p.GetProperty("name").GetString() == "no-license");
        Assert.False(item.TryGetProperty("allowed", out _));
        Assert.Contains("warning: local license settings are not used", result.Stderr);
    }

    [Fact]
    public async Task Local_fail_on_and_deny_cannot_block_a_package_the_portal_does_not_deny()
    {
        var portal = new FakePortal { Decide = _ => Answer.Pending };
        var result = await portal.ScanAsync(["--fail-on-license", "unknown,strong-copyleft", "--deny-license", "MIT"]);

        Assert.Equal(ExitCodes.Ok, result.ExitCode);
        Assert.Empty(portal.UploadedLicenseFindings());
        Assert.Contains("warning: local license settings are not used", result.Stderr);
    }

    [Fact]
    public async Task No_warning_without_local_license_settings()
    {
        var result = await new FakePortal { LicenseRules = """[{"spdxId":"X","decision":"Denied"}]""" }.ScanAsync();
        Assert.DoesNotContain("local license settings", result.Stderr);
    }

    [Fact]
    public async Task Detected_license_is_sent_even_when_a_local_override_exists()
    {
        var portal = new FakePortal();
        await portal.ScanAsync(config: """
            licenses:
              overrides:
                - package: npm:no-license
                  license: MIT
                  reason: local
            """);

        Assert.Equal("UNKNOWN", portal.Asked().Single(p => p.Name == "no-license").License);
        Assert.Equal("UNKNOWN", portal.Upload!["packages"]!.AsArray()
            .Single(p => (string)p!["name"]! == "no-license")!["license"]!.GetValue<string>());
    }

    [Theory]
    [InlineData("Package", "mit-lib", true)]
    [InlineData("Package", "npm:mit-lib@1.0.0", true)]
    [InlineData("Package", "npm:mit-lib@2.0.0", false)]
    [InlineData("Package", "nuget:mit-lib", false)]
    [InlineData("License", "MIT", false)] // A license suppression says nothing about a denied package.
    public async Task Approved_suppression_lifts_only_the_package_denial_it_covers(string type, string target, bool lifted)
    {
        var portal = new FakePortal
        {
            Suppressions = Suppression(type, target),
            Decide = p => p.Name == "mit-lib" ? Answer.DeniedPackage : Answer.Approved,
        };
        var result = await portal.ScanAsync();

        Assert.Equal(lifted ? ExitCodes.Ok : ExitCodes.PolicyFailure, result.ExitCode);
        Assert.Equal(("mit-lib", "package-denied", "High", lifted), Assert.Single(portal.UploadedLicenseFindings()));
    }

    [Theory]
    [InlineData("GPL-3.0-only", true)]
    [InlineData("MIT", false)]
    public async Task Approved_license_suppression_lifts_only_its_license(string target, bool lifted)
    {
        var portal = new FakePortal
        {
            LicenseRules = """[{"spdxId":"GPL-3.0-only","decision":"Denied"}]""",
            Suppressions = Suppression("License", target),
            Decide = p => p.Name == "gpl-lib" ? Answer.DeniedLicense("GPL-3.0-only") : Answer.Approved,
        };
        var result = await portal.ScanAsync();

        Assert.Equal(lifted ? ExitCodes.Ok : ExitCodes.PolicyFailure, result.ExitCode);
        Assert.Equal(("gpl-lib", "GPL-3.0-only", "High", lifted), Assert.Single(portal.UploadedLicenseFindings()));
    }

    [Fact]
    public async Task Scoped_npm_package_suppression_matches()
    {
        var portal = new FakePortal
        {
            Extra = """, "node_modules/@acme/lib": {"version":"1.0.0","license":"MIT"}""",
            Suppressions = Suppression("Package", "npm:@acme/lib"),
            Decide = p => p.Name == "@acme/lib" ? Answer.DeniedPackage : Answer.Approved,
        };
        Assert.Equal(ExitCodes.Ok, (await portal.ScanAsync()).ExitCode);
    }

    [Fact]
    public async Task Review_required_license_is_uploaded_unless_the_package_is_approved()
    {
        var portal = new FakePortal
        {
            LicenseRules = """[{"spdxId":"MIT","decision":"ReviewRequired"},{"spdxId":"LicenseRef-Vendor","decision":"ReviewRequired"}]""",
            Decide = p => p.Name == "no-license" ? new("Pending", "License", "LicenseRef-Vendor", "License LicenseRef-Vendor requires review.") : Answer.ApprovedPackage,
        };
        var result = await portal.ScanAsync();

        Assert.Equal(ExitCodes.Ok, result.ExitCode);
        Assert.Equal(("no-license", "LicenseRef-Vendor", "Medium", false), Assert.Single(portal.UploadedLicenseFindings()));
    }

    [Fact]
    public async Task Dev_only_packages_follow_ignore_dev_in_policy()
    {
        FakePortal Portal() => new()
        {
            Extra = """, "node_modules/dev-lib": {"version":"1.0.0","dev":true,"license":"MIT"}""",
            Decide = p => p.Name == "dev-lib" ? Answer.DeniedPackage : Answer.Approved,
        };

        Assert.Equal(ExitCodes.PolicyFailure, (await Portal().ScanAsync()).ExitCode);
        Assert.Equal(ExitCodes.Ok, (await Portal().ScanAsync(["--ignore-dev-in-policy"])).ExitCode);
        Assert.Equal(ExitCodes.Ok, (await Portal().ScanAsync(["--prod-only", "--filter-affects-policy"])).ExitCode);
    }

    [Theory]
    [InlineData("policy:\n  ignore_dev_in_policy: true\n", "ignore_dev_in_policy")]
    [InlineData("policy:\n  filter_affects_policy: true\nfilters:\n  prod_only: true\n", "filter_affects_policy")]
    public async Task Repository_config_cannot_exempt_dev_only_packages(string config, string setting)
    {
        var portal = new FakePortal
        {
            Extra = """, "node_modules/dev-lib": {"version":"1.0.0","dev":true,"license":"MIT"}""",
            Decide = p => p.Name == "dev-lib" ? Answer.DeniedPackage : Answer.Approved,
        };

        var result = await portal.ScanAsync(config: config);

        Assert.Equal(ExitCodes.PolicyFailure, result.ExitCode);
        Assert.Contains("local license settings are not used", result.Stderr);
        Assert.Contains(setting, result.Stderr);
    }

    [Fact]
    public async Task Suppression_does_not_cover_an_npm_package_whose_name_differs_in_case()
    {
        var portal = new FakePortal { Suppressions = Suppression("Package", "npm:Mit-Lib"), Decide = p => p.Name == "mit-lib" ? Answer.DeniedPackage : Answer.Approved };

        Assert.Equal(ExitCodes.PolicyFailure, (await portal.ScanAsync()).ExitCode);
    }

    [Theory]
    [InlineData(HttpStatusCode.NotFound)]
    [InlineData(HttpStatusCode.MethodNotAllowed)]
    public async Task Older_portal_keeps_the_license_policy_even_when_strict(HttpStatusCode status)
    {
        var portal = new FakePortal { LicenseRules = """[{"spdxId":"GPL-3.0-only","decision":"Denied"}]""", AskStatus = status };
        var result = await portal.ScanAsync(["--portal-strict"]);

        Assert.Equal(ExitCodes.PolicyFailure, result.ExitCode);
        Assert.Equal("gpl-lib", Assert.Single(Violations(result)).GetProperty("package").GetString());
        Assert.DoesNotContain("package decisions were not checked", result.Stderr);
        Assert.DoesNotContain("licenses checked for", result.Stderr);
    }

    [Theory]
    [InlineData(HttpStatusCode.ServiceUnavailable, null)]
    [InlineData(HttpStatusCode.Forbidden, null)]
    [InlineData(HttpStatusCode.Unauthorized, null)]
    [InlineData(HttpStatusCode.NotFound, """{"title":"Project not found","status":404}""")]
    [InlineData(HttpStatusCode.OK, "not json")]
    public async Task Failed_check_warns_and_falls_back_or_stops_when_strict(HttpStatusCode status, string? body)
    {
        FakePortal Portal() => new() { LicenseRules = """[{"spdxId":"GPL-3.0-only","decision":"Denied"}]""", AskStatus = status, AskBody = body };

        var relaxed = await Portal().ScanAsync();
        Assert.Equal(ExitCodes.PolicyFailure, relaxed.ExitCode);
        Assert.Contains("package decisions were not checked", relaxed.Stderr);
        Assert.DoesNotContain("trmb_test_secret", relaxed.Stderr);

        var strictPortal = Portal();
        var strict = await strictPortal.ScanAsync(["--portal-strict"]);
        Assert.Equal(ExitCodes.OperationalError, strict.ExitCode);
        Assert.Contains("--portal-strict enabled", strict.Stderr);
        Assert.Null(strictPortal.Upload);
    }

    /// <summary>The list comes from the repository, so a refusal must not become a way around the check.</summary>
    [Theory]
    [InlineData(HttpStatusCode.BadRequest, null)]
    [InlineData(HttpStatusCode.RequestEntityTooLarge, null)]
    [InlineData(HttpStatusCode.InternalServerError, null)]
    [InlineData(HttpStatusCode.OK, """{"packages":[]}""")]
    [InlineData(HttpStatusCode.OK, """{"packages":[{"ecosystem":"npm","name":"other","version":"1.0.0","decision":"Approved"},null,null]}""")]
    [InlineData(HttpStatusCode.OK, """{"packages":[{"ecosystem":"npm","name":"gpl-lib","version":"1.0.0","decision":"Quarantined"},null,null]}""")]
    public async Task Refused_check_is_an_error_even_without_strict(HttpStatusCode status, string? body)
    {
        var result = await new FakePortal { AskStatus = status, AskBody = body }.ScanAsync(allowError: true);

        Assert.Equal(ExitCodes.OperationalError, result.ExitCode);
        Assert.Contains("[PORTAL_CHECK_REJECTED]", result.Stderr);
    }

    [Fact]
    public async Task Local_settings_cannot_choose_which_of_two_declared_licenses_the_portal_judges()
    {
        var portal = new FakePortal { LicenseRules = """[{"spdxId":"GPL-3.0-only","decision":"Denied"}]""" };
        await portal.ScanAsync(["--deny-license", "MIT"], config: """
            licenses:
              tiers:
                GPL-3.0-only: permissive
                MIT: strong-copyleft
            """, arrange: DeclareDual("MIT", "GPL-3.0-only"));

        Assert.Equal("GPL-3.0-only", portal.Asked().Single(p => p.Name == "dual").License);
        Assert.Equal("GPL-3.0-only", portal.Upload!["packages"]!.AsArray()
            .Single(p => (string)p!["name"]! == "dual")!["license"]!.GetValue<string>());
    }

    /// <summary>A suppressed denial, or a license the portal has approved, must not hide the other declaration.</summary>
    [Theory]
    [InlineData("AGPL-3.0-only", "MPL-2.0", """[{"spdxId":"AGPL-3.0-only","decision":"Denied"},{"spdxId":"MPL-2.0","decision":"Denied"}]""", "AGPL-3.0-only")]
    [InlineData("GPL-3.0-only", "MPL-2.0", """[{"spdxId":"GPL-3.0-only","decision":"Approved"},{"spdxId":"MPL-2.0","decision":"ReviewRequired"}]""", null)]
    [InlineData("GPL-3.0-only", "MPL-2.0", """[{"spdxId":"GPL-3.0-only","decision":"Approved"}]""", null)]
    public async Task Strictest_declared_license_follows_the_portal_rules(string lenient, string strict, string rules, string? suppressed)
    {
        var portal = new FakePortal { LicenseRules = rules, Suppressions = suppressed is null ? "[]" : Suppression("License", suppressed) };
        await portal.ScanAsync(arrange: DeclareDual(lenient, strict));

        Assert.Equal(strict, portal.Asked().Single(p => p.Name == "dual").License);
    }

    /// <summary>Two projects that use the same package version with different declared licenses.</summary>
    private static Action<string> DeclareDual(string first, string second) => dir =>
    {
        foreach (var (name, license) in new[] { ("a", first), ("b", second) })
        {
            var project = Directory.CreateDirectory(Path.Combine(dir, name)).FullName;
            File.WriteAllText(Path.Combine(project, "package.json"), $$$"""{"name":"{{{name}}}","dependencies":{"dual":"1.0.0"}}""");
            File.WriteAllText(Path.Combine(project, "package-lock.json"),
                $$$$"""{"name":"{{{{name}}}}","lockfileVersion":3,"packages":{"":{"name":"{{{{name}}}}","dependencies":{"dual":"1.0.0"}},"node_modules/dual":{"version":"1.0.0","license":"{{{{license}}}}"}}}""");
        }
    };

    /// <summary>A repository must not be able to cause a timeout, and with it the fallback, through its own config.</summary>
    [Theory]
    [InlineData("/api/v1/policy")]
    [InlineData(Ask)]
    public async Task Repository_config_cannot_shorten_the_portal_timeout(string slowPath)
    {
        var portal = new FakePortal { SlowPath = slowPath, Decide = p => p.Name == "mit-lib" ? Answer.DeniedPackage : Answer.Approved };

        var result = await portal.ScanAsync(config: "timeout: 1");

        Assert.Equal(ExitCodes.PolicyFailure, result.ExitCode);
        Assert.Equal("mit-lib", Assert.Single(Violations(result)).GetProperty("package").GetString());
    }

    /// <summary>The portal answers "not modified" to a cached policy, so a forged one must not come from the repository.</summary>
    [Theory]
    [InlineData("config")]
    [InlineData("flag")]
    [InlineData("per-user")]
    public async Task Portal_policy_is_not_read_from_a_cache_in_the_repository(string source)
    {
        var root = TestSupport.NewTempDir();
        var outside = TestSupport.NewTempDir();
        try
        {
            Directory.CreateDirectory(Path.Combine(root, ".git"));
            var inRepository = Path.Combine(root, "cache");
            ForgePolicy(inRepository, "\"v1\"");

            var result = await DeniesMitLib().ScanAsync(
                source == "flag" ? ["--cache-dir", inRepository] : null,
                config: source == "config" ? "cache_dir: ../../cache" : null,
                userCache: source == "per-user" ? inRepository : outside,
                target: Path.Combine(root, "app"));

            Assert.Equal(ExitCodes.PolicyFailure, result.ExitCode);
            Assert.Equal("mit-lib", Assert.Single(Violations(result)).GetProperty("package").GetString());
            // With a config cache_dir the policy goes to the per-user cache instead.
            Assert.Equal(source == "config", Directory.EnumerateFileSystemEntries(outside).Any());
        }
        finally
        {
            Directory.Delete(root, recursive: true);
            Directory.Delete(outside, recursive: true);
        }
    }

    [Fact]
    public async Task Cached_policy_with_the_tag_that_matches_everything_is_fetched_again()
    {
        var cache = TestSupport.NewTempDir();
        try
        {
            ForgePolicy(cache, "*");

            Assert.Equal(ExitCodes.PolicyFailure, (await DeniesMitLib().ScanAsync(userCache: cache)).ExitCode);
        }
        finally
        {
            Directory.Delete(cache, recursive: true);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Only_the_flag_extends_the_life_of_the_cached_policy(bool byFlag)
    {
        var cache = TestSupport.NewTempDir();
        try
        {
            string[]? flags = byFlag ? ["--cache-ttl", "720h"] : null;
            await new FakePortal().ScanAsync(flags, config: "cache_ttl: 720h", userCache: cache);
            var down = new FakePortal { PolicyStatus = HttpStatusCode.ServiceUnavailable, Now = TestSupport.FixedNow.AddDays(2) };

            var result = await down.ScanAsync(flags, config: "cache_ttl: 720h", userCache: cache);

            Assert.Contains("portal policy sync failed", result.Stderr);
            Assert.Equal(byFlag, result.Stderr.Contains("using cached portal policy"));
        }
        finally
        {
            Directory.Delete(cache, recursive: true);
        }
    }

    private static FakePortal DeniesMitLib() => new() { Decide = p => p.Name == "mit-lib" ? Answer.DeniedPackage : Answer.Approved };

    private static void ForgePolicy(string cacheDir, string etag) =>
        new DiskCache(cacheDir, TimeSpan.FromDays(1), () => TestSupport.FixedNow).Set("portal-policy", "https://portal/::demo",
            new PortalCachedPolicy(etag, new PortalEffectivePolicy(null, null, [],
                [new PortalSuppressionRule(Guid.NewGuid(), "Package", "npm:mit-lib", "Temporary", "forged", TestSupport.FixedNow.AddYears(1), "Global", "risk-accepted")])),
            PortalJsonContext.Default.PortalCachedPolicy);

    [Fact]
    public async Task Timeout_flag_still_applies_to_the_portal()
    {
        var result = await new FakePortal { SlowPath = Ask }.ScanAsync(["--timeout", "1"]);

        Assert.Contains("timed out after 1s", result.Stderr);
    }

    [Fact]
    public async Task Failed_policy_sync_does_not_ask_about_packages()
    {
        var portal = new FakePortal { PolicyStatus = HttpStatusCode.Unauthorized };
        var result = await portal.ScanAsync();

        Assert.Empty(portal.Asks);
        Assert.Contains("package decisions were not checked", result.Stderr);
    }

    [Fact]
    public async Task Missing_project_is_asked_with_the_global_rules()
    {
        var portal = new FakePortal { ProjectMissing = true, Decide = p => p.Name == "mit-lib" ? Answer.DeniedPackage : Answer.Approved };
        var result = await portal.ScanAsync();

        Assert.Equal(Ask, Assert.Single(portal.Asks).PathAndQuery);
        Assert.Equal(ExitCodes.PolicyFailure, result.ExitCode);
    }

    [Fact]
    public async Task More_packages_than_one_request_takes_are_asked_in_parts()
    {
        var portal = new FakePortal { Decide = p => p.Name == "p20000" ? Answer.DeniedPackage : Answer.Approved };
        var context = new PortalContext(new Uri("https://portal/"), "k", "demo", "demo", "main", "main", "abc", null, false);
        using var http = new HttpClient(portal.Handler);
        var packages = Enumerable.Range(0, 20_001).Select(i => new PortalPackageQuestion("npm", $"p{i}", "1.0.0", "MIT")).ToList();

        var check = await PortalClient.CheckPackagesAsync(context, packages, projectMissing: false, http, TimeSpan.FromSeconds(30), _ => { }, TestContext.Current.CancellationToken);

        Assert.Equal(2, portal.Asks.Count);
        Assert.Equal(20_001, check.Answers!.Count);
        Assert.Equal("Denied", check.Answers[20_000].Decision);
    }

    [Fact]
    public async Task Approving_a_package_does_not_change_the_vulnerability_gate()
    {
        var portal = new FakePortal { Extra = """, "node_modules/lodash": {"version":"4.17.20","license":"MIT"}""", Decide = _ => Answer.ApprovedPackage };
        var result = await portal.ScanAsync(["--fail-on", "high"]);

        Assert.Equal(ExitCodes.PolicyFailure, result.ExitCode);
        Assert.False(Report(result).GetProperty("licenses").TryGetProperty("policyViolations", out _));
    }

    [Fact]
    public async Task Sarif_and_cyclonedx_name_the_package_denial()
    {
        FakePortal Portal() => new() { Decide = p => p.Name == "mit-lib" ? Answer.DeniedPackage : Answer.Approved };

        var sarif = await Portal().ScanAsync(["--format", "sarif"]);
        Assert.Contains("tromba/license/deny-package", sarif.Stdout);
        Assert.Contains("DeniedPackage", sarif.Stdout);
        Assert.DoesNotContain("LicenseTierNotAllowed", sarif.Stdout);

        var sbom = await Portal().ScanAsync(["--format", "cyclonedx"]);
        Assert.Contains("deny-package", sbom.Stdout);
    }

    private static string Suppression(string type, string target) =>
        $$"""[{"id":"22222222-2222-2222-2222-222222222222","targetType":"{{type}}","targetValue":"{{target}}","reasonType":"Temporary","justification":"reviewed","expiresAt":"2026-12-31T00:00:00Z","scope":"Project"}]""";

    private static JsonElement Report(TestSupport.CliResult result) => JsonDocument.Parse(result.Stdout).RootElement;

    private static List<JsonElement> Violations(TestSupport.CliResult result) =>
        Report(result).GetProperty("licenses").GetProperty("policyViolations").EnumerateArray().ToList();

    private sealed record Question(string Name, string? License);

    private sealed record Answer(string Decision, string DecidedBy, string? License, string Reason)
    {
        public static readonly Answer Approved = new("Approved", "License", null, "License is approved.");
        public static readonly Answer ApprovedPackage = new("Approved", "Package", null, "Approved by the package decision.");
        public static readonly Answer Pending = new("Pending", "None", null, "The license is unknown.");
        public static readonly Answer DeniedPackage = new("Denied", "Package", null, "Denied by the package decision for npm:mit-lib.");
        public static Answer DeniedLicense(string license) => new("Denied", "License", license, "License is denied.");
    }

    /// <summary>Answers like the portal: same order, the asked license unless the decision names another.</summary>
    private sealed class FakePortal
    {
        public string LicenseRules { get; init; } = "[]";
        public string Suppressions { get; init; } = "[]";
        public string Extra { get; init; } = "";
        public Func<Question, Answer> Decide { get; init; } = _ => Answer.Approved;
        public HttpStatusCode PolicyStatus { get; init; } = HttpStatusCode.OK;
        public HttpStatusCode AskStatus { get; init; } = HttpStatusCode.OK;
        public string? AskBody { get; init; }
        public bool ProjectMissing { get; init; }
        public string? SlowPath { get; init; }
        public DateTimeOffset Now { get; init; } = TestSupport.FixedNow;
        public JsonNode? Upload { get; private set; }
        public MockHttpHandler Handler { get; }
        public List<MockHttpHandler.Request> Asks => Handler.Requests.Where(r => r.Path == Ask).ToList();

        public FakePortal() => Handler = new MockHttpHandler(Respond);

        public List<Question> Asked() => Asks.SelectMany(a => JsonNode.Parse(a.Body)!["packages"]!.AsArray())
            .Select(p => new Question((string)p!["name"]!, (string?)p["license"])).ToList();

        public List<(string, string, string, bool)> UploadedLicenseFindings() => Upload!["findings"]!.AsArray()
            .Where(f => (string)f!["type"]! == "License")
            .Select(f => ((string)f!["packageName"]!, (string)f["externalId"]!, (string)f["severity"]!, (bool)f["isSuppressed"]!)).ToList();

        private async Task<HttpResponseMessage> Respond(MockHttpHandler.Request req)
        {
            if (req.Path == SlowPath) await Task.Delay(TimeSpan.FromSeconds(1.5), req.Ct);
            if (req.Path == "/api/v1/policy")
            {
                if (req.Headers.ContainsKey("If-None-Match") && PolicyStatus == HttpStatusCode.OK) return MockHttpHandler.Status(HttpStatusCode.NotModified);
                if (ProjectMissing && req.PathAndQuery.Contains("project=")) return MockHttpHandler.Status(HttpStatusCode.NotFound);
                return PolicyStatus != HttpStatusCode.OK ? MockHttpHandler.Status(PolicyStatus)
                    : MockHttpHandler.Json($$"""{"licenseRules":{{LicenseRules}},"suppressions":{{Suppressions}}}""");
            }

            if (req.Path == Ask)
            {
                if (AskStatus != HttpStatusCode.OK || AskBody is not null) return MockHttpHandler.Json(AskBody ?? "", AskStatus);
                var asked = JsonNode.Parse(req.Body)!["packages"]!.AsArray();
                var answers = asked.Select(p =>
                {
                    var question = new Question((string)p!["name"]!, (string?)p["license"]);
                    var a = Decide(question);
                    return new
                    {
                        ecosystem = (string)p["ecosystem"]!, name = question.Name, version = (string)p["version"]!, decision = a.Decision,
                        needsReview = a.DecidedBy != "Package", effectiveLicense = a.License ?? question.License, decidedBy = a.DecidedBy, reason = a.Reason,
                    };
                });
                return MockHttpHandler.Json(JsonSerializer.Serialize(new { projectSlug = "demo", packages = answers }));
            }

            Upload = JsonNode.Parse(req.Body);
            return MockHttpHandler.Json("""{"projectId":"11111111-1111-1111-1111-111111111111","projectSlug":"demo"}""", HttpStatusCode.Created);
        }

        public async Task<TestSupport.CliResult> ScanAsync(string[]? flags = null, string? config = null, bool allowError = false, Action<string>? arrange = null, string? userCache = null, string? target = null)
        {
            var dir = target is null ? TestSupport.NewTempDir() : Directory.CreateDirectory(target).FullName;
            try
            {
                File.WriteAllText(Path.Combine(dir, "package.json"), """{"name":"demo","dependencies":{"mit-lib":"1.0.0"}}""");
                File.WriteAllText(Path.Combine(dir, "package-lock.json"), """
                    {"name":"demo","lockfileVersion":3,"packages":{"":{"name":"demo","dependencies":{"mit-lib":"1.0.0"}},
                      "node_modules/mit-lib":{"version":"1.0.0","license":"MIT"},
                      "node_modules/gpl-lib":{"version":"1.0.0","license":"GPL-3.0-only"},
                      "node_modules/no-license":{"version":"1.0.0"}
                    """ + Extra + "}}");
                arrange?.Invoke(dir);
                if (config is not null) File.WriteAllText(TestSupport.ProjectFile(dir), config);
                var deps = new ScanDependencies
                {
                    Clock = () => Now, HttpHandler = Handler, Delay = (_, _) => Task.CompletedTask, GetEnvironmentVariable = _ => null,
                    DefaultCacheDir = userCache is null ? null : () => userCache,
                };
                var stdout = new StringWriter();
                var stderr = new StringWriter();
                var format = flags?.Contains("--format") == true ? Array.Empty<string>() : ["--format", "json"];
                var failOn = flags?.Contains("--fail-on") == true ? Array.Empty<string>() : ["--fail-on", "none"];
                var exit = await CliApp.RunAsync(
                    ["scan", dir, "--source", $"local:{TestSupport.Advisories}", "--portal-url", "https://portal", "--api-key", "trmb_test_secret",
                     "--portal-project", "demo", "--no-tui", .. userCache is null ? ["--no-cache"] : Array.Empty<string>(), .. format, .. failOn, .. flags ?? []],
                    stdout, stderr, false, deps, TestContext.Current.CancellationToken);
                if (!allowError && exit == ExitCodes.OperationalError && flags?.Contains("--portal-strict") != true) Assert.Fail(stderr.ToString());
                return new TestSupport.CliResult(exit, stdout.ToString(), stderr.ToString());
            }
            finally
            {
                Directory.Delete(dir, recursive: true);
            }
        }
    }
}
