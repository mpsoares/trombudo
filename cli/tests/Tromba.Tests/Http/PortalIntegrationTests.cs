using System.Net;
using System.Text;
using System.Text.Json;
using Tromba.Cli;
using Tromba.Model;
using Tromba.Portal;
using Tromba.Scanning;
using Xunit;

namespace Tromba.Tests;

public sealed class PortalIntegrationTests
{
    private static string WebFixture => Path.Combine(TestSupport.Mixed, "web");

    [Fact]
    public async Task Scan_WithPortalUrlAndApiKey_FetchesPolicyBeforeGate_PushesScanAndSbom_AndNeverLeaksKey()
    {
        var apiKey = "trmb_super_secret_test_key_12345";
        string? uploadedBody = null;
        var callOrder = new List<string>();

        var handler = new MockHttpHandler(req =>
        {
            callOrder.Add($"{req.Method} {req.PathAndQuery}");
            Assert.Equal(apiKey, req.Headers["X-Api-Key"]);

            if (req.Method == HttpMethod.Get && req.Path == "/api/v1/policy")
            {
                return MockHttpHandler.Json("""
                    {
                      "projectSlug": "demo-web",
                      "projectId": "11111111-1111-1111-1111-111111111111",
                      "licenseRules": [
                        { "spdxId": "MIT", "decision": "Approved", "scope": "Global", "updatedAt": "2026-01-01T00:00:00Z" }
                      ],
                      "suppressions": [
                        {
                          "id": "22222222-2222-2222-2222-222222222222",
                          "targetType": "Cve",
                          "targetValue": "CVE-2021-23337",
                          "reasonType": "NotExploitable",
                          "justification": "Template API not used",
                          "expiresAt": "2026-12-31T00:00:00Z",
                          "scope": "Project"
                        },
                        {
                          "id": "22222222-2222-2222-2222-222222222223",
                          "targetType": "Cve",
                          "targetValue": "GHSA-67hx-6x53-jw92",
                          "reasonType": "Mitigated",
                          "justification": "Build-time only",
                          "expiresAt": "2026-12-31T00:00:00Z",
                          "scope": "Project"
                        }
                      ]
                    }
                    """);
            }

            if (req.Method == HttpMethod.Post && req.Path == "/api/v1/scans")
            {
                uploadedBody = req.Body;
                return MockHttpHandler.Json("""
                    {
                      "scanId": "33333333-3333-3333-3333-333333333333",
                      "projectId": "11111111-1111-1111-1111-111111111111",
                      "projectSlug": "demo-web",
                      "branch": "main",
                      "commitSha": "deadbeef1234567890",
                      "defaultBranchUpdated": true
                    }
                    """, HttpStatusCode.Created);
            }

            return MockHttpHandler.Status(HttpStatusCode.NotFound);
        });

        var deps = new ScanDependencies
        {
            Clock = () => TestSupport.FixedNow,
            HttpHandler = handler,
            Delay = (_, _) => Task.CompletedTask,
            GetEnvironmentVariable = k => k == "GITHUB_SHA" ? "0123456789abcdef0123456789abcdef01234567" : null,
        };

        var stdout = new StringWriter(new StringBuilder()) { NewLine = "\n" };
        var stderr = new StringWriter(new StringBuilder()) { NewLine = "\n" };

        var exit = await CliApp.RunAsync(
            [
                "scan", WebFixture,
                "--source", $"local:{TestSupport.Advisories}",
                "--portal-url", "https://portal.internal.test",
                "--api-key", apiKey,
                "--portal-project", "demo-web",
                "--portal-branch", "main",
                "--fail-on", "high",
                "--format", "json",
                "--no-tui",
                "--no-config",
            ],
            stdout,
            stderr,
            stdoutIsTerminal: false,
            deps,
            TestContext.Current.CancellationToken);

        // Portal suppressed GHSA-35jh-r3h4-6jhm (lodash high/critical vuln), so the gate passes!
        Assert.Equal(ExitCodes.Ok, exit);
        Assert.Equal(["GET /api/v1/policy?project=demo-web", "POST /api/v1/scans"], callOrder);

        // API key must never leak into stdout or stderr
        Assert.DoesNotContain(apiKey, stdout.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(apiKey, stderr.ToString(), StringComparison.Ordinal);

        // Portal project deep-link is printed to stderr without polluting JSON stdout
        Assert.Contains("https://portal.internal.test/projects/11111111-1111-1111-1111-111111111111", stderr.ToString(), StringComparison.Ordinal);

        // Verify pushed scan payload includes SBOM packages & vulnerability finding
        Assert.NotNull(uploadedBody);
        using var doc = JsonDocument.Parse(uploadedBody);
        Assert.Equal("demo-web", doc.RootElement.GetProperty("projectSlug").GetString());
        Assert.Equal("main", doc.RootElement.GetProperty("branch").GetString());
        Assert.Equal("CI", doc.RootElement.GetProperty("source").GetString());

        var packages = doc.RootElement.GetProperty("packages").EnumerateArray().ToList();
        var lodash = packages.Single(p =>
            p.GetProperty("ecosystem").GetString() == "npm"
            && p.GetProperty("name").GetString() == "lodash");
        Assert.Equal("MIT", lodash.GetProperty("license").GetString());

        var findings = doc.RootElement.GetProperty("findings").EnumerateArray().ToList();
        Assert.NotEmpty(findings);
        Assert.Contains(findings, f => f.GetProperty("isSuppressed").GetBoolean());
    }

    [Fact]
    public async Task Scan_WhenPortalIsUnreachable_UsesDegradedFallbackModeWithoutBreakingLocalExitCode()
    {
        var handler = new MockHttpHandler((Func<MockHttpHandler.Request, HttpResponseMessage>)(_ => throw new HttpRequestException("Connection refused")));

        var deps = new ScanDependencies
        {
            Clock = () => TestSupport.FixedNow,
            HttpHandler = handler,
            Delay = (_, _) => Task.CompletedTask,
            GetEnvironmentVariable = _ => null,
        };

        var stdout = new StringWriter(new StringBuilder()) { NewLine = "\n" };
        var stderr = new StringWriter(new StringBuilder()) { NewLine = "\n" };

        var exit = await CliApp.RunAsync(
            [
                "scan", WebFixture,
                "--source", $"local:{TestSupport.Advisories}",
                "--portal-url", "https://portal.down.test",
                "--api-key", "trmb_fallback_key",
                "--portal-project", "demo-web",
                "--fail-on", "none",
                "--format", "json",
                "--no-tui",
                "--no-config",
            ],
            stdout,
            stderr,
            stdoutIsTerminal: false,
            deps,
            TestContext.Current.CancellationToken);

        // Local assessment still completes and passes (--fail-on none), NOT OperationalError (2)
        Assert.Equal(ExitCodes.Ok, exit);
        Assert.Contains("degraded fallback mode", stderr.ToString(), StringComparison.OrdinalIgnoreCase);

        using var reportDoc = JsonDocument.Parse(stdout.ToString());
        Assert.Equal(AssessmentStatuses.Complete, reportDoc.RootElement.GetProperty("assessmentStatus").GetString());
        Assert.Equal(PolicyStatuses.Pass, reportDoc.RootElement.GetProperty("policyStatus").GetString());
    }

    [Fact]
    public async Task Scan_WhenProjectNotFoundOnPolicySync_FallsBackToGlobalPolicy_AndCachesForOfflineDegradedRun()
    {
        var cacheDir = TestSupport.NewTempDir();
        try
        {
            var requestedPaths = new List<string>();
            var onlineHandler = new MockHttpHandler(req =>
            {
                requestedPaths.Add($"{req.Method} {req.PathAndQuery}");
                if (req.Method == HttpMethod.Get && req.PathAndQuery == "/api/v1/policy?project=brand-new")
                {
                    return MockHttpHandler.Status(HttpStatusCode.NotFound);
                }
                if (req.Method == HttpMethod.Get && req.PathAndQuery == "/api/v1/policy")
                {
                    return MockHttpHandler.Json("""
                        {
                          "projectSlug": null,
                          "projectId": null,
                          "licenseRules": [],
                          "suppressions": [
                            {
                              "id": "44444444-4444-4444-4444-444444444444",
                              "targetType": "Cve",
                              "targetValue": "CVE-2021-23337",
                              "reasonType": "Mitigated",
                              "justification": "Global mitigation",
                              "expiresAt": "2026-12-31T00:00:00Z",
                              "scope": "Global"
                            },
                            {
                              "id": "44444444-4444-4444-4444-444444444445",
                              "targetType": "Cve",
                              "targetValue": "GHSA-67hx-6x53-jw92",
                              "reasonType": "NotExploitable",
                              "justification": "Global babel suppression",
                              "expiresAt": "2026-12-31T00:00:00Z",
                              "scope": "Global"
                            }
                          ]
                        }
                        """);
                }
                if (req.Method == HttpMethod.Post && req.Path == "/api/v1/scans")
                {
                    return MockHttpHandler.Json("""{"scanId":"55555555-5555-5555-5555-555555555555","projectId":"66666666-6666-6666-6666-666666666666","projectSlug":"brand-new","branch":"main","commitSha":"unknown","defaultBranchUpdated":true}""", HttpStatusCode.Created);
                }
                return MockHttpHandler.Status(HttpStatusCode.InternalServerError);
            });

            var onlineDeps = new ScanDependencies
            {
                Clock = () => TestSupport.FixedNow,
                HttpHandler = onlineHandler,
                Delay = (_, _) => Task.CompletedTask,
                GetEnvironmentVariable = _ => null,
            };

            string[] cliArgs =
            [
                "scan", WebFixture,
                "--source", $"local:{TestSupport.Advisories}",
                "--portal-url", "https://portal.cache.test",
                "--api-key", "trmb_cache_key",
                "--portal-project", "brand-new",
                "--cache-dir", cacheDir,
                "--fail-on", "high",
                "--format", "json",
                "--no-tui",
                "--no-config",
            ];

            var out1 = new StringWriter();
            var err1 = new StringWriter();
            var exit1 = await CliApp.RunAsync(cliArgs, out1, err1, false, onlineDeps, TestContext.Current.CancellationToken);

            Assert.Equal(ExitCodes.Ok, exit1);
            Assert.Equal(
                ["GET /api/v1/policy?project=brand-new", "GET /api/v1/policy", "POST /api/v1/scans"],
                requestedPaths);

            // Second run: portal is offline, but cached policy still suppresses the vulnerability in degraded mode!
            var offlineDeps = new ScanDependencies
            {
                Clock = () => TestSupport.FixedNow,
                HttpHandler = new MockHttpHandler((Func<MockHttpHandler.Request, HttpResponseMessage>)(_ => throw new HttpRequestException("DNS failure"))),
                Delay = (_, _) => Task.CompletedTask,
                GetEnvironmentVariable = _ => null,
            };

            var out2 = new StringWriter();
            var err2 = new StringWriter();
            var exit2 = await CliApp.RunAsync(cliArgs, out2, err2, false, offlineDeps, TestContext.Current.CancellationToken);

            Assert.Equal(ExitCodes.Ok, exit2);
            Assert.Contains("using cached portal policy", err2.ToString(), StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            if (Directory.Exists(cacheDir))
            {
                Directory.Delete(cacheDir, recursive: true);
            }
        }
    }

    [Fact]
    public async Task ArgParser_RejectsInvalidPortalUrl()
    {
        var result = await TestSupport.RunCli("scan", WebFixture, "--portal-url", "ftp://invalid.example", "--no-tui");
        Assert.Equal(ExitCodes.OperationalError, result.ExitCode);
        Assert.Contains("--portal-url", result.Stderr, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Scan_WithETagCache_SendsIfNoneMatch_AndAccepts304WithoutDegrading()
    {
        var cacheDir = TestSupport.NewTempDir();
        try
        {
            var receivedIfNoneMatch = new List<string?>();
            var callCount = 0;

            var handler = new MockHttpHandler(req =>
            {
                if (req.Method == HttpMethod.Get && req.Path == "/api/v1/policy")
                {
                    callCount++;
                    req.Headers.TryGetValue("If-None-Match", out var inm);
                    receivedIfNoneMatch.Add(inm);

                    if (callCount == 1)
                    {
                        var resp = MockHttpHandler.Json("""
                            {
                              "projectSlug": "etag-web",
                              "projectId": "11111111-1111-1111-1111-111111111111",
                              "licenseRules": [],
                              "suppressions": []
                            }
                            """);
                        resp.Headers.ETag = new System.Net.Http.Headers.EntityTagHeaderValue("\"v42\"");
                        return resp;
                    }

                    return MockHttpHandler.Status(HttpStatusCode.NotModified);
                }

                if (req.Method == HttpMethod.Post && req.Path == "/api/v1/scans")
                {
                    return MockHttpHandler.Json("""{"scanId":"33333333-3333-3333-3333-333333333333","projectId":"11111111-1111-1111-1111-111111111111","projectSlug":"etag-web","branch":"main","commitSha":"abc1234","defaultBranchUpdated":true}""", HttpStatusCode.Created);
                }

                return MockHttpHandler.Status(HttpStatusCode.NotFound);
            });

            var deps = new ScanDependencies
            {
                Clock = () => TestSupport.FixedNow,
                HttpHandler = handler,
                Delay = (_, _) => Task.CompletedTask,
                GetEnvironmentVariable = _ => null,
            };

            string[] args =
            [
                "scan", WebFixture,
                "--source", $"local:{TestSupport.Advisories}",
                "--portal-url", "https://portal.etag.test",
                "--api-key", "trmb_etag_key",
                "--portal-project", "etag-web",
                "--cache-dir", cacheDir,
                "--fail-on", "none",
                "--format", "json",
                "--no-tui",
                "--no-config",
            ];

            var err1 = new StringWriter();
            var exit1 = await CliApp.RunAsync(args, new StringWriter(), err1, false, deps, TestContext.Current.CancellationToken);
            Assert.Equal(ExitCodes.Ok, exit1);

            var err2 = new StringWriter();
            var exit2 = await CliApp.RunAsync(args, new StringWriter(), err2, false, deps, TestContext.Current.CancellationToken);
            Assert.Equal(ExitCodes.Ok, exit2);
            Assert.DoesNotContain("degraded", err2.ToString(), StringComparison.OrdinalIgnoreCase);

            Assert.Equal(2, receivedIfNoneMatch.Count);
            Assert.Null(receivedIfNoneMatch[0]);
            Assert.Equal("\"v42\"", receivedIfNoneMatch[1]);
        }
        finally
        {
            if (Directory.Exists(cacheDir)) Directory.Delete(cacheDir, recursive: true);
        }
    }

    [Fact]
    public async Task Scan_WithPortalStrict_FailsClosedWhenPortalUnreachable()
    {
        var handler = new MockHttpHandler((Func<MockHttpHandler.Request, HttpResponseMessage>)(_ => throw new HttpRequestException("Connection refused")));
        var deps = new ScanDependencies
        {
            Clock = () => TestSupport.FixedNow,
            HttpHandler = handler,
            Delay = (_, _) => Task.CompletedTask,
            GetEnvironmentVariable = _ => null,
        };

        var stderr = new StringWriter();
        var exit = await CliApp.RunAsync(
            [
                "scan", WebFixture,
                "--source", $"local:{TestSupport.Advisories}",
                "--portal-url", "https://portal.down.test",
                "--api-key", "trmb_strict_key",
                "--portal-strict",
                "--fail-on", "none",
                "--no-tui",
                "--no-config",
            ],
            new StringWriter(),
            stderr,
            false,
            deps,
            TestContext.Current.CancellationToken);

        Assert.Equal(ExitCodes.OperationalError, exit);
        Assert.Contains("--portal-strict", stderr.ToString(), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Scan_RetriesTransient503OnUpload_AndReportsDistinct403Message()
    {
        var uploadAttempts = 0;
        var handler = new MockHttpHandler(req =>
        {
            if (req.Method == HttpMethod.Get && req.Path == "/api/v1/policy")
            {
                return MockHttpHandler.Status(HttpStatusCode.Forbidden);
            }

            if (req.Method == HttpMethod.Post && req.Path == "/api/v1/scans")
            {
                uploadAttempts++;
                if (uploadAttempts == 1)
                {
                    return MockHttpHandler.Status(HttpStatusCode.ServiceUnavailable);
                }

                return MockHttpHandler.Json("""{"scanId":"33333333-3333-3333-3333-333333333333","projectId":"11111111-1111-1111-1111-111111111111","projectSlug":"retry-web","branch":"main","commitSha":"abc1234","defaultBranchUpdated":true}""", HttpStatusCode.Created);
            }

            return MockHttpHandler.Status(HttpStatusCode.NotFound);
        });

        var deps = new ScanDependencies
        {
            Clock = () => TestSupport.FixedNow,
            HttpHandler = handler,
            Delay = (_, _) => Task.CompletedTask,
            GetEnvironmentVariable = _ => null,
        };

        var stderr = new StringWriter();
        var exit = await CliApp.RunAsync(
            [
                "scan", WebFixture,
                "--source", $"local:{TestSupport.Advisories}",
                "--portal-url", "https://portal.retry.test",
                "--api-key", "trmb_retry_key",
                "--portal-project", "retry-web",
                "--fail-on", "none",
                "--no-tui",
                "--no-config",
            ],
            new StringWriter(),
            stderr,
            false,
            deps,
            TestContext.Current.CancellationToken);

        Assert.Equal(ExitCodes.Ok, exit);
        Assert.Equal(2, uploadAttempts);
        Assert.Contains("scoped to a different project", stderr.ToString(), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void PortalContext_SanitizesAndParsesGitRemoteUrlsWithoutLeakingCredentials()
    {
        const string sampleConfig = """
            [core]
                bare = false
            [remote "origin"]
                url = https://pat-user:super-secret-token@dev.azure.com/myorg/myproj/_git/billing.git
            """;

        var raw = PortalContext.ParseOriginRemoteUrl(sampleConfig);
        Assert.NotNull(raw);

        var sanitized = PortalContext.SanitizeRepositoryUrl(raw);
        Assert.Equal("https://dev.azure.com/myorg/myproj/_git/billing", sanitized);
        Assert.DoesNotContain("super-secret-token", sanitized, StringComparison.Ordinal);

        Assert.Equal("https://github.com/mpsoares/tromba", PortalContext.SanitizeRepositoryUrl("git@github.com:mpsoares/tromba.git"));
    }

    [Fact]
    public async Task Doctor_WithPortalConfigured_ProbesHealthAndAuthWithoutLeakingKey()
    {
        var secretKey = "trmb_doctor_secret_999";
        var handler = new MockHttpHandler(req =>
        {
            if (req.Path == "/health")
            {
                return MockHttpHandler.Json("""{"status":"Healthy","database":"Connected"}""");
            }
            if (req.Path == "/api/v1/policy")
            {
                Assert.Equal(secretKey, req.Headers["X-Api-Key"]);
                return MockHttpHandler.Json("""{"projectSlug":"web","projectId":"11111111-1111-1111-1111-111111111111","licenseRules":[],"suppressions":[]}""");
            }
            return MockHttpHandler.Status(HttpStatusCode.OK);
        });

        var deps = new ScanDependencies
        {
            Clock = () => TestSupport.FixedNow,
            HttpHandler = handler,
            Delay = (_, _) => Task.CompletedTask,
            GetEnvironmentVariable = k => k switch
            {
                "TROMBA_PORTAL_URL" => "https://portal.doctor.test",
                "TROMBA_API_KEY" => secretKey,
                _ => null,
            },
        };

        var stdout = new StringWriter();
        var stderr = new StringWriter();
        var exit = await DoctorCommand.RunAsync(
            [WebFixture, "--no-config", "--json"],
            stdout,
            stderr,
            false,
            deps,
            TestContext.Current.CancellationToken);

        Assert.Equal(ExitCodes.Ok, exit);
        var jsonOut = stdout.ToString();
        Assert.DoesNotContain(secretKey, jsonOut, StringComparison.Ordinal);
        Assert.DoesNotContain(secretKey, stderr.ToString(), StringComparison.Ordinal);

        using var doc = JsonDocument.Parse(jsonOut);
        var portalCheck = doc.RootElement.GetProperty("checks").EnumerateArray()
            .Single(c => c.GetProperty("id").GetString() == "portal");
        Assert.Equal("ok", portalCheck.GetProperty("status").GetString());
        Assert.Contains("connected to https://portal.doctor.test/", portalCheck.GetProperty("summary").GetString(), StringComparison.OrdinalIgnoreCase);
    }
}
