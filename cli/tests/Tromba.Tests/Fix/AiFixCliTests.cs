using System.Diagnostics;
using System.Net;
using System.Text;
using System.Text.Json;
using Tromba.Cli;
using Tromba.Feeds;
using Tromba.Fix;
using Tromba.Scanning;

namespace Tromba.Tests.Fix;

public sealed class AiFixCliTests
{
    internal const string ValidPat = "tromba_pat_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-abcde"; // 11 + 43 = 54 chars

    internal static ScanDependencies MakeDeps(
        Dictionary<string, string?>? env = null,
        HttpMessageHandler? http = null,
        Func<IToolRunner>? tools = null,
        Func<AiFixApprovalRequest, CancellationToken, Task<bool>>? confirm = null)
    {
        var map = env ?? new Dictionary<string, string?>(StringComparer.Ordinal);
        return new ScanDependencies
        {
            Clock = () => TestSupport.FixedNow,
            GetEnvironmentVariable = k => map.GetValueOrDefault(k),
            HttpHandler = http is not null
                ? new PolicyStubDelegatingHandler(http)
                : new MockHttpHandler((Func<MockHttpHandler.Request, HttpResponseMessage>)(_ => throw new InvalidOperationException("unexpected network call"))),
            Delay = (_, _) => Task.CompletedTask,
            RestoreRunnerFactory = (_, _) => new TestSupport.FakeRestoreRunner(_ => throw new InvalidOperationException("unexpected dotnet restore")),
            ToolRunnerFactory = tools ?? (() => throw new InvalidOperationException("unexpected tool execution")),
            ManagedScannerFactory = (_, _) => throw new InvalidOperationException("unexpected managed scanner"),
            ConfirmAiFix = confirm,
        };
    }

    // AI Fix unit tests mock only /api/v1/ai-fix/* routes; after IDE-01 ScanPipeline also fetches read-only policy with TROMBA_USER_TOKEN.
    private sealed class PolicyStubDelegatingHandler(HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var path = request.RequestUri?.AbsolutePath ?? "";
            if (path.Equals("/api/v1/policy", StringComparison.Ordinal))
            {
                return Task.FromResult(MockHttpHandler.Json("""{"licenseRules":[],"suppressions":[]}"""));
            }

            if (path.Equals("/api/v1/policy/packages", StringComparison.Ordinal))
            {
                return Task.FromResult(MockHttpHandler.Status(HttpStatusCode.NotFound));
            }

            return base.SendAsync(request, cancellationToken);
        }
    }

    internal static async Task<TestSupport.CliResult> RunFixAsync(ScanDependencies deps, params string[] args)
    {
        var stdout = new StringWriter(new StringBuilder()) { NewLine = "\n" };
        var stderr = new StringWriter(new StringBuilder()) { NewLine = "\n" };
        var code = await CliApp.RunAsync(["fix", .. args], stdout, stderr, stdoutIsTerminal: false, deps, TestContext.Current.CancellationToken);
        return new TestSupport.CliResult(code, stdout.ToString(), stderr.ToString());
    }

    internal static string BudgetJson(bool configured = true, bool hasBudget = true, long remaining = 450_000, long userLimit = 500_000, long globalLimit = 5_000_000, int maxFiles = 8, int maxBytes = 65536) =>
        $$"""
        {
          "configured": {{(configured ? "true" : "false")}},
          "hasBudget": {{(hasBudget ? "true" : "false")}},
          "model": "gpt-4.1-mini",
          "userMonthlyTokenLimit": {{userLimit}},
          "userMonthlyTokensUsed": {{userLimit - remaining}},
          "userMonthlyTokensRemaining": {{remaining}},
          "userDailyRequestLimit": 50,
          "userDailyRequestsUsed": 2,
          "globalMonthlyTokenLimit": {{globalLimit}},
          "globalMonthlyTokensRemaining": {{globalLimit}},
          "maxPatchFiles": {{maxFiles}},
          "maxPayloadBytes": {{maxBytes}},
          "maxOutputTokens": 4000
        }
        """;

    [Fact]
    public async Task Flag_conflicts_exit_2_without_network_or_file_writes()
    {
        var repo = TestSupport.NewTempDir();
        var deps = MakeDeps(new Dictionary<string, string?>
        {
            ["TROMBA_PORTAL_URL"] = "https://portal.example.test",
            ["TROMBA_USER_TOKEN"] = ValidPat,
        });

        var r1 = await RunFixAsync(deps, repo, "--ai", "--apply");
        Assert.Equal(2, r1.ExitCode);
        Assert.Contains("require --verify", r1.Stderr, StringComparison.Ordinal);

        var r2 = await RunFixAsync(deps, repo, "--ai", "--ai-run-tests", "--no-tests");
        Assert.Equal(2, r2.ExitCode);
        Assert.Contains("--ai-run-tests and --no-tests", r2.Stderr, StringComparison.Ordinal);

        var r3 = await RunFixAsync(deps, repo, "--ai", "--ai-max-retries", "4");
        Assert.Equal(2, r3.ExitCode);
        Assert.Contains("0 and 3", r3.Stderr, StringComparison.Ordinal);

        var r4 = await RunFixAsync(deps, repo, "--ai", "--ai-security-source", "local-diff", "--finding", Guid.NewGuid().ToString());
        Assert.Equal(2, r4.ExitCode);
        Assert.Contains("--finding", r4.Stderr, StringComparison.Ordinal);

        var r5 = await RunFixAsync(deps, repo, "--ai", "--ai-provider", "direct", "--ai-endpoint", "http://127.0.0.1:11434/v1", "--ai-model", "qwen", "--finding", Guid.NewGuid().ToString());
        Assert.Equal(2, r5.ExitCode);
        Assert.Contains("Direct provider mode", r5.Stderr, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Mixed_portal_and_direct_settings_without_explicit_provider_exit_2()
    {
        var repo = TestSupport.NewTempDir();
        var deps = MakeDeps(new Dictionary<string, string?>
        {
            ["TROMBA_PORTAL_URL"] = "https://portal.example.test",
            ["TROMBA_USER_TOKEN"] = ValidPat,
            ["TROMBA_AI_ENDPOINT"] = "http://127.0.0.1:11434/v1",
            ["TROMBA_AI_MODEL"] = "qwen2.5-coder",
        });

        var r = await RunFixAsync(deps, repo, "--ai");
        Assert.Equal(2, r.ExitCode);
        Assert.Contains("--ai-provider", r.Stderr, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("not-a-pat")]
    [InlineData("tromba_pat_short")]
    [InlineData("tromba_pat_invalid!chars_____________________________________")]
    [InlineData("tromba_pat_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-abcdef")] // 44 chars instead of 43
    public async Task Malformed_PAT_is_rejected_before_any_network_call(string badPat)
    {
        var repo = TestSupport.NewTempDir();
        var networkCalls = 0;
        var deps = MakeDeps(
            new Dictionary<string, string?>
            {
                ["TROMBA_PORTAL_URL"] = "https://portal.example.test",
                ["TROMBA_USER_TOKEN"] = badPat,
            },
            http: new MockHttpHandler(_ =>
            {
                Interlocked.Increment(ref networkCalls);
                return MockHttpHandler.Json(BudgetJson());
            }));

        var r = await RunFixAsync(deps, repo, "--ai");
        Assert.Equal(2, r.ExitCode);
        Assert.Equal(0, networkCalls);
        Assert.Contains("tromba_pat_", r.Stderr, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Pipeline_api_key_is_rejected_for_portal_ai_fix_before_network_access()
    {
        var repo = TestSupport.NewTempDir();
        var networkCalls = 0;
        var deps = MakeDeps(
            new Dictionary<string, string?>
            {
                ["TROMBA_PORTAL_URL"] = "https://portal.example.test",
                ["TROMBA_API_KEY"] = "tromba_live_pipeline_key_123456789",
            },
            http: new MockHttpHandler(_ =>
            {
                Interlocked.Increment(ref networkCalls);
                return MockHttpHandler.Json(BudgetJson());
            }));

        var r = await RunFixAsync(deps, repo, "--ai");
        Assert.Equal(2, r.ExitCode);
        Assert.Equal(0, networkCalls);
        Assert.Contains("TROMBA_USER_TOKEN", r.Stderr, StringComparison.Ordinal);
        Assert.Contains("TROMBA_API_KEY", r.Stderr, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("http://portal.example.test", false)]
    [InlineData("http://192.168.1.10:8080", false)]
    [InlineData("ftp://portal.example.test", false)]
    [InlineData("https://user:pass@portal.example.test", false)]
    [InlineData("https://portal.example.test/v1?x=1", false)]
    [InlineData("http://127.0.0.1:11434/v1", true)]
    [InlineData("http://localhost:11434/v1", true)]
    [InlineData("http://[::1]:11434/v1", true)]
    [InlineData("https://api.openai.com/v1", true)]
    public void Transport_validation_allows_https_and_loopback_http_only(string url, bool allowed)
    {
        if (allowed)
        {
            var (uri, _) = AiFixRouting.ValidateEndpointUri(url, "AI endpoint");
            Assert.EndsWith("/", uri.AbsoluteUri, StringComparison.Ordinal);
        }
        else
        {
            Assert.Throws<AiFixUsageException>(() => AiFixRouting.ValidateEndpointUri(url, "AI endpoint"));
        }
    }

    [Fact]
    public async Task Redirects_are_rejected_and_never_followed()
    {
        var handler = new MockHttpHandler(_ =>
        {
            var resp = new HttpResponseMessage(HttpStatusCode.Redirect);
            resp.Headers.Location = new Uri("https://evil.example.test/steal");
            return resp;
        });

        var routing = AiFixRouting.Resolve(
            new AiFixOptions { Enabled = true, ExplicitProvider = AiFixProviderKind.Portal, PortalUrl = "https://portal.example.test", UserToken = ValidPat },
            _ => null);

        using var client = AiFixClientFactory.Create(routing, handler, 30);
        var ex = await Assert.ThrowsAsync<AiFixException>(() => client.GetBudgetAsync(TestContext.Current.CancellationToken));
        Assert.Contains("redirect", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Single(handler.Requests);
    }

    [Theory]
    [InlineData(0, 0, 5000000, "No Portal AI Fix budget")]
    [InlineData(500000, 4000, 5000000, "Insufficient remaining")]
    [InlineData(500000, 500000, 3999, "Insufficient remaining")]
    public async Task Portal_no_budget_stops_cleanly_without_falling_back_to_direct(long limit, long remaining, long global, string reason)
    {
        var repo = TestSupport.NewTempDir();
        var handler = new MockHttpHandler(req =>
        {
            if (req.Path == "/api/v1/ai-fix/budget")
            {
                return MockHttpHandler.Json(BudgetJson(hasBudget: false, remaining: remaining, userLimit: limit, globalLimit: global));
            }

            throw new InvalidOperationException($"Unexpected call to {req.Uri}");
        });

        var deps = MakeDeps(
            new Dictionary<string, string?>
            {
                ["TROMBA_PORTAL_URL"] = "https://portal.example.test",
                ["TROMBA_USER_TOKEN"] = ValidPat,
                ["TROMBA_AI_ENDPOINT"] = "http://127.0.0.1:11434/v1",
                ["TROMBA_AI_MODEL"] = "qwen2.5-coder",
            },
            http: handler);

        var r = await RunFixAsync(deps, repo, "--ai", "--ai-provider", "portal", "--source", "local:" + TestSupport.Advisories, "--enrich", "none", "--no-cache");
        Assert.Equal(2, r.ExitCode);
        Assert.Contains(reason, r.Stderr, StringComparison.Ordinal);
        Assert.Single(handler.Requests);
        Assert.Equal("/api/v1/ai-fix/budget", handler.Requests.First().Path);
    }

    [Fact]
    public async Task Direct_client_scrubs_secrets_uses_random_delimiter_and_parses_json()
    {
        var secret = "ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD";
        var sentBodies = new List<string>();
        var handler = new MockHttpHandler(req =>
        {
            sentBodies.Add(req.Body);
            Assert.Equal("Bearer direct-key-123", req.Headers["Authorization"]);
            return MockHttpHandler.Json("""
                {
                  "model": "qwen2.5-coder",
                  "choices": [
                    {
                      "finish_reason": "stop",
                      "message": {
                        "content": "{\"patches\":[{\"path\":\"src/App.cs\",\"search\":\"var x = 1;\",\"replace\":\"var x = 2;\",\"rationale\":\"Fix\"}],\"findings\":[{\"path\":\"src/App.cs\",\"startLine\":1,\"endLine\":1,\"title\":\"Issue\",\"severity\":\"high\",\"cweId\":\"CWE-89\"}]}"
                      }
                    }
                  ],
                  "usage": { "prompt_tokens": 110, "completion_tokens": 45 }
                }
                """);
        });

        var routing = AiFixRouting.Resolve(
            new AiFixOptions
            {
                Enabled = true,
                ExplicitProvider = AiFixProviderKind.Direct,
                AiEndpoint = "http://127.0.0.1:11434/v1",
                AiModel = "qwen2.5-coder",
                AiApiKey = "direct-key-123",
            },
            _ => null);

        using var client = AiFixClientFactory.Create(routing, handler, 30);
        var reqDto = new AiFixProposeRequestDto(
            null,
            "LocalSecurityScan",
            [new AiFixFileExcerptDto("src/App.cs", 1, $"var token = \"{secret}\";\nvar x = 1;")]);

        var res1 = await client.ProposeAsync(reqDto, TestContext.Current.CancellationToken);
        var res2 = await client.ProposeAsync(reqDto, TestContext.Current.CancellationToken);

        Assert.Single(res1.Patches);
        Assert.Equal("src/App.cs", res1.Patches[0].Path);
        Assert.Single(res1.Findings);
        Assert.Equal("CWE-89", res1.Findings[0].CweId);
        Assert.Equal(110, res1.Usage.InputTokens);
        Assert.Equal(45, res1.Usage.OutputTokens);

        // Secret scrubbed before dispatch and never echoed.
        Assert.DoesNotContain(secret, sentBodies[0], StringComparison.Ordinal);
        Assert.Contains("[REDACTED_SECRET]", sentBodies[0], StringComparison.Ordinal);

        // Random per-request delimiter used and distinct across requests.
        using var d1 = JsonDocument.Parse(sentBodies[0]);
        using var d2 = JsonDocument.Parse(sentBodies[1]);
        var u1 = d1.RootElement.GetProperty("messages")[1].GetProperty("content").GetString()!;
        var u2 = d2.RootElement.GetProperty("messages")[1].GetProperty("content").GetString()!;
        Assert.Contains("<untrusted_code_", u1, StringComparison.Ordinal);
        Assert.Contains("<untrusted_code_", u2, StringComparison.Ordinal);
        Assert.NotEqual(u1, u2);
    }

    [Fact]
    public async Task Json_mode_emits_parseable_json_on_stdout_and_keeps_progress_on_stderr()
    {
        var repo = TestSupport.NewTempDir();
        var handler = new MockHttpHandler(req =>
        {
            Assert.Equal("/api/v1/ai-fix/budget", req.Path);
            Assert.Equal("Bearer " + ValidPat, req.Headers["Authorization"]);
            return MockHttpHandler.Json(BudgetJson());
        });

        var deps = MakeDeps(
            new Dictionary<string, string?>
            {
                ["TROMBA_PORTAL_URL"] = "https://portal.example.test",
            },
            http: handler);

        var r = await RunFixAsync(deps, repo, "--ai", "--user-token", ValidPat, "--json", "--source", "local:" + TestSupport.Advisories, "--enrich", "none", "--no-cache");
        Assert.Equal(0, r.ExitCode);
        Assert.Contains("--user-token", r.Stderr, StringComparison.Ordinal); // warns on stderr
        Assert.Contains("Portal AI budget", r.Stderr, StringComparison.Ordinal);

        // stdout is strictly valid JSON with the optional `ai` object.
        using var doc = JsonDocument.Parse(r.Stdout);
        Assert.Equal("dry-run", doc.RootElement.GetProperty("mode").GetString());
        var ai = doc.RootElement.GetProperty("ai");
        Assert.Equal("portal", ai.GetProperty("provider").GetString());
        Assert.Equal("upgrades", ai.GetProperty("scope").GetString());
        Assert.True(ai.GetProperty("succeeded").GetBoolean());
        Assert.Equal(450_000, ai.GetProperty("remainingUserMonthlyTokens").GetInt64());
    }

    [Fact]
    public void StripSecrets_removes_user_pat_pipeline_key_and_direct_ai_key_from_child_processes()
    {
        var psi = new ProcessStartInfo("dotnet");
        psi.Environment["TROMBA_USER_TOKEN"] = ValidPat;
        psi.Environment["TROMBA_API_KEY"] = "pipeline-secret";
        psi.Environment["TROMBA_AI_API_KEY"] = "openai-secret";
        psi.Environment["SAFE_VAR"] = "keep-me";

        FeedClient.StripSecrets(psi);

        Assert.False(psi.Environment.ContainsKey("TROMBA_USER_TOKEN"));
        Assert.False(psi.Environment.ContainsKey("TROMBA_API_KEY"));
        Assert.False(psi.Environment.ContainsKey("TROMBA_AI_API_KEY"));
        Assert.Equal("keep-me", psi.Environment["SAFE_VAR"]);
    }
}
