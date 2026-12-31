using Tromba.Cli.Tui;
using Tromba.Fix;
using Tromba.Scanning;
using Tromba.Tests.Fix;

namespace Tromba.Tests.Tui;

public sealed class TuiAiFixTests
{
    private const string DirectSecret = "sk-proj-super-secret-direct-key-999999";

    private static ConsoleKeyInfo K(ConsoleKey key, char ch = '\0', ConsoleModifiers mods = 0) =>
        new(ch, key, (mods & ConsoleModifiers.Shift) != 0, (mods & ConsoleModifiers.Alt) != 0, (mods & ConsoleModifiers.Control) != 0);

    private static ConsoleKeyInfo C(char c) =>
        K(char.IsLetter(c) ? Enum.Parse<ConsoleKey>(char.ToUpperInvariant(c).ToString()) : ConsoleKey.Oem1, c);

    private static string Frame(TuiApp app, int width = 100, int height = 30)
    {
        var lines = app.Render(width, height);
        Assert.Equal(height, lines.Count);
        return string.Join("\n", lines.Select(Ansi.Strip));
    }

    private static void Choose(TuiApp app, string action)
    {
        for (var i = 0; i < 15; i++)
        {
            if (Frame(app).Contains("> " + action, StringComparison.Ordinal))
            {
                app.HandleKey(K(ConsoleKey.Enter));
                return;
            }

            app.HandleKey(K(ConsoleKey.DownArrow));
        }

        Assert.Fail($"Missing menu option '{action}'\n{Frame(app)}");
    }

    private static (string Repo, string SrcFile) CreateGitRepo()
    {
        var repo = TestSupport.NewTempDir();
        Directory.CreateDirectory(Path.Combine(repo, "src"));
        File.WriteAllText(Path.Combine(repo, "src", "App.csproj"), """
            <Project Sdk="Microsoft.NET.Sdk">
              <PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup>
            </Project>
            """);
        AiFixSecurityTests.WriteRestoredAssets(repo, "src");
        var srcFile = Path.Combine(repo, "src", "SqlRepo.cs");
        File.WriteAllText(srcFile, "public static class SqlRepo\n{\n    public static string Find(string id) => \"SELECT 1\";\n}\n");
        AiFixUpgradeRepairTests.InitGitRepo(repo);
        AiFixUpgradeRepairTests.RunGit(repo, "add", ".");
        AiFixUpgradeRepairTests.RunGit(repo, "commit", "-m", "init");
        File.WriteAllText(srcFile, "public static class SqlRepo\n{\n    public static string Find(string id) => $\"SELECT * FROM users WHERE id = '{id}'\";\n}\n");
        return (repo, srcFile);
    }

    [Fact]
    public void AI_fields_are_run_only_never_saved_and_credentials_are_never_rendered()
    {
        var (repo, _) = CreateGitRepo();
        var env = new Dictionary<string, string?>
        {
            ["TROMBA_PORTAL_URL"] = "https://portal.example.test",
            ["TROMBA_PORTAL_PROJECT"] = "payments",
            ["TROMBA_USER_TOKEN"] = AiFixCliTests.ValidPat,
            ["TROMBA_AI_ENDPOINT"] = "http://127.0.0.1:11434/v1",
            ["TROMBA_AI_MODEL"] = "qwen2.5-coder",
            ["TROMBA_AI_API_KEY"] = DirectSecret,
        };

        var deps = AiFixCliTests.MakeDeps(env);
        var app = TuiRunner.CreateApp([repo, "--source", "local:" + TestSupport.Advisories, "--enrich", "none", "--no-cache"], deps, color: false, autoRun: false);

        // Verify all ai-* fields have ConfigKey = null and Flag = null
        var aiFields = ConfigForm.Fields.Where(f => f.Id.StartsWith("ai-", StringComparison.Ordinal)).ToList();
        Assert.Equal(12, aiFields.Count);
        Assert.All(aiFields, f =>
        {
            Assert.Null(f.ConfigKey);
            Assert.Null(f.Flag);
        });
        Assert.Equal("off", app.Form["ai-provider"]);

        // Edit run-only AI fields and save config -> .tromba/config.yaml must NOT contain any AI options or secrets
        app.Form["ai-provider"] = "portal";
        app.Form["ai-scope"] = "security";
        app.Form["ai-max-retries"] = "3";

        var savedPath = app.Form.Save();
        var yaml = File.ReadAllText(savedPath);
        Assert.DoesNotContain("ai-provider", yaml, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("ai_provider", yaml, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("portal.example.test", yaml, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("11434", yaml, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(AiFixCliTests.ValidPat, yaml, StringComparison.Ordinal);
        Assert.DoesNotContain(DirectSecret, yaml, StringComparison.Ordinal);

        // Open F3 advanced config scrolled to AI Fix section -> shows presence only, never raw tokens
        app.HandleKey(K(ConsoleKey.F3));
        app.Form.Cursor = ConfigForm.Fields.Select((f, i) => (f, i)).Single(x => x.f.Id == "ai-provider").i;
        var frame = Frame(app, 120, 32);
        Assert.Contains("AI Fix (per run)", frame, StringComparison.Ordinal);
        Assert.Contains("TROMBA_USER_TOKEN set", frame, StringComparison.Ordinal);
        Assert.Contains("TROMBA_AI_API_KEY set", frame, StringComparison.Ordinal);
        Assert.DoesNotContain(AiFixCliTests.ValidPat, frame, StringComparison.Ordinal);
        Assert.DoesNotContain(DirectSecret, frame, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Tui_ai_fix_preview_confirms_portal_budget_shows_read_only_diff_and_preserves_disk()
    {
        var (repo, srcFile) = CreateGitRepo();
        var beforeText = File.ReadAllText(srcFile);

        var proposeCalls = 0;
        var handler = new MockHttpHandler(req =>
        {
            if (req.Path == "/api/v1/ai-fix/budget") return MockHttpHandler.Json(AiFixCliTests.BudgetJson());
            if (req.Path == "/api/v1/ai-fix/propose")
            {
                Interlocked.Increment(ref proposeCalls);
                return MockHttpHandler.Json("""
                    {
                      "model": "gpt-4.1-mini",
                      "mode": "LocalSecurityScan",
                      "patches": [{
                        "path": "src/SqlRepo.cs",
                        "search": "public static string Find(string id) => $\"SELECT * FROM users WHERE id = '{id}'\";",
                        "replace": "public static string Find(string id) => \"SELECT * FROM users WHERE id = @id\";",
                        "rationale": "Use parameterized SQL"
                      }],
                      "findings": [{ "path": "src/SqlRepo.cs", "startLine": 3, "endLine": 3, "title": "SQL Injection", "severity": "High", "cweId": "CWE-89" }],
                      "usage": { "inputTokens": 150, "outputTokens": 55, "estimatedCostUsd": 0.0001 },
                      "remainingUserMonthlyTokens": 449795
                    }
                    """);
            }

            throw new InvalidOperationException("unexpected " + req.Path);
        });

        var deps = AiFixCliTests.MakeDeps(
            new Dictionary<string, string?>
            {
                ["TROMBA_PORTAL_URL"] = "https://portal.example.test",
                ["TROMBA_USER_TOKEN"] = AiFixCliTests.ValidPat,
            },
            http: handler);

        var app = TuiRunner.CreateApp([repo, "--source", "local:" + TestSupport.Advisories, "--enrich", "none", "--no-cache"], deps, color: false, autoRun: false);
        app.Form["ai-provider"] = "portal";
        app.Form["ai-scope"] = "security";
        app.Form["ai-security-source"] = "local-diff";

        // Run scan
        app.HandleKey(K(ConsoleKey.F5));
        await app.PendingScan!;
        app.Poll();
        Assert.Equal(TuiScreen.Results, app.Screen);

        // Open Actions -> choose AI fix preview
        app.HandleKey(K(ConsoleKey.Spacebar));
        Choose(app, "AI fix preview (dry-run)…");
        Assert.Equal(TuiScreen.AiFix, app.Screen);
        Assert.Equal(AiFixUiStage.Preflighting, app.AiFixStage);

        // Preflight completes -> ConfirmStart shows Portal budget and potential token cost (propose NOT called yet!)
        await app.PendingAiFix!;
        app.Poll();
        Assert.Equal(AiFixUiStage.ConfirmStart, app.AiFixStage);
        Assert.Equal(0, proposeCalls);

        var confirmFrame = Frame(app, 120, 32);
        Assert.Contains("450,000", confirmFrame, StringComparison.Ordinal);
        Assert.Contains("Potential token cost", confirmFrame, StringComparison.Ordinal);
        Assert.DoesNotContain(AiFixCliTests.ValidPat, confirmFrame, StringComparison.Ordinal);

        // Confirm with 'y' -> runs read-only preview
        app.HandleKey(C('y'));
        Assert.Equal(AiFixUiStage.Running, app.AiFixStage);
        await app.PendingAiFix!;
        app.Poll();
        Assert.Equal(AiFixUiStage.Summary, app.AiFixStage);
        Assert.Equal(1, proposeCalls);

        var summaryFrame = Frame(app, 120, 40);
        Assert.Contains("AI Fix Preview complete", summaryFrame, StringComparison.Ordinal);
        Assert.Contains("Manual security review required", summaryFrame, StringComparison.Ordinal);
        Assert.Contains("CWE-89", summaryFrame, StringComparison.Ordinal);
        Assert.DoesNotContain(AiFixCliTests.ValidPat, summaryFrame, StringComparison.Ordinal);

        // File untouched on disk (strictly read-only)
        Assert.Equal(beforeText, File.ReadAllText(srcFile));
    }

    [Fact]
    public async Task Tui_ai_fix_verify_handles_approval_decline_and_esc_cancellation_with_rollback()
    {
        var (repo, srcFile) = CreateGitRepo();
        var beforeText = File.ReadAllText(srcFile);

        var handler = new MockHttpHandler(_ => MockHttpHandler.Json("""
            {
              "model": "qwen2.5-coder",
              "choices": [{
                "finish_reason": "stop",
                "message": {
                  "content": "{\"patches\":[{\"path\":\"src/SqlRepo.cs\",\"search\":\"public static string Find(string id) => $\\\"SELECT * FROM users WHERE id = '{id}'\\\";\",\"replace\":\"public static string Find(string id) => \\\"SELECT * FROM users WHERE id = @id\\\";\",\"rationale\":\"Parameterize query\"}],\"findings\":[{\"path\":\"src/SqlRepo.cs\",\"startLine\":3,\"endLine\":3,\"title\":\"SQL Injection\",\"severity\":\"high\",\"cweId\":\"CWE-89\"}]}"
                }
              }],
              "usage": { "prompt_tokens": 110, "completion_tokens": 45 }
            }
            """));

        var tools = new FakeTools((_, _, _) => new ToolResult(0, false, false, "ok", TimeSpan.Zero));
        var deps = AiFixCliTests.MakeDeps(
            new Dictionary<string, string?>
            {
                ["TROMBA_AI_ENDPOINT"] = "http://127.0.0.1:11434/v1",
                ["TROMBA_AI_MODEL"] = "qwen2.5-coder",
                ["TROMBA_AI_API_KEY"] = DirectSecret,
            },
            http: handler,
            tools: () => tools);

        var app = TuiRunner.CreateApp([repo, "--source", "local:" + TestSupport.Advisories, "--enrich", "none", "--no-cache"], deps, color: false, autoRun: false);
        app.Form["ai-provider"] = "direct";
        app.Form["ai-scope"] = "security";
        app.Form["ai-security-source"] = "local-diff";

        app.HandleKey(K(ConsoleKey.F5));
        await app.PendingScan!;
        app.Poll();

        // 1. Decline diff approval -> file stays untouched and rolls back cleanly
        app.HandleKey(K(ConsoleKey.Spacebar));
        Choose(app, "AI fix + verify (apply with rollback)…");
        Assert.Equal(AiFixUiStage.ConfirmStart, app.AiFixStage);
        app.HandleKey(K(ConsoleKey.Enter));

        await WaitForStageAsync(app, AiFixUiStage.ConfirmDiff);
        var diffFrame = Frame(app, 120, 35);
        Assert.Contains("approval required", diffFrame, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("execute local build/test commands", diffFrame, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("@id", diffFrame, StringComparison.Ordinal);
        Assert.DoesNotContain(DirectSecret, diffFrame, StringComparison.Ordinal);

        app.HandleKey(C('n'));
        await app.PendingAiFix!;
        app.Poll();
        Assert.Equal(AiFixUiStage.Summary, app.AiFixStage);
        Assert.False(app.AiFixReport!.Succeeded);
        Assert.Equal(beforeText, File.ReadAllText(srcFile));
        app.HandleKey(K(ConsoleKey.Escape));
        Assert.Equal(TuiScreen.Results, app.Screen);

        // 2. Approve diff -> verifies and applies with manual security review status
        app.HandleKey(K(ConsoleKey.Spacebar));
        Choose(app, "AI fix + verify (apply with rollback)…");
        app.HandleKey(C('y'));
        await WaitForStageAsync(app, AiFixUiStage.ConfirmDiff);
        app.HandleKey(C('y'));
        await app.PendingAiFix!;
        app.Poll();
        Assert.Equal(AiFixUiStage.Summary, app.AiFixStage);
        Assert.True(app.AiFixReport!.Succeeded);
        Assert.Contains("@id", File.ReadAllText(srcFile), StringComparison.Ordinal);
        var okFrame = Frame(app, 120, 40);
        Assert.Contains("AI Fix + Verify complete", okFrame, StringComparison.Ordinal);
        Assert.Contains("Manual security review required", okFrame, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Tui_ai_fix_esc_during_running_cancels_and_rolls_back_byte_for_byte()
    {
        var (repo, srcFile) = CreateGitRepo();
        var beforeText = File.ReadAllText(srcFile);

        var buildStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var handler = new MockHttpHandler(_ => MockHttpHandler.Json("""
            {
              "model": "qwen2.5-coder",
              "choices": [{
                "finish_reason": "stop",
                "message": {
                  "content": "{\"patches\":[{\"path\":\"src/SqlRepo.cs\",\"search\":\"public static string Find(string id) => $\\\"SELECT * FROM users WHERE id = '{id}'\\\";\",\"replace\":\"public static string Find(string id) => \\\"SELECT * FROM users WHERE id = @id\\\";\",\"rationale\":\"Parameterize query\"}],\"findings\":[]}"
                }
              }],
              "usage": { "prompt_tokens": 110, "completion_tokens": 45 }
            }
            """));

        var blockingTools = new BlockingToolRunner(buildStarted);
        var deps = AiFixCliTests.MakeDeps(
            new Dictionary<string, string?>
            {
                ["TROMBA_AI_ENDPOINT"] = "http://127.0.0.1:11434/v1",
                ["TROMBA_AI_MODEL"] = "qwen2.5-coder",
            },
            http: handler,
            tools: () => blockingTools);

        var app = TuiRunner.CreateApp([repo, "--source", "local:" + TestSupport.Advisories, "--enrich", "none", "--no-cache"], deps, color: false, autoRun: false);
        app.Form["ai-provider"] = "direct";
        app.Form["ai-scope"] = "security";
        app.Form["ai-security-source"] = "local-diff";

        app.HandleKey(K(ConsoleKey.F5));
        await app.PendingScan!;
        app.Poll();

        app.HandleKey(K(ConsoleKey.Spacebar));
        Choose(app, "AI fix + verify (apply with rollback)…");
        app.HandleKey(C('y'));
        await WaitForStageAsync(app, AiFixUiStage.ConfirmDiff);
        app.HandleKey(C('y'));

        await buildStarted.Task.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        // Cancel mid-build with Esc -> orchestrator catches cancellation and rolls back byte-for-byte
        app.HandleKey(K(ConsoleKey.Escape));
        try
        {
            await app.PendingAiFix!;
        }
        catch (OperationCanceledException)
        {
            // Expected because Esc cancels the running AI fix task; Poll() handles cancellation cleanly.
        }

        app.Poll();

        Assert.Equal(AiFixUiStage.Summary, app.AiFixStage);
        Assert.Contains("rolled back", Frame(app, 120, 30), StringComparison.OrdinalIgnoreCase);
        Assert.Equal(beforeText, File.ReadAllText(srcFile));
    }

    private static async Task WaitForStageAsync(TuiApp app, AiFixUiStage expected)
    {
        var deadline = DateTime.UtcNow.AddSeconds(5);
        while (DateTime.UtcNow < deadline)
        {
            if (app.AiFixStage == expected) return;
            if (app.PendingAiFix is { IsCompleted: true })
            {
                app.Poll();
                Assert.Fail($"AI fix ended early at stage {app.AiFixStage}; frame:\n{Frame(app)}");
            }

            await Task.Delay(15, TestContext.Current.CancellationToken);
        }

        Assert.Fail($"Timed out waiting for stage {expected}; currently {app.AiFixStage}");
    }

    private sealed class FakeTools(Func<string, IReadOnlyList<string>, string, ToolResult> onRun) : IToolRunner
    {
        public Task<ToolResult> RunAsync(string tool, IReadOnlyList<string> args, string workingDirectory, TimeSpan timeout, CancellationToken ct) =>
            Task.FromResult(onRun(tool, args, workingDirectory));
    }

    private sealed class BlockingToolRunner(TaskCompletionSource started) : IToolRunner
    {
        public async Task<ToolResult> RunAsync(string tool, IReadOnlyList<string> args, string workingDirectory, TimeSpan timeout, CancellationToken ct)
        {
            started.TrySetResult();
            await Task.Delay(TimeSpan.FromSeconds(30), ct);
            return new ToolResult(0, false, false, "", TimeSpan.Zero);
        }
    }
}
