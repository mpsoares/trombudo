using System.Net;
using System.Text.Json;
using Tromba.Cli;
using Tromba.Fix;
using Tromba.Model;
using Tromba.Scanning;

namespace Tromba.Tests.Fix;

public sealed class AiFixSecurityTests
{
    private sealed class FakeToolRunner(Func<string, IReadOnlyList<string>, string, ToolResult> onRun) : IToolRunner
    {
        public List<string> Calls { get; } = [];

        public Task<ToolResult> RunAsync(string tool, IReadOnlyList<string> args, string workingDirectory, TimeSpan timeout, CancellationToken ct)
        {
            Calls.Add(tool + " " + string.Join(' ', args));
            return Task.FromResult(onRun(tool, args, workingDirectory));
        }
    }

    internal static void WriteRestoredAssets(string repo, string project)
    {
        var obj = Directory.CreateDirectory(Path.Combine(repo, project, "obj"));
        File.WriteAllText(Path.Combine(obj.FullName, "project.assets.json"), """
            {
              "version": 3,
              "targets": { "net10.0": {} },
              "libraries": {},
              "projectFileDependencyGroups": { "net10.0": [] },
              "project": { "frameworks": { "net10.0": { "dependencies": {} } } }
            }
            """);
    }

    private static (string Repo, string SrcFile) CreateGitCsRepo()
    {
        var repo = TestSupport.NewTempDir();
        Directory.CreateDirectory(Path.Combine(repo, "src"));
        Directory.CreateDirectory(Path.Combine(repo, "tests"));
        File.WriteAllText(Path.Combine(repo, "src", "App.csproj"), """
            <Project Sdk="Microsoft.NET.Sdk">
              <PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup>
            </Project>
            """);
        File.WriteAllText(Path.Combine(repo, "tests", "App.Tests.csproj"), """
            <Project Sdk="Microsoft.NET.Sdk">
              <PropertyGroup><TargetFramework>net10.0</TargetFramework><IsTestProject>true</IsTestProject></PropertyGroup>
            </Project>
            """);

        WriteRestoredAssets(repo, "src");
        WriteRestoredAssets(repo, "tests");
        var srcFile = Path.Combine(repo, "src", "SqlRepo.cs");
        File.WriteAllText(srcFile, "public static class SqlRepo\n{\n    public static string Find(string id) => \"SELECT 1\";\n}\n");

        AiFixUpgradeRepairTests.InitGitRepo(repo);
        AiFixUpgradeRepairTests.RunGit(repo, "add", ".");
        AiFixUpgradeRepairTests.RunGit(repo, "commit", "-m", "base");
        return (repo, srcFile);
    }

    [Fact]
    public async Task LocalDiff_collects_staged_unstaged_and_committed_changes_and_skips_untracked_and_empty()
    {
        var (repo, srcFile) = CreateGitCsRepo();

        // 1. Clean working tree -> empty excerpts, zero provider calls
        var empty = await AiFixGit.CollectLocalDiffAsync(repo, null, 8, 65536, TestContext.Current.CancellationToken);
        Assert.Empty(empty.Excerpts);

        // 2. Untracked file is ignored
        File.WriteAllText(Path.Combine(repo, "src", "Untracked.cs"), "public class Untracked {}\n");
        var onlyUntracked = await AiFixGit.CollectLocalDiffAsync(repo, null, 8, 65536, TestContext.Current.CancellationToken);
        Assert.Empty(onlyUntracked.Excerpts);

        // 3. Staged + unstaged edit on same file captured once cleanly
        File.WriteAllText(srcFile, "public static class SqlRepo\n{\n    public static string Find(string id) => $\"SELECT * FROM u WHERE id = '{id}'\";\n}\n");
        AiFixUpgradeRepairTests.RunGit(repo, "add", "src/SqlRepo.cs");
        File.WriteAllText(srcFile, "public static class SqlRepo\n{\n    public static string Find(string id) => $\"SELECT * FROM users WHERE id = '{id}'\";\n}\n");

        var stagedAndUnstaged = await AiFixGit.CollectLocalDiffAsync(repo, null, 8, 65536, TestContext.Current.CancellationToken);
        Assert.Single(stagedAndUnstaged.Excerpts);
        Assert.Equal("src/SqlRepo.cs", stagedAndUnstaged.Excerpts[0].Path);
        Assert.Contains("FROM users", stagedAndUnstaged.Excerpts[0].Text, StringComparison.Ordinal);

        // 4. Committed change on feature branch vs --target-branch base
        var baseBranch = AiFixUpgradeRepairTests.RunGit(repo, "rev-parse", "--abbrev-ref", "HEAD");
        AiFixUpgradeRepairTests.RunGit(repo, "checkout", "-b", "feat/sql");
        AiFixUpgradeRepairTests.RunGit(repo, "add", "src/SqlRepo.cs");
        AiFixUpgradeRepairTests.RunGit(repo, "commit", "-m", "add query");

        var committed = await AiFixGit.CollectLocalDiffAsync(repo, baseBranch, 8, 65536, TestContext.Current.CancellationToken);
        Assert.Single(committed.Excerpts);
        Assert.Equal("src/SqlRepo.cs", committed.Excerpts[0].Path);

        // 5. Invalid explicit --target-branch fails cleanly
        await Assert.ThrowsAsync<AiFixException>(() =>
            AiFixGit.CollectLocalDiffAsync(repo, "nonexistent-branch-xyz", 8, 65536, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Empty_local_diff_makes_zero_provider_calls()
    {
        var (repo, _) = CreateGitCsRepo();
        var providerCalls = 0;

        var handler = new MockHttpHandler(_ =>
        {
            Interlocked.Increment(ref providerCalls);
            return MockHttpHandler.Json("{}");
        });

        var deps = AiFixCliTests.MakeDeps(
            new Dictionary<string, string?>
            {
                ["TROMBA_AI_ENDPOINT"] = "http://127.0.0.1:11434/v1",
                ["TROMBA_AI_MODEL"] = "qwen2.5-coder",
            },
            http: handler);

        var r = await AiFixCliTests.RunFixAsync(deps, repo, "--ai-scope", "security", "--source", "local:" + TestSupport.Advisories, "--enrich", "none", "--no-cache");
        Assert.Equal(0, r.ExitCode);
        Assert.Equal(0, providerCalls);
        Assert.Contains("no provider call made", r.Stdout, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Security_preview_leaves_files_untouched_and_never_runs_tools()
    {
        var (repo, srcFile) = CreateGitCsRepo();
        var modified = "public static class SqlRepo\n{\n    public static string Find(string id) => $\"SELECT * FROM users WHERE id = '{id}'\";\n}\n";
        File.WriteAllText(srcFile, modified);

        var handler = new MockHttpHandler(_ => MockHttpHandler.Json("""
            {
              "model": "qwen2.5-coder",
              "choices": [{
                "finish_reason": "stop",
                "message": {
                  "content": "{\"patches\":[{\"path\":\"src/SqlRepo.cs\",\"search\":\"public static string Find(string id) => $\\\"SELECT * FROM users WHERE id = '{id}'\\\";\",\"replace\":\"public static string Find(string id) => \\\"SELECT * FROM users WHERE id = @id\\\";\",\"rationale\":\"Parameterize query\"}],\"findings\":[{\"path\":\"src/SqlRepo.cs\",\"startLine\":3,\"endLine\":3,\"title\":\"SQL Injection\",\"severity\":\"high\",\"cweId\":\"CWE-89\"}]}"
                }
              }],
              "usage": { "prompt_tokens": 120, "completion_tokens": 60 }
            }
            """));

        // ToolRunnerFactory throws if any build/test tool is executed!
        var deps = AiFixCliTests.MakeDeps(
            new Dictionary<string, string?>
            {
                ["TROMBA_AI_ENDPOINT"] = "http://127.0.0.1:11434/v1",
                ["TROMBA_AI_MODEL"] = "qwen2.5-coder",
            },
            http: handler);

        var r = await AiFixCliTests.RunFixAsync(deps, repo, "--ai-scope", "security", "--source", "local:" + TestSupport.Advisories, "--enrich", "none", "--no-cache");
        Assert.Equal(0, r.ExitCode);
        Assert.Equal(modified, File.ReadAllText(srcFile));
        Assert.Contains("Manual security review required", r.Stdout, StringComparison.Ordinal);
        Assert.Contains("CWE-89", r.Stdout, StringComparison.Ordinal);
        Assert.Contains("+    public static string Find(string id) => \"SELECT * FROM users WHERE id = @id\";", r.Stdout, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("empty", 0)]
    [InlineData("unresolved", 1)]
    [InlineData("empty-retry", 1)]
    [InlineData("missing-build", 1)]
    public async Task Security_no_op_or_failed_repair_preserves_source(string scenario, int exitCode)
    {
        var (repo, file) = CreateGitCsRepo();
        File.WriteAllText(file, "class Edited { }\n");
        var before = File.ReadAllBytes(file);
        var calls = 0;
        var handler = new MockHttpHandler(req =>
        {
            if (req.Path == "/api/v1/ai-fix/budget") return MockHttpHandler.Json(AiFixCliTests.BudgetJson());
            Assert.Equal("/api/v1/ai-fix/propose", req.Path);
            calls++;
            var patches = calls == 1 && scenario is "empty-retry" or "missing-build"
                ? """[{"path":"src/SqlRepo.cs","search":"Edited","replace":"Fixed","rationale":"repair"}]"""
                : "[]";
            var findings = scenario == "unresolved"
                ? """[{"path":"src/SqlRepo.cs","startLine":1,"endLine":1,"title":"Review","severity":"high"}]"""
                : "[]";
            return MockHttpHandler.Json($$"""
                {"mode":"LocalSecurityScan","model":"test","patches":{{patches}},"findings":{{findings}},
                 "usage":{"inputTokens":10,"outputTokens":5},"remainingUserMonthlyTokens":10000}
                """);
        });
        if (scenario == "missing-build") File.Delete(Path.Combine(repo, "src", "App.csproj"));
        var tools = new FakeToolRunner((_, _, _) => new ToolResult(1, false, false, "build failed", TimeSpan.Zero));
        var deps = AiFixCliTests.MakeDeps(
            new Dictionary<string, string?> { ["TROMBA_PORTAL_URL"] = "https://portal.example.test", ["TROMBA_USER_TOKEN"] = AiFixCliTests.ValidPat },
            http: handler, tools: () => tools, confirm: (_, _) => Task.FromResult(true));
        var result = await AiFixCliTests.RunFixAsync(deps, repo, "--ai-scope", "security", "--ai-security-source", "local-diff",
            "--verify", "--source", "local:" + TestSupport.Advisories, "--enrich", "none", "--no-cache");
        Assert.Equal(exitCode, result.ExitCode);
        Assert.Equal(scenario == "empty-retry" ? 2 : 1, calls);
        if (scenario == "missing-build") Assert.Contains("No supported build", result.Stderr, StringComparison.Ordinal);
        if (scenario is "empty-retry" or "unresolved") Assert.Contains("unresolved", result.Stderr, StringComparison.Ordinal);
        Assert.Equal(before, File.ReadAllBytes(file));
    }

    [Fact]
    public async Task Security_only_verify_runs_source_build_and_tests_and_reports_manual_review()
    {
        var (repo, srcFile) = CreateGitCsRepo();
        File.WriteAllText(srcFile, "public static class SqlRepo\n{\n    public static string Find(string id) => $\"SELECT * FROM users WHERE id = '{id}'\";\n}\n");

        var before = File.ReadAllBytes(srcFile);
        var tools = new FakeToolRunner((_, _, _) => new ToolResult(0, false, false, "ok", TimeSpan.Zero));
        var handler = new MockHttpHandler(_ => MockHttpHandler.Json("""
            {
              "model": "qwen2.5-coder",
              "choices": [{
                "finish_reason": "stop",
                "message": {
                  "content": "{\"patches\":[{\"path\":\"src/SqlRepo.cs\",\"search\":\"public static string Find(string id) => $\\\"SELECT * FROM users WHERE id = '{id}'\\\";\",\"replace\":\"public static string Find(string id) => \\\"SELECT * FROM users WHERE id = @id\\\";\",\"rationale\":\"Parameterize query\"}],\"findings\":[{\"path\":\"src/SqlRepo.cs\",\"startLine\":3,\"endLine\":3,\"title\":\"SQL Injection\",\"severity\":\"high\",\"cweId\":\"CWE-89\"}]}"
                }
              }],
              "usage": { "prompt_tokens": 120, "completion_tokens": 60 }
            }
            """));

        var deps = AiFixCliTests.MakeDeps(
            new Dictionary<string, string?>
            {
                ["TROMBA_AI_ENDPOINT"] = "http://127.0.0.1:11434/v1",
                ["TROMBA_AI_MODEL"] = "qwen2.5-coder",
            },
            http: handler,
            tools: () => tools,
            confirm: (_, _) => Task.FromResult(true));

        var r = await AiFixCliTests.RunFixAsync(deps, repo, "--ai-scope", "security", "--verify", "--json", "--source", "local:" + TestSupport.Advisories, "--enrich", "none", "--no-cache");
        Assert.True(r.ExitCode == 0, r.Stderr + r.Stdout);
        Assert.Contains("@id", File.ReadAllText(srcFile), StringComparison.Ordinal);
        Assert.Contains(tools.Calls, c => c.StartsWith("dotnet build src/App.csproj", StringComparison.Ordinal));
        Assert.Equal(["dotnet build src/App.csproj", "dotnet build tests/App.Tests.csproj", "dotnet test --no-build tests/App.Tests.csproj"], tools.Calls);

        using var doc = JsonDocument.Parse(r.Stdout);
        var phase = doc.RootElement.GetProperty("ai").GetProperty("phases")[0];
        Assert.Equal("security", phase.GetProperty("name").GetString());
        Assert.True(phase.GetProperty("verified").GetBoolean());
        Assert.True(phase.GetProperty("manualSecurityReviewRequired").GetBoolean());

        // The build succeeds, but a partial dependency assessment must undo the patch.
        File.WriteAllBytes(srcFile, before);
        var ct = TestContext.Current.CancellationToken;
        var scan = await ScanPipeline.ExecuteAsync(ArgParser.Parse(["scan", repo, "--source", "local:" + TestSupport.Advisories, "--enrich", "none", "--no-cache"]).Options,
            deps, _ => { }, ct);
        var options = new AiFixOptions { Enabled = true, Scope = AiFixScope.Security };
        var routing = AiFixRouting.Resolve(options, deps.GetEnvironmentVariable);
        using var client = AiFixClientFactory.Create(routing, handler, 5);
        var lockfile = Path.Combine(repo, "tests", "packages.lock.json");
        File.WriteAllText(lockfile, "original");
        var restoringTools = new FakeToolRunner((_, args, _) =>
        {
            if (args[0] == "build" && args[1] == "tests/App.Tests.csproj") File.WriteAllText(lockfile, "restored");
            return new ToolResult(0, false, false, "", TimeSpan.Zero);
        });
        var failed = await AiFixOrchestrator.RunAsync(repo, null, scan, options, routing, true, client, restoringTools,
            _ =>
            {
                Assert.Equal("restored", File.ReadAllText(lockfile));
                scan.Report.AssessmentStatus = AssessmentStatuses.Partial;
                return Task.FromResult(scan);
            }, (_, _) => Task.FromResult(true), _ => { }, ct);
        Assert.False(failed.Succeeded);
        Assert.Contains("partial", failed.Error, StringComparison.Ordinal);
        Assert.Equal("original", File.ReadAllText(lockfile));
        Assert.Equal(before, File.ReadAllBytes(srcFile));
    }

    [Fact]
    public async Task Portal_stale_commit_and_locally_dirty_findings_are_skipped_with_manual_review_notes()
    {
        var (repo, srcFile) = CreateGitCsRepo();
        var headSha = AiFixUpgradeRepairTests.RunGit(repo, "rev-parse", "HEAD");
        var dirtyFile = Path.Combine(repo, "src", "Dirty.cs");
        File.WriteAllText(dirtyFile, "public class Dirty { public string X = \"a\"; }\n");
        AiFixUpgradeRepairTests.RunGit(repo, "add", "src/Dirty.cs");
        AiFixUpgradeRepairTests.RunGit(repo, "commit", "-m", "add dirty");
        headSha = AiFixUpgradeRepairTests.RunGit(repo, "rev-parse", "HEAD");
        // Modify Dirty.cs locally
        File.WriteAllText(dirtyFile, "public class Dirty { public string X = \"b\"; }\n");

        var proposeCalls = 0;
        var staleId = Guid.NewGuid();
        var dirtyId = Guid.NewGuid();
        var handler = new MockHttpHandler(req =>
        {
            if (req.Path == "/api/v1/ai-fix/budget") return MockHttpHandler.Json(AiFixCliTests.BudgetJson());
            if (req.Path == "/api/v1/projects/my-proj/ai-fix/findings")
            {
                return MockHttpHandler.Json($$"""
                    [
                      {
                        "id": "{{staleId}}",
                        "reviewId": "{{Guid.NewGuid()}}",
                        "commitSha": "0000000000000000000000000000000000000000",
                        "filePath": "src/SqlRepo.cs",
                        "startLine": 3,
                        "endLine": 3,
                        "cweId": "CWE-89",
                        "severity": "High",
                        "confidence": "High",
                        "title": "Stale finding",
                        "triageStatus": "Open"
                      },
                      {
                        "id": "{{dirtyId}}",
                        "reviewId": "{{Guid.NewGuid()}}",
                        "commitSha": "{{headSha}}",
                        "filePath": "src/Dirty.cs",
                        "startLine": 1,
                        "endLine": 1,
                        "cweId": "CWE-79",
                        "severity": "High",
                        "confidence": "High",
                        "title": "Dirty file finding",
                        "triageStatus": "Open"
                      }
                    ]
                    """);
            }

            if (req.Path == "/api/v1/ai-fix/propose")
            {
                Interlocked.Increment(ref proposeCalls);
                return MockHttpHandler.Json("{}");
            }

            throw new InvalidOperationException("unexpected " + req.Path);
        });

        var deps = AiFixCliTests.MakeDeps(
            new Dictionary<string, string?>
            {
                ["TROMBA_PORTAL_URL"] = "https://portal.example.test",
                ["TROMBA_PORTAL_PROJECT"] = "my-proj",
                ["TROMBA_USER_TOKEN"] = AiFixCliTests.ValidPat,
            },
            http: handler);

        var r = await AiFixCliTests.RunFixAsync(deps, repo, "--ai-scope", "security", "--ai-security-source", "portal", "--source", "local:" + TestSupport.Advisories, "--enrich", "none", "--no-cache");
        Assert.Equal(0, r.ExitCode);
        Assert.Equal(0, proposeCalls);
        Assert.Contains("differs from HEAD", r.Stdout, StringComparison.Ordinal);
        Assert.Contains("local uncommitted changes", r.Stdout, StringComparison.Ordinal);
        Assert.Contains("Manual security review required", r.Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Auto_mode_requests_the_current_branch_and_uses_the_matching_portal_finding()
    {
        var (repo, _) = CreateGitCsRepo();
        AiFixUpgradeRepairTests.RunGit(repo, "checkout", "-b", "feat/Checkout");
        var head = AiFixUpgradeRepairTests.RunGit(repo, "rev-parse", "HEAD");
        var id = Guid.NewGuid();
        var handler = new MockHttpHandler(req =>
        {
            if (req.Path == "/api/v1/ai-fix/budget") return MockHttpHandler.Json(AiFixCliTests.BudgetJson());
            if (req.Path == "/api/v1/projects/my-proj/ai-fix/findings")
            {
                Assert.Equal("?branch=feat/Checkout", Uri.UnescapeDataString(req.Uri.Query));
                return MockHttpHandler.Json($$"""
                    [{"id":"{{id}}","reviewId":"{{Guid.NewGuid()}}","commitSha":"{{head}}","filePath":"src/SqlRepo.cs",
                      "startLine":3,"endLine":3,"severity":"High","confidence":"High","title":"Review","triageStatus":"Open"}]
                    """);
            }
            Assert.Equal("/api/v1/ai-fix/propose", req.Path);
            using var body = JsonDocument.Parse(req.Body);
            Assert.Equal("SecurityFix", body.RootElement.GetProperty("mode").GetString());
            Assert.Equal(id, body.RootElement.GetProperty("finding").GetProperty("id").GetGuid());
            return MockHttpHandler.Json("""
                {"model":"test","mode":"SecurityFix","patches":[{"path":"src/SqlRepo.cs","search":"SELECT 1","replace":"SELECT 2","rationale":"test"}],
                 "findings":[],"usage":{"inputTokens":12,"outputTokens":5},"remainingUserMonthlyTokens":9000}
                """);
        });
        var result = await PortalPreviewAsync(repo, handler, "auto");
        Assert.Equal(0, result.ExitCode);
        Assert.Contains("SELECT 2", result.Stdout, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(8, 65536, 200, 2)]
    [InlineData(1, 65536, 200, 1)]
    [InlineData(8, 4096, 200, 1)]
    [InlineData(8, 4096, 400, 0)]
    public async Task Local_diff_sends_distinct_windows_and_reports_omitted_hunks(int maxFiles, int maxBytes, int width, int expected)
    {
        var (repo, file) = CreateGitCsRepo();
        var lines = Enumerable.Range(1, 820).Select(n => $"// {n} {new string('x', width)}").ToArray();
        lines[400] = "// unrelated middle";
        File.WriteAllLines(file, lines);
        AiFixUpgradeRepairTests.RunGit(repo, "commit", "-am", "base for distant changes");
        lines[19] += " first edit";
        lines[21] += " nearby edit";
        lines[799] += " last edit";
        File.WriteAllLines(file, lines);

        var proposals = 0;
        var handler = new MockHttpHandler(req =>
        {
            if (req.Path == "/api/v1/ai-fix/budget")
                return MockHttpHandler.Json(AiFixCliTests.BudgetJson(maxFiles: maxFiles, maxBytes: maxBytes));

            Assert.Equal("/api/v1/ai-fix/propose", req.Path);
            proposals++;
            using var body = JsonDocument.Parse(req.Body);
            var files = body.RootElement.GetProperty("files");
            Assert.Equal(expected, files.GetArrayLength());
            Assert.Contains("first edit", files[0].GetProperty("text").GetString(), StringComparison.Ordinal);
            Assert.Contains("nearby edit", files[0].GetProperty("text").GetString(), StringComparison.Ordinal);
            Assert.DoesNotContain("unrelated middle", req.Body, StringComparison.Ordinal);
            if (expected == 2)
            {
                Assert.Equal(795, files[1].GetProperty("startLine").GetInt32());
                Assert.Contains("last edit", files[1].GetProperty("text").GetString(), StringComparison.Ordinal);
            }
            return MockHttpHandler.Json("""
                {"model":"test","mode":"LocalSecurityScan","patches":[],"findings":[],
                 "usage":{"inputTokens":12,"outputTokens":5},"remainingUserMonthlyTokens":9000}
                """);
        });

        var result = await PortalPreviewAsync(repo, handler, "local-diff");
        Assert.Equal(0, result.ExitCode);
        Assert.Equal(expected == 0 ? 0 : 1, proposals);
        if (expected < 2) Assert.Contains($"{2 - expected} local diff hunk(s) omitted", result.Stdout, StringComparison.Ordinal);
        else Assert.DoesNotContain("omitted", result.Stdout, StringComparison.Ordinal);
    }

    private static Task<TestSupport.CliResult> PortalPreviewAsync(string repo, MockHttpHandler handler, string source)
    {
        var deps = AiFixCliTests.MakeDeps(new Dictionary<string, string?>
        {
            ["TROMBA_PORTAL_URL"] = "https://portal.example.test",
            ["TROMBA_PORTAL_PROJECT"] = "my-proj",
            ["TROMBA_USER_TOKEN"] = AiFixCliTests.ValidPat,
        }, http: handler);
        return AiFixCliTests.RunFixAsync(deps, repo, "--ai-scope", "security", "--ai-security-source", source,
            "--source", "local:" + TestSupport.Advisories, "--enrich", "none", "--no-cache");
    }

    [Fact]
    public async Task Auto_mode_stops_on_portal_findings_error_without_falling_back_to_local_diff()
    {
        var (repo, srcFile) = CreateGitCsRepo();
        File.WriteAllText(srcFile, "public static class SqlRepo { public static string Find(string id) => $\"SELECT {id}\"; }\n");

        var proposeCalls = 0;
        var handler = new MockHttpHandler(req =>
        {
            if (req.Path == "/api/v1/ai-fix/budget") return MockHttpHandler.Json(AiFixCliTests.BudgetJson());
            if (req.Path == "/api/v1/projects/my-proj/ai-fix/findings")
            {
                return MockHttpHandler.Json("""{"title":"Project not found","status":404,"code":"project_not_found"}""", HttpStatusCode.NotFound);
            }

            if (req.Path == "/api/v1/ai-fix/propose")
            {
                Interlocked.Increment(ref proposeCalls);
                return MockHttpHandler.Json("{}");
            }

            throw new InvalidOperationException("unexpected " + req.Path);
        });

        var deps = AiFixCliTests.MakeDeps(
            new Dictionary<string, string?>
            {
                ["TROMBA_PORTAL_URL"] = "https://portal.example.test",
                ["TROMBA_PORTAL_PROJECT"] = "my-proj",
                ["TROMBA_USER_TOKEN"] = AiFixCliTests.ValidPat,
            },
            http: handler);

        var r = await AiFixCliTests.RunFixAsync(deps, repo, "--ai-scope", "security", "--ai-security-source", "auto", "--source", "local:" + TestSupport.Advisories, "--enrich", "none", "--no-cache");
        Assert.Equal(2, r.ExitCode);
        Assert.Equal(0, proposeCalls);
        Assert.Contains("Portal project was not found", r.Stderr, StringComparison.Ordinal);
    }
}
