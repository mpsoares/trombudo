using System.Net;
using System.Text.Json;
using Tromba.Fix;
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

    [Fact]
    public async Task Security_only_verify_runs_source_build_and_tests_and_reports_manual_review()
    {
        var (repo, srcFile) = CreateGitCsRepo();
        File.WriteAllText(srcFile, "public static class SqlRepo\n{\n    public static string Find(string id) => $\"SELECT * FROM users WHERE id = '{id}'\";\n}\n");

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
        Assert.Equal(0, r.ExitCode);
        Assert.Contains("@id", File.ReadAllText(srcFile), StringComparison.Ordinal);
        Assert.Contains(tools.Calls, c => c.StartsWith("dotnet build src/App.csproj", StringComparison.Ordinal));
        Assert.Contains(tools.Calls, c => c.StartsWith("dotnet test --no-build tests/App.Tests.csproj", StringComparison.Ordinal));

        using var doc = JsonDocument.Parse(r.Stdout);
        var phase = doc.RootElement.GetProperty("ai").GetProperty("phases")[0];
        Assert.Equal("security", phase.GetProperty("name").GetString());
        Assert.True(phase.GetProperty("verified").GetBoolean());
        Assert.True(phase.GetProperty("manualSecurityReviewRequired").GetBoolean());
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
