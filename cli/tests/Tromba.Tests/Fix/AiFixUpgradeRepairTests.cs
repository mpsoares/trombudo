using System.Diagnostics;
using System.Text;
using Tromba.Cli;
using Tromba.Fix;
using Tromba.Model;
using Tromba.Scanning;

namespace Tromba.Tests.Fix;

public sealed class AiFixUpgradeRepairTests
{
    private sealed class FakeToolRunner(Func<string, IReadOnlyList<string>, string, CancellationToken, ToolResult> onRun) : IToolRunner
    {
        public List<string> Calls { get; } = [];

        public Task<ToolResult> RunAsync(string tool, IReadOnlyList<string> args, string workingDirectory, TimeSpan timeout, CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            Calls.Add(tool + " " + string.Join(' ', args));
            return Task.FromResult(onRun(tool, args, workingDirectory, ct));
        }
    }

    private static (string Repo, string Adv, string CsprojPath, string ProgramPath) CreateNugetUpgradeRepo(bool withTests = true, bool withBomCrlf = false)
    {
        var root = TestSupport.NewTempDir();
        var repo = Path.Combine(root, "repo");
        var adv = Path.Combine(root, "adv");
        Directory.CreateDirectory(Path.Combine(repo, "App", "obj"));
        Directory.CreateDirectory(adv);

        var csprojPath = Path.Combine(repo, "App", "App.csproj");
        File.WriteAllText(csprojPath, """
            <Project Sdk="Microsoft.NET.Sdk">
              <PropertyGroup>
                <TargetFramework>net10.0</TargetFramework>
              </PropertyGroup>
              <ItemGroup>
                <PackageReference Include="LibA" Version="1.0.0" />
              </ItemGroup>
            </Project>
            """);

        File.WriteAllText(Path.Combine(repo, "App", "obj", "project.assets.json"), """
            {
              "version": 3,
              "targets": {
                "net10.0": {
                  "LibA/1.0.0": { "type": "package" }
                }
              },
              "libraries": {
                "LibA/1.0.0": { "type": "package", "path": "liba/1.0.0" }
              },
              "projectFileDependencyGroups": {
                "net10.0": [ "LibA >= 1.0.0" ]
              },
              "project": {
                "version": "1.0.0",
                "frameworks": {
                  "net10.0": {
                    "targetAlias": "net10.0",
                    "dependencies": {
                      "LibA": { "target": "Package", "version": "[1.0.0, )" }
                    }
                  }
                }
              }
            }
            """);

        var programPath = Path.Combine(repo, "App", "Program.cs");
        if (withBomCrlf)
        {
            var content = "using System;\r\npublic static class Program\r\n{\r\n    public static void Main() => LibA.OldCall();\r\n}\r\n";
            File.WriteAllBytes(programPath, [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(content)]);
        }
        else
        {
            File.WriteAllText(programPath, "using System;\npublic static class Program\n{\n    public static void Main() => LibA.OldCall();\n}\n");
        }

        if (withTests)
        {
            Directory.CreateDirectory(Path.Combine(repo, "App.Tests"));
            File.WriteAllText(Path.Combine(repo, "App.Tests", "App.Tests.csproj"), """
                <Project Sdk="Microsoft.NET.Sdk">
                  <PropertyGroup>
                    <TargetFramework>net10.0</TargetFramework>
                    <IsTestProject>true</IsTestProject>
                  </PropertyGroup>
                </Project>
                """);
        }

        File.WriteAllText(Path.Combine(adv, "GHSA-liba-0001.json"), """
            {
              "id": "GHSA-liba-0001",
              "summary": "Vuln in LibA",
              "severity": [{ "type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }],
              "affected": [{
                "package": { "ecosystem": "NuGet", "name": "LibA" },
                "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }, { "fixed": "1.2.0" }] }]
              }]
            }
            """);

        return (repo, adv, csprojPath, programPath);
    }

    private static void UpdateAssetsToFixed(string repo)
    {
        File.WriteAllText(Path.Combine(repo, "App", "obj", "project.assets.json"), """
            {
              "version": 3,
              "targets": {
                "net10.0": {
                  "LibA/1.2.0": { "type": "package" }
                }
              },
              "libraries": {
                "LibA/1.2.0": { "type": "package", "path": "liba/1.2.0" }
              },
              "projectFileDependencyGroups": {
                "net10.0": [ "LibA >= 1.2.0" ]
              },
              "project": {
                "version": "1.0.0",
                "frameworks": {
                  "net10.0": {
                    "targetAlias": "net10.0",
                    "dependencies": {
                      "LibA": { "target": "Package", "version": "[1.2.0, )" }
                    }
                  }
                }
              }
            }
            """);
    }

    private static Dictionary<string, byte[]> SnapshotTree(string root) =>
        Directory.GetFiles(root, "*", SearchOption.AllDirectories)
            .Where(f => !f.Contains(Path.DirectorySeparatorChar + ".git" + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
            .ToDictionary(f => Path.GetRelativePath(root, f), File.ReadAllBytes, StringComparer.OrdinalIgnoreCase);

    private static void AssertSameBytes(Dictionary<string, byte[]> expected, string root)
    {
        var actual = SnapshotTree(root);
        Assert.Equal(expected.Keys.OrderBy(x => x, StringComparer.Ordinal), actual.Keys.OrderBy(x => x, StringComparer.Ordinal));
        foreach (var (k, v) in expected)
        {
            Assert.True(v.AsSpan().SequenceEqual(actual[k]), $"File {k} was not restored byte-for-byte");
        }
    }

    [Theory]
    [InlineData("App/App.csproj", false)]
    [InlineData("package.json", false)]
    [InlineData("package-lock.json", false)]
    [InlineData("Directory.Packages.props", false)]
    [InlineData(".env", false)]
    [InlineData(".env.local", false)]
    [InlineData(".github/workflows/ci.yml", false)]
    [InlineData(".tromba/config.yaml", false)]
    [InlineData("../outside.cs", false)]
    [InlineData("README.md", false)]
    [InlineData("scripts/deploy.sh", false)]
    [InlineData("src/Missing.cs", false)]
    [InlineData("src/App.cs", true)]
    [InlineData("src/App.ts", true)]
    [InlineData("src/App.tsx", true)]
    [InlineData("src/App.mjs", true)]
    [InlineData("src/View.razor", true)]
    [InlineData("src/Page.cshtml", true)]
    [InlineData("src/Comp.vue", true)]
    public void PatchGuard_enforces_expanded_allowlist_and_blocks_manifests_secrets_ci_and_traversal(string relPath, bool expected)
    {
        var repo = TestSupport.NewTempDir();
        if (!relPath.Contains("..", StringComparison.Ordinal) && relPath != "src/Missing.cs")
        {
            var full = Path.Combine(repo, relPath.Replace('/', Path.DirectorySeparatorChar));
            Directory.CreateDirectory(Path.GetDirectoryName(full)!);
            File.WriteAllText(full, "// content\n");
        }

        var ok = AiFixPatchGuard.IsAllowedSourcePath(repo, relPath, out _, out _);
        Assert.Equal(expected, ok);
    }

    [Fact]
    public void PatchGuard_rejects_ambiguous_anchors_overlapping_edits_redaction_markers_and_cumulative_limits()
    {
        var repo = TestSupport.NewTempDir();
        var src = Path.Combine(repo, "src", "App.cs");
        Directory.CreateDirectory(Path.GetDirectoryName(src)!);
        File.WriteAllText(src, "var a = 1;\nvar b = 2;\nvar a = 1;\n");
        var excerpt = new AiFixFileExcerptDto("src/App.cs", 1, "var a = 1;\nvar b = 2;\nvar a = 1;");

        // Ambiguous anchor (2 matches)
        Assert.False(AiFixPatchGuard.TryValidatePatches(
            repo, [new AiFixPatchItem("src/App.cs", "var a = 1;", "var a = 9;", "r")], [excerpt], [], 0, 8, 400, out _, out var err1));
        Assert.Contains("ambiguous", err1, StringComparison.OrdinalIgnoreCase);

        // Anchor not in submitted excerpt
        Assert.False(AiFixPatchGuard.TryValidatePatches(
            repo, [new AiFixPatchItem("src/App.cs", "var b = 2;", "var b = 3;", "r")], [new AiFixFileExcerptDto("src/App.cs", 1, "var a = 1;")], [], 0, 8, 400, out _, out var err2));
        Assert.Contains("submitted excerpt", err2, StringComparison.OrdinalIgnoreCase);

        // Overlapping edits in same file
        Assert.False(AiFixPatchGuard.TryValidatePatches(
            repo,
            [
                new AiFixPatchItem("src/App.cs", "var a = 1;\nvar b = 2;", "var x = 1;", "r1"),
                new AiFixPatchItem("src/App.cs", "var b = 2;", "var b = 3;", "r2"),
            ],
            [excerpt], [], 0, 8, 400, out _, out var err3));
        Assert.Contains("overlapping", err3, StringComparison.OrdinalIgnoreCase);

        // Redaction marker in replacement
        Assert.False(AiFixPatchGuard.TryValidatePatches(
            repo, [new AiFixPatchItem("src/App.cs", "var b = 2;", "var b = \"[REDACTED_SECRET]\";", "r")], [excerpt], [], 0, 8, 400, out _, out var err4));
        Assert.Contains("[REDACTED_SECRET]", err4, StringComparison.Ordinal);

        // Cumulative file limit exceeded
        var touched = Enumerable.Range(1, 8).Select(i => $"src/F{i}.cs").ToHashSet(StringComparer.Ordinal);
        Assert.False(AiFixPatchGuard.TryValidatePatches(
            repo, [new AiFixPatchItem("src/App.cs", "var b = 2;", "var b = 3;", "r")], [excerpt], touched, 0, 8, 400, out _, out var err5));
        Assert.Contains("distinct file", err5, StringComparison.OrdinalIgnoreCase);

        // Cumulative line limit exceeded
        Assert.False(AiFixPatchGuard.TryValidatePatches(
            repo, [new AiFixPatchItem("src/App.cs", "var b = 2;", "var b = 3;", "r")], [excerpt], [], 399, 8, 400, out _, out var err6));
        Assert.Contains("400 changed lines", err6, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Restore_failure_stops_without_calling_AI_and_rolls_back_byte_for_byte()
    {
        var (repo, adv, _, _) = CreateNugetUpgradeRepo();
        var before = SnapshotTree(repo);
        var proposeCalls = 0;

        var handler = new MockHttpHandler(req =>
        {
            if (req.Path == "/api/v1/ai-fix/budget") return MockHttpHandler.Json(AiFixCliTests.BudgetJson());
            if (req.Path == "/api/v1/ai-fix/propose")
            {
                Interlocked.Increment(ref proposeCalls);
                return MockHttpHandler.Json("{}");
            }

            throw new InvalidOperationException("unexpected " + req.Path);
        });

        var secret = "ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD";
        var tools = new FakeToolRunner((tool, args, _, _) =>
            args[0] == "restore"
                ? new ToolResult(1, false, false, $"error NU1605: Detected package downgrade\nAuth header: {secret}", TimeSpan.Zero)
                : new ToolResult(0, false, false, "", TimeSpan.Zero));

        var deps = AiFixCliTests.MakeDeps(
            new Dictionary<string, string?>
            {
                ["TROMBA_PORTAL_URL"] = "https://portal.example.test",
                ["TROMBA_USER_TOKEN"] = AiFixCliTests.ValidPat,
            },
            http: handler,
            tools: () => tools,
            confirm: (_, _) => Task.FromResult(true));

        var r = await AiFixCliTests.RunFixAsync(deps, repo, "--ai", "--verify", "--source", "local:" + adv, "--enrich", "none", "--no-cache");
        Assert.Equal(1, r.ExitCode);
        Assert.Equal(0, proposeCalls);
        Assert.Contains("restore/install failures stop", r.Stderr, StringComparison.Ordinal);
        Assert.Contains("  | error NU1605: Detected package downgrade", r.Stderr, StringComparison.Ordinal);
        Assert.DoesNotContain(secret, r.Stderr, StringComparison.Ordinal);
        Assert.Contains("[REDACTED_SECRET]", r.Stderr, StringComparison.Ordinal);
        AssertSameBytes(before, repo);
    }

    [Fact]
    public async Task Build_failure_triggers_AI_repair_approval_verification_and_preserves_bom_crlf()
    {
        var (repo, adv, csprojPath, programPath) = CreateNugetUpgradeRepo(withTests: true, withBomCrlf: true);
        var approvals = new List<AiFixApprovalRequest>();

        var handler = new MockHttpHandler(req =>
        {
            if (req.Path == "/api/v1/ai-fix/budget") return MockHttpHandler.Json(AiFixCliTests.BudgetJson());
            if (req.Path == "/api/v1/ai-fix/propose")
            {
                return MockHttpHandler.Json("""
                    {
                      "model": "gpt-4.1-mini",
                      "mode": "UpgradeRepair",
                      "patches": [
                        {
                          "path": "App/Program.cs",
                          "search": "    public static void Main() => LibA.OldCall();",
                          "replace": "    public static void Main() => LibA.NewCall();",
                          "rationale": "Update removed LibA.OldCall() to LibA.NewCall()."
                        }
                      ],
                      "findings": [],
                      "usage": { "inputTokens": 250, "outputTokens": 70, "estimatedCostUsd": 0.0001 },
                      "remainingUserMonthlyTokens": 449680
                    }
                    """);
            }

            throw new InvalidOperationException("unexpected " + req.Path);
        });

        var tools = new FakeToolRunner((tool, args, _, _) =>
        {
            if (args[0] == "restore")
            {
                UpdateAssetsToFixed(repo);
                return new ToolResult(0, false, false, "", TimeSpan.Zero);
            }

            if (args[0] == "build")
            {
                var src = File.ReadAllText(programPath);
                return src.Contains("OldCall", StringComparison.Ordinal)
                    ? new ToolResult(1, false, false, "App/Program.cs(4,34): error CS0117: 'LibA' does not contain 'OldCall'", TimeSpan.Zero)
                    : new ToolResult(0, false, false, "", TimeSpan.Zero);
            }

            if (args[0] == "test")
            {
                return new ToolResult(0, false, false, "Passed!", TimeSpan.Zero);
            }

            return new ToolResult(0, false, false, "", TimeSpan.Zero);
        });

        var deps = AiFixCliTests.MakeDeps(
            new Dictionary<string, string?>
            {
                ["TROMBA_PORTAL_URL"] = "https://portal.example.test",
                ["TROMBA_USER_TOKEN"] = AiFixCliTests.ValidPat,
            },
            http: handler,
            tools: () => tools,
            confirm: (req, _) =>
            {
                approvals.Add(req);
                return Task.FromResult(true);
            });

        var r = await AiFixCliTests.RunFixAsync(deps, repo, "--ai", "--verify", "--source", "local:" + adv, "--enrich", "none", "--no-cache");
        Assert.Equal(0, r.ExitCode);
        Assert.Single(approvals);
        Assert.Equal("upgrades", approvals[0].Phase);
        Assert.Contains("NewCall", File.ReadAllText(programPath), StringComparison.Ordinal);
        Assert.Contains("1.2.0", File.ReadAllText(csprojPath), StringComparison.Ordinal);
        Assert.Contains(tools.Calls, c => c.StartsWith("dotnet test", StringComparison.Ordinal));

        // Verify BOM + CRLF preserved on Program.cs
        var rawBytes = File.ReadAllBytes(programPath);
        Assert.Equal(0xEF, rawBytes[0]);
        Assert.Equal(0xBB, rawBytes[1]);
        Assert.Equal(0xBF, rawBytes[2]);
        Assert.Contains("\r\n", Encoding.UTF8.GetString(rawBytes, 3, rawBytes.Length - 3), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Declined_approval_and_retry_exhaustion_roll_back_byte_for_byte()
    {
        var (repo, adv, _, programPath) = CreateNugetUpgradeRepo(withTests: false);
        var before = SnapshotTree(repo);

        var handler = new MockHttpHandler(req =>
        {
            if (req.Path == "/api/v1/ai-fix/budget") return MockHttpHandler.Json(AiFixCliTests.BudgetJson());
            if (req.Path == "/api/v1/ai-fix/propose")
            {
                return MockHttpHandler.Json("""
                    {
                      "model": "gpt-4.1-mini",
                      "mode": "UpgradeRepair",
                      "patches": [{ "path": "App/Program.cs", "search": "LibA.OldCall();", "replace": "LibA.StillBroken();", "rationale": "Try" }],
                      "findings": [],
                      "usage": { "inputTokens": 100, "outputTokens": 40, "estimatedCostUsd": 0.0001 },
                      "remainingUserMonthlyTokens": 449860
                    }
                    """);
            }

            throw new InvalidOperationException("unexpected " + req.Path);
        });

        FakeToolRunner MakeTools() => new((tool, args, _, _) =>
        {
            if (args[0] == "restore")
            {
                UpdateAssetsToFixed(repo);
                return new ToolResult(0, false, false, "", TimeSpan.Zero);
            }

            return new ToolResult(1, false, false, "App/Program.cs(4,34): error CS0117: still broken", TimeSpan.Zero);
        });

        // 1. Declined approval rolls back without writing AI edit
        var depsDecline = AiFixCliTests.MakeDeps(
            new Dictionary<string, string?> { ["TROMBA_PORTAL_URL"] = "https://portal.example.test", ["TROMBA_USER_TOKEN"] = AiFixCliTests.ValidPat },
            http: handler,
            tools: MakeTools,
            confirm: (_, _) => Task.FromResult(false));

        var r1 = await AiFixCliTests.RunFixAsync(depsDecline, repo, "--ai", "--verify", "--source", "local:" + adv, "--enrich", "none", "--no-cache");
        Assert.Equal(1, r1.ExitCode);
        Assert.Contains("declined", r1.Stderr, StringComparison.OrdinalIgnoreCase);
        AssertSameBytes(before, repo);

        // 2. Retry exhaustion rolls back byte-for-byte
        var depsRetry = AiFixCliTests.MakeDeps(
            new Dictionary<string, string?> { ["TROMBA_PORTAL_URL"] = "https://portal.example.test", ["TROMBA_USER_TOKEN"] = AiFixCliTests.ValidPat },
            http: handler,
            tools: MakeTools,
            confirm: (_, _) => Task.FromResult(true));

        var r2 = await AiFixCliTests.RunFixAsync(depsRetry, repo, "--ai", "--verify", "--ai-max-retries", "1", "--source", "local:" + adv, "--enrich", "none", "--no-cache");
        Assert.Equal(1, r2.ExitCode);
        Assert.Contains("1 AI repair attempt", r2.Stderr, StringComparison.Ordinal);
        AssertSameBytes(before, repo);
        Assert.Contains("OldCall", File.ReadAllText(programPath), StringComparison.Ordinal);

        // A save in the editor while the prompt is open must survive the first AI write.
        var depsEdited = AiFixCliTests.MakeDeps(
            new Dictionary<string, string?> { ["TROMBA_PORTAL_URL"] = "https://portal.example.test", ["TROMBA_USER_TOKEN"] = AiFixCliTests.ValidPat },
            http: handler, tools: MakeTools,
            confirm: (_, _) =>
            {
                File.WriteAllText(programPath, "// saved during approval");
                return Task.FromResult(true);
            });
        var edited = await AiFixCliTests.RunFixAsync(depsEdited, repo, "--ai", "--verify", "--source", "local:" + adv, "--enrich", "none", "--no-cache");
        Assert.Equal(1, edited.ExitCode);
        Assert.Contains("changed on disk", edited.Stderr, StringComparison.Ordinal);
        Assert.Equal("// saved during approval", File.ReadAllText(programPath));
    }

    [Theory]
    [InlineData("second-write", "Second.csproj")]
    [InlineData("coverage", "did not assess targeted project")]
    [InlineData("transitive", "new dependency vulnerability")]
    public async Task Upgrade_failure_restores_manifests_and_lockfile(string failure, string expected)
    {
        var (repo, adv, project, _) = CreateNugetUpgradeRepo(withTests: false);
        var ct = TestContext.Current.CancellationToken;
        var scan = await ScanPipeline.ExecuteAsync(
            ArgParser.Parse(["scan", repo, "--source", "local:" + adv, "--enrich", "none", "--no-cache"]).Options,
            AiFixCliTests.MakeDeps(), _ => { }, ct);
        var plan = FixPlanner.Build(scan.Report, scan.Occurrences, new FixOptions(), scan.AllActiveFindings);
        Assert.Single(plan.Files);
        var second = Path.Combine(repo, "Second.csproj");
        var lockfile = Path.Combine(repo, "App", "packages.lock.json");
        File.WriteAllText(lockfile, "original lock");
        if (failure == "second-write")
        {
            File.Copy(project, second);
            var doc = TextDoc.Load("Second.csproj", second);
            doc.Text += "<!-- planned -->";
            plan.Files.Add(doc);
        }

        var before = SnapshotTree(repo);
        // Keep the second file readable but prevent atomic replacement on Windows.
        // On Unix an exclusive handle makes the second pre-write read fail instead.
        using var locked = failure == "second-write"
            ? File.Open(second, FileMode.Open, FileAccess.Read, OperatingSystem.IsWindows() ? FileShare.Read : FileShare.None)
            : null;
        var options = new AiFixOptions { Enabled = true, AiEndpoint = "http://localhost:11434/v1", AiModel = "test" };
        var routing = AiFixRouting.Resolve(options, _ => null);
        using var client = AiFixClientFactory.Create(routing, AiFixCliTests.MakeDeps().HttpHandler, 5);
        var runner = new FakeToolRunner((_, args, _, _) =>
        {
            if (args[0] == "restore") File.WriteAllText(lockfile, "new lock");
            return new ToolResult(0, false, false, "", TimeSpan.Zero);
        });
        var report = await AiFixOrchestrator.RunAsync(repo, plan, scan, options, routing, true, client, runner,
            _ =>
            {
                scan.Report.Findings.Clear();
                scan.AllActiveFindings.Clear();
                if (failure == "coverage") scan.Report.Coverage.Items.Clear();
                else scan.AllActiveFindings.Add(new Finding
                {
                    Package = new FindingPackage { Ecosystem = Ecosystems.NuGet, Name = "Other", ResolvedVersion = "1.0.0" },
                    DependencyContext = new FindingDependencyContext { Relationship = DependencyRelationships.Transitive },
                    Advisory = new FindingAdvisory { Id = "NEW" },
                    Severity = new SeverityInfo { Normalized = Severities.High },
                });
                return Task.FromResult(scan);
            }, (_, _) => Task.FromResult(true), _ => { }, ct);

        locked?.Dispose();
        Assert.False(report.Succeeded);
        Assert.Contains(expected, report.Error, StringComparison.OrdinalIgnoreCase);
        Assert.True(Assert.Single(report.Phases).RolledBack);
        AssertSameBytes(before, repo);
    }

    [Fact]
    public async Task Missing_tests_fail_when_required_and_are_reported_when_optional()
    {
        var (repo, adv, _, _) = CreateNugetUpgradeRepo(withTests: false);
        var before = SnapshotTree(repo);
        var deps = AiFixCliTests.MakeDeps(
            new Dictionary<string, string?> { ["TROMBA_AI_ENDPOINT"] = "http://localhost:11434/v1", ["TROMBA_AI_MODEL"] = "test" },
            tools: () => new FakeToolRunner((_, args, _, _) =>
            {
                if (args[0] == "restore") UpdateAssetsToFixed(repo);
                return new ToolResult(0, false, false, "", TimeSpan.Zero);
            }));
        string[] args = [repo, "--ai", "--verify", "--source", "local:" + adv, "--enrich", "none", "--no-cache"];
        var required = await AiFixCliTests.RunFixAsync(deps, [.. args, "--ai-run-tests"]);
        Assert.Equal(1, required.ExitCode);
        Assert.Contains("no test projects", required.Stderr, StringComparison.Ordinal);
        AssertSameBytes(before, repo);

        var optional = await AiFixCliTests.RunFixAsync(deps, args);
        Assert.Equal(0, optional.ExitCode);
        Assert.Contains("[skipped] tests (none detected)", optional.Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Failed_tests_failed_rescan_and_cancellation_roll_back_byte_for_byte()
    {
        var (repo, adv, _, programPath) = CreateNugetUpgradeRepo(withTests: true);
        var before = SnapshotTree(repo);

        var handler = new MockHttpHandler(req =>
        {
            if (req.Path == "/api/v1/ai-fix/budget") return MockHttpHandler.Json(AiFixCliTests.BudgetJson());
            if (req.Path == "/api/v1/ai-fix/propose")
            {
                return MockHttpHandler.Json("""
                    {
                      "model": "gpt-4.1-mini",
                      "mode": "UpgradeRepair",
                      "patches": [{ "path": "App/Program.cs", "search": "LibA.OldCall();", "replace": "LibA.NewCall();", "rationale": "Fix" }],
                      "findings": [],
                      "usage": { "inputTokens": 100, "outputTokens": 40, "estimatedCostUsd": 0.0001 },
                      "remainingUserMonthlyTokens": 449860
                    }
                    """);
            }

            throw new InvalidOperationException("unexpected " + req.Path);
        });

        // 1. Failing tests with --ai-max-retries 0 rolls back
        var depsFailTest = AiFixCliTests.MakeDeps(
            new Dictionary<string, string?> { ["TROMBA_PORTAL_URL"] = "https://portal.example.test", ["TROMBA_USER_TOKEN"] = AiFixCliTests.ValidPat },
            http: handler,
            tools: () => new FakeToolRunner((_, args, _, _) =>
            {
                if (args[0] == "restore") { UpdateAssetsToFixed(repo); return new ToolResult(0, false, false, "", TimeSpan.Zero); }
                if (args[0] == "test") return new ToolResult(1, false, false, "Failed! 1 test failed", TimeSpan.Zero);
                return new ToolResult(0, false, false, "", TimeSpan.Zero);
            }),
            confirm: (_, _) => Task.FromResult(true));

        var r1 = await AiFixCliTests.RunFixAsync(depsFailTest, repo, "--ai", "--verify", "--ai-max-retries", "0", "--source", "local:" + adv, "--enrich", "none", "--no-cache");
        Assert.Equal(1, r1.ExitCode);
        AssertSameBytes(before, repo);

        // 2. Failing re-scan (assets still report vulnerable 1.0.0) rolls back
        var depsFailRescan = AiFixCliTests.MakeDeps(
            new Dictionary<string, string?> { ["TROMBA_PORTAL_URL"] = "https://portal.example.test", ["TROMBA_USER_TOKEN"] = AiFixCliTests.ValidPat },
            http: handler,
            tools: () => new FakeToolRunner((_, _, _, _) => new ToolResult(0, false, false, "", TimeSpan.Zero)),
            confirm: (_, _) => Task.FromResult(true));

        var r2 = await AiFixCliTests.RunFixAsync(depsFailRescan, repo, "--ai", "--verify", "--source", "local:" + adv, "--enrich", "none", "--no-cache");
        Assert.Equal(1, r2.ExitCode);
        Assert.Contains("still present", r2.Stderr, StringComparison.OrdinalIgnoreCase);
        AssertSameBytes(before, repo);

        // 3. Cancellation mid-verification rolls back cleanly
        using var cts = new CancellationTokenSource();
        var depsCancel = AiFixCliTests.MakeDeps(
            new Dictionary<string, string?> { ["TROMBA_PORTAL_URL"] = "https://portal.example.test", ["TROMBA_USER_TOKEN"] = AiFixCliTests.ValidPat },
            http: handler,
            tools: () => new FakeToolRunner((_, args, _, ct) =>
            {
                if (args[0] == "restore") { UpdateAssetsToFixed(repo); return new ToolResult(0, false, false, "", TimeSpan.Zero); }
                cts.Cancel();
                ct.ThrowIfCancellationRequested();
                return new ToolResult(0, false, false, "", TimeSpan.Zero);
            }),
            confirm: (_, _) => Task.FromResult(true));

        var stdout = new StringWriter(new StringBuilder());
        var stderr = new StringWriter(new StringBuilder());
        var cancelCode = await Cli.CliApp.RunAsync(
            ["fix", repo, "--ai", "--verify", "--source", "local:" + adv, "--enrich", "none", "--no-cache"],
            stdout, stderr, stdoutIsTerminal: false, depsCancel, cts.Token);
        Assert.Equal(1, cancelCode);
        Assert.Contains("cancelled", stderr.ToString(), StringComparison.OrdinalIgnoreCase);
        AssertSameBytes(before, repo);
        Assert.Contains("OldCall", File.ReadAllText(programPath), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Concurrent_external_edit_is_preserved_and_reported_as_incomplete_rollback()
    {
        var (repo, adv, csprojPath, _) = CreateNugetUpgradeRepo(withTests: false);
        const string externalContent = "<Project><!-- user concurrent edit --></Project>\n";

        var handler = new MockHttpHandler(req =>
            req.Path == "/api/v1/ai-fix/budget"
                ? MockHttpHandler.Json(AiFixCliTests.BudgetJson())
                : throw new InvalidOperationException("unexpected " + req.Path));

        var deps = AiFixCliTests.MakeDeps(
            new Dictionary<string, string?> { ["TROMBA_PORTAL_URL"] = "https://portal.example.test", ["TROMBA_USER_TOKEN"] = AiFixCliTests.ValidPat },
            http: handler,
            tools: () => new FakeToolRunner((_, args, _, _) =>
            {
                // Simulate concurrent external edit to App.csproj while restore runs, then fail restore.
                File.WriteAllText(csprojPath, externalContent);
                return new ToolResult(1, false, false, "NU1101 failed", TimeSpan.Zero);
            }),
            confirm: (_, _) => Task.FromResult(true));

        var r = await AiFixCliTests.RunFixAsync(deps, repo, "--ai", "--verify", "--source", "local:" + adv, "--enrich", "none", "--no-cache");
        Assert.Equal(1, r.ExitCode);
        Assert.Equal(externalContent, File.ReadAllText(csprojPath));
        Assert.Contains("incomplete rollback", r.Stderr, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("App/App.csproj", r.Stderr, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Scope_all_preserves_verified_upgrade_when_security_phase_fails()
    {
        var (repo, adv, csprojPath, programPath) = CreateNugetUpgradeRepo(withTests: false);
        InitGitRepo(repo);

        // Make a tracked security-sensitive local diff so Phase 2 (local-diff) runs and proposes a patch that we decline.
        var secFile = Path.Combine(repo, "App", "Query.cs");
        File.WriteAllText(secFile, "public static class Query { public static string Build(string id) => \"SELECT * FROM t WHERE id = \" + id; }\n");
        RunGit(repo, "add", ".");
        RunGit(repo, "commit", "-m", "initial");
        var originalSec = "public static class Query { public static string Build(string id) => $\"SELECT * FROM t WHERE id = '{id}'\"; }\n";
        File.WriteAllText(secFile, originalSec);

        var handler = new MockHttpHandler(req =>
        {
            if (req.Path == "/api/v1/ai-fix/budget") return MockHttpHandler.Json(AiFixCliTests.BudgetJson());
            if (req.Path == "/api/v1/ai-fix/propose")
            {
                return MockHttpHandler.Json("""
                    {
                      "model": "gpt-4.1-mini",
                      "mode": "LocalSecurityScan",
                      "patches": [
                        {
                          "path": "App/Query.cs",
                          "search": "public static string Build(string id) => $\"SELECT * FROM t WHERE id = '{id}'\";",
                          "replace": "public static string Build(string id) => \"SELECT * FROM t WHERE id = @id\";",
                          "rationale": "Parameterize SQL"
                        }
                      ],
                      "findings": [{ "path": "App/Query.cs", "startLine": 1, "endLine": 1, "title": "SQLi", "severity": "High", "cweId": "CWE-89" }],
                      "usage": { "inputTokens": 120, "outputTokens": 50, "estimatedCostUsd": 0.0001 },
                      "remainingUserMonthlyTokens": 449830
                    }
                    """);
            }

            throw new InvalidOperationException("unexpected " + req.Path);
        });

        var deps = AiFixCliTests.MakeDeps(
            new Dictionary<string, string?> { ["TROMBA_PORTAL_URL"] = "https://portal.example.test", ["TROMBA_USER_TOKEN"] = AiFixCliTests.ValidPat },
            http: handler,
            tools: () => new FakeToolRunner((_, args, _, _) =>
            {
                if (args[0] == "restore") UpdateAssetsToFixed(repo);
                return new ToolResult(0, false, false, "", TimeSpan.Zero);
            }),
            confirm: (req, _) => Task.FromResult(req.Phase != "security")); // decline security phase!

        var r = await AiFixCliTests.RunFixAsync(deps, repo, "--ai-scope", "all", "--ai-security-source", "local-diff", "--verify", "--source", "local:" + adv, "--enrich", "none", "--no-cache");
        Assert.Equal(1, r.ExitCode);
        // Phase 1 verified upgrade stays on disk!
        Assert.Contains("1.2.0", File.ReadAllText(csprojPath), StringComparison.Ordinal);
        // Phase 2 security file stays untouched!
        Assert.Equal(originalSec, File.ReadAllText(secFile));
        Assert.Contains("OldCall", File.ReadAllText(programPath), StringComparison.Ordinal);
    }

    [Fact]
    public void ExtractExcerptsFromDiagnostics_handles_ansi_colors_windows_drive_paths_and_vite_output()
    {
        var repo = TestSupport.NewTempDir();
        var tsx = Path.Combine(repo, "src", "pages", "[id]", "App.tsx");
        var vue = Path.Combine(repo, "src", "Widget.vue");
        Directory.CreateDirectory(Path.GetDirectoryName(tsx)!);
        File.WriteAllText(tsx, "import x from 'pkg';\nexport function App() {\n  return x();\n}\n");
        File.WriteAllText(vue, "<template><div /></template>\n<script setup lang=\"ts\">\nconst n = 1;\n</script>\n");

        // 1. ANSI-colored tsc --pretty output
        var ansiOutput = "\u001b[96msrc/pages/[id]/App.tsx\u001b[0m:\u001b[93m3\u001b[0m:\u001b[93m10\u001b[0m - \u001b[91merror\u001b[0m TS2349: This expression is not callable.";
        var ex1 = AiFixOrchestrator.ExtractExcerptsFromDiagnostics(repo, repo, ansiOutput, 8, 65536);
        Assert.Single(ex1);
        Assert.Equal("src/pages/[id]/App.tsx", ex1[0].Path);

        // 2. Full path with drive letter (Windows) + forward-slash Vite file path
        var absSlash = tsx.Replace('\\', '/');
        var viteOutput = $"[vite:esbuild] Transform failed\nfile: {absSlash}:3:10\nAlso referenced in /src/Widget.vue\n";
        var ex2 = AiFixOrchestrator.ExtractExcerptsFromDiagnostics(repo, repo, viteOutput, 8, 65536);
        Assert.Equal(2, ex2.Count);
        Assert.Contains(ex2, e => e.Path == "src/pages/[id]/App.tsx");
        Assert.Contains(ex2, e => e.Path == "src/Widget.vue");

        // 3. Backslash Windows absolute path with (line,col)
        var msbuildOutput = $"{tsx}(3,10): error TS2349: cannot call";
        var ex3 = AiFixOrchestrator.ExtractExcerptsFromDiagnostics(repo, repo, msbuildOutput, 8, 65536);
        Assert.Single(ex3);
        Assert.Equal("src/pages/[id]/App.tsx", ex3[0].Path);
    }

    internal static void InitGitRepo(string dir)
    {
        RunGit(dir, "init");
        RunGit(dir, "config", "user.email", "dev@example.test");
        RunGit(dir, "config", "user.name", "Dev");
    }

    internal static string RunGit(string dir, params string[] args)
    {
        var psi = new ProcessStartInfo("git")
        {
            WorkingDirectory = dir,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var proc = Process.Start(psi)!;
        var stdout = proc.StandardOutput.ReadToEnd();
        var stderr = proc.StandardError.ReadToEnd();
        proc.WaitForExit();
        Assert.True(proc.ExitCode == 0, $"git {string.Join(' ', args)} failed: {stderr}");
        return stdout.Trim();
    }
}
