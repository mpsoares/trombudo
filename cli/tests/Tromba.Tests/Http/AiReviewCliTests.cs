using System.Diagnostics;
using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Tromba.Cli;
using Tromba.Scanning;

namespace Tromba.Tests;

public sealed class AiReviewCliTests : IDisposable
{
    private const string Route = "/api/v1/projects/demo/pr-reviews";
    private const string Key = "test-key-not-for-logs";
    private const string Config = """
        {"enabled":true,"maxDiffBytes":40960,"maxFilesPerReview":15,"scopeMode":"AllProdChanges",
         "componentOverrides":[],"vulnerablePackages":[],"futureField":42}
        """;
    private readonly string _repo = TestSupport.NewTempDir();
    private readonly Dictionary<string, string> _env = new(StringComparer.Ordinal)
    {
        ["TROMBA_PORTAL_URL"] = "https://portal.invalid",
        ["TROMBA_PORTAL_PROJECT"] = "demo",
        ["TROMBA_API_KEY"] = Key,
        ["TROMBA_PORTAL_STRICT"] = "true"
    };
    private readonly List<MockHttpHandler.Request> _requests = [];
    private Func<MockHttpHandler.Request, HttpResponseMessage>? _response;
    private readonly JsonObject _config = JsonNode.Parse(Config)!.AsObject();

    private string Git(params string[] args)
    {
        var info = new ProcessStartInfo("git")
        {
            WorkingDirectory = _repo, CreateNoWindow = true, UseShellExecute = false,
            RedirectStandardOutput = true, RedirectStandardError = true
        };
        foreach (var arg in new[] { "-c", "user.email=tests@example.invalid", "-c", "user.name=Tests", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false" }.Concat(args))
            info.ArgumentList.Add(arg);
        using var process = Process.Start(info)!;
        var output = process.StandardOutput.ReadToEnd();
        var error = process.StandardError.ReadToEnd();
        process.WaitForExit();
        Assert.True(process.ExitCode == 0, error);
        return output.Trim();
    }

    private void Write(string path, string content)
    {
        var file = Path.Combine(_repo, path);
        Directory.CreateDirectory(Path.GetDirectoryName(file)!);
        File.WriteAllText(file, content);
    }

    private void Commit()
    {
        Git("add", "--all");
        Git("commit", "-qm", "test change");
    }

    private void Begin()
    {
        Git("init", "-q", "-b", "main");
        Write("initial.cs", string.Join('\n', Enumerable.Range(1, 25).Select(n => $"line {n}")) + "\n");
        Commit();
        Git("checkout", "-qb", "feature/one");
    }

    private async Task<(int Exit, string Output, string Error)> Run(params string[] args)
    {
        using var handler = new MockHttpHandler(r =>
        {
            _requests.Add(r);
            return _response?.Invoke(r) ?? (r.Method == HttpMethod.Get
                ? MockHttpHandler.Json(_config.ToJsonString())
                : MockHttpHandler.Json("""{"status":"Queued","reviewId":"6824b189-a008-47da-bbe9-8c3d6c5a3310","extra":true}""", HttpStatusCode.Accepted));
        });
        var deps = new ScanDependencies { HttpHandler = handler, GetEnvironmentVariable = key => _env.GetValueOrDefault(key) };
        using var output = new StringWriter();
        using var error = new StringWriter();
        var exit = await CliApp.RunAsync(["ai-review", _repo, .. args], output, error, false, deps, TestContext.Current.CancellationToken);
        Assert.DoesNotContain(Key, error.ToString() + output);
        return (exit, output.ToString(), error.ToString());
    }

    private JsonNode Upload()
    {
        Assert.Equal([Route + "/config", Route], _requests.Select(r => r.Path));
        Assert.All(_requests, r => Assert.Equal(Key, r.Headers["X-Api-Key"]));
        Assert.Equal(HttpMethod.Post, _requests[1].Method);
        return JsonNode.Parse(_requests[1].Body)!;
    }

    [Fact]
    public async Task UsesSourceCommitAndFiveContextLinesAndNeverUploadsWorktreeChanges()
    {
        Begin();
        Git("update-ref", "refs/remotes/origin/trunk", "main");
        var original = File.ReadAllText(Path.Combine(_repo, "initial.cs"));
        Write("initial.cs", original.Replace("line 12", "changed", StringComparison.Ordinal));
        Write("src/new file é.cs", "public class Example {}");
        Commit();
        Write("initial.cs", "uncommitted");
        _env["SYSTEM_PULLREQUEST_TARGETBRANCH"] = "refs/heads/trunk";
        _env["SYSTEM_PULLREQUEST_SOURCEBRANCH"] = "refs/heads/source";
        _env["SYSTEM_PULLREQUEST_SOURCECOMMITID"] = "abc1234";
        _env["SYSTEM_PULLREQUEST_PULLREQUESTID"] = "42";
        _env["BUILD_SOURCEVERSION"] = "merge";
        _env["BUILD_REPOSITORY_ID"] = "repo-id";
        _env["BUILD_REPOSITORY_NAME"] = "repo";

        var run = await Run();
        Assert.Equal(0, run.Exit);
        Assert.Contains("Queued", run.Output);
        Assert.Null(Upload()["coverage"]); // Older portal did not advertise coverage.
        var upload = Upload();
        Assert.Equal("AzureDevOps", (string?)upload["provider"]);
        Assert.Equal("repo-id", (string?)upload["repositoryId"]);
        Assert.Equal("repo", (string?)upload["repositoryName"]);
        Assert.Equal("42", (string?)upload["pullRequestId"]);
        Assert.Equal("refs/heads/trunk", (string?)upload["targetBranch"]);
        Assert.Equal("refs/heads/source", (string?)upload["sourceBranch"]);
        Assert.Equal("abc1234", (string?)upload["commitSha"]);
        var files = upload["files"]!.AsArray();
        Assert.Equal("src/new file é.cs", (string?)files[1]!["path"]);
        var diff = (string)files[0]!["diffHunks"]!;
        Assert.StartsWith("@@ -7,11 +7,11 @@", diff);
        Assert.Contains("+changed", diff);
        Assert.DoesNotContain("line 6", diff);
        Assert.DoesNotContain("uncommitted", diff);
    }

    [Fact]
    public async Task AzureMergeOnlyCheckoutUsesVerifiedParents()
    {
        Begin();
        Write("changed.cs", "committed");
        Commit();
        var source = Git("rev-parse", "HEAD");
        Git("checkout", "--detach", "main");
        Git("merge", "--no-ff", "-m", "synthetic merge", source);
        _env["SYSTEM_PULLREQUEST_TARGETBRANCH"] = "refs/heads/unfetched";
        _env["SYSTEM_PULLREQUEST_PULLREQUESTID"] = "8";
        _env["SYSTEM_PULLREQUEST_SOURCECOMMITID"] = source;
        var run = await Run();
        Assert.Empty(run.Error);
        Assert.Equal(source, (string?)Upload()["commitSha"]);
        Assert.NotEqual(source, Git("rev-parse", "HEAD"));

        _requests.Clear();
        _env["SYSTEM_PULLREQUEST_SOURCECOMMITID"] = "other";
        Assert.Contains("fetchDepth: 0", (await Run()).Error);
        Assert.Single(_requests);
    }

    [Fact]
    public async Task RestrictedScopeRecordsEmptyReviewWithoutGeneralCode()
    {
        Begin();
        _config["supportsReviewCoverage"] = true;
        Write("plain.cs", "ordinary");
        Commit();
        _config["scopeMode"] = "HotspotsAndDepsOnly";
        _response = r => r.Method == HttpMethod.Get ? MockHttpHandler.Json(_config.ToJsonString()) :
            MockHttpHandler.Json("""{"status":"Skipped","warnings":[]}""");
        Assert.Contains("Skipped", (await Run()).Output);
        Assert.Empty(Upload()["files"]!.AsArray());
        Assert.Equal(1, (int)Upload()["coverage"]!["filesOutOfScope"]!);
        Assert.Equal(0, (int)Upload()["coverage"]!["filesEligible"]!);
        Assert.DoesNotContain("ordinary", _requests.Last().Body);
    }

    [Fact]
    public async Task MixedChangesReportCountsWithoutExcludedContent()
    {
        Begin();
        Write("README.md", "excluded documentation");
        Write("binary.dat", "binary\0data");
        Write("tests/Test.cs", "test content");
        Write("plain.cs", "ordinary");
        Write("first.cs", "CheckAuthorization();");
        Write("second.cs", "CheckAuthorization();");
        Commit();
        _config["supportsReviewCoverage"] = true;
        _config["scopeMode"] = "HotspotsAndDepsOnly";
        _config["maxFilesPerReview"] = 1;
        var result = await Run();
        Assert.Empty(result.Error);
        Assert.Contains("6 changed, 4 excluded", result.Output);
        Assert.Contains("2 eligible, 1 submitted, 1 skipped by budget", result.Output);
        var report = Upload()["coverage"]!;
        Assert.Equal(6, (int)report["filesChanged"]!);
        Assert.Equal(2, (int)report["filesEligible"]!);
        foreach (var reason in new[] { "filesUnavailable", "filesFiltered", "filesNonProduction", "filesOutOfScope" })
            Assert.Equal(1, (int)report[reason]!);
        Assert.Equal(0, (int)report["addedPackagesOmitted"]!);
        foreach (var hidden in new[] { "README.md", "binary.dat", "tests/Test.cs", "ordinary", "second.cs" })
            Assert.DoesNotContain(hidden, _requests.Last().Body + result.Output);
    }

    [Fact]
    public async Task NoFilesFitReportsOnlyCountsWhenPortalSupportsIt()
    {
        Begin();
        Write("package.json", """{"dependencies":{"unsubmitted":"1.0"}}""");
        Commit();
        _config["maxDiffBytes"] = 1;
        Assert.Contains("no files fit", (await Run()).Error);
        Assert.Single(_requests);
        _requests.Clear();
        _config["supportsReviewCoverage"] = true;
        _response = r => r.Method == HttpMethod.Get ? MockHttpHandler.Json(_config.ToJsonString()) :
            MockHttpHandler.Json("""{"status":"Skipped","warnings":[]}""");
        var result = await Run();
        Assert.Contains("Skipped", result.Output);
        var upload = Upload();
        Assert.Empty(upload["files"]!.AsArray());
        Assert.Empty(upload["addedPackages"]!.AsArray());
        Assert.Equal(1, (int)upload["coverage"]!["filesEligible"]!);
        Assert.Equal(1, (int)upload["filesSkippedByBudget"]!);
        Assert.DoesNotContain("unsubmitted", _requests.Last().Body);
    }

    [Fact]
    public async Task ReportsTruncatedAddedPackageContext()
    {
        Begin();
        var packages = string.Join(",", Enumerable.Range(1, 502).Select(n => $"\"pkg{n}\":\"1.0\""));
        Write("package.json", "{\"dependencies\":{" + packages + "}}");
        Commit();
        _config["supportsReviewCoverage"] = true;
        await Run();
        var upload = Upload();
        Assert.Equal(500, upload["addedPackages"]!.AsArray().Count);
        Assert.Equal(2, (int)upload["coverage"]!["addedPackagesOmitted"]!);
    }

    [Fact]
    public async Task FiltersComponentsAndArtifactsWithOverridesInBothDirections()
    {
        Begin();
        foreach (var file in new[] { "tests/X.cs", "tools/X.cs", "docs/page.cs", "A.Designer.cs", "migrations/FooModelSnapshot.cs",
            "X.g.cs", "site.min.js", "image.png", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "README.md",
            "dev/index.ts", "forced/X.cs", "specimen/Y.cs", "tests/allowed/Keep.cs", "web/app.spec.ts", "prod.cs" })
            Write(file, "content");
        Write("dev/package.json", """{"devDependencies":{"dev-only":"1"}}""");
        Write("specimen/A.csproj", "<Project><PropertyGroup><IsTestProject>true</IsTestProject></PropertyGroup></Project>");
        Write("forced/App.csproj", "<Project/>");
        Write("tests/allowed/App.csproj", "<Project/>");
        Write("unknown.data", "binary\0data");
        Commit();
        _config["componentOverrides"] = JsonNode.Parse("""
            [{"path":"tests/allowed/App.csproj","classification":"Production"},{"path":"forced/App.csproj","classification":"DevOnly"}]
            """);
        var run = await Run();
        Assert.Empty(run.Error);
        var upload = Upload();
        Assert.Equal(["prod.cs", "tests/allowed/App.csproj", "tests/allowed/Keep.cs"],
            upload["files"]!.AsArray().Select(f => (string?)f!["path"]));
        Assert.Empty(upload["addedPackages"]!.AsArray());
        Assert.Equal(0, (int)upload["filesSkippedByBudget"]!);
    }

    [Fact]
    public async Task PrioritizesContextAndHotspotsThenFitsWholeUtf8Hunks()
    {
        Begin();
        Write("a.cs", "ordinary");
        Write("b.cs", "var input = new HttpClient();");
        Write("c.ts", "import thing from 'vulnerable-lib';");
        Write("d.cs", "using My.Changed.Package;");
        Write("project.csproj", """<Project><ItemGroup><PackageReference Include="My.Changed.Package" Version="2.0" /></ItemGroup></Project>""");
        Write("web/package.json", """{"dependencies":{"fresh":"^1.0.0"},"scripts":{"hidden":"private"}}""");
        Write("z.cs", "var token = '" + new string('é', 500) + "';");
        Commit();
        _config["vulnerablePackages"] = JsonNode.Parse("""[{"ecosystem":"npm","name":"vulnerable-lib"}]""");
        _config["maxFilesPerReview"] = 5;
        _config["maxDiffBytes"] = 900;
        await Run();
        var upload = Upload();
        var files = upload["files"]!.AsArray();
        Assert.Equal(["c.ts", "d.cs", "project.csproj", "web/package.json", "b.cs"], files.Select(f => (string?)f!["path"]));
        Assert.Equal(["ScaLinked", "ScaLinked", "ScaLinked", "ScaLinked", "SecurityHotspot"], files.Select(f => (string?)f!["priorityBucket"]));
        Assert.Equal(2, (int)upload["filesSkippedByBudget"]!);
        Assert.Equal(["fresh", "My.Changed.Package"], upload["addedPackages"]!.AsArray().Select(p => (string?)p!["name"]));

        _requests.Clear();
        _config["maxFilesPerReview"] = 15;
        _config["scopeMode"] = "HotspotsAndDepsOnly";
        await Run();
        upload = Upload();
        Assert.Equal(1, (int)upload["filesSkippedByBudget"]!);
        Assert.DoesNotContain("ordinary", _requests[1].Body);
        Assert.True(upload["files"]!.AsArray().Sum(f => Encoding.UTF8.GetByteCount((string)f!["diffHunks"]!)) <= 900);
    }

    [Fact]
    public async Task ScrubsBeforeUploadAndBudgeting()
    {
        Begin();
        string[] secrets = ["AKIAABCDEFGHIJKLMNOP", "ghp_abcdefghijklmnopqrstuvwxyz", "eyJabcdefgh.aabb.ccdd",
            "Bearer example.value", "Password=example-password;", "AccountKey=example-key",
            "-----BEGIN PRIVATE KEY-----\nprivate-payload\n-----END PRIVATE KEY-----"];
        Write("config.cs", string.Join('\n', secrets) + "\nBearer " + new string('A', 5000));
        Commit();
        _config["maxDiffBytes"] = 1024;
        var run = await Run();
        Assert.Empty(run.Error);
        var diff = (string)Upload()["files"]![0]!["diffHunks"]!;
        Assert.Contains("[REDACTED_SECRET]", diff);
        Assert.DoesNotContain("private-payload", diff);
        foreach (var value in secrets) Assert.DoesNotContain(value, diff + run.Output + run.Error);
    }

    [Theory]
    [InlineData(400)]
    [InlineData(401)]
    [InlineData(403)]
    [InlineData(404)]
    [InlineData(429)]
    [InlineData(500)]
    [InlineData(503)]
    [InlineData(307)]
    public async Task PortalErrorsFailOpenAtEitherStage(int status)
    {
        Begin();
        Write("a.cs", "change");
        Commit();
        foreach (var stage in new[] { HttpMethod.Get, HttpMethod.Post })
        {
            _requests.Clear();
            _response = req => req.Method == stage ? MockHttpHandler.Json(Key, (HttpStatusCode)status) : MockHttpHandler.Json(Config);
            var run = await Run();
            Assert.Equal(0, run.Exit);
            Assert.Contains($"HTTP {status}", run.Error);
            Assert.Equal(stage == HttpMethod.Get ? 1 : 2, _requests.Count);
        }
    }

    [Fact]
    public async Task DisabledInvalidAndUnreachableConfigSendNoCode()
    {
        foreach (var result in new Func<MockHttpHandler.Request, HttpResponseMessage>[]
        {
            _ => MockHttpHandler.Json("""{"enabled":false}"""),
            _ => MockHttpHandler.Json("""{"enabled":true}"""),
            _ => MockHttpHandler.Json("not-json"),
            _ => throw new HttpRequestException(Key),
            _ => throw new TaskCanceledException(Key)
        })
        {
            _response = result;
            var run = await Run();
            Assert.Equal(0, run.Exit);
            Assert.Contains("warning:", run.Error);
        }
        Assert.Equal(5, _requests.Count);
        Assert.All(_requests, r => Assert.Equal(HttpMethod.Get, r.Method));
    }

    [Fact]
    public async Task MissingMergeBaseExplainsFullCheckoutAndDoesNotPost()
    {
        Begin();
        Git("checkout", "--orphan", "unrelated");
        Write("new.cs", "change");
        Commit();
        var run = await Run("--target-branch=main");
        Assert.Equal(0, run.Exit);
        Assert.Contains("fetchDepth: 0", run.Error);
        Assert.Single(_requests);
    }

    [Fact]
    public async Task CodeContextIsOptInExtractsMethodsClassesAndHelpersAndExcludesUnsafeOrUncommitted()
    {
        Git("init", "-q", "-b", "main");
        var controller = string.Join('\n',
        [
            "using System;",
            "",
            "[ApiController]",
            "[Authorize(Roles = \"Admin\")]",
            "public sealed class OrdersController",
            "{",
            "    private readonly string _region = \"eu\";",
            "",
            "    [HttpPost(\"export\")]",
            "    public string ExportOrder(string tenantId)",
            "    {",
            "        var pad1 = 1;",
            "        var pad2 = 2;",
            "        var pad3 = 3;",
            "        var pad4 = 4;",
            "        var pad5 = 5;",
            "        var pad6 = 6;",
            "        var cfg = \"Password=enclosing-secret-value;\";",
            "        var target = tenantId;",
            "        var pad7 = 7;",
            "        var pad8 = 8;",
            "        var pad9 = 9;",
            "        var pad10 = 10;",
            "        var pad11 = 11;",
            "        var pad12 = 12;",
            "        return PermissionGuard.Check(target);",
            "    }",
            "}"
        ]) + "\n";
        Write("src/OrdersController.cs", controller);
        Write("src/Security/PermissionGuard.cs",
            "public static class PermissionGuard\n{\n    private const string Token = \"AKIAABCDEFGHIJKLMNOP\";\n    public static string Check(string id) => id;\n}\n");
        Write("src/Security/UnusedAuthHelper.cs", "public static class UnusedAuthHelper { public static void NeverSent() {} }\n");
        Write("tests/PermissionGuardTests.cs", "public class PermissionGuardTests { void TestPermissionGuard() {} }\n");
        Write(".env.auth", "PermissionGuard=secret-env-value\n");
        Write("docs/security.md", "PermissionGuard docs never sent\n");
        Commit();

        Git("checkout", "-qb", "feature/ctx");
        Write("src/OrdersController.cs", controller.Replace("var target = tenantId;", "var target = tenantId.Trim();", StringComparison.Ordinal));
        Commit();
        // Uncommitted modification must never leak into code context.
        Write("src/Security/PermissionGuard.cs", "public static class PermissionGuard { /* UNCOMMITTED_LEAK */ }\n");

        // Disabled by default: sends no codeContext and omits codeContextOmitted.
        _config["supportsReviewCoverage"] = true;
        var offRun = await Run();
        Assert.Empty(offRun.Error);
        var offUpload = Upload();
        Assert.Null(offUpload["codeContext"]);
        Assert.Null(offUpload["coverage"]!["codeContextOmitted"]);

        // Enabled: extracts EnclosingMethod, ClassDeclaration, and referenced SecurityHelper.
        _requests.Clear();
        _config["codeContextEnabled"] = true;
        _config["maxContextBytes"] = 16384;
        _config["maxContextEntries"] = 10;
        var onRun = await Run();
        Assert.Empty(onRun.Error);
        Assert.Contains("Code context: 3 included, 0 omitted.", onRun.Output);
        var upload = Upload();
        var ctx = upload["codeContext"]!.AsArray();
        Assert.Equal(3, ctx.Count);
        Assert.Equal(0, (int)upload["coverage"]!["codeContextOmitted"]!);

        var method = ctx.Single(c => (string?)c!["kind"] == "EnclosingMethod")!;
        Assert.Equal("src/OrdersController.cs", (string?)method["path"]);
        Assert.Equal("ExportOrder", (string?)method["symbol"]);
        Assert.Contains("[HttpPost(\"export\")]", (string)method["content"]!);
        Assert.Contains("[REDACTED_SECRET]", (string)method["content"]!);
        Assert.DoesNotContain("enclosing-secret-value", (string)method["content"]!);

        var cls = ctx.Single(c => (string?)c!["kind"] == "ClassDeclaration")!;
        Assert.Equal("src/OrdersController.cs", (string?)cls["path"]);
        Assert.Equal("OrdersController", (string?)cls["symbol"]);
        Assert.Contains("[Authorize(Roles = \"Admin\")]", (string)cls["content"]!);
        Assert.DoesNotContain("ExportOrder", (string)cls["content"]!);

        var helper = ctx.Single(c => (string?)c!["kind"] == "SecurityHelper")!;
        Assert.Equal("src/Security/PermissionGuard.cs", (string?)helper["path"]);
        Assert.Contains("[REDACTED_SECRET]", (string)helper["content"]!);
        Assert.DoesNotContain("AKIAABCDEFGHIJKLMNOP", (string)helper["content"]!);
        Assert.DoesNotContain("UNCOMMITTED_LEAK", (string)helper["content"]!);

        var body = _requests[1].Body;
        foreach (var forbidden in new[] { "UnusedAuthHelper", "PermissionGuardTests", ".env.auth", "secret-env-value", "security.md", "UNCOMMITTED_LEAK" })
            Assert.DoesNotContain(forbidden, body);
    }

    [Fact]
    public async Task OversizedAndOverCapCodeContextAreOmittedAndReportedInCoverage()
    {
        Git("init", "-q", "-b", "main");
        var lines = new List<string>
        {
            "[Authorize]",
            "public sealed class BigController",
            "{",
            "    public void HugeMethod(string input)",
            "    {"
        };
        for (var i = 0; i < 20; i++) lines.Add($"        var paddingLine{i} = \"{new string('x', 80)}\";");
        lines.Add("        var target = input;");
        for (var i = 20; i < 30; i++) lines.Add($"        var paddingLine{i} = \"{new string('y', 80)}\";");
        lines.Add("    }");
        lines.Add("}");
        var original = string.Join('\n', lines) + "\n";
        Write("src/BigController.cs", original);
        Commit();

        Git("checkout", "-qb", "feature/big");
        Write("src/BigController.cs", original.Replace("var target = input;", "var target = input.ToUpperInvariant();", StringComparison.Ordinal));
        Commit();

        _config["supportsReviewCoverage"] = true;
        _config["codeContextEnabled"] = true;
        _config["maxContextBytes"] = 250; // Too small for HugeMethod (~2800 bytes), fits ClassDeclaration (~45 bytes)
        _config["maxContextEntries"] = 10;

        var run = await Run();
        Assert.Empty(run.Error);
        Assert.Contains("Code context: 1 included, 1 omitted.", run.Output);
        var upload = Upload();
        var ctx = upload["codeContext"]!.AsArray();
        Assert.Single(ctx);
        Assert.Equal("ClassDeclaration", (string?)ctx[0]!["kind"]);
        Assert.Equal(1, (int)upload["coverage"]!["codeContextOmitted"]!);
        Assert.True(Encoding.UTF8.GetByteCount((string)ctx[0]!["content"]!) <= 250);
    }

    [Fact]
    public async Task HelpAndUsageAreOffline()
    {
        var help = await Run("--help");
        Assert.Equal(0, help.Exit);
        Assert.Contains("fetchDepth: 0", help.Output);
        Assert.Equal(2, (await Run("--timeout", "0")).Exit);
        Assert.Equal(2, (await Run("--unknown")).Exit);
        Assert.Equal(2, (await Run("--target-branch")).Exit);
        Assert.Empty(_requests);
    }

    public void Dispose()
    {
        foreach (var file in Directory.EnumerateFiles(_repo, "*", SearchOption.AllDirectories))
            File.SetAttributes(file, FileAttributes.Normal);
        Directory.Delete(_repo, recursive: true);
    }
}
