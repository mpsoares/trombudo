using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Modules.Scanning.Reviews;
using Xunit;

namespace TrombaPortal.IntegrationTests;

public sealed class AiReviewCodeContextTests(WebApplicationFactory<Program> root) : AiReviewFixture(root)
{
    private const string ContextSecret = "Password=context-secret-never-sent;";
    private const string ContextQuote = "private_context_identifier_from_enclosing_method";

    private async Task EnableWithCodeContext(int maxBytes = 16384, int maxEntries = 10, string scope = "AllProdChanges", long monthlyTokens = 2_000_000)
    {
        (await Admin.PutAsJsonAsync(AdminUrl + "/settings", Settings with
        {
            AllowCodeContext = true,
            MaxContextBytes = maxBytes,
            MaxContextEntries = maxEntries,
            MonthlyTokenLimit = monthlyTokens
        })).EnsureSuccessStatusCode();
        (await Admin.PutAsJsonAsync(ProjectUrl, new UpdateProjectAiReviewSettings(
            true, scope, IncludeCodeContext: true))).EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task OptInDefaultsOffAndValidatesLimitsAndPaths()
    {
        await Enable();
        var offConfig = await Pipeline.GetFromJsonAsync<ReviewConfig>(PipelineUrl + "/config");
        Assert.False(offConfig!.CodeContextEnabled);

        var ctx = new ReviewCodeContext("A.cs", "EnclosingMethod", 1, 50, "void Run() {}", "Run");
        var disabledResp = await Pipeline.PostAsJsonAsync(PipelineUrl, Request() with { CodeContext = [ctx] });
        Assert.Equal(HttpStatusCode.BadRequest, disabledResp.StatusCode);
        Assert.Contains("codeContext", await disabledResp.Content.ReadAsStringAsync());

        // Global enabled alone is not enough without project opt-in.
        (await Admin.PutAsJsonAsync(AdminUrl + "/settings", Settings with { AllowCodeContext = true })).EnsureSuccessStatusCode();
        Assert.False((await Pipeline.GetFromJsonAsync<ReviewConfig>(PipelineUrl + "/config"))!.CodeContextEnabled);
        Assert.Equal(HttpStatusCode.BadRequest, (await Pipeline.PostAsJsonAsync(PipelineUrl, Request() with { CodeContext = [ctx] })).StatusCode);

        // Invalid admin bounds rejected.
        Assert.Equal(HttpStatusCode.BadRequest, (await Admin.PutAsJsonAsync(AdminUrl + "/settings",
            Settings with { AllowCodeContext = true, MaxContextBytes = 300_000 })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await Admin.PutAsJsonAsync(AdminUrl + "/settings",
            Settings with { AllowCodeContext = true, MaxContextEntries = 51 })).StatusCode);

        await EnableWithCodeContext(maxBytes: 100, maxEntries: 2);
        var onConfig = await Pipeline.GetFromJsonAsync<ReviewConfig>(PipelineUrl + "/config");
        Assert.True(onConfig!.CodeContextEnabled);
        Assert.Equal(100, onConfig.MaxContextBytes);
        Assert.Equal(2, onConfig.MaxContextEntries);

        foreach (var bad in new[]
        {
            new[] { new ReviewCodeContext("../escape.cs", "SecurityHelper", 1, 5, "code") },
            new[] { new ReviewCodeContext(".env.production", "SecurityHelper", 1, 5, "code") },
            new[] { new ReviewCodeContext("tests/AuthHelper.cs", "SecurityHelper", 1, 5, "code") },
            new[] { new ReviewCodeContext("Other.cs", "EnclosingMethod", 1, 5, "code") },
            new[] { new ReviewCodeContext("A.cs", "UnknownKind", 1, 5, "code") },
            new[] { new ReviewCodeContext("A.cs", "EnclosingMethod", 10, 5, "code") },
            new[] { new ReviewCodeContext("A.cs", "EnclosingMethod", 1, 5, new string('x', 101)) },
            [ctx, ctx with { StartLine = 51, EndLine = 60 }, ctx with { StartLine = 61, EndLine = 70 }]
        })
        {
            var resp = await Pipeline.PostAsJsonAsync(PipelineUrl, Request() with { CodeContext = bad });
            Assert.Equal(HttpStatusCode.BadRequest, resp.StatusCode);
            Assert.Contains("codeContext", await resp.Content.ReadAsStringAsync());
        }
        Assert.Empty(Calls);
    }

    [Fact]
    public async Task ScrubsSecretsWrapsUntrustedRespectsCacheCostAndRestrictsFindingsToChangedLines()
    {
        await EnableWithCodeContext();
        var hunk = "@@ -40,10 +40,11 @@\n context 40\n+ExecuteRawSql(userInput);\n context 42";
        var enclosing = new ReviewCodeContext(
            "src/OrdersController.cs", "EnclosingMethod", 20, 65,
            $"public void Export() {{\n  // {ContextQuote}\n  var cfg = \"{ContextSecret}\";\n  ExecuteRawSql(userInput);\n}}",
            "Export");
        var cls = new ReviewCodeContext(
            "src/OrdersController.cs", "ClassDeclaration", 1, 15,
            "[Authorize]\npublic class OrdersController : ControllerBase {",
            "OrdersController");
        var helper = new ReviewCodeContext(
            "src/Security/AuthHelper.cs", "SecurityHelper", 1, 20,
            "public static class AuthHelper { public static bool CanAccess() => true; }",
            "AuthHelper");

        Respond = _ => Task.FromResult(Answer(JsonSerializer.Serialize(new
        {
            findings = new object[]
            {
                // On helper file not in files[] -> MUST be dropped
                new { filePath = "src/Security/AuthHelper.cs", startLine = 5, endLine = 6, title = "Helper issue", severity = "High", confidence = "High", category = "CodeSecurity", cweId = "CWE-285" },
                // On ClassDeclaration line outside hunk 40..50 -> MUST be dropped
                new { filePath = "src/OrdersController.cs", startLine = 2, endLine = 4, title = "Class header issue", severity = "High", confidence = "High", category = "CodeSecurity", cweId = "CWE-285" },
                // On EnclosingMethod line outside hunk 40..50 -> MUST be dropped
                new { filePath = "src/OrdersController.cs", startLine = 22, endLine = 25, title = "Unchanged method line", severity = "High", confidence = "High", category = "CodeSecurity", cweId = "CWE-89" },
                // On changed diff hunk 40..50 -> MUST be kept, with title leak from codeContext blocked
                new { filePath = "src/OrdersController.cs", startLine = 41, endLine = 42, title = "Leak " + ContextQuote, severity = "Critical", confidence = "High", category = "CodeSecurity", cweId = "CWE-89" }
            }
        })));

        var request = new SubmitPrReviewRequest(
            "AzureDevOps", "feat/ctx", "main", "sha1",
            [new("src/OrdersController.cs", "SecurityHotspot", hunk)],
            "10", "repo",
            Coverage: new(1, 0, 0, 0, 0, 1, 0, CodeContextOmitted: 0),
            CodeContext: [enclosing, cls, helper]);

        var first = await Wait((await Submit(request)).ReviewId);
        Assert.Equal(1, first.FindingsCount);
        Assert.Equal(3, first.CodeContextEntriesIncluded);
        Assert.Equal(0, first.CodeContextEntriesOmitted);
        Assert.True(first.CodeContextBytes > 0);
        Assert.Equal("Complete", first.CoverageStatus);

        var sent = Calls.Single();
        Assert.DoesNotContain("context-secret-never-sent", sent);
        Assert.Contains("REDACTED_SECRET", sent);
        Assert.Contains("codeContext", sent);
        Assert.Contains("AuthHelper", sent);
        // Verify codeContext sits inside the per-request untrusted delimiter.
        using var doc = JsonDocument.Parse(sent);
        var userContent = doc.RootElement.GetProperty("messages")[1].GetProperty("content").GetString()!;
        var openTag = userContent.Split('\n')[0];
        Assert.StartsWith("<untrusted_diff_", openTag);
        var closeTag = "</" + openTag[1..];
        var ctxIdx = userContent.IndexOf("\"codeContext\"", StringComparison.Ordinal);
        Assert.True(ctxIdx > openTag.Length && ctxIdx < userContent.IndexOf(closeTag, StringComparison.Ordinal));

        // Verify only the finding on the changed hunk was stored and title leak from context was replaced.
        var stored = await Db.Set<AiReviewFinding>().SingleAsync();
        Assert.Equal("src/OrdersController.cs", stored.FilePath);
        Assert.Equal(41, stored.StartLine);
        Assert.Equal("CWE-89", stored.Title);
        Assert.DoesNotContain(ContextQuote, JsonSerializer.Serialize(stored));
        Assert.DoesNotContain(ContextQuote, JsonSerializer.Serialize(first));

        // Identical diff + context -> cache hit.
        var hit = await Wait((await Submit(request with { CommitSha = "sha2" }, HttpStatusCode.OK)).ReviewId, "CachedHit");
        Assert.Equal(3, hit.CodeContextEntriesIncluded);
        Assert.Single(Calls);

        // Changed context content -> cache miss (new LLM call).
        var changedCtx = helper with { Content = "public static class AuthHelper { public static bool CanAccess() => false; }" };
        await Wait((await Submit(request with { CommitSha = "sha3", CodeContext = [enclosing, cls, changedCtx] })).ReviewId);
        Assert.Equal(2, Calls.Count);

        // Token cost reservation includes codeContext bytes.
        await EnableWithCodeContext(maxBytes: 16384, maxEntries: 10, monthlyTokens: 4500);
        var bigContext = helper with { Content = new string('a', 6000) };
        var overQuota = await Pipeline.PostAsJsonAsync(PipelineUrl, request with { CodeContext = [bigContext] });
        Assert.Equal(HttpStatusCode.TooManyRequests, overQuota.StatusCode);
        Assert.Contains("ai_review_quota_exceeded", await overQuota.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task ReportsCodeContextOmissionsAndDropsContextForPortalExcludedScopeFiles()
    {
        await EnableWithCodeContext(scope: "HotspotsAndDepsOnly");
        var generalFile = new ReviewFile("src/Plain.cs", "General", "@@ -1,3 +1,4 @@\n+plain");
        var hotspotFile = new ReviewFile("src/Auth.cs", "SecurityHotspot", "@@ -10,3 +10,4 @@\n+CheckAuth();");
        var generalCtx = new ReviewCodeContext("src/Plain.cs", "EnclosingMethod", 1, 15, "void PlainHelper() { /* hidden */ }", "PlainHelper");
        var hotspotCtx = new ReviewCodeContext("src/Auth.cs", "EnclosingMethod", 5, 20, "void AuthFlow() { CheckAuth(); }", "AuthFlow");

        var request = new SubmitPrReviewRequest(
            "AzureDevOps", "feat/scope", "main", "sha1",
            [generalFile, hotspotFile],
            "11", "repo",
            Coverage: new(2, 0, 0, 0, 0, 2, 0, CodeContextOmitted: 2),
            CodeContext: [generalCtx, hotspotCtx]);

        var review = await Wait((await Submit(request)).ReviewId);
        Assert.Equal(1, review.FilesReviewed);
        Assert.Equal(1, review.CodeContextEntriesIncluded);
        Assert.Equal(3, review.CodeContextEntriesOmitted); // 2 CLI omitted + 1 dropped with General file
        Assert.Equal("Partial", review.CoverageStatus);
        Assert.DoesNotContain("PlainHelper", Calls.Single());
        Assert.Contains("AuthFlow", Calls.Single());

        // Even when all files are included, CLI codeContextOmitted > 0 marks CoverageStatus = Partial.
        await EnableWithCodeContext(scope: "AllProdChanges");
        var partialByContext = new SubmitPrReviewRequest(
            "AzureDevOps", "feat/ctx-omit", "main", "sha2",
            [hotspotFile], "12", "repo",
            Coverage: new(1, 0, 0, 0, 0, 1, 0, CodeContextOmitted: 1),
            CodeContext: [hotspotCtx]);
        var partial = await Wait((await Submit(partialByContext)).ReviewId);
        Assert.Equal(1, partial.CodeContextEntriesIncluded);
        Assert.Equal(1, partial.CodeContextEntriesOmitted);
        Assert.Equal("Partial", partial.CoverageStatus);
    }
}
