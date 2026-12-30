using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Integrations.Services;
using TrombaPortal.Modules.Scanning.Reviews;
using Xunit;

namespace TrombaPortal.IntegrationTests;

public sealed class GitHubPrCommentTests(WebApplicationFactory<Program> root) : GitHubFixture(root)
{
    private Project _project = null!;
    private HttpClient _pipeline = null!;

    private async Task StartAsync(int maxInline = 5, bool allowPublic = false, string target = "Source")
    {
        _project = await ProjectAsync("payments");
        await SeedAsync(new ApiKey
        {
            Id = Guid.NewGuid(), KeyHash = ApiKeyHasher.Hash("gh-key"), KeyPrefix = "ghk", Name = "key", CreatedBy = "tests", ProjectId = _project.Id, CreatedAt = DateTimeOffset.UtcNow
        });
        _pipeline = App.CreateClient();
        _pipeline.DefaultRequestHeaders.Add(AuthHeaders.ApiKey, "gh-key");
        await UseGitHubAsync(CentralRepo);
        await OkAsync(await BindAsync(_project.Id, r => r with { RepositoryId = PaymentsRepo, IssueTarget = target, AllowPublicPrComments = allowPublic }));
        await OkAsync(await Admin.PutAsJsonAsync("/api/v1/admin/ai-review/settings",
            new UpdateAiReviewSettings(true, "https://provider.invalid/v1", Model: "test-model", ApiKey: "fake-llm-key", SnippetRetentionMode: "FlaggedSnippets")));
        await OkAsync(await Admin.PutAsJsonAsync($"/api/v1/projects/{_project.Id}/ai-review/settings",
            new UpdateProjectAiReviewSettings(Enabled: true, StoreFlaggedSnippets: true, PostPrComments: true, MinInlineCommentSeverity: "High", MaxInlineComments: maxInline)));
        // Lines 10 to 12 are new in both files. Line 13 is not.
        GitHub.Files = [.. new[] { "src/Auth.cs", "src/Api.cs" }.Select(f => (JsonNode)new JsonObject
        {
            ["filename"] = f, ["status"] = "modified", ["patch"] = "@@ -9,2 +9,5 @@ class A\n context\n+one\n+two\n+three\n context"
        }), new JsonObject { ["filename"] = "src/Huge.cs", ["status"] = "modified" }];
    }

    private static object Found(string file, int start, int end, string title, string severity = "High", string confidence = "High", string cwe = "CWE-89") =>
        new { filePath = file, startLine = start, endLine = end, title, category = "CodeSecurity", severity, confidence, cweId = cwe, explanation = "secret-explanation", suggestedFix = "secret-fix" };

    private async Task<(SubmitPrReviewResponse Response, AiReview Review)> ReviewAsync(string sha, object[] findings, string repo = "101", string pr = "5", string provider = "GitHub")
    {
        LlmFindings = JsonSerializer.Serialize(new { findings });
        return await ReviewRawAsync(sha, repo, pr, provider);
    }

    private async Task<(SubmitPrReviewResponse Response, AiReview Review)> ReviewRawAsync(string sha, string repo = "101", string pr = "5", string provider = "GitHub")
    {
        var response = await _pipeline.PostAsJsonAsync("/api/v1/projects/payments/pr-reviews", new SubmitPrReviewRequest(provider, "feature", "main", sha,
            [.. new[] { "src/Auth.cs", "src/Api.cs", "src/Huge.cs" }.Select(f => new ReviewFile(f, "SecurityHotspot", $"@@ -9,2 +9,5 @@\n+var x = \"{sha}\";"))],
            PullRequestId: pr, RepositoryId: repo, RepositoryName: "acme/payments"));
        await OkAsync(response);
        var submitted = (await response.Content.ReadFromJsonAsync<SubmitPrReviewResponse>())!;
        for (var i = 0; i < 200; i++)
        {
            var review = await StatusAsync(submitted.ReviewId);
            if (review.Status is not ("Queued" or "Running")) return (submitted, review);
            await Task.Delay(30);
        }
        throw new TimeoutException();
    }

    private async Task<AiReview> StatusAsync(Guid id) => (await Admin.GetFromJsonAsync<ReviewDetail>($"/api/v1/ai-reviews/{id}"))!.Review;

    [Fact]
    public async Task OneSummary_FollowsTheCommits_AndInlineCommentsStayOnChangedLines()
    {
        await StartAsync(maxInline: 2, target: "Central");
        GitHub.Comments.Add(new FakeComment { Id = 1, User = "human", Body = "Please check @tromba" });
        GitHub.HeadSha = "aaaa1111";
        var (response, first) = await ReviewAsync("aaaa1111", [Found("src/Auth.cs", 9, 13, "Injection @everyone"), Found("src/Api.cs", 11, 11, "SSRF", cwe: "CWE-918"),
            Found("src/Api.cs", 13, 13, "Unchanged line", cwe: "CWE-1"), Found("src/Huge.cs", 1, 1, "No patch", cwe: "CWE-2"),
            Found("src/Api.cs", 10, 10, "Unsure", confidence: "Low", cwe: "CWE-3"), Found("src/Api.cs", 10, 10, "Minor", "Medium", cwe: "CWE-4")]);
        Assert.Empty(response.Warnings);
        Assert.Equal("Queued", (await StatusAsync(first.Id)).PrCommentStatus);
        await DispatchAsync();

        Assert.Equal("Delivered", (await StatusAsync(first.Id)).PrCommentStatus);
        var summary = GitHub.Comments.Single(c => c.User == FakeGitHub.Bot);
        Assert.Contains("**6** findings", summary.Body);
        Assert.Contains("2 of them could not be shown on a changed line", summary.Body);
        Assert.Contains($"https://portal.example.test/projects/{_project.Id}/ai-reviews/{first.Id}", summary.Body);
        Assert.DoesNotContain("@everyone", summary.Body, StringComparison.Ordinal);
        Assert.Equal([("src/Api.cs", 11), ("src/Auth.cs", 10)], GitHub.ReviewComments.Select(c => (c.Path!, c.Line!.Value)).Order());
        Assert.All(GitHub.Writes, w =>
        {
            Assert.StartsWith("POST /repos/acme/payments/", w);
            Assert.DoesNotContain("secret-", w);
        });

        // A repeated delivery changes nothing.
        var writes = GitHub.Writes.Count;
        await SqlAsync("""UPDATE outbox_messages SET "Status" = 'Pending', "ProcessedAt" = NULL""");
        await DispatchAsync();
        Assert.Equal(writes, GitHub.Writes.Count);

        // The next commit updates the same summary and repeats no inline comment.
        GitHub.HeadSha = "bbbb2222";
        await ReviewAsync("bbbb2222", [Found("src/Auth.cs", 10, 10, "Injection reworded")]);
        await DispatchAsync();
        Assert.Contains("bbbb2222", summary.Body);
        Assert.Equal(2, GitHub.ReviewComments.Count);
        GitHub.HeadSha = "cccc3333";
        LlmFindings = "not-json";
        await ReviewRawAsync("cccc3333");
        await DispatchAsync();
        Assert.Contains("failed", summary.Body);
        Assert.Equal(2, GitHub.Comments.Count);
        Assert.Equal("Please check @tromba", GitHub.Comments[0].Body);
        Assert.DoesNotContain(GitHub.Writes, w => w.Contains("acme/security"));
        Assert.True(await DbAsync(db => db.AuditLogs.AnyAsync(a => a.Action == "GitHub.PrCommentUpdated")));
    }

    [Fact]
    public async Task ZeroInlineComments_MeansOnlyASummary_AndNoFindingsMeansNoComment()
    {
        await StartAsync(maxInline: 0);
        GitHub.HeadSha = "aaaa1111";
        await ReviewAsync("aaaa1111", []);
        await DispatchAsync();
        Assert.Empty(GitHub.Writes);
        GitHub.HeadSha = "bbbb2222";
        await ReviewAsync("bbbb2222", [Found("src/Auth.cs", 10, 10, "Injection")]);
        await DispatchAsync();
        Assert.Empty(GitHub.ReviewComments);
        Assert.Single(GitHub.Comments);
    }

    [Theory]
    [InlineData("stale", "newer commit")]
    [InlineData("closed", "closed")]
    [InlineData("fork", "forks")]
    [InlineData("deleted-fork", "forks")]
    [InlineData("other-base", "another repository")]
    public async Task ASkippedReview_SaysWhy_AndPostsNothing(string change, string reason)
    {
        await StartAsync();
        GitHub.HeadSha = change == "stale" ? "ffff9999" : "aaaa1111";
        GitHub.PullState = change == "closed" ? "closed" : "open";
        GitHub.HeadRepo = change switch { "fork" => 4242, "deleted-fork" => 0, _ => null };
        GitHub.BaseRepo = change == "other-base" ? ShopRepo : null;
        var (_, review) = await ReviewAsync("aaaa1111", [Found("src/Auth.cs", 10, 10, "Injection")]);
        await DispatchAsync();
        var status = await StatusAsync(review.Id);
        Assert.Equal("Skipped", status.PrCommentStatus);
        Assert.Contains(reason, status.PrCommentReason);
        Assert.Empty(GitHub.Writes);
    }

    [Theory]
    [InlineData("GitHub", "102", "5")]
    [InlineData("GitHub", "acme/payments", "5")]
    [InlineData("GitHub", "101", "0")]
    [InlineData("AzureDevOps", "101", "5")]
    public async Task AReviewOfAnotherRepository_RunsWithAWarning_AndIsNotPosted(string provider, string repo, string pr)
    {
        await StartAsync();
        var (response, review) = await ReviewAsync("aaaa1111", [Found("src/Auth.cs", 10, 10, "Injection")], repo, pr, provider);
        Assert.Equal("Completed", review.Status);
        Assert.Equal(["repository_mismatch"], response.Warnings);
        Assert.Equal("NotRequested", review.PrCommentStatus);
        Assert.Equal(0, await DbAsync(db => db.OutboxMessages.CountAsync()));
    }

    [Fact]
    public async Task APublicRepository_ShowsOnlySeverityCategoryAndLocation()
    {
        GitHub.Repositories[PaymentsRepo] = new("acme/payments", Visibility: "public");
        await StartAsync(allowPublic: true);
        GitHub.HeadSha = "aaaa1111";
        await ReviewAsync("aaaa1111", [Found("src/Auth.cs", 10, 10, "secret-title")]);
        await DispatchAsync();
        var texts = GitHub.Comments.Concat(GitHub.ReviewComments).Select(c => c.Body).ToList();
        Assert.Equal(2, texts.Count);
        Assert.All(texts, t =>
        {
            Assert.Contains("src/Auth.cs:10-10", t);
            Assert.DoesNotContain("secret-", t);
            Assert.DoesNotContain("portal.example.test", t);
            Assert.DoesNotContain("CWE", t);
        });

        await OkAsync(await BindAsync(_project.Id, r => r with { PostPrComments = false, AllowPublicPrComments = false }));
        await RefusedAsync(HttpStatusCode.BadRequest, await BindAsync(_project.Id, r => r with { PostPrComments = true }));
    }

    [Fact]
    public async Task ALostResponse_NeverPostsTheSameCommentTwice()
    {
        await StartAsync();
        GitHub.HeadSha = "aaaa1111";
        await ReviewAsync("aaaa1111", [Found("src/Auth.cs", 10, 10, "Injection")]);
        GitHub.AfterWrite = _ => new HttpResponseMessage(HttpStatusCode.BadGateway);
        for (var attempt = 0; attempt < 3; attempt++)
        {
            await SqlAsync("""UPDATE outbox_messages SET "NextAttemptAt" = now()""");
            await DispatchAsync();
            if (attempt == 1) GitHub.AfterWrite = _ => null;
        }
        Assert.Single(GitHub.Comments);
        Assert.Single(GitHub.ReviewComments);
        Assert.Empty((await SettingsAsync()).UnresolvedDeliveries);
        Assert.Empty(await DeadAsync());
    }

    [Theory]
    [InlineData("@@ -1 +1 @@\n-old\n+new", new[] { 1 })]
    [InlineData("@@ -1,2 +5,3 @@ x\n a\n+b\n c\n\\ No newline at end of file\n@@ -20,0 +30,2 @@\n+d\n+e", new[] { 6, 30, 31 })]
    [InlineData("no hunk\n+x", new int[0])]
    public void AddedLines_AreThoseOfTheNewFile(string patch, int[] expected) => Assert.Equal(expected, GitHubPrCommentPoster.AddedLines(patch).Order());
}
