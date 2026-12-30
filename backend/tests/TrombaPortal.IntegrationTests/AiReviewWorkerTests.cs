using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Scanning.Reviews;
using Xunit;

namespace TrombaPortal.IntegrationTests;

public sealed class AiReviewWorkerTests(WebApplicationFactory<Program> root) : AiReviewFixture(root)
{
    private static string ModelOutput(string title, params int[] lines) => JsonSerializer.Serialize(new
    {
        findings = lines.Select(n => new
        {
            title, explanation = Quote, suggestedFix = Quote, filePath = "A.cs", startLine = n,
            endLine = n + 2, severity = "High", confidence = "unknown", category = "unknown", cweId = "CWE-20",
            relatedPackage = "NewLibrary", relatedAdvisoryId = "fiction"
        })
    });

    [Fact]
    public async Task MetadataOnlyRedactsAndCacheRespectsContext()
    {
        await Enable(daily: 1);
        Respond = _ => Task.FromResult(Answer(ModelOutput(Quote.Replace(" ", "   "), 110)));
        var request = Request(Quote + "\n+Password=not-for-the-provider");
        var first = await Wait((await Submit(request)).ReviewId);
        Assert.Equal(1, first.FindingsCount);
        Assert.DoesNotContain("not-for-the-provider", Calls.Single());
        Assert.Contains("REDACTED_SECRET", Calls.Single());
        Assert.Contains("NewLibrary", Calls.Single());
        Assert.Contains("untrusted_diff_", Calls.Single());
        var finding = await Db.Set<AiReviewFinding>().SingleAsync();
        Assert.Equal("CWE-20", finding.Title);
        Assert.Equal(100, finding.StartLine);
        Assert.Equal("Low", finding.Confidence);
        Assert.Null(finding.Explanation);
        Assert.Null(finding.SuggestedFix);
        Assert.Null(finding.FlaggedSnippet);
        Assert.Null(finding.RelatedAdvisoryId);
        Assert.Equal("NewLibrary", finding.RelatedPackage);
        Assert.DoesNotContain(Quote, JsonSerializer.Serialize(finding));
        var hit = await Submit(request with { CommitSha = "def" }, HttpStatusCode.OK);
        Assert.Equal("CachedHit", hit.Status);
        Assert.Single(Calls);
        var usage = await Db.Set<AiUsageLog>().SingleAsync(u => u.ReviewId == hit.ReviewId);
        Assert.True(usage.WasCacheHit);
        Assert.Equal(0, usage.InputTokens + usage.OutputTokens);
        Assert.Equal(2, await Db.Set<AiReviewFindingSighting>().CountAsync());
        await Enable();
        await AddCve();
        await Wait((await Submit(request)).ReviewId);
        Assert.Contains("CVE-2026-0001", Calls.Last());
        Assert.NotEqual(Tag(Calls.First()), Tag(Calls.Last()));
        (await Admin.PutAsJsonAsync(AdminUrl + "/settings", Settings with { CustomOrgGuidance = "test" })).EnsureSuccessStatusCode();
        await Wait((await Submit(request)).ReviewId);
        (await Admin.PutAsJsonAsync(AdminUrl + "/settings", Settings with { Model = "other", CustomOrgGuidance = "test" })).EnsureSuccessStatusCode();
        await Wait((await Submit(request)).ReviewId);
        Assert.Equal(4, Calls.Count);

        static string Tag(string call) => JsonDocument.Parse(call).RootElement.GetProperty("messages")[1]
            .GetProperty("content").GetString()!.Split('\n')[0];
    }

    [Fact]
    public async Task OptInContentIsRestrictedExpiresAndCanBePurged()
    {
        await Enable(content: true);
        Respond = _ => Task.FromResult(Answer(ModelOutput("Check", 2)));
        var id = (await Submit(Request())).ReviewId;
        await Wait(id);
        var row = await Db.Set<AiReviewFinding>().AsNoTracking().SingleAsync();
        Assert.NotNull(row.ContentExpiresAt);
        Assert.Contains(Quote, row.FlaggedSnippet);
        foreach (var role in new[] { AuthRoles.Dev, AuthRoles.LicenseAuditor, AuthRoles.Admin, AuthRoles.AppSecAuditor, AuthRoles.Auditor })
        {
            using var client = Client(role);
            var json = await client.GetStringAsync($"/api/v1/ai-reviews/{id}");
            Assert.Contains("\"hasContent\":true", json);
            Assert.Equal(role != AuthRoles.LicenseAuditor, json.Contains(Quote));
        }
        await Submit(Request(pr: "2"), HttpStatusCode.OK);
        var copy = await Db.Set<AiReviewFinding>().AsNoTracking().SingleAsync(f => f.Id != row.Id);
        Assert.Equal(row.ContentExpiresAt, copy.ContentExpiresAt);
        Assert.Equal("Open", copy.TriageStatus);
        await Db.Set<AiReviewFinding>().Where(f => f.Id == row.Id)
            .ExecuteUpdateAsync(s => s.SetProperty(f => f.ContentExpiresAt, DateTimeOffset.UtcNow.AddMinutes(-1)));
        var cleanup = new ReviewFindings(Db);
        using var dev = Client(AuthRoles.Dev);
        Assert.DoesNotContain(Quote, await dev.GetStringAsync($"/api/v1/ai-reviews/{id}"));
        var queue = await dev.GetFromJsonAsync<AiReviewFindingsQueueResponse>("/api/v1/ai-reviews/findings");
        var expired = queue!.Items.Single(f => f.Id == row.Id);
        Assert.False(expired.HasContent);
        Assert.Null(expired.FlaggedSnippet);
        Assert.Null(expired.Explanation);
        Assert.Null(expired.SuggestedFix);
        Assert.Equal(1, await cleanup.PurgeAsync(false, default));
        (await Admin.PutAsJsonAsync(ProjectUrl, new UpdateProjectAiReviewSettings(true))).EnsureSuccessStatusCode();
        var disabled = await dev.GetFromJsonAsync<AiReviewFindingsQueueResponse>("/api/v1/ai-reviews/findings");
        Assert.All(disabled!.Items, item => Assert.False(item.HasContent));
        Assert.DoesNotContain(Quote, await dev.GetStringAsync($"/api/v1/ai-reviews/{copy.FirstReviewId}"));
        Assert.Equal(1, await cleanup.PurgeAsync(false, default));
        Assert.False(await Db.Set<AiReviewFinding>().AnyAsync(f => f.Explanation != null || f.SuggestedFix != null ||
            f.FlaggedSnippet != null || f.ContentExpiresAt != null));
        await Enable(content: true);
        await Wait((await Submit(Request("other"))).ReviewId);
        var purge = await Admin.PostAsync(AdminUrl + "/purge-snippets", null);
        Assert.Equal(1, (await purge.Content.ReadFromJsonAsync<PurgeResponse>())!.Purged);
        Assert.True(await Db.AuditLogs.AnyAsync(a => a.Action == "AiReviewSettings.ContentPurged"));
    }

    [Fact]
    public async Task ShiftedLinesKeepIdentityAndTriage()
    {
        await Enable();
        Respond = _ => Task.FromResult(Answer(ModelOutput("First", 5, 65)));
        await Wait((await Submit(Request())).ReviewId);
        var rows = await Db.Set<AiReviewFinding>().OrderBy(f => f.StartLine).ToArrayAsync();
        Assert.Equal(2, rows.Length);
        rows[0].TriageStatus = "FalsePositive";
        rows[1].TriageStatus = "Confirmed";
        await Db.SaveChangesAsync();
        Respond = _ => Task.FromResult(Answer(ModelOutput("Second", 70, 9)));
        var second = await Wait((await Submit(Request("next"))).ReviewId);
        Respond = _ => Task.FromResult(Answer(ModelOutput("Third", 10)));
        var third = await Wait((await Submit(Request("last"))).ReviewId);
        var current = await Db.Set<AiReviewFinding>().AsNoTracking().OrderBy(f => f.StartLine).ToArrayAsync();
        Assert.Equal(2, current.Length);
        Assert.Equal(rows[0].Id, current[0].Id);
        Assert.Equal("FalsePositive", current[0].TriageStatus);
        Assert.Equal("Confirmed", current[1].TriageStatus);
        Assert.Equal(third.Id, current[0].LastReviewId);
        Assert.Equal(second.Id, current[1].LastReviewId);
        Assert.Equal(5, await Db.Set<AiReviewFindingSighting>().CountAsync());
    }

    [Fact]
    public async Task ProviderFailuresAreBoundedAndMetered()
    {
        await Enable();
        Respond = _ => Task.FromResult(Answer("malformed"));
        await Failure("invalid_model_output");
        Respond = _ => Task.FromResult(Answer("{}", "length"));
        await Failure("output_truncated");
        Respond = _ => throw new TaskCanceledException();
        await Failure("provider_timeout");
        Respond = _ => Task.FromResult(new HttpResponseMessage(HttpStatusCode.TooManyRequests));
        await Failure("provider_rate_limited");
        Assert.Equal(5, Calls.Count);
        Assert.Equal(60, await Db.Set<AiUsageLog>().SumAsync(x => x.InputTokens + x.OutputTokens));

        async Task Failure(string reason)
        {
            var review = await Wait((await Submit(Request())).ReviewId, "Failed");
            Assert.Equal(reason, review.SkipOrErrorReason);
        }
    }

    [Fact]
    public async Task TextThatIsNotValidUnicode_IsInvalidModelOutput_AndIsMetered()
    {
        await Enable();
        // A lone surrogate is valid JSON, but it cannot be read as a string.
        var finding = """{"findings":[{"title":"x","filePath":"A.cs","startLine":5,"cweId":"\ud800"}]}""";
        await Failure(Answer(finding));
        await Failure(Answer(finding.Replace("findings", "\\ud800")));
        await Failure(Answer(finding.Replace("\"x\"", "\"\\ud800\"").Replace("cweId", "other")));
        var response = await Answer("marker").Content.ReadAsStringAsync();
        await Failure(Raw(response.Replace("marker", "\\ud800")));
        await Failure(Raw(response.Replace("\"stop\"", "\"\\ud800\"")));
        Assert.Equal(5 * 30, await Db.Set<AiUsageLog>().SumAsync(x => x.InputTokens + x.OutputTokens));

        static HttpResponseMessage Raw(string json) =>
            new(HttpStatusCode.OK) { Content = new StringContent(json, System.Text.Encoding.UTF8, "application/json") };

        async Task Failure(HttpResponseMessage answer)
        {
            Respond = _ => Task.FromResult(answer);
            var review = await Wait((await Submit(Request())).ReviewId, "Failed");
            Assert.Equal("invalid_model_output", review.SkipOrErrorReason);
        }
    }

    [Fact]
    public async Task SupersedesWaitingPushAndNeverOverwritesNewerCacheHit()
    {
        await Enable();
        Respond = _ => Task.FromResult(Answer(ModelOutput("initial", 5)));
        await Wait((await Submit(Request("cached"))).ReviewId);
        var hold = new TaskCompletionSource<HttpResponseMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
        Respond = _ => hold.Task;
        var first = await Submit(Request("running"));
        await Wait(first.ReviewId, "Running");
        var second = await Submit(Request("waiting"));
        var latest = await Submit(Request("cached"), HttpStatusCode.OK);
        hold.SetResult(Answer(ModelOutput("older", 6)));
        await Wait(first.ReviewId);
        Assert.Equal("superseded", (await Wait(second.ReviewId, "Skipped")).SkipOrErrorReason);
        Assert.Equal(2, Calls.Count);
        var finding = await Db.Set<AiReviewFinding>().SingleAsync();
        Assert.Equal(latest.ReviewId, finding.LastReviewId);
        Assert.Equal("initial", finding.Title);
        Assert.Equal(3, await Db.Set<AiReviewFindingSighting>().CountAsync());
    }

    [Fact]
    public async Task QueueBackpressureAndThreeSuccessivePushes()
    {
        await Enable();
        var hold = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Respond = async _ => { await hold.Task; return Answer(); };
        var first = await Submit(Request("one"));
        var other = await Submit(Request("other", "2"));
        await Wait(first.ReviewId, "Running");
        await Wait(other.ReviewId, "Running");
        var second = await Submit(Request("two"));
        var third = await Submit(Request("three"));
        var full = await Pipeline.PostAsJsonAsync(PipelineUrl, Request("four"));
        Assert.Equal(HttpStatusCode.TooManyRequests, full.StatusCode);
        Assert.Contains("ai_review_queue_full", await full.Content.ReadAsStringAsync());
        hold.SetResult();
        Assert.Equal("superseded", (await Wait(second.ReviewId, "Skipped")).SkipOrErrorReason);
        await Wait(third.ReviewId);
        Assert.Equal(3, Calls.Count);
        Assert.DoesNotContain(Calls, call => call.Contains("+two"));
        Assert.True(await Db.Set<AiReview>().AnyAsync(r => r.SkipOrErrorReason == "queue_full" && r.Status == "Skipped"));
    }

    [Fact]
    public async Task CleanupJobHonorsGlobalOptOutAndRecordsItemCount()
    {
        await Enable(content: true);
        Respond = _ => Task.FromResult(Answer(ModelOutput("Check", 4)));
        await Wait((await Submit(Request())).ReviewId);
        await Enable();
        var run = await Admin.PostAsync("/api/v1/admin/jobs/AiReviewCleanup/run", null);
        Assert.Equal(HttpStatusCode.Accepted, run.StatusCode);
        for (var i = 0; i < 100; i++)
        {
            var runs = await Admin.GetFromJsonAsync<JsonElement[]>("/api/v1/admin/jobs/runs?name=AiReviewCleanup");
            if (runs?.FirstOrDefault() is { ValueKind: JsonValueKind.Object } job &&
                job.GetProperty("status").GetString() == "Succeeded")
            {
                Assert.Equal(1, job.GetProperty("itemsProcessed").GetInt32());
                Assert.Null((await Db.Set<AiReviewFinding>().SingleAsync()).ContentExpiresAt);
                return;
            }
            await Task.Delay(50);
        }
        Assert.Fail("Cleanup did not complete.");
    }

    [Fact]
    public async Task RestartReconcilesUnfinishedRows()
    {
        foreach (var status in new[] { "Queued", "Running" })
            Db.Add(new AiReview { ProjectId = ProjectId, Status = status, RequestedAt = DateTimeOffset.UtcNow });
        await Db.SaveChangesAsync();
        await using var restarted = Start();
        using var client = restarted.CreateClient();
        Assert.Equal(2, await Db.Set<AiReview>().CountAsync(x => x.Status == "Failed" && x.SkipOrErrorReason == "worker_restarted"));
        Assert.Empty(Calls);
    }
}
