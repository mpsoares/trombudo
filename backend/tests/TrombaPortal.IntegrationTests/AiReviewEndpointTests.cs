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

public sealed class AiReviewEndpointTests(WebApplicationFactory<Program> root) : AiReviewFixture(root)
{
    [Fact]
    public async Task AdminUsageSeparatesMonthFromTrendAndProbesFromReviews()
    {
        var url = AdminUrl + "/usage";
        Assert.Equal(HttpStatusCode.Forbidden, (await Client(AuthRoles.Dev).GetAsync(url)).StatusCode);
        var empty = await Admin.GetFromJsonAsync<ReviewUsage>(url);
        Assert.Equal(30, empty!.Days.Length);
        Assert.Null(empty.EstimatedCostUsd);
        Assert.Null(empty.CacheHitRate);
        Assert.Equal(2_000_000, empty.MonthlyTokenLimit);
        await Enable();
        var now = DateTimeOffset.UtcNow;
        var month = new DateTimeOffset(now.Year, now.Month, 1, 0, 0, 0, TimeSpan.Zero);
        Db.AddRange(
            new AiUsageLog { ProjectId = ProjectId, OccurredAt = month.AddSeconds(-1), InputTokens = 55, EstimatedCostUsd = 5 },
            new AiUsageLog { ProjectId = ProjectId, OccurredAt = now, ReviewId = Guid.NewGuid(), Outcome = "Succeeded",
                InputTokens = 20, OutputTokens = 10, EstimatedCostUsd = 0.1m },
            new AiUsageLog { ProjectId = ProjectId, OccurredAt = now, ReviewId = Guid.NewGuid(), Outcome = "CachedHit", WasCacheHit = true },
            new AiUsageLog { ProjectId = ProjectId, OccurredAt = now, ReviewId = Guid.NewGuid(), Outcome = "QuotaExceeded" },
            new AiUsageLog { OccurredAt = now, Outcome = "Succeeded", InputTokens = 3, EstimatedCostUsd = 0.02m });
        await Db.SaveChangesAsync();

        var usage = await Admin.GetFromJsonAsync<ReviewUsage>(url + "?days=120");
        Assert.Equal(90, usage!.Days.Length);
        Assert.Equal(33, usage.Days[^1].Tokens);
        Assert.Equal(88, usage.Days.Sum(d => d.Tokens));
        Assert.Equal(33, usage.Tokens);
        Assert.Equal(0.12m, usage.EstimatedCostUsd);
        Assert.Equal(0.5, usage.CacheHitRate);
        Assert.Equal(30, usage.Projects.Single(p => p.ProjectId == ProjectId).Tokens);
        Assert.Equal(3, usage.Projects.Single(p => p.ProjectId == null).Tokens);
    }

    [Fact]
    public async Task DisabledAndScopedKeys()
    {
        Assert.False((await Admin.GetFromJsonAsync<AiReviewSettingsResponse>(AdminUrl + "/settings"))!.Enabled);
        Assert.False((await Admin.GetFromJsonAsync<ProjectAiReviewSettingsResponse>(ProjectUrl))!.Enabled);
        Assert.Equal(HttpStatusCode.Forbidden, (await Pipeline.PostAsJsonAsync(PipelineUrl, Request())).StatusCode);
        (await Admin.PutAsJsonAsync(AdminUrl + "/settings", Settings)).EnsureSuccessStatusCode();
        var result = await Pipeline.PostAsJsonAsync(PipelineUrl, Request());
        Assert.Equal(HttpStatusCode.Forbidden, result.StatusCode);
        Assert.Contains("ai_review_disabled", await result.Content.ReadAsStringAsync());
        Assert.Empty(Calls);
        await AddCve();
        Db.Add(new ProjectComponent
        {
            ProjectId = ProjectId, Path = "project.csproj", Name = "project", ClassificationOverride = ComponentClassification.Test,
            EffectiveClassification = ComponentClassification.Test, FirstSeenAt = DateTimeOffset.UtcNow, LastSeenAt = DateTimeOffset.UtcNow
        });
        await Db.SaveChangesAsync();
        (await Admin.PutAsJsonAsync(ProjectUrl, new UpdateProjectAiReviewSettings(true, "HotspotsAndDepsOnly"))).EnsureSuccessStatusCode();
        var config = await Pipeline.GetFromJsonAsync<ReviewConfig>(PipelineUrl + "/config");
        Assert.True(config!.Enabled);
        Assert.Equal(40960, config.MaxDiffBytes);
        Assert.Equal("HotspotsAndDepsOnly", config.ScopeMode);
        Assert.Equal("Test", Assert.Single(config.ComponentOverrides).Classification);
        Assert.Equal("Widget", Assert.Single(config.VulnerablePackages).Name);
        var other = PipelineUrl.Replace("test-ai", "other");
        Assert.Equal(HttpStatusCode.Forbidden, (await Pipeline.GetAsync(other + "/config")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await Pipeline.PostAsJsonAsync(other, Request())).StatusCode);
        Assert.Equal("Skipped", (await Submit(Request(), HttpStatusCode.OK)).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await Pipeline.PostAsJsonAsync(PipelineUrl, Request(new string('é', 25000)))).StatusCode);
        Assert.Empty(Calls);
    }

    [Fact]
    public async Task EncryptedSettingsAndBoundProbe()
    {
        var settings = Settings with { AuthHeaderName = "api-key", ApiVersionQuery = "v2", Temperature = null, OutputTokenParameter = "max_completion_tokens" };
        (await Admin.PutAsJsonAsync(AdminUrl + "/settings", settings)).EnsureSuccessStatusCode();
        var saved = await Db.Set<AiReviewSettings>().AsNoTracking().SingleAsync();
        Assert.StartsWith("dp:v1:", saved.ApiKeyProtected);
        Assert.Null(saved.Temperature);
        var json = await Admin.GetStringAsync(AdminUrl + "/settings");
        Assert.Contains("\"hasApiKey\":true", json);
        Assert.DoesNotContain("fake-key", json);
        Assert.DoesNotContain("Protected", json);
        Assert.DoesNotContain("fake-key", (await Db.AuditLogs.SingleAsync(a => a.Action == "AiReviewSettings.Updated")).DetailsJson);
        var changed = settings with { ApiKey = null, BaseUrl = "https://other.invalid" };
        Assert.Equal(HttpStatusCode.BadRequest, (await Admin.PutAsJsonAsync(AdminUrl + "/settings", changed)).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await Admin.PostAsJsonAsync(AdminUrl + "/test-connection", changed)).StatusCode);
        Assert.Empty(Calls);
        Respond = request =>
        {
            Assert.Equal("fake-key", request.Headers.GetValues("api-key").Single());
            Assert.Equal("https://provider.invalid/v1/chat/completions?api-version=v2", request.RequestUri!.AbsoluteUri);
            return Task.FromResult(Answer("{}", "length"));
        };
        var probe = await Admin.PostAsJsonAsync(AdminUrl + "/test-connection", new { });
        Assert.True((await probe.Content.ReadFromJsonAsync<ConnectionResult>())!.Ok);
        Assert.Contains("\"max_completion_tokens\":16", Assert.Single(Calls));
        Assert.DoesNotContain("temperature", Calls.Single());
        var usage = await Db.Set<AiUsageLog>().SingleAsync();
        Assert.Null(usage.ProjectId);
        Assert.Equal(20, usage.InputTokens);
        (await Admin.PutAsJsonAsync(AdminUrl + "/settings", changed with { ClearApiKey = true })).EnsureSuccessStatusCode();
        Assert.Null((await Db.Set<AiReviewSettings>().AsNoTracking().SingleAsync()).ApiKeyProtected);
    }

    [Fact]
    public async Task QuotasIncludeReservationsAndDailyCounts()
    {
        await Enable();
        (await Admin.PutAsJsonAsync(AdminUrl + "/settings", Settings with { MonthlyTokenLimit = 5 })).EnsureSuccessStatusCode();
        Assert.Equal(HttpStatusCode.TooManyRequests, (await Pipeline.PostAsJsonAsync(PipelineUrl, Request())).StatusCode);
        await Enable();
        (await Admin.PutAsJsonAsync(ProjectUrl, new UpdateProjectAiReviewSettings(true, MonthlyTokenLimit: 5))).EnsureSuccessStatusCode();
        Assert.Equal(HttpStatusCode.TooManyRequests, (await Pipeline.PostAsJsonAsync(PipelineUrl, Request())).StatusCode);
        await Enable();
        (await Admin.PutAsJsonAsync(AdminUrl + "/settings", Settings with { MonthlyTokenLimit = 7000 })).EnsureSuccessStatusCode();
        var hold = new TaskCompletionSource<HttpResponseMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
        Respond = _ => hold.Task;
        var results = await Task.WhenAll(Enumerable.Range(1, 4).Select(n => Pipeline.PostAsJsonAsync(PipelineUrl, Request(n.ToString()))));
        var accepted = Assert.Single(results, x => x.StatusCode == HttpStatusCode.Accepted);
        Assert.Equal(3, results.Count(x => x.StatusCode == HttpStatusCode.TooManyRequests));
        hold.SetResult(Answer());
        await Wait((await accepted.Content.ReadFromJsonAsync<SubmitPrReviewResponse>())!.ReviewId);
        await Enable(daily: 1);
        var daily = await Pipeline.PostAsJsonAsync(PipelineUrl, Request("next"));
        Assert.Equal(HttpStatusCode.TooManyRequests, daily.StatusCode);
        Assert.Contains("ai_review_quota_exceeded", await daily.Content.ReadAsStringAsync());
        Assert.Equal(6, await Db.Set<AiUsageLog>().CountAsync(x => x.Outcome == "QuotaExceeded"));
    }
}
