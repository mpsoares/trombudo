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

public sealed class AiReviewGuidanceTests(WebApplicationFactory<Program> root) : AiReviewFixture(root)
{
    private string Url => $"/api/v1/projects/{ProjectId}/ai-review/guidance";
    private static readonly ReviewGuidanceFields Example = new("Billing service", ".NET", "Shared database",
        "SSO", "Customer records", "Internal", "Check tenant membership");

    private Task<HttpResponseMessage> Decide(HttpClient reviewer, int version, string action = "Approve") =>
        reviewer.PostAsJsonAsync($"{Url}/{version}/decision", new DecideReviewGuidance(action));

    [Fact]
    public async Task RolesDecisionsAndHistoryAreScopedAndAuditedWithoutText()
    {
        using var dev = Client(AuthRoles.Dev);
        using var license = Client(AuthRoles.LicenseAuditor);
        using var appSec = Client(AuthRoles.AppSecAuditor);
        using var auditor = Client(AuthRoles.Auditor);
        var body = new ProposeReviewGuidance(0, Example);
        foreach (var denied in new[] { license, Pipeline })
        {
            Assert.Equal(HttpStatusCode.Forbidden, (await denied.GetAsync(Url)).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await denied.PostAsJsonAsync(Url, body)).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await Decide(denied, 1)).StatusCode);
        }
        Assert.Equal(HttpStatusCode.Forbidden,
            (await dev.PutAsJsonAsync(ProjectUrl, new UpdateProjectAiReviewSettings(true))).StatusCode);
        var simultaneous = await Task.WhenAll(dev.PostAsJsonAsync(Url, body), dev.PostAsJsonAsync(Url, body));
        Assert.Single(simultaneous, r => r.StatusCode == HttpStatusCode.OK);
        Assert.Single(simultaneous, r => r.StatusCode == HttpStatusCode.Conflict);
        var proposed = await dev.GetFromJsonAsync<ReviewGuidanceState>(Url);
        Assert.Null(proposed!.Active);
        Assert.Equal("Billing service", proposed.Pending!.Purpose);
        Assert.Equal(HttpStatusCode.Forbidden, (await Decide(dev, 1)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await Decide(dev, 1, "Reject")).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await Decide(Admin, 1, "Maybe")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await Decide(Admin, 2)).StatusCode);
        (await Decide(appSec, 1)).EnsureSuccessStatusCode();
        Assert.Equal(HttpStatusCode.Conflict, (await Decide(Admin, 1, "Reject")).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await dev.PostAsJsonAsync(Url, body)).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await dev.PostAsJsonAsync(Url, body with { BaseVersion = 1 })).StatusCode);

        var replacement = body with { BaseVersion = 1, Fields = new(Purpose: "  Replacement  ") };
        (await dev.PostAsJsonAsync(Url, replacement)).EnsureSuccessStatusCode();
        (await Decide(auditor, 2, "Reject")).EnsureSuccessStatusCode();
        var state = await dev.GetFromJsonAsync<ReviewGuidanceState>(Url);
        Assert.Equal(1, state!.Active!.Version);
        Assert.Null(state.Pending);
        Assert.Equal("Rejected", state.Recent.First().Status);
        Assert.Equal("Replacement", state.Recent.First().Purpose);
        (await dev.PostAsJsonAsync(Url, replacement with { BaseVersion = 2 })).EnsureSuccessStatusCode();
        (await Decide(Admin, 3)).EnsureSuccessStatusCode();
        Assert.Equal(3, (await dev.GetFromJsonAsync<ReviewGuidanceState>(Url))!.Active!.Version);
        var otherId = await Db.Projects.Where(p => p.Slug == "other").Select(p => p.Id).SingleAsync();
        Assert.Empty((await dev.GetFromJsonAsync<ReviewGuidanceState>($"/api/v1/projects/{otherId}/ai-review/guidance"))!.Recent);
        var audit = await Db.AuditLogs.Where(a => a.EntityType == "ProjectAiReviewGuidance").ToListAsync();
        Assert.Equal(6, audit.Count);
        Assert.All(audit, a =>
        {
            Assert.Equal(ProjectId.ToString(), a.EntityId);
            Assert.Equal("review@example.test", a.Actor);
            Assert.Contains("Version", a.DetailsJson);
            Assert.DoesNotContain("Billing service", a.DetailsJson);
            Assert.DoesNotContain("Check tenant", a.DetailsJson);
            Assert.DoesNotContain("Replacement", a.DetailsJson);
        });
    }

    [Fact]
    public async Task RejectsInvalidAndSensitiveInputBeforePersistence()
    {
        foreach (var fields in new ReviewGuidanceFields[]
        {
            new(), new(Purpose: "  "), new(Purpose: new string('a', 501)), new(Instructions: new string('a', 2001)),
            new(Authentication: "password=secret"), new(Exposure: "public\0endpoint"), new(Instructions: "a\u0001b")
        })
            Assert.Equal(HttpStatusCode.BadRequest,
                (await Admin.PostAsJsonAsync(Url, new ProposeReviewGuidance(0, fields))).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest,
            (await Admin.PostAsJsonAsync(Url, new ProposeReviewGuidance(0, Example, Clear: true))).StatusCode);
        Assert.Empty(await Db.Set<ProjectAiReviewGuidance>().ToArrayAsync());
    }

    [Fact]
    public async Task ForeignAndPendingGuidanceNeverReachTheProvider()
    {
        await Enable();
        var otherId = await Db.Projects.Where(p => p.Slug == "other").Select(p => p.Id).SingleAsync();
        var otherUrl = $"/api/v1/projects/{otherId}/ai-review/guidance";
        (await Admin.PostAsJsonAsync(otherUrl, new ProposeReviewGuidance(0, Example))).EnsureSuccessStatusCode();
        (await Admin.PostAsJsonAsync($"{otherUrl}/1/decision", new DecideReviewGuidance("Approve"))).EnsureSuccessStatusCode();
        using var dev = Client(AuthRoles.Dev);
        (await dev.PostAsJsonAsync(Url, new ProposeReviewGuidance(0, new(Instructions: "Draft guidance")))).EnsureSuccessStatusCode();
        var review = await Wait((await Submit(Request())).ReviewId);
        Assert.Null(review.GuidanceVersion);
        var payload = Assert.Single(Calls);
        Assert.DoesNotContain("Draft guidance", payload);
        Assert.DoesNotContain("Billing service", payload);
        Assert.DoesNotContain("Check tenant membership", payload);
    }

    [Fact]
    public async Task ActiveVersionRemainsVisibleBeyondTheHistoryWindow()
    {
        (await Admin.PostAsJsonAsync(Url, new ProposeReviewGuidance(0, Example))).EnsureSuccessStatusCode();
        (await Decide(Admin, 1)).EnsureSuccessStatusCode();
        for (var version = 2; version <= 11; version++)
        {
            (await Admin.PostAsJsonAsync(Url, new ProposeReviewGuidance(version - 1, null, Clear: true))).EnsureSuccessStatusCode();
            (await Decide(Admin, version, "Reject")).EnsureSuccessStatusCode();
        }
        var state = await Admin.GetFromJsonAsync<ReviewGuidanceState>(Url);
        Assert.Equal(10, state!.Recent.Length);
        Assert.Equal(1, state.Active!.Version);
        Assert.Null(state.Pending);
    }

    [Fact]
    public async Task OnlyApprovedProjectTextAffectsProviderCacheAndBudget()
    {
        await Enable();
        (await Admin.PutAsJsonAsync(AdminUrl + "/settings", Settings with { CustomOrgGuidance = "Company policy" }))
            .EnsureSuccessStatusCode();
        var original = await Wait((await Submit(Request())).ReviewId);
        Assert.Null(original.GuidanceVersion);
        using var dev = Client(AuthRoles.Dev);
        (await dev.PostAsJsonAsync(Url, new ProposeReviewGuidance(0, Example))).EnsureSuccessStatusCode();
        await Submit(Request(), HttpStatusCode.OK);
        Assert.Single(Calls);
        (await Decide(Admin, 1)).EnsureSuccessStatusCode();
        var applied = await Wait((await Submit(Request())).ReviewId);
        Assert.Equal(1, applied.GuidanceVersion);
        Assert.NotEqual(original.CacheKey, applied.CacheKey);
        Assert.DoesNotContain("Billing service", await Pipeline.GetStringAsync(PipelineUrl + "/config"));
        using var doc = JsonDocument.Parse(Calls.Last());
        var messages = doc.RootElement.GetProperty("messages");
        var system = messages[0].GetProperty("content").GetString()!;
        var message = messages[1].GetProperty("content").GetString()!;
        Assert.Contains("Company policy", system);
        Assert.DoesNotContain("Billing service", system);
        Assert.Contains("Billing service", message);
        Assert.Contains("Check tenant membership", message.Split("<untrusted_diff_")[0]);
        Assert.Contains(Quote, message.Split("<untrusted_diff_")[1]);
        Assert.DoesNotContain("review@example.test", message);

        var replacement = new ProposeReviewGuidance(1, new(Instructions: new string('x', 2000)));
        (await dev.PostAsJsonAsync(Url, replacement)).EnsureSuccessStatusCode();
        (await Decide(Admin, 2, "Reject")).EnsureSuccessStatusCode();
        var hit = await Wait((await Submit(Request(), HttpStatusCode.OK)).ReviewId, "CachedHit");
        Assert.Equal(1, hit.GuidanceVersion);
        Assert.Equal(2, Calls.Count);

        (await dev.PostAsJsonAsync(Url, replacement with { BaseVersion = 2 })).EnsureSuccessStatusCode();
        (await Decide(Admin, 3)).EnsureSuccessStatusCode();
        // The small prompt fits this cap. The extra 2000-byte instruction must push it over.
        (await Admin.PutAsJsonAsync(ProjectUrl, new UpdateProjectAiReviewSettings(true, MonthlyTokenLimit: 4750)))
            .EnsureSuccessStatusCode();
        Assert.Equal(HttpStatusCode.TooManyRequests, (await Pipeline.PostAsJsonAsync(PipelineUrl, Request())).StatusCode);
        (await dev.PostAsJsonAsync(Url, new ProposeReviewGuidance(3, null, Clear: true))).EnsureSuccessStatusCode();
        (await Decide(Admin, 4)).EnsureSuccessStatusCode();
        var cleared = await Wait((await Submit(Request())).ReviewId);
        Assert.Equal(4, cleared.GuidanceVersion);
        Assert.Equal(3, Calls.Count);
        Assert.DoesNotContain("Project guidance:", Calls.Last());
        Assert.DoesNotContain("Billing service", Calls.Last());
        Assert.Equal(1, (await Wait(applied.Id)).GuidanceVersion);
    }
}
