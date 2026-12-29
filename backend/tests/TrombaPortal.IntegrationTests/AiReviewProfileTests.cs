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

public sealed class AiReviewProfileTests(WebApplicationFactory<Program> root) : AiReviewFixture(root)
{
    private string Url => $"/api/v1/projects/{ProjectId}/ai-review/guidance";
    private static string Applied(Guid review) => $"/api/v1/ai-reviews/{review}/guidance";

    private ProjectComponent Component(string path, ComponentKind kind = ComponentKind.DotnetProject, Guid? project = null)
    {
        var component = new ProjectComponent
        {
            Id = Guid.NewGuid(), ProjectId = project ?? ProjectId, Path = path, Kind = kind, Name = path,
            FirstSeenAt = DateTimeOffset.UtcNow, LastSeenAt = DateTimeOffset.UtcNow
        };
        Db.Add(component);
        return component;
    }

    private Task<HttpResponseMessage> Decide(int version, string decision = "Approve") =>
        Admin.PostAsJsonAsync($"{Url}/{version}/decision", new DecideReviewGuidance(decision));

    [Fact]
    public async Task ProfileOnlyRequiresApprovalAndCanBeReplacedAndCleared()
    {
        await Enable();
        using var dev = Client(AuthRoles.Dev);
        using var license = Client(AuthRoles.LicenseAuditor);
        var state = await dev.GetFromJsonAsync<ReviewGuidanceState>(Url);
        Assert.Equal(6, state!.Profiles.Select(p => p.Id).Distinct().Count());
        var proposal = new ProposeReviewGuidance(0, null, ProfileId: "api-v1");
        (await dev.PostAsJsonAsync(Url, proposal)).EnsureSuccessStatusCode();
        Assert.Equal(HttpStatusCode.Forbidden, (await dev.PostAsJsonAsync($"{Url}/1/decision", new DecideReviewGuidance("Approve"))).StatusCode);
        await Wait((await Submit(Request())).ReviewId);
        Assert.DoesNotContain("api-v1", Calls.Single());
        (await Decide(1)).EnsureSuccessStatusCode();
        var first = await Wait((await Submit(Request())).ReviewId);
        Assert.Contains("api-v1", Calls.Last());
        Assert.DoesNotContain("finance-v1", Calls.Last());
        Assert.Equal(HttpStatusCode.Forbidden, (await license.GetAsync(Applied(first.Id))).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await Pipeline.GetAsync(Applied(first.Id))).StatusCode);
        Assert.DoesNotContain("api-v1", await Pipeline.GetStringAsync(PipelineUrl + "/config"));
        (await dev.PostAsJsonAsync(Url, proposal with { BaseVersion = 1, ProfileId = "finance-v1" })).EnsureSuccessStatusCode();
        (await Decide(2)).EnsureSuccessStatusCode();
        await Wait((await Submit(Request())).ReviewId);
        Assert.Contains("finance-v1", Calls.Last());
        (await dev.PostAsJsonAsync(Url, new ProposeReviewGuidance(2, null, true))).EnsureSuccessStatusCode();
        (await Decide(3)).EnsureSuccessStatusCode();
        await Wait((await Submit(Request())).ReviewId);
        Assert.DoesNotContain("Project guidance:", Calls.Last());
        var original = await dev.GetFromJsonAsync<AppliedReviewGuidance>(Applied(first.Id));
        Assert.Equal("api-v1", Assert.Single(original!.Groups).Profile!.Id);
    }

    [Fact]
    public async Task MixedReviewMatchesNearestComponentAndSnapshotsGroupsAcrossRescans()
    {
        await Enable();
        var api = Component("app/App.csproj");
        var web = Component("app/package.json", ComponentKind.NpmPackage);
        Component("app/nested/Nested.csproj");
        var unused = Component("other/Other.csproj");
        await Db.SaveChangesAsync();
        var rules = new ReviewComponentInput[]
        {
            new(api.Id, "api-v1", "Check API permissions"),
            new(web.Id, Instructions: "Check UI boundaries"),
            new(unused.Id, "finance-v1", "Unused guidance")
        };
        var proposal = new ProposeReviewGuidance(0, new(Purpose: "Billing"), ProfileId: "web-v1", ComponentRules: rules);
        (await Admin.PostAsJsonAsync(Url, proposal)).EnsureSuccessStatusCode();
        (await Decide(1)).EnsureSuccessStatusCode();
        var audit = await Db.AuditLogs.Where(a => a.EntityType == "ProjectAiReviewGuidance").ToListAsync();
        Assert.Equal(2, audit.Count);
        Assert.All(audit, row => Assert.DoesNotContain("permissions", row.DetailsJson));
        var paths = new[] { "app/package.json", "App/Service.cs", "app/view.ts", "app/nested/A.cs",
            "app2/File.cs", "outside.cs", "app/App.csproj", "app/../Other.cs" };
        var request = Request() with { Files = paths.Select(path => new ReviewFile(path, "General", "+change")).ToArray() };
        var first = await Wait((await Submit(request)).ReviewId);
        var hit = await Wait((await Submit(request, HttpStatusCode.OK)).ReviewId, "CachedHit");
        Assert.Equal(first.GuidanceCounts, hit.GuidanceCounts);
        var payload = Assert.Single(Calls);
        using var doc = JsonDocument.Parse(payload);
        var message = doc.RootElement.GetProperty("messages")[1].GetProperty("content").GetString()!;
        Assert.DoesNotContain("Unused guidance", message);
        Assert.DoesNotContain("finance-v1", message);
        var json = message.Split('\n')[0]["Project guidance: ".Length..];
        Assert.DoesNotContain("App.csproj", json);
        using var guidance = JsonDocument.Parse(json);
        Assert.Equal("Billing", guidance.RootElement.GetProperty("fields").GetProperty("purpose").GetString());
        var sorted = paths.Order(StringComparer.Ordinal).ToArray();
        var assigned = guidance.RootElement.GetProperty("groups").EnumerateArray()
            .SelectMany(g => g.GetProperty("fileNumbers").EnumerateArray()
                .Select(n => (Path: sorted[n.GetInt32() - 1], Profile: g.GetProperty("profile").GetProperty("id").GetString(),
                    Instructions: g.GetProperty("instructions").GetString()))).ToDictionary(x => x.Path);
        Assert.Equal(paths.Length, assigned.Count);
        foreach (var path in paths)
        {
            var isApi = path is "App/Service.cs" or "app/App.csproj";
            var isWeb = path is "app/package.json" or "app/view.ts";
            Assert.Equal(isApi ? "api-v1" : "web-v1", assigned[path].Profile);
            Assert.Equal(isApi ? "Check API permissions" : isWeb ? "Check UI boundaries" : null, assigned[path].Instructions);
        }

        api.Status = ComponentStatus.Removed;
        await Db.SaveChangesAsync();
        var remapped = await Wait((await Submit(request)).ReviewId);
        Assert.NotEqual(first.CacheKey, remapped.CacheKey);
        Assert.DoesNotContain("Check API permissions", Calls.Last());
        var historic = await Admin.GetFromJsonAsync<AppliedReviewGuidance>(Applied(hit.Id));
        Assert.Equal(2, historic!.Groups.Single(g => g.ComponentPath == api.Path).FileCount);
        Assert.Equal(4, historic.Groups.Single(g => g.ComponentPath == null).FileCount);
        Assert.DoesNotContain(historic.Groups, g => g.ComponentPath == unused.Path);
    }

    [Fact]
    public async Task RejectsInvalidTargetsAndRechecksPendingRulesAtApproval()
    {
        var other = await Db.Projects.Where(p => p.Slug == "other").Select(p => p.Id).SingleAsync();
        var foreign = Component("foreign.csproj", project: other);
        var local = Component("app/Test.csproj");
        await Db.SaveChangesAsync();
        using var dev = Client(AuthRoles.Dev);
        var state = await dev.GetFromJsonAsync<ReviewGuidanceState>(Url);
        Assert.Equal(local.Id, Assert.Single(state!.Components).Id);
        Task<HttpResponseMessage> Propose(params ReviewComponentInput[] rules) =>
            dev.PostAsJsonAsync(Url, new ProposeReviewGuidance(0, null, ComponentRules: rules));
        var valid = new ReviewComponentInput(local.Id, "web-v1");
        Assert.Equal(HttpStatusCode.BadRequest, (await Propose(valid, valid)).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await Propose(valid with { ComponentId = foreign.Id })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await Propose(valid with { ProfileId = "unknown" })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await Propose(valid with { ProfileId = null })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await Propose(valid with { Instructions = "password=secret" })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await Propose(valid with { Instructions = new string('a', 501) })).StatusCode);
        (await Propose(valid)).EnsureSuccessStatusCode();
        local.Status = ComponentStatus.Removed;
        await Db.SaveChangesAsync();
        Assert.Equal(HttpStatusCode.Conflict, (await Decide(1)).StatusCode);
        (await Decide(1, "Reject")).EnsureSuccessStatusCode();
        Assert.Null((await dev.GetFromJsonAsync<ReviewGuidanceState>(Url))!.Active);
    }
}
