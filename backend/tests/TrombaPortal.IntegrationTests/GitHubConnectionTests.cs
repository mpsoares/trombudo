using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Modules.Integrations.Contracts;
using Xunit;

namespace TrombaPortal.IntegrationTests;

public sealed class GitHubConnectionTests(WebApplicationFactory<Program> root) : GitHubFixture(root)
{
    private Task<int> ConsentsAsync() => DbAsync(db => db.GitHubPublicConsents.CountAsync());

    [Fact]
    public async Task TheKey_IsEncrypted_NeverShown_AndBelongsToOneApp()
    {
        await RefusedAsync(HttpStatusCode.BadRequest, await PutSettingsAsync(r => r with { AppId = 7, InstallationId = 70, PrivateKey = "not a key" }));
        await RefusedAsync(HttpStatusCode.BadRequest, await PutSettingsAsync(r => r with { CentralRepositoryId = CentralRepo }));
        await ConnectAsync(CentralRepo);
        var stale = (await SettingsAsync()).Revision - 1;
        await RefusedAsync(HttpStatusCode.Conflict, await PutSettingsAsync(r => r with { Revision = stale }));

        var secret = Key.Split('\n')[1].Trim();
        Assert.DoesNotContain(secret, await Admin.GetStringAsync("/api/v1/integrations/github"));
        Assert.StartsWith("dp:v1:", await DbAsync(db => db.IntegrationProvider.Select(s => s.ProtectedPrivateKey!).SingleAsync()));
        Assert.All(await DbAsync(db => db.AuditLogs.Select(a => a.DetailsJson).ToListAsync()), d => Assert.DoesNotContain(secret, d));

        await RefusedAsync(HttpStatusCode.BadRequest, await PutSettingsAsync(r => r with { AppId = 8 }));
        await OkAsync(await PutSettingsAsync(r => r with { AppId = null, InstallationId = null, RemoveCredentials = true }));
        var removed = await SettingsAsync();
        Assert.Equal((false, false, (long?)null), (removed.HasPrivateKey, removed.Connected, removed.AppId));
        await RefusedAsync(HttpStatusCode.BadRequest, await Admin.PostAsync("/api/v1/integrations/github/test", null));
    }

    [Fact]
    public async Task TheTest_ReportsWhatTheAppMayDo_AndWritesNothing()
    {
        GitHub.Repositories[ShopRepo] = new("acme/shop", Visibility: "internal");
        GitHub.Permissions["issues"] = "read";
        await ConnectAsync();
        var result = await (await Admin.PostAsync("/api/v1/integrations/github/test", null)).Content.ReadFromJsonAsync<GitHubConnectionTest>(Json);
        Assert.Equal(("tromba-test", "acme", false, false, true), (result!.App, result.Account, result.WriteAccessVerified, result.CanWriteIssues, result.CanWritePullRequests));
        Assert.Equal(3, result.Repositories.Count);
        Assert.NotNull(result.Repositories.Single(r => r.Id == ShopRepo).BlockedReason);
        Assert.Empty(GitHub.Writes);
        Assert.All(GitHub.Hosts, h => Assert.Equal("api.github.com", h));

        GitHub.Intercept = _ => new HttpResponseMessage(HttpStatusCode.Unauthorized) { Content = new StringContent("upstream-detail") };
        Assert.DoesNotContain("upstream-detail", await RefusedAsync(HttpStatusCode.BadGateway, await Admin.PostAsync("/api/v1/integrations/github/test", null)));
    }

    [Fact]
    public async Task ABinding_NeedsAUsableRepository_AndAutomationNeedsADestination()
    {
        var project = await ProjectAsync("payments");
        await RefusedAsync(HttpStatusCode.BadRequest, await BindAsync(project.Id, r => r with { RepositoryId = PaymentsRepo }));
        await ConnectAsync();
        Assert.Equal(HttpStatusCode.NotFound, (await Admin.GetAsync($"/api/v1/integrations/github/projects/{Guid.NewGuid()}")).StatusCode);
        foreach (var unusable in new[] { new FakeRepository("acme/x", Installed: false), new("acme/x", Archived: true), new("acme/x", Visibility: "internal") })
        {
            GitHub.Repositories[ShopRepo] = unusable;
            await RefusedAsync(HttpStatusCode.BadRequest, await BindAsync(project.Id, r => r with { RepositoryId = ShopRepo }));
        }
        await RefusedAsync(HttpStatusCode.BadRequest, await BindAsync(project.Id, r => r with { PostPrComments = true }));
        await RefusedAsync(HttpStatusCode.BadRequest, await BindAsync(project.Id, r => r with { AutoCreateEnabled = true }));
        await RefusedAsync(HttpStatusCode.BadRequest, await BindAsync(project.Id, r => r with { AutoCreateEnabled = true, IssueTarget = "Central" }));
        await RefusedAsync(HttpStatusCode.BadRequest, await PutSettingsAsync(r => r with { AutoCreateAdvisoryIssues = true }));
        await OkAsync(await BindAsync(project.Id, r => r with { RepositoryId = PaymentsRepo, PostPrComments = true, AutoCreateEnabled = true }));
        await RefusedAsync(HttpStatusCode.Conflict, await BindAsync(project.Id, r => r with { Revision = 0 }));

        // Switching features off works while GitHub does not answer.
        GitHub.Intercept = _ => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
        await RefusedAsync(HttpStatusCode.BadGateway, await BindAsync(project.Id, r => r));
        await OkAsync(await BindAsync(project.Id, r => r with { PostPrComments = false, AutoCreateEnabled = false }));
    }

    [Fact]
    public async Task APublicRepository_NeedsConsentForEachOperation_AndLosesItWhenThingsChange()
    {
        GitHub.Repositories[PaymentsRepo] = new("acme/payments", Visibility: "public");
        var project = await ProjectAsync("payments");
        await UseGitHubAsync();
        await OkAsync(await BindAsync(project.Id, r => r with { RepositoryId = PaymentsRepo, AllowPublicPrComments = true }));
        Assert.Contains("no Admin has allowed public issues", await RefusedAsync(HttpStatusCode.Conflict, await CreateAsync(await FindingAsync(project, "CVE-2026-1"))));
        await RefusedAsync(HttpStatusCode.BadRequest, await BindAsync(project.Id, r => r with { AutoCreateEnabled = true }));
        await OkAsync(await BindAsync(project.Id, r => r with { AllowPublicIssues = true }));
        await OkAsync(await CreateAsync(await FindingAsync(project, "CVE-2026-2")));
        Assert.Equal(2, await ConsentsAsync());

        // Revoked: the next write is blocked. Granted again, then private in between: asked again.
        await OkAsync(await BindAsync(project.Id, r => r with { AllowPublicIssues = false }));
        await RefusedAsync(HttpStatusCode.Conflict, await CreateAsync(await FindingAsync(project, "CVE-2026-3")));
        await OkAsync(await BindAsync(project.Id, r => r with { AllowPublicIssues = true }));
        GitHub.Repositories[PaymentsRepo] = new("acme/payments");
        await OkAsync(await CreateAsync(await FindingAsync(project, "CVE-2026-4")));
        GitHub.Repositories[PaymentsRepo] = new("acme/payments", Visibility: "public");
        await RefusedAsync(HttpStatusCode.Conflict, await CreateAsync(await FindingAsync(project, "CVE-2026-5")));
        Assert.Equal(0, await ConsentsAsync());

        await OkAsync(await BindAsync(project.Id, r => r with { AllowPublicIssues = true }));
        await OkAsync(await PutSettingsAsync(r => r with { InstallationId = 71 }));
        Assert.Equal(0, await ConsentsAsync());
        var audits = await DbAsync(db => db.AuditLogs.Where(a => a.Action == "GitHub.PublicConsentChanged").Select(a => a.DetailsJson).ToListAsync());
        Assert.Contains(audits, a => a.Contains("visibility_changed"));
        Assert.Contains(audits, a => a.Contains("installation_changed"));
        Assert.Equal(4, audits.Count(a => a.Contains("true")));
    }

    [Theory]
    [InlineData("transferred", "changed owner")]
    [InlineData("removed", "cannot access")]
    [InlineData("archived", "archived")]
    [InlineData("internal", "Only private and public")]
    [InlineData("no-issues", "Issues are disabled")]
    public async Task AWrite_ChecksTheRepositoryAsItIsNow(string change, string reason)
    {
        var project = await ProjectAsync("payments");
        await UseGitHubAsync();
        await OkAsync(await BindAsync(project.Id, r => r with { RepositoryId = PaymentsRepo }));
        var finding = await FindingAsync(project, "CVE-2026-1");
        GitHub.Repositories[PaymentsRepo] = change switch
        {
            "transferred" => new("other/payments", Owner: 66),
            "removed" => new("acme/payments", Installed: false),
            "archived" => new("acme/payments", Archived: true),
            "internal" => new("acme/payments", Visibility: "internal"),
            _ => new("acme/payments", HasIssues: false)
        };
        Assert.Contains(reason, await RefusedAsync(HttpStatusCode.Conflict, await CreateAsync(finding)));
        Assert.Empty(GitHub.Writes);

        if (change != "transferred") return;
        // Saving the binding again accepts the new owner.
        await OkAsync(await BindAsync(project.Id, r => r));
        var created = await (await CreateAsync(finding)).Content.ReadFromJsonAsync<CreateWorkItemResponse>(Json);
        Assert.Equal("https://github.com/other/payments/issues/1", created!.WorkItemUrl);
    }

    [Fact]
    public async Task ErrorsAndRateLimits_AreReportedWithoutUpstreamText_AndWaitAsLongAsAsked()
    {
        var project = await ProjectAsync("payments");
        await UseGitHubAsync();
        await OkAsync(await BindAsync(project.Id, r => r with { RepositoryId = PaymentsRepo, AutoCreateEnabled = true }));
        var finding = await FindingAsync(project, "CVE-2026-1");
        HttpResponseMessage? OnPost(HttpRequestMessage request, Func<HttpResponseMessage> answer) =>
            request.Method == HttpMethod.Post && request.RequestUri!.AbsolutePath.EndsWith("/issues", StringComparison.Ordinal) ? answer() : null;

        GitHub.Intercept = r => OnPost(r, () => new HttpResponseMessage(HttpStatusCode.Forbidden) { Content = new StringContent("upstream-detail") });
        var denied = await RefusedAsync(HttpStatusCode.BadGateway, await CreateAsync(finding));
        Assert.Contains("lacks a required permission", denied);
        Assert.DoesNotContain("upstream-detail", denied);

        GitHub.Intercept = r => OnPost(r, () =>
        {
            var limited = new HttpResponseMessage(HttpStatusCode.Forbidden);
            limited.Headers.Add("Retry-After", "1800");
            return limited;
        });
        var message = await QueueAsync(DomainEventTypes.NewCriticalFinding, project.Id,
            new { findingId = finding.Id, destination = "GitHub", routingRevision = 2, repositoryId = PaymentsRepo });
        await DispatchAsync();
        var waiting = await DbAsync(db => db.OutboxMessages.AsNoTracking().SingleAsync(m => m.Id == message.Id));
        Assert.True(waiting.NextAttemptAt > DateTimeOffset.UtcNow.AddMinutes(25));
        Assert.Equal("GitHub's rate limit was reached.", waiting.LastError);

        // Nothing was written, so nothing is left unresolved.
        Assert.Empty((await SettingsAsync()).UnresolvedDeliveries);
        GitHub.Intercept = _ => null;
        await OkAsync(await CreateAsync(finding));
        Assert.Single(GitHub.Issues);
        Assert.Contains(GitHub.TokenRequests, t => t.Contains("""{"metadata":"read","issues":"write"}"""));
        Assert.DoesNotContain(GitHub.TokenRequests, t => t.Contains("pull_requests"));
    }
}
