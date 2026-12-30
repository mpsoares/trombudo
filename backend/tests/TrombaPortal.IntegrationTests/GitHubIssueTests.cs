using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Modules.Integrations.Contracts;
using TrombaPortal.Modules.Integrations.Services;
using Xunit;

namespace TrombaPortal.IntegrationTests;

public sealed class GitHubIssueTests(WebApplicationFactory<Program> root) : GitHubFixture(root)
{
    private static SystemAdvisory Advisory() => new()
    {
        Id = Guid.NewGuid(), ExternalId = "CVE-2026-9", Title = "Keycloak RCE", Vendor = "Red Hat", Product = "Keycloak", Severity = FindingSeverity.Critical,
        MatchedKeyword = "secret-keyword", FirstSeenAt = DateTimeOffset.UtcNow, LastSeenAt = DateTimeOffset.UtcNow, UpdatedAt = DateTimeOffset.UtcNow, UpdatedBy = "test"
    };

    private object Automatic(Finding finding, long repository = PaymentsRepo, long revision = 2) =>
        new { findingId = finding.Id, destination = "GitHub", routingRevision = revision, repositoryId = repository };

    [Fact]
    public async Task EachProject_GoesToItsOwnDestination_AndEqualNumbersLinkToTheirRepository()
    {
        var (payments, shop, inventory, off) = (await ProjectAsync("payments"), await ProjectAsync("shop"), await ProjectAsync("inventory"), await ProjectAsync("off"));
        await UseGitHubAsync(CentralRepo);
        await OkAsync(await BindAsync(payments.Id, r => r with { RepositoryId = PaymentsRepo }));
        await OkAsync(await BindAsync(shop.Id, r => r with { RepositoryId = ShopRepo, IssueTarget = "Central" }));
        await OkAsync(await BindAsync(inventory.Id, r => r with { IssueTarget = "Central" }));
        await OkAsync(await BindAsync(off.Id, r => r with { RepositoryId = ShopRepo, IssueTarget = "Disabled" }));
        var unbound = await ProjectAsync("unbound");

        var first = await FindingAsync(payments, "CVE-2026-1");
        await OkAsync(await CreateAsync(first));
        var second = await FindingAsync(shop, "CVE-2026-2");
        await OkAsync(await CreateAsync(second));
        await OkAsync(await CreateAsync(await FindingAsync(inventory, "CVE-2026-3")));
        Assert.Contains("disabled for this project", await RefusedAsync(HttpStatusCode.BadRequest, await CreateAsync(await FindingAsync(off, "CVE-2026-4"))));
        Assert.Contains("No GitHub repository is bound", await RefusedAsync(HttpStatusCode.BadRequest, await CreateAsync(await FindingAsync(unbound, "CVE-2026-5"))));

        Assert.Equal(["acme/payments", "acme/security", "acme/security"], GitHub.Issues.Select(i => i.Repository));
        var (a, b) = (await ReadAsync(first), await ReadAsync(second));
        Assert.Equal((a.WorkItemId, "https://github.com/acme/payments/issues/1", PaymentsRepo), ("1", a.WorkItemUrl, a.WorkItemRepositoryId));
        Assert.Equal((b.WorkItemId, "https://github.com/acme/security/issues/1", CentralRepo), ("1", b.WorkItemUrl, b.WorkItemRepositoryId));

        // The private text is complete. It mentions nobody.
        var body = GitHub.Issues[0].Body;
        Assert.Contains("Project payments", body);
        Assert.Contains($"https://portal.example.test/findings?finding={first.Id}", body);
        Assert.DoesNotContain("@1.0.0", body, StringComparison.Ordinal);

        var bases = await Dev.GetFromJsonAsync<WorkItemLinkBases>("/api/v1/work-items/link-bases", Json);
        Assert.Equal(("GitHub", "acme/security"), (bases!.Provider, bases.AdvisoryDestination!.Name));
        Assert.Equal("acme/payments", bases.ProjectDestinations![payments.Id].Name);
        Assert.NotNull(bases.ProjectDestinations[off.Id].BlockedReason);
        var page = await Dev.GetStringAsync("/api/v1/findings?pageSize=50");
        Assert.Contains("https://github.com/acme/payments/issues/1", page);
        Assert.Contains("https://github.com/acme/security/issues/1", await Dev.GetStringAsync($"/api/v1/projects/{shop.Id}/findings"));
    }

    [Fact]
    public async Task ASharedIssue_StatesTheEarliestDeadline_AndNeverSpansDestinations()
    {
        var (payments, shop) = (await ProjectAsync("payments"), await ProjectAsync("shop"));
        await UseGitHubAsync();
        await OkAsync(await BindAsync(payments.Id, r => r with { RepositoryId = PaymentsRepo }));
        await OkAsync(await BindAsync(shop.Id, r => r with { RepositoryId = ShopRepo }));
        Finding[] mine = [await FindingAsync(payments, "CVE-2026-1", FindingSeverity.Low), await FindingAsync(payments, "CVE-2026-2", FindingSeverity.Critical, daysOld: 3)];
        var other = await FindingAsync(shop, "CVE-2026-3");
        Task<HttpResponseMessage> Share(params Finding[] findings) =>
            Dev.PostAsJsonAsync("/api/v1/findings/work-items", new CreateSharedWorkItemRequest([.. findings.Select(f => f.Id)]));

        await RefusedAsync(HttpStatusCode.Conflict, await Share([.. mine, other]));
        Assert.Empty(GitHub.Writes);
        var preview = await (await Dev.PostAsJsonAsync("/api/v1/findings/work-items/preview", new { findingIds = mine.Append(other).Select(f => f.Id) }))
            .Content.ReadFromJsonAsync<WorkItemPreviewResponse>(Json);
        Assert.Equal(["acme/payments", "acme/shop"], preview!.Destinations.Select(d => d.Repository));

        var created = await (await Share(mine)).Content.ReadFromJsonAsync<CreateSharedWorkItemResponse>(Json);
        Assert.Equal(2, created!.FindingIds.Count);
        var issue = Assert.Single(GitHub.Issues);
        Assert.Contains("CVE-2026-1", issue.Body);
        Assert.Contains("CVE-2026-2", issue.Body);
        var dates = System.Text.RegularExpressions.Regex.Matches(issue.Body, @"Fix by:\*\* \D*(\d{4}-\d{2}-\d{2})").Select(m => m.Groups[1].Value).ToList();
        if (dates.Count > 1) Assert.Equal(dates.Min(StringComparer.Ordinal), dates[0]);
        Assert.Equal("1", (await ReadAsync(mine[0])).WorkItemId);
        await RefusedAsync(HttpStatusCode.Conflict, await Share(mine));
    }

    [Fact]
    public async Task ManualAndAutomaticRequests_AtTheSameTime_CreateOneIssue()
    {
        var project = await ProjectAsync("payments");
        await UseGitHubAsync();
        await OkAsync(await BindAsync(project.Id, r => r with { RepositoryId = PaymentsRepo, AutoCreateEnabled = true }));
        var finding = await FindingAsync(project, "CVE-2026-1");
        await QueueAsync(DomainEventTypes.NewCriticalFinding, project.Id, Automatic(finding));
        await QueueAsync(DomainEventTypes.KnownExploited, project.Id, Automatic(finding));
        var requests = await Task.WhenAll(CreateAsync(finding), CreateAsync(finding), CreateAsync(finding));
        await DispatchAsync();
        Assert.All(requests, r => Assert.True(r.IsSuccessStatusCode));
        Assert.Single(GitHub.Issues);
        Assert.Empty(await DeadAsync());

        // The same finding in the automatic path alone, and one below the threshold.
        var (next, minor) = (await FindingAsync(project, "CVE-2026-2"), await FindingAsync(project, "CVE-2026-3", FindingSeverity.Low));
        await QueueAsync(DomainEventTypes.NewCriticalFinding, project.Id, Automatic(next));
        await QueueAsync(DomainEventTypes.NewCriticalFinding, project.Id, Automatic(minor));
        await DispatchAsync();
        Assert.Equal("2", (await ReadAsync(next)).WorkItemId);
        Assert.Null((await ReadAsync(minor)).WorkItemId);
    }

    [Theory]
    [InlineData("open", 1)]
    [InlineData("closed", 1)]
    [InlineData("missing", 0)]
    [InlineData("foreign", 0)]
    public async Task ALostResponse_IsRecoveredFromTheIssueItCreated_AndNeverRepeated(string state, int recovered)
    {
        var project = await ProjectAsync("payments");
        await UseGitHubAsync();
        await OkAsync(await BindAsync(project.Id, r => r with { RepositoryId = PaymentsRepo }));
        var finding = await FindingAsync(project, "CVE-2026-1");
        GitHub.AfterWrite = _ => new HttpResponseMessage(HttpStatusCode.BadGateway);
        await RefusedAsync(HttpStatusCode.BadGateway, await CreateAsync(finding));
        GitHub.AfterWrite = _ => null;

        var issue = Assert.Single(GitHub.Issues);
        GitHub.Issues.Clear();
        // Someone who copies the marker, and a pull request with it, are not what the portal wrote.
        GitHub.Issues.Add(issue with { Number = 90, User = "mallory" });
        GitHub.Issues.Add(issue with { Number = 91, IsPullRequest = true });
        if (state is "open" or "closed") GitHub.Issues.Add(issue with { State = state });

        var response = await CreateAsync(finding);
        Assert.Single(GitHub.Writes);
        if (recovered == 1)
        {
            await OkAsync(response);
            Assert.Equal("https://github.com/acme/payments/issues/1", (await ReadAsync(finding)).WorkItemUrl);
            Assert.Empty((await SettingsAsync()).UnresolvedDeliveries);
            return;
        }
        Assert.Contains("may already have created an issue", await RefusedAsync(HttpStatusCode.Conflict, response));
        var claim = Assert.Single((await SettingsAsync()).UnresolvedDeliveries);
        await OkAsync(await Admin.PostAsJsonAsync("/api/v1/integrations/github/deliveries/release", new { claim.DeliveryKey }));
        await OkAsync(await CreateAsync(finding));
        Assert.Equal(2, GitHub.Writes.Count);
    }

    [Fact]
    public async Task QueuedWork_StopsWhenItsRepositoryOrOptInChanged()
    {
        var project = await ProjectAsync("payments");
        await UseGitHubAsync();
        await OkAsync(await BindAsync(project.Id, r => r with { RepositoryId = PaymentsRepo, AutoCreateEnabled = true }));
        var finding = await FindingAsync(project, "CVE-2026-1");
        await QueueAsync(DomainEventTypes.NewCriticalFinding, project.Id, Automatic(finding));
        await OkAsync(await BindAsync(project.Id, r => r with { RepositoryId = ShopRepo }));
        await DispatchAsync();
        Assert.Equal(("GitHubIssue", "destination_changed"), (Assert.Single(await DeadAsync()).Destination, (await DeadAsync())[0].LastError));

        await OkAsync(await BindAsync(project.Id, r => r with { AutoCreateEnabled = false }));
        await QueueAsync(DomainEventTypes.NewCriticalFinding, project.Id, Automatic(finding, ShopRepo));
        await DispatchAsync();
        Assert.Equal(2, (await DeadAsync()).Length);
        Assert.Empty(GitHub.Writes);
    }

    [Fact]
    public async Task AWatchlistAdvisory_GoesOnlyToTheCentralRepository()
    {
        var advisory = Advisory();
        await SeedAsync(advisory);
        await UseGitHubAsync();
        Task<HttpResponseMessage> Create() => Dev.PostAsync($"/api/v1/system-advisories/{advisory.Id}/work-item", null);
        Assert.Contains("No central GitHub repository", await RefusedAsync(HttpStatusCode.BadRequest, await Create()));

        await OkAsync(await PutSettingsAsync(r => r with { CentralRepositoryId = CentralRepo, AutoCreateAdvisoryIssues = true }));
        await QueueAsync(DomainEventTypes.SystemAdvisoryMatched, null,
            new { advisoryId = advisory.Id, destination = "GitHub", routingRevision = 2, repositoryId = CentralRepo });
        await DispatchAsync();
        await OkAsync(await Create());
        var issue = Assert.Single(GitHub.Issues);
        Assert.Equal("acme/security", issue.Repository);
        Assert.Contains("secret-keyword", issue.Body);
        var stored = await DbAsync(db => db.SystemAdvisories.AsNoTracking().SingleAsync());
        Assert.Equal(("1", "GitHub", SystemAdvisoryStatus.TicketCreated), (stored.WorkItemId, stored.WorkItemProvider, stored.Status));
    }

    [Fact]
    public async Task APublicIssue_HoldsNothingInternal()
    {
        GitHub.Repositories[CentralRepo] = new("acme/security", Visibility: "public");
        var project = await ProjectAsync("payments");
        var advisory = Advisory();
        await SeedAsync(advisory);
        await ConnectAsync();
        await RefusedAsync(HttpStatusCode.BadRequest, await PutSettingsAsync(r => r with { CentralRepositoryId = CentralRepo, AutoCreateAdvisoryIssues = true }));
        await OkAsync(await PutSettingsAsync(r => r with { CentralRepositoryId = CentralRepo, AllowPublicCentralIssues = true }));
        await OkAsync(await SwitchAsync("GitHub"));
        await OkAsync(await BindAsync(project.Id, r => r with { RepositoryId = PaymentsRepo, IssueTarget = "Central" }));

        var now = DateTimeOffset.UtcNow;
        var review = new AiReview
        {
            Id = Guid.NewGuid(), ProjectId = project.Id, Provider = "GitHub", PullRequestId = "5", RepositoryId = "101", RepositoryName = "acme/payments",
            SourceBranch = "secret-branch", TargetBranch = "main", CommitSha = "abc123", PullRequestKey = "GitHub:101:5", Model = "m", PromptVersion = "1",
            DiffSha256 = "x", CacheKey = "x", Status = "Completed", RequestedAt = now
        };
        var ai = new AiReviewFinding
        {
            Id = Guid.NewGuid(), ProjectId = project.Id, PullRequestKey = review.PullRequestKey, FirstReviewId = review.Id, LastReviewId = review.Id,
            FilePath = "src/Auth.cs", StartLine = 3, EndLine = 4, Title = "secret-title", Category = "CodeSecurity", Severity = "High",
            Confidence = "High", TriageStatus = "Confirmed", TriagedBy = "secret-person", TriageNote = "secret-note", Explanation = "secret-explanation",
            SuggestedFix = "secret-fix", CreatedAt = now
        };
        await SeedAsync(review);
        await SeedAsync(ai);
        await OkAsync(await CreateAsync(await FindingAsync(project, "CVE-2026-1")));
        await OkAsync(await Dev.PostAsync($"/api/v1/system-advisories/{advisory.Id}/work-item", null));
        await OkAsync(await Admin.PostAsync($"/api/v1/ai-reviews/findings/{ai.Id}/work-item", null));
        await DispatchAsync();
        Assert.Empty(await DeadAsync());

        Assert.Equal(3, GitHub.Issues.Count);
        foreach (var text in GitHub.Issues.Select(i => i.Title + "\n" + i.Body))
        {
            foreach (var secret in new[] { "secret-", "portal.example.test", "payments", "Team-", "Fix by", "sla" })
                Assert.DoesNotContain(secret, text, StringComparison.OrdinalIgnoreCase);
        }
        Assert.Contains("2.0.0", GitHub.Issues[0].Body);
        Assert.Contains("src/Auth.cs:3-4", GitHub.Issues[2].Body);
        Assert.Contains("https://github.com/acme/security/issues/3", await Admin.GetStringAsync("/api/v1/ai-reviews/findings"));
    }

    [Fact]
    public async Task AnIncident_ShowsEachDestination_AndStopsWhenItChangesAfterApproval()
    {
        var project = await ProjectAsync("payments");
        await UseGitHubAsync();
        await OkAsync(await BindAsync(project.Id, r => r with { RepositoryId = PaymentsRepo }));
        var finding = await FindingAsync(project, "CVE-2026-1000");
        var now = DateTimeOffset.UtcNow;
        var scan = new Scan { Id = Guid.NewGuid(), ProjectId = project.Id, Branch = "main", CommitSha = "abc", ScannedAt = now };
        await SeedAsync(scan, new ProjectDependency { ProjectId = project.Id, PackageId = finding.PackageId, LastSeenScanId = scan.Id });
        var name = await DbAsync(db => db.Packages.Where(p => p.Id == finding.PackageId).Select(p => p.Name + "@1.0.0").SingleAsync());

        async Task<IncidentPreview> PreviewAsync(string? query = null)
        {
            var response = await Admin.PostAsJsonAsync("/api/v1/incidents/preview", new IncidentRequest(query ?? name), Json);
            await OkAsync(response);
            return (await response.Content.ReadFromJsonAsync<IncidentPreview>(Json))!;
        }
        var preview = await PreviewAsync();
        Assert.Equal("acme/payments", Assert.Single(preview.Projects).Destination);
        Assert.Equal(1, preview.TicketsToQueue);
        await OkAsync(await Admin.PostAsJsonAsync("/api/v1/incidents/respond", new IncidentRequest(name, preview.PreviewId), Json));
        await OkAsync(await BindAsync(project.Id, r => r with { RepositoryId = ShopRepo }));
        await DispatchAsync();
        Assert.Equal("GitHubIssue", Assert.Single(await DeadAsync()).Destination);
        Assert.Empty(GitHub.Writes);

        // A new approval for the new destination.
        preview = await PreviewAsync();
        Assert.Equal(("acme/shop", 1), (preview.Projects[0].Destination, preview.TicketsToQueue));
        await OkAsync(await Admin.PostAsJsonAsync("/api/v1/incidents/respond", new IncidentRequest(name, preview.PreviewId), Json));
        await DispatchAsync();
        Assert.Equal("acme/shop", Assert.Single(GitHub.Issues).Repository);
        Assert.Equal("https://github.com/acme/shop/issues/1", (await PreviewAsync()).Projects[0].IncidentTicketUrl);
        // A package search is an investigation. Only a search for the advisory links its findings.
        Assert.Null((await ReadAsync(finding)).WorkItemId);

        preview = await PreviewAsync("CVE-2026-1000");
        await OkAsync(await Admin.PostAsJsonAsync("/api/v1/incidents/respond", new IncidentRequest("CVE-2026-1000", preview.PreviewId), Json));
        await DispatchAsync();
        var linked = await ReadAsync(finding);
        Assert.Equal(("2", "GitHub", ShopRepo, "https://github.com/acme/shop/issues/2"),
            (linked.WorkItemId, linked.WorkItemProvider, linked.WorkItemRepositoryId, linked.WorkItemUrl));
    }
}
