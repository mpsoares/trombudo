using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using TrombaPortal.Api.Auth;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Ingestion.Contracts;
using Xunit;

namespace TrombaPortal.IntegrationTests;

public sealed class Phase3DashboardAndTriageTests(WebApplicationFactory<Program> factory)
    : IClassFixture<WebApplicationFactory<Program>>
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    [Fact]
    public async Task DashboardOverview_AndGlobalFindingsTriage_ComputeHealthSlaQuickWinsHotspotsAndStaleRadar()
    {
        var suffix = Guid.NewGuid().ToString("N")[..10];
        var actor = $"p3b-admin-{suffix}@company.test";
        var groupSlug = $"p3b-group-{suffix}";
        var projASlug = $"p3b-api-{suffix}";
        var projBSlug = $"p3b-web-{suffix}";
        var staleSlug = $"p3b-stale-{suffix}";
        var sharedPkgName = $"P3B.SharedPkg.{suffix}";
        var sharedCve = $"CVE-2026-9{suffix[..4]}";
        var resolvedCve = $"CVE-2026-8{suffix[..4]}";

        Guid? groupId = null;
        Guid? projAId = null;
        Guid? projBId = null;
        Guid? staleId = null;

        try
        {
            using var client = factory.CreateClient();

            // 1. Create isolated product group and 3 projects (2 active scanned, 1 stale unscanned)
            var groupResp = await SendJsonAsync(client, HttpMethod.Post, "/api/v1/project-groups",
                new CreateProjectGroupRequest(groupSlug, $"Core Suite {suffix}", "Phase 3B test group"),
                AuthRoles.Admin, actor);
            Assert.Equal(HttpStatusCode.Created, groupResp.StatusCode);
            var group = await groupResp.Content.ReadFromJsonAsync<ProjectGroupResponse>(JsonOptions);
            groupId = group!.Id;

            var projAResp = await SendJsonAsync(client, HttpMethod.Post, "/api/v1/projects",
                new CreateProjectRequest(projASlug, $"API {suffix}", "main", null, groupId, $"Team-{suffix}", null, ProjectCriticalityTier.Tier1, ["core"]),
                AuthRoles.Admin, actor);
            Assert.Equal(HttpStatusCode.Created, projAResp.StatusCode);
            projAId = (await projAResp.Content.ReadFromJsonAsync<ProjectDetailResponse>(JsonOptions))!.Id;

            var projBResp = await SendJsonAsync(client, HttpMethod.Post, "/api/v1/projects",
                new CreateProjectRequest(projBSlug, $"Web {suffix}", "main", null, groupId, $"Team-{suffix}", null, ProjectCriticalityTier.Tier2, ["web"]),
                AuthRoles.Admin, actor);
            Assert.Equal(HttpStatusCode.Created, projBResp.StatusCode);
            projBId = (await projBResp.Content.ReadFromJsonAsync<ProjectDetailResponse>(JsonOptions))!.Id;

            var staleResp = await SendJsonAsync(client, HttpMethod.Post, "/api/v1/projects",
                new CreateProjectRequest(staleSlug, $"Stale Worker {suffix}", "main", null, groupId, $"Team-{suffix}", null, ProjectCriticalityTier.Tier3, null),
                AuthRoles.Admin, actor);
            Assert.Equal(HttpStatusCode.Created, staleResp.StatusCode);
            staleId = (await staleResp.Content.ReadFromJsonAsync<ProjectDetailResponse>(JsonOptions))!.Id;

            // 2. Seed findings & dependencies directly with controlled timestamps so SLA overdue & MTTR are deterministic
            var now = DateTimeOffset.UtcNow;
            using (var scope = factory.Services.CreateScope())
            {
                var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();

                var pkg = new Package
                {
                    Id = Guid.NewGuid(),
                    Ecosystem = "NuGet",
                    Name = sharedPkgName,
                    Version = "1.0.0",
                    License = "MIT"
                };
                db.Packages.Add(pkg);

                var scanA = new Scan
                {
                    Id = Guid.NewGuid(),
                    ProjectId = projAId.Value,
                    Branch = "main",
                    CommitSha = "aaaaaaa1",
                    Source = ScanSource.CI,
                    ScannedAt = now.AddHours(-2),
                    SummaryJson = "{}"
                };
                var scanB = new Scan
                {
                    Id = Guid.NewGuid(),
                    ProjectId = projBId.Value,
                    Branch = "main",
                    CommitSha = "bbbbbbb1",
                    Source = ScanSource.CI,
                    ScannedAt = now.AddHours(-1),
                    SummaryJson = "{}"
                };
                db.Scans.AddRange(scanA, scanB);

                var dbProjA = await db.Projects.FirstAsync(p => p.Id == projAId.Value);
                var dbProjB = await db.Projects.FirstAsync(p => p.Id == projBId.Value);
                dbProjA.LastScanAt = scanA.ScannedAt;
                dbProjB.LastScanAt = scanB.ScannedAt;

                db.ProjectDependencies.AddRange(
                    new ProjectDependency { ProjectId = projAId.Value, PackageId = pkg.Id, IsTransitive = false, LastSeenScanId = scanA.Id },
                    new ProjectDependency { ProjectId = projBId.Value, PackageId = pkg.Id, IsTransitive = true, LastSeenScanId = scanB.Id });

                // Overdue KEV finding on Project A (first seen 5 days ago, fixable -> 2.0.0, no work item)
                db.Findings.Add(new Finding
                {
                    Id = Guid.NewGuid(),
                    ProjectId = projAId.Value,
                    PackageId = pkg.Id,
                    Type = FindingType.Vulnerability,
                    ExternalId = sharedCve,
                    Severity = FindingSeverity.Critical,
                    FixedVersion = "2.0.0",
                    EpssScore = 0.92m,
                    IsKev = true,
                    Status = FindingStatus.Open,
                    FirstSeenAt = now.AddDays(-5),
                    LastSeenAt = now.AddHours(-2),
                    WorkItemId = null
                });

                // Open Critical finding on Project B for same CVE (within SLA: 2 days ago, has work item)
                db.Findings.Add(new Finding
                {
                    Id = Guid.NewGuid(),
                    ProjectId = projBId.Value,
                    PackageId = pkg.Id,
                    Type = FindingType.Vulnerability,
                    ExternalId = sharedCve,
                    Severity = FindingSeverity.Critical,
                    FixedVersion = "2.0.0",
                    EpssScore = 0.92m,
                    IsKev = false,
                    Status = FindingStatus.Open,
                    FirstSeenAt = now.AddDays(-2),
                    LastSeenAt = now.AddHours(-1),
                    WorkItemId = "AZDO-42"
                });

                // Resolved High finding on Project A (MTTR = 24h)
                db.Findings.Add(new Finding
                {
                    Id = Guid.NewGuid(),
                    ProjectId = projAId.Value,
                    PackageId = pkg.Id,
                    Type = FindingType.Vulnerability,
                    ExternalId = resolvedCve,
                    Severity = FindingSeverity.High,
                    FixedVersion = "1.5.0",
                    EpssScore = 0.15m,
                    IsKev = false,
                    Status = FindingStatus.Resolved,
                    FirstSeenAt = now.AddDays(-4),
                    LastSeenAt = now.AddDays(-3),
                });

                await db.SaveChangesAsync();
            }

            // 3. Query Dashboard Overview scoped to our test group
            var overviewResp = await SendAsync(
                client, HttpMethod.Get,
                $"/api/v1/dashboard/overview?days=30&staleDays=14&groupId={groupId}",
                AuthRoles.Dev, actor);
            Assert.Equal(HttpStatusCode.OK, overviewResp.StatusCode);

            var overview = await overviewResp.Content.ReadFromJsonAsync<DashboardOverviewResponse>(JsonOptions);
            Assert.NotNull(overview);
            Assert.Equal(3, overview.ActiveProjectsCount);
            Assert.Equal(2, overview.TotalDependenciesCount);
            Assert.Equal(2, overview.OpenFindings.Total);
            Assert.Equal(2, overview.OpenFindings.Critical);
            Assert.Equal(1, overview.KevOpenCount);
            Assert.Equal(2, overview.FixableOpenCount);
            Assert.Equal(1, overview.OverdueSlaCount);
            Assert.Equal(1, overview.SlaMetrics.OverdueKev);
            Assert.Equal(1, overview.SlaMetrics.ResolvedInWindowCount);
            Assert.NotNull(overview.SlaMetrics.OverallMttrHours);
            Assert.InRange(overview.SlaMetrics.OverallMttrHours!.Value, 23.0, 25.0);
            Assert.True(overview.Trend.Count >= 25);

            // Quick Wins should recommend upgrading sharedPkgName -> 2.0.0 resolving 2 findings across 2 projects
            var topWin = Assert.Single(overview.QuickWins);
            Assert.Equal(sharedPkgName, topWin.PackageName);
            Assert.Equal("2.0.0", topWin.RecommendedVersion);
            Assert.Equal(2, topWin.AffectedProjectsCount);
            Assert.Equal(2, topWin.TotalFindingsResolved);
            Assert.Equal(1, topWin.KevResolved);

            // Blast Radius Hotspot should surface sharedCve across 2 projects
            var topHotspot = Assert.Single(overview.BlastRadiusHotspots);
            Assert.Equal(sharedCve, topHotspot.ExternalId);
            Assert.Equal(2, topHotspot.AffectedProjectsCount);
            Assert.True(topHotspot.IsKev);

            // Stale Projects radar should surface the unscanned project
            var staleItem = Assert.Single(overview.StaleProjects);
            Assert.Equal(staleSlug, staleItem.Slug);
            Assert.Null(staleItem.DaysSinceLastScan);

            // Group & Team breakdowns
            Assert.Single(overview.ByGroup);
            Assert.Single(overview.ByTeam);
            Assert.Contains(overview.TopLicenses, l => l.SpdxId == "MIT" && l.PackageCount == 2);

            // 4. Query Global Findings Triage Inbox with overdueSlaOnly + hasWorkItem=false
            var overdueResp = await SendAsync(
                client, HttpMethod.Get,
                $"/api/v1/findings?groupId={groupId}&status=Open&overdueSlaOnly=true&hasWorkItem=false",
                AuthRoles.Dev, actor);
            Assert.Equal(HttpStatusCode.OK, overdueResp.StatusCode);
            var overduePage = await overdueResp.Content.ReadFromJsonAsync<PagedResponse<GlobalFindingListItem>>(JsonOptions);
            Assert.NotNull(overduePage);
            var overdueFinding = Assert.Single(overduePage.Items);
            Assert.Equal(projASlug, overdueFinding.ProjectSlug);
            Assert.True(overdueFinding.IsKev);
            Assert.True(overdueFinding.IsOverdueSla);
            Assert.Null(overdueFinding.WorkItemId);

            // Filter hasWorkItem=true should return only Project B's finding
            var ticketedResp = await SendAsync(
                client, HttpMethod.Get,
                $"/api/v1/findings?groupId={groupId}&status=Open&hasWorkItem=true&fixableOnly=true",
                AuthRoles.Dev, actor);
            Assert.Equal(HttpStatusCode.OK, ticketedResp.StatusCode);
            var ticketedPage = await ticketedResp.Content.ReadFromJsonAsync<PagedResponse<GlobalFindingListItem>>(JsonOptions);
            Assert.NotNull(ticketedPage);
            var ticketed = Assert.Single(ticketedPage.Items);
            Assert.Equal(projBSlug, ticketed.ProjectSlug);
            Assert.Equal("AZDO-42", ticketed.WorkItemId);
            Assert.False(ticketed.IsOverdueSla);
        }
        finally
        {
            using var scope = factory.Services.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();

            var ids = new[] { projAId, projBId, staleId }.Where(id => id.HasValue).Select(id => id!.Value).ToList();
            if (ids.Count > 0)
            {
                await db.Projects.Where(p => ids.Contains(p.Id)).ExecuteDeleteAsync();
            }

            if (groupId.HasValue)
            {
                await db.ProjectGroups.Where(g => g.Id == groupId.Value).ExecuteDeleteAsync();
            }

            await db.Packages.Where(p => p.Name == sharedPkgName).ExecuteDeleteAsync();
            await db.AuditLogs.Where(a => a.Actor == actor).ExecuteDeleteAsync();
        }
    }

    private static Task<HttpResponseMessage> SendAsync(
        HttpClient client, HttpMethod method, string url, string role, string actor)
    {
        var request = new HttpRequestMessage(method, url);
        request.Headers.Add("X-Dev-User", actor);
        request.Headers.Add("X-Dev-Role", role);
        return client.SendAsync(request);
    }

    private static Task<HttpResponseMessage> SendJsonAsync<T>(
        HttpClient client, HttpMethod method, string url, T body, string role, string actor)
    {
        var request = new HttpRequestMessage(method, url)
        {
            Content = JsonContent.Create(body, options: JsonOptions)
        };
        request.Headers.Add("X-Dev-User", actor);
        request.Headers.Add("X-Dev-Role", role);
        return client.SendAsync(request);
    }
}
