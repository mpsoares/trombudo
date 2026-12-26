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

public sealed class Phase3ProjectManagementTests(WebApplicationFactory<Program> factory)
    : IClassFixture<WebApplicationFactory<Program>>
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    [Theory]
    [InlineData("https://portal.company.test/", "https://portal.company.test")]
    [InlineData("", "http://localhost")]
    public async Task Onboarding_UsesThePublicAddress_SoAKeyIsNotSentOverHttp(string publicUrl, string expected)
    {
        using var portal = factory.WithWebHostBuilder(builder => builder.UseSetting("Portal:PublicUrl", publicUrl));
        using var client = portal.CreateClient();
        var actor = "mt03-admin@company.test";
        var slug = $"mt03-{Guid.NewGuid():N}"[..20];
        var created = await SendJsonAsync(client, HttpMethod.Post, "/api/v1/projects",
            new CreateProjectRequest(Slug: slug, Name: slug, DefaultBranch: "main"), AuthRoles.Admin, actor);
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        var project = await created.Content.ReadFromJsonAsync<ProjectDetailResponse>(JsonOptions);
        try
        {
            var response = await SendAsync(client, HttpMethod.Get, $"/api/v1/projects/{project!.Id}/onboarding", AuthRoles.Dev, actor);
            var onboarding = await response.Content.ReadFromJsonAsync<ProjectOnboardingResponse>(JsonOptions);

            Assert.Equal(expected, onboarding!.PortalUrl);
            Assert.Contains($"--portal-url {expected} ", onboarding.CliCommand);
        }
        finally
        {
            await SendAsync(client, HttpMethod.Delete, $"/api/v1/projects/{project!.Id}", AuthRoles.Admin, actor);
        }
    }

    [Fact]
    public async Task ProjectGroups_ProjectCrud_ApiKeys_Onboarding_Dependencies_AndScanDiff_WorkEndToEnd()
    {
        var suffix = Guid.NewGuid().ToString("N")[..10];
        var actor = $"p3-admin-{suffix}@company.test";
        var groupSlug = $"prod-group-{suffix}";
        var projectSlug = $"p3-svc-{suffix}";
        var pkgA = $"P3.PkgA.{suffix}";
        var pkgB = $"P3.PkgB.{suffix}";

        Guid? groupId = null;
        Guid? projectId = null;
        Guid? apiKeyId = null;

        try
        {
            using var client = factory.CreateClient();

            // 1. Create Project Group (Admin only)
            var devGroupResp = await SendJsonAsync(client, HttpMethod.Post, "/api/v1/project-groups",
                new CreateProjectGroupRequest(groupSlug, "Payments Platform", "Core payment services"),
                AuthRoles.Dev, actor);
            Assert.Equal(HttpStatusCode.Forbidden, devGroupResp.StatusCode);

            var createGroupResp = await SendJsonAsync(client, HttpMethod.Post, "/api/v1/project-groups",
                new CreateProjectGroupRequest(groupSlug, "Payments Platform", "Core payment services"),
                AuthRoles.Admin, actor);
            Assert.Equal(HttpStatusCode.Created, createGroupResp.StatusCode);
            var group = await createGroupResp.Content.ReadFromJsonAsync<ProjectGroupResponse>(JsonOptions);
            Assert.NotNull(group);
            groupId = group.Id;

            // 2. Create Project with Tier1, OwnerTeam, Tags, Group
            var createProjResp = await SendJsonAsync(client, HttpMethod.Post, "/api/v1/projects",
                new CreateProjectRequest(
                    Slug: projectSlug,
                    Name: $"Billing API {suffix}",
                    DefaultBranch: "main",
                    RepositoryUrl: "https://dev.azure.com/org/proj/_git/billing",
                    GroupId: groupId,
                    OwnerTeam: "Payments",
                    OwnerEmail: "payments@company.test",
                    CriticalityTier: ProjectCriticalityTier.Tier1,
                    Tags: ["pci", "customer-facing", "PCI"]),
                AuthRoles.Admin, actor);
            Assert.Equal(HttpStatusCode.Created, createProjResp.StatusCode);
            var proj = await createProjResp.Content.ReadFromJsonAsync<ProjectDetailResponse>(JsonOptions);
            Assert.NotNull(proj);
            projectId = proj.Id;
            Assert.Equal(ProjectCriticalityTier.Tier1, proj.CriticalityTier);
            Assert.Equal("Payments", proj.OwnerTeam);
            Assert.Equal(2, proj.Tags.Count);
            Assert.Contains("pci", proj.Tags);

            // Filter GET /api/v1/projects by groupId, tier, and tag
            var filteredResp = await SendAsync(
                client, HttpMethod.Get,
                $"/api/v1/projects?groupId={groupId}&tier=Tier1&tag=pci",
                AuthRoles.Dev, actor);
            Assert.Equal(HttpStatusCode.OK, filteredResp.StatusCode);
            var filtered = await filteredResp.Content.ReadFromJsonAsync<PagedResponse<ProjectListItem>>(JsonOptions);
            Assert.NotNull(filtered);
            Assert.Single(filtered.Items);
            Assert.Equal(projectId, filtered.Items[0].Id);

            // 3. Mint project-scoped API key & verify onboarding snippets
            var createKeyResp = await SendJsonAsync(client, HttpMethod.Post, "/api/v1/api-keys",
                new CreateApiKeyRequest($"ci-{suffix}", projectId, DateTimeOffset.UtcNow.AddDays(90)),
                AuthRoles.Admin, actor);
            Assert.Equal(HttpStatusCode.Created, createKeyResp.StatusCode);
            var key = await createKeyResp.Content.ReadFromJsonAsync<CreateApiKeyResponse>(JsonOptions);
            Assert.NotNull(key);
            apiKeyId = key.Id;
            Assert.StartsWith("trmb_", key.RawKey);

            var onboardingResp = await SendAsync(client, HttpMethod.Get, $"/api/v1/projects/{projectId}/onboarding", AuthRoles.Dev, actor);
            Assert.Equal(HttpStatusCode.OK, onboardingResp.StatusCode);
            var onboarding = await onboardingResp.Content.ReadFromJsonAsync<ProjectOnboardingResponse>(JsonOptions);
            Assert.NotNull(onboarding);
            Assert.Contains(projectSlug, onboarding.CliCommand);
            Assert.Contains(projectSlug, onboarding.AzurePipelinesYaml);
            Assert.Contains(projectSlug, onboarding.GitHubActionsYaml);

            // 4. Push 2 scans using the minted project-scoped key (verifies LastUsedAt, SBOM /dependencies, and /diff)
            var t1 = DateTimeOffset.UtcNow.AddMinutes(-5);
            var scan1Resp = await PostScanWithKeyAsync(client, new CreateScanRequest(
                ProjectSlug: projectSlug,
                ProjectName: null,
                DefaultBranch: "main",
                RepositoryUrl: null,
                Branch: "main",
                CommitSha: "1111111111111111111111111111111111111111",
                ScannedAt: t1,
                Packages: [new ScanPackageInput("nuget", pkgA, "1.0.0", false, "MIT")],
                Findings: []),
                key.RawKey);
            Assert.Equal(HttpStatusCode.Created, scan1Resp.StatusCode);

            var t2 = DateTimeOffset.UtcNow;
            var scan2Resp = await PostScanWithKeyAsync(client, new CreateScanRequest(
                ProjectSlug: projectSlug,
                ProjectName: null,
                DefaultBranch: "main",
                RepositoryUrl: null,
                Branch: "main",
                CommitSha: "2222222222222222222222222222222222222222",
                ScannedAt: t2,
                Packages:
                [
                    new ScanPackageInput("nuget", pkgA, "1.0.0", false, "MIT"),
                    new ScanPackageInput("npm", pkgB, "2.0.0", true, "Apache-2.0")
                ],
                Findings:
                [
                    new ScanFindingInput("npm", pkgB, "2.0.0", FindingType.Vulnerability, $"CVE-P3-{suffix}", FindingSeverity.Critical)
                ]),
                key.RawKey);
            Assert.Equal(HttpStatusCode.Created, scan2Resp.StatusCode);
            var scan2 = await scan2Resp.Content.ReadFromJsonAsync<CreateScanResponse>(JsonOptions);
            Assert.NotNull(scan2);

            // Verify /dependencies endpoint & vulnerableOnly filter
            var depsResp = await SendAsync(client, HttpMethod.Get, $"/api/v1/projects/{projectId}/dependencies", AuthRoles.Dev, actor);
            Assert.Equal(HttpStatusCode.OK, depsResp.StatusCode);
            var deps = await depsResp.Content.ReadFromJsonAsync<PagedResponse<ProjectDependencyItem>>(JsonOptions);
            Assert.NotNull(deps);
            Assert.Equal(2, deps.TotalCount);
            Assert.Equal("MIT", deps.Items.Single(d => d.Name == pkgA).License);

            var vulnDepsResp = await SendAsync(client, HttpMethod.Get, $"/api/v1/projects/{projectId}/dependencies?vulnerableOnly=true", AuthRoles.Dev, actor);
            var vulnDeps = await vulnDepsResp.Content.ReadFromJsonAsync<PagedResponse<ProjectDependencyItem>>(JsonOptions);
            Assert.NotNull(vulnDeps);
            Assert.Single(vulnDeps.Items);
            Assert.Equal(pkgB, vulnDeps.Items[0].Name);
            Assert.Equal(1, vulnDeps.Items[0].OpenVulnerabilityCount);
            Assert.Equal(FindingSeverity.Critical, vulnDeps.Items[0].MaxSeverity);

            // Verify /scans/{scanId}/diff
            var diffResp = await SendAsync(client, HttpMethod.Get, $"/api/v1/projects/{projectId}/scans/{scan2.ScanId}/diff", AuthRoles.Dev, actor);
            Assert.Equal(HttpStatusCode.OK, diffResp.StatusCode);
            var diff = await diffResp.Content.ReadFromJsonAsync<ScanDiffResponse>(JsonOptions);
            Assert.NotNull(diff);
            Assert.NotNull(diff.BaselineScan);
            Assert.Equal(1, diff.Delta.TotalPackagesDelta);
            Assert.Equal(1, diff.Delta.CriticalDelta);
            Assert.Single(diff.IntroducedFindings);

            // 5. Verify LastUsedAt recorded & revoke API key
            var keysList = await (await SendAsync(client, HttpMethod.Get, $"/api/v1/api-keys?projectId={projectId}", AuthRoles.Admin, actor))
                .Content.ReadFromJsonAsync<List<ApiKeyListItem>>(JsonOptions);
            Assert.NotNull(keysList);
            Assert.Single(keysList);
            Assert.NotNull(keysList[0].LastUsedAt);
            Assert.True(keysList[0].IsActive);

            var revokeResp = await SendAsync(client, HttpMethod.Post, $"/api/v1/api-keys/{apiKeyId}/revoke", AuthRoles.Admin, actor);
            Assert.Equal(HttpStatusCode.OK, revokeResp.StatusCode);
            var revoked = await revokeResp.Content.ReadFromJsonAsync<ApiKeyListItem>(JsonOptions);
            Assert.NotNull(revoked);
            Assert.False(revoked.IsActive);

            // 6. Archive hides project by default, includeArchived=true shows it
            var archiveResp = await SendJsonAsync(client, HttpMethod.Post, $"/api/v1/projects/{projectId}/archive",
                new ArchiveProjectRequest(true), AuthRoles.Admin, actor);
            Assert.Equal(HttpStatusCode.OK, archiveResp.StatusCode);

            var activeOnly = await (await SendAsync(client, HttpMethod.Get, $"/api/v1/projects?search={projectSlug}", AuthRoles.Dev, actor))
                .Content.ReadFromJsonAsync<PagedResponse<ProjectListItem>>(JsonOptions);
            Assert.NotNull(activeOnly);
            Assert.Empty(activeOnly.Items);

            var withArchived = await (await SendAsync(client, HttpMethod.Get, $"/api/v1/projects?search={projectSlug}&includeArchived=true", AuthRoles.Dev, actor))
                .Content.ReadFromJsonAsync<PagedResponse<ProjectListItem>>(JsonOptions);
            Assert.NotNull(withArchived);
            Assert.Single(withArchived.Items);
            Assert.True(withArchived.Items[0].IsArchived);

            // 7. Delete project & group via API
            Assert.Equal(HttpStatusCode.NoContent, (await SendAsync(client, HttpMethod.Delete, $"/api/v1/projects/{projectId}", AuthRoles.Admin, actor)).StatusCode);
            projectId = null;
            Assert.Equal(HttpStatusCode.NoContent, (await SendAsync(client, HttpMethod.Delete, $"/api/v1/project-groups/{groupId}", AuthRoles.Admin, actor)).StatusCode);
            groupId = null;
        }
        finally
        {
            using var scope = factory.Services.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            await db.AuditLogs.Where(a => a.Actor == actor).ExecuteDeleteAsync();
            if (apiKeyId is not null)
            {
                await db.ApiKeys.Where(k => k.Id == apiKeyId.Value).ExecuteDeleteAsync();
            }
            if (projectId is not null)
            {
                await db.ProjectDependencies.Where(d => d.ProjectId == projectId.Value).ExecuteDeleteAsync();
                await db.Findings.Where(f => f.ProjectId == projectId.Value).ExecuteDeleteAsync();
                await db.Scans.Where(s => s.ProjectId == projectId.Value).ExecuteDeleteAsync();
                await db.Projects.Where(p => p.Id == projectId.Value).ExecuteDeleteAsync();
            }
            if (groupId is not null)
            {
                await db.ProjectGroups.Where(g => g.Id == groupId.Value).ExecuteDeleteAsync();
            }
            await db.Packages.Where(p => p.Name == pkgA || p.Name == pkgB).ExecuteDeleteAsync();
        }
    }

    private static Task<HttpResponseMessage> SendAsync(HttpClient client, HttpMethod method, string path, string role, string user)
    {
        var req = new HttpRequestMessage(method, path);
        req.Headers.Add(AuthHeaders.DevRole, role);
        req.Headers.Add(AuthHeaders.DevUser, user);
        return client.SendAsync(req);
    }

    private static Task<HttpResponseMessage> SendJsonAsync<T>(HttpClient client, HttpMethod method, string path, T body, string role, string user)
    {
        var req = new HttpRequestMessage(method, path)
        {
            Content = JsonContent.Create(body, options: JsonOptions)
        };
        req.Headers.Add(AuthHeaders.DevRole, role);
        req.Headers.Add(AuthHeaders.DevUser, user);
        return client.SendAsync(req);
    }

    private static Task<HttpResponseMessage> PostScanWithKeyAsync(HttpClient client, CreateScanRequest body, string apiKey)
    {
        var req = new HttpRequestMessage(HttpMethod.Post, "/api/v1/scans")
        {
            Content = JsonContent.Create(body, options: JsonOptions)
        };
        req.Headers.Add(AuthHeaders.ApiKey, apiKey);
        return client.SendAsync(req);
    }
}
