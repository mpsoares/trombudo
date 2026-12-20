using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Ingestion.Contracts;
using Xunit;

namespace TrombaPortal.IntegrationTests;

public sealed class IngestionReadEndpointsTests(WebApplicationFactory<Program> factory)
    : IClassFixture<WebApplicationFactory<Program>>
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    [Fact]
    public async Task ReadEndpoints_ReturnProjectsScansFindingsAndPackageSearchResults()
    {
        var suffix = Guid.NewGuid().ToString("N")[..10];
        var slug1 = $"read-alpha-{suffix}";
        var slug2 = $"read-beta-{suffix}";
        var sharedPkg = $"Shared.Lib.{suffix}";
        var removedPkg = $"Removed.Lib.{suffix}";
        var uniquePkg = $"Unique.Lib.{suffix}";

        var keyId = Guid.NewGuid();
        var apiKey = ApiKeyHasher.Generate();
        var createdProjectIds = new List<Guid>();

        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            db.ApiKeys.Add(new ApiKey
            {
                Id = keyId,
                Name = $"read-test-{suffix}",
                KeyPrefix = apiKey.Prefix,
                KeyHash = apiKey.Hash,
                CreatedBy = "test@local",
                CreatedAt = DateTimeOffset.UtcNow
            });
            await db.SaveChangesAsync();
        }

        try
        {
            using var client = factory.CreateClient();
            var t1 = DateTimeOffset.UtcNow.AddMinutes(-15);
            var t2 = DateTimeOffset.UtcNow.AddMinutes(-10);
            var t3 = DateTimeOffset.UtcNow.AddMinutes(-5);

            // Seed project 1: initial scan with removedPkg, then second scan replacing it with sharedPkg + uniquePkg
            var p1Scan1 = await PostScanAsync(client, new CreateScanRequest(
                ProjectSlug: slug1,
                ProjectName: $"Alpha Service {suffix}",
                CreateProject: true,
                DefaultBranch: "main",
                RepositoryUrl: "https://example.test/alpha",
                Branch: "main",
                CommitSha: "1111111111111111111111111111111111111111",
                Source: ScanSource.CI,
                ScannedAt: t1,
                Packages: [new ScanPackageInput("nuget", removedPkg, "1.0.0", false)],
                Findings: [new ScanFindingInput("nuget", removedPkg, "1.0.0", FindingType.Vulnerability, "CVE-2024-0001", FindingSeverity.Low)]),
                apiKey.RawKey);
            createdProjectIds.Add(p1Scan1.ProjectId);

            var p1Scan2 = await PostScanAsync(client, new CreateScanRequest(
                ProjectSlug: slug1,
                ProjectName: null,
                DefaultBranch: null,
                RepositoryUrl: null,
                Branch: "main",
                CommitSha: "2222222222222222222222222222222222222222",
                Source: ScanSource.CI,
                ScannedAt: t2,
                Packages:
                [
                    new ScanPackageInput("nuget", sharedPkg, "2.1.0", IsTransitive: false),
                    new ScanPackageInput("npm", uniquePkg, "5.0.0", IsTransitive: true)
                ],
                Findings:
                [
                    new ScanFindingInput("nuget", sharedPkg, "2.1.0", FindingType.Vulnerability, "CVE-2025-5001", FindingSeverity.Medium, "2.1.1"),
                    new ScanFindingInput("npm", uniquePkg, "5.0.0", FindingType.Vulnerability, "CVE-2025-9999", FindingSeverity.Critical, "5.0.2", 0.95000m, IsKev: true),
                    new ScanFindingInput("npm", uniquePkg, "5.0.0", FindingType.License, "GPL-3.0-only", FindingSeverity.High)
                ]),
                apiKey.RawKey);

            // Seed feature branch scan for project 1
            await PostScanAsync(client, new CreateScanRequest(
                ProjectSlug: slug1,
                ProjectName: null,
                DefaultBranch: null,
                RepositoryUrl: null,
                Branch: "feature/ui",
                CommitSha: "3333333333333333333333333333333333333333",
                Source: ScanSource.CI,
                ScannedAt: t3),
                apiKey.RawKey);

            // Seed project 2 sharing sharedPkg@2.1.0 (transitive)
            var p2Scan = await PostScanAsync(client, new CreateScanRequest(
                ProjectSlug: slug2,
                ProjectName: $"Beta Worker {suffix}",
                CreateProject: true,
                DefaultBranch: "main",
                RepositoryUrl: null,
                Branch: "main",
                CommitSha: "4444444444444444444444444444444444444444",
                Source: ScanSource.ActiveScan,
                ScannedAt: t3,
                Packages: [new ScanPackageInput("nuget", sharedPkg, "2.1.0", IsTransitive: true)]),
                apiKey.RawKey);
            createdProjectIds.Add(p2Scan.ProjectId);

            // 1. Auth checks on read endpoints
            Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/v1/projects")).StatusCode);
            using (var apiKeyReq = new HttpRequestMessage(HttpMethod.Get, "/api/v1/projects"))
            {
                apiKeyReq.Headers.Add(AuthHeaders.ApiKey, apiKey.RawKey);
                Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(apiKeyReq)).StatusCode);
            }

            // 2. GET /api/v1/projects with search
            var projectsResp = await GetWithDevRoleAsync(client, $"/api/v1/projects?search={suffix}");
            Assert.Equal(HttpStatusCode.OK, projectsResp.StatusCode);
            var projectsPage = await projectsResp.Content.ReadFromJsonAsync<PagedResponse<ProjectListItem>>(JsonOptions);
            Assert.NotNull(projectsPage);
            Assert.Equal(2, projectsPage.TotalCount);

            var alpha = projectsPage.Items.Single(p => p.Slug == slug1);
            Assert.Equal(2, alpha.DependencyCount);
            Assert.Equal(3, alpha.OpenFindings.Total);
            Assert.Equal(1, alpha.OpenFindings.Critical);
            Assert.Equal(1, alpha.OpenFindings.High);
            Assert.Equal(1, alpha.OpenFindings.Medium);
            Assert.NotNull(alpha.LatestScan);
            Assert.Equal("feature/ui", alpha.LatestScan.Branch);

            // 3. GET /api/v1/projects/{id}
            var detailResp = await GetWithDevRoleAsync(client, $"/api/v1/projects/{p1Scan1.ProjectId}");
            Assert.Equal(HttpStatusCode.OK, detailResp.StatusCode);
            var detail = await detailResp.Content.ReadFromJsonAsync<ProjectDetailResponse>(JsonOptions);
            Assert.NotNull(detail);
            Assert.Equal(slug1, detail.Slug);
            Assert.Single(detail.LicenseBreakdown);
            Assert.Equal("GPL-3.0-only", detail.LicenseBreakdown[0].SpdxId);
            Assert.Equal(1, detail.LicenseBreakdown[0].OpenCount);

            // Unknown project -> 404
            Assert.Equal(HttpStatusCode.NotFound, (await GetWithDevRoleAsync(client, $"/api/v1/projects/{Guid.NewGuid()}")).StatusCode);
            Assert.Equal(HttpStatusCode.NotFound, (await GetWithDevRoleAsync(client, $"/api/v1/projects/{Guid.NewGuid()}/scans")).StatusCode);
            Assert.Equal(HttpStatusCode.NotFound, (await GetWithDevRoleAsync(client, $"/api/v1/projects/{Guid.NewGuid()}/findings")).StatusCode);

            // 4. GET /api/v1/projects/{id}/scans (newest first + branch filter)
            var scansResp = await GetWithDevRoleAsync(client, $"/api/v1/projects/{p1Scan1.ProjectId}/scans");
            Assert.Equal(HttpStatusCode.OK, scansResp.StatusCode);
            var scansPage = await scansResp.Content.ReadFromJsonAsync<PagedResponse<ScanListItem>>(JsonOptions);
            Assert.NotNull(scansPage);
            Assert.Equal(3, scansPage.TotalCount);
            Assert.Equal("feature/ui", scansPage.Items[0].Branch);
            Assert.Equal(p1Scan2.ScanId, scansPage.Items[1].Id);
            Assert.Equal(2, scansPage.Items[1].Summary.TotalPackages);

            var mainScansResp = await GetWithDevRoleAsync(client, $"/api/v1/projects/{p1Scan1.ProjectId}/scans?branch=main");
            var mainScansPage = await mainScansResp.Content.ReadFromJsonAsync<PagedResponse<ScanListItem>>(JsonOptions);
            Assert.NotNull(mainScansPage);
            Assert.Equal(2, mainScansPage.TotalCount);

            // 5. GET /api/v1/projects/{id}/findings (severity order + filters)
            var findingsResp = await GetWithDevRoleAsync(client, $"/api/v1/projects/{p1Scan1.ProjectId}/findings");
            Assert.Equal(HttpStatusCode.OK, findingsResp.StatusCode);
            var findingsPage = await findingsResp.Content.ReadFromJsonAsync<PagedResponse<FindingListItem>>(JsonOptions);
            Assert.NotNull(findingsPage);
            Assert.Equal(4, findingsPage.TotalCount);
            Assert.Equal(FindingSeverity.Critical, findingsPage.Items[0].Severity);
            Assert.Equal("CVE-2025-9999", findingsPage.Items[0].ExternalId);
            Assert.Equal(FindingSeverity.High, findingsPage.Items[1].Severity);
            Assert.Equal(FindingSeverity.Medium, findingsPage.Items[2].Severity);
            Assert.Equal(FindingSeverity.Low, findingsPage.Items[3].Severity);
            Assert.Equal(FindingStatus.Resolved, findingsPage.Items[3].Status);

            var kevResp = await GetWithDevRoleAsync(client, $"/api/v1/projects/{p1Scan1.ProjectId}/findings?isKev=true&status=Open");
            var kevPage = await kevResp.Content.ReadFromJsonAsync<PagedResponse<FindingListItem>>(JsonOptions);
            Assert.NotNull(kevPage);
            Assert.Single(kevPage.Items);
            Assert.Equal("CVE-2025-9999", kevPage.Items[0].ExternalId);

            var licenseResp = await GetWithDevRoleAsync(client, $"/api/v1/projects/{p1Scan1.ProjectId}/findings?type=License&search=GPL");
            var licensePage = await licenseResp.Content.ReadFromJsonAsync<PagedResponse<FindingListItem>>(JsonOptions);
            Assert.NotNull(licensePage);
            Assert.Single(licensePage.Items);
            Assert.Equal("GPL-3.0-only", licensePage.Items[0].ExternalId);

            // 6. GET /api/v1/packages/search
            var missingNameResp = await GetWithDevRoleAsync(client, "/api/v1/packages/search");
            Assert.Equal(HttpStatusCode.BadRequest, missingNameResp.StatusCode);

            var sharedSearchResp = await GetWithDevRoleAsync(client, $"/api/v1/packages/search?name=shared.lib.{suffix}&version=2.1.0&ecosystem=nuget");
            Assert.Equal(HttpStatusCode.OK, sharedSearchResp.StatusCode);
            var sharedSearch = await sharedSearchResp.Content.ReadFromJsonAsync<PagedResponse<PackageSearchResultItem>>(JsonOptions);
            Assert.NotNull(sharedSearch);
            Assert.Single(sharedSearch.Items);
            Assert.Equal(2, sharedSearch.Items[0].Projects.Count);
            Assert.Contains(sharedSearch.Items[0].Projects, p => p.ProjectSlug == slug1 && !p.IsTransitive);
            Assert.Contains(sharedSearch.Items[0].Projects, p => p.ProjectSlug == slug2 && p.IsTransitive);

            // Removed package is excluded by default (only active ProjectDependencies), included when includeUnused=true
            var removedDefaultResp = await GetWithDevRoleAsync(client, $"/api/v1/packages/search?name={removedPkg}");
            var removedDefault = await removedDefaultResp.Content.ReadFromJsonAsync<PagedResponse<PackageSearchResultItem>>(JsonOptions);
            Assert.NotNull(removedDefault);
            Assert.Empty(removedDefault.Items);

            var removedAllResp = await GetWithDevRoleAsync(client, $"/api/v1/packages/search?name={removedPkg}&includeUnused=true");
            var removedAll = await removedAllResp.Content.ReadFromJsonAsync<PagedResponse<PackageSearchResultItem>>(JsonOptions);
            Assert.NotNull(removedAll);
            Assert.Single(removedAll.Items);
            Assert.Empty(removedAll.Items[0].Projects);

            // 7. OpenAPI spec includes all new Ingestion endpoints
            var openApiResp = await client.GetAsync("/openapi/v1.json");
            Assert.Equal(HttpStatusCode.OK, openApiResp.StatusCode);
            using var doc = JsonDocument.Parse(await openApiResp.Content.ReadAsStringAsync());
            var paths = doc.RootElement.GetProperty("paths");
            Assert.True(paths.TryGetProperty("/api/v1/scans", out _));
            Assert.True(paths.TryGetProperty("/api/v1/projects", out _));
            Assert.True(paths.TryGetProperty("/api/v1/projects/{id}", out _));
            Assert.True(paths.TryGetProperty("/api/v1/projects/{id}/scans", out _));
            Assert.True(paths.TryGetProperty("/api/v1/projects/{id}/findings", out _));
            Assert.True(paths.TryGetProperty("/api/v1/packages/search", out _));
        }
        finally
        {
            using var scope = factory.Services.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            await db.ApiKeys.Where(k => k.Id == keyId).ExecuteDeleteAsync();
            if (createdProjectIds.Count > 0)
            {
                await db.AuditLogs.Where(a => a.Actor == $"apikey:read-test-{suffix}").ExecuteDeleteAsync();
                await db.ProjectDependencies.Where(d => createdProjectIds.Contains(d.ProjectId)).ExecuteDeleteAsync();
                await db.Findings.Where(f => createdProjectIds.Contains(f.ProjectId)).ExecuteDeleteAsync();
                await db.Scans.Where(s => createdProjectIds.Contains(s.ProjectId)).ExecuteDeleteAsync();
                await db.Projects.Where(p => createdProjectIds.Contains(p.Id)).ExecuteDeleteAsync();
            }
            string[] pkgNames = [sharedPkg, removedPkg, uniquePkg];
            await db.Packages.Where(p => pkgNames.Contains(p.Name)).ExecuteDeleteAsync();
        }
    }

    private static async Task<CreateScanResponse> PostScanAsync(HttpClient client, CreateScanRequest body, string apiKey)
    {
        using var req = new HttpRequestMessage(HttpMethod.Post, "/api/v1/scans")
        {
            Content = JsonContent.Create(body, options: JsonOptions)
        };
        req.Headers.Add(AuthHeaders.ApiKey, apiKey);
        var resp = await client.SendAsync(req);
        Assert.Equal(HttpStatusCode.Created, resp.StatusCode);
        var payload = await resp.Content.ReadFromJsonAsync<CreateScanResponse>(JsonOptions);
        Assert.NotNull(payload);
        return payload;
    }

    private static Task<HttpResponseMessage> GetWithDevRoleAsync(HttpClient client, string path, string role = AuthRoles.Dev)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, path);
        req.Headers.Add(AuthHeaders.DevRole, role);
        return client.SendAsync(req);
    }
}
