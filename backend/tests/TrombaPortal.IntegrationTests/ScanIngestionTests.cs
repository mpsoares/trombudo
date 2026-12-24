using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Ingestion.Contracts;
using Xunit;

namespace TrombaPortal.IntegrationTests;

public sealed class ScanIngestionTests(WebApplicationFactory<Program> factory)
    : IClassFixture<WebApplicationFactory<Program>>
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    [Fact]
    public async Task PostScan_UpsertsPackages_ReplacesDefaultBranchSbom_DeduplicatesAndResolvesFindings()
    {
        var suffix = Guid.NewGuid().ToString("N")[..10];
        var slug = $"ingest-proj-{suffix}";
        var pkgA = $"Test.PkgA.{suffix}";
        var pkgB = $"test-pkg-b-{suffix}";
        var pkgC = $"test-pkg-c-{suffix}";

        var globalKey = ApiKeyHasher.Generate();
        var apiKeyId = Guid.NewGuid();
        Guid? createdProjectId = null;

        await SeedApiKeyAsync(apiKeyId, $"ingest-global-{suffix}", globalKey.Prefix, globalKey.Hash, projectId: null);

        try
        {
            using var client = factory.CreateClient();
            var t1 = DateTimeOffset.UtcNow.AddMinutes(-10);

            // Scan 1 (default branch: main)
            var scan1 = new CreateScanRequest(
                ProjectSlug: slug.ToUpperInvariant(),
                ProjectName: "Ingestion Test Project",
                CreateProject: true,
                DefaultBranch: "main",
                RepositoryUrl: "https://dev.azure.com/org/proj/_git/repo",
                Branch: "main",
                CommitSha: "1111111111111111111111111111111111111111",
                Source: ScanSource.CI,
                ScannedAt: t1,
                Packages:
                [
                    new ScanPackageInput("NuGet", pkgA, "1.0.0", IsTransitive: true),
                    new ScanPackageInput("nuget", pkgA, "1.0.0", IsTransitive: false), // duplicate: direct wins
                    new ScanPackageInput("npm", pkgB, "2.0.0", IsTransitive: true)
                ],
                Findings:
                [
                    new ScanFindingInput("nuget", pkgA, "1.0.0", FindingType.Vulnerability, "CVE-2025-1001", FindingSeverity.High, "1.0.1", 0.25000m, false),
                    new ScanFindingInput("npm", pkgB, "2.0.0", FindingType.Vulnerability, "CVE-2025-1002", FindingSeverity.Medium, "2.0.1"),
                    new ScanFindingInput("npm", pkgB, "2.0.0", FindingType.License, "GPL-3.0-only", FindingSeverity.High)
                ]);

            var resp1 = await PostScanAsync(client, scan1, globalKey.RawKey);
            Assert.Equal(HttpStatusCode.Created, resp1.StatusCode);

            var body1 = await resp1.Content.ReadFromJsonAsync<CreateScanResponse>(JsonOptions);
            Assert.NotNull(body1);
            createdProjectId = body1.ProjectId;
            Assert.Equal(slug, body1.ProjectSlug);
            Assert.True(body1.DefaultBranchUpdated);
            Assert.Equal(2, body1.Summary.TotalPackages);
            Assert.Equal(1, body1.Summary.DirectPackages);
            Assert.Equal(1, body1.Summary.TransitivePackages);
            Assert.Equal(3, body1.Summary.TotalFindings);
            Assert.Equal(3, body1.Summary.NewFindings);
            Assert.Equal(0, body1.Summary.ResolvedFindings);

            // An auditor accepted the GPL finding before scan 2
            Guid cve1Id;
            using (var scope = factory.Services.CreateScope())
            {
                var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
                var deps = await db.ProjectDependencies
                    .Include(d => d.Package)
                    .Where(d => d.ProjectId == createdProjectId.Value)
                    .ToListAsync();
                Assert.Equal(2, deps.Count);
                Assert.False(deps.Single(d => d.Package.Name == pkgA).IsTransitive);
                Assert.True(deps.Single(d => d.Package.Name == pkgB).IsTransitive);

                var findings = await db.Findings.Where(f => f.ProjectId == createdProjectId.Value).ToListAsync();
                cve1Id = findings.Single(f => f.ExternalId == "CVE-2025-1001").Id;

                var gpl = findings.Single(f => f.ExternalId == "GPL-3.0-only");
                gpl.Status = FindingStatus.Suppressed;
                db.Suppressions.Add(new Suppression
                {
                    Id = Guid.NewGuid(), ProjectId = createdProjectId.Value, TargetType = SuppressionTargetType.License, TargetValue = "GPL-3.0-only",
                    ReasonType = SuppressionReasonType.Temporary, Justification = "Accepted for now", Status = SuppressionStatus.Approved,
                    ExpiresAt = DateTimeOffset.UtcNow.AddDays(1), RequestedBy = "auditor@local"
                });
                await db.SaveChangesAsync();
            }

            // Scan 2 (feature branch: should NOT alter ProjectDependencies or Findings)
            var t2 = DateTimeOffset.UtcNow.AddMinutes(-5);
            var featureScan = new CreateScanRequest(
                ProjectSlug: slug,
                ProjectName: null,
                DefaultBranch: null,
                RepositoryUrl: null,
                Branch: "feature/pr-123",
                CommitSha: "2222222222222222222222222222222222222222",
                Source: ScanSource.CI,
                ScannedAt: t2,
                Packages: [new ScanPackageInput("npm", pkgC, "3.0.0", IsTransitive: false)],
                Findings: []);

            var respFeature = await PostScanAsync(client, featureScan, globalKey.RawKey);
            Assert.Equal(HttpStatusCode.Created, respFeature.StatusCode);
            var bodyFeature = await respFeature.Content.ReadFromJsonAsync<CreateScanResponse>(JsonOptions);
            Assert.NotNull(bodyFeature);
            Assert.False(bodyFeature.DefaultBranchUpdated);

            using (var scope = factory.Services.CreateScope())
            {
                var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
                // Feature package was cataloged in Packages, but ProjectDependencies still has main's 2 deps
                Assert.True(await db.Packages.AnyAsync(p => p.Name == pkgC && p.Version == "3.0.0"));
                var depNames = await db.ProjectDependencies
                    .Where(d => d.ProjectId == createdProjectId.Value)
                    .Select(d => d.Package.Name)
                    .ToListAsync();
                Assert.Equal(2, depNames.Count);
                Assert.DoesNotContain(pkgC, depNames);

                // Findings remain untouched (none resolved by empty feature scan)
                var openOrSuppressed = await db.Findings
                    .Where(f => f.ProjectId == createdProjectId.Value && f.Status != FindingStatus.Resolved)
                    .CountAsync();
                Assert.Equal(3, openOrSuppressed);
            }

            // Scan 3 (default branch: replaces SBOM, deduplicates CVE-2025-1001, preserves Suppressed GPL, resolves CVE-2025-1002)
            var t3 = DateTimeOffset.UtcNow;
            var scan3 = new CreateScanRequest(
                ProjectSlug: slug,
                ProjectName: null,
                DefaultBranch: null,
                RepositoryUrl: null,
                Branch: "main",
                CommitSha: "3333333333333333333333333333333333333333",
                Source: ScanSource.CI,
                ScannedAt: t3,
                Packages:
                [
                    new ScanPackageInput("nuget", pkgA, "1.0.0", IsTransitive: false),
                    new ScanPackageInput("npm", pkgC, "3.0.0", IsTransitive: false)
                ],
                Findings:
                [
                    new ScanFindingInput("nuget", pkgA, "1.0.0", FindingType.Vulnerability, "CVE-2025-1001", FindingSeverity.Critical, "1.0.2", 0.91234m, true),
                    new ScanFindingInput("npm", pkgB, "2.0.0", FindingType.License, "GPL-3.0-only", FindingSeverity.High)
                ]);

            var resp3 = await PostScanAsync(client, scan3, globalKey.RawKey);
            Assert.Equal(HttpStatusCode.Created, resp3.StatusCode);
            var body3 = await resp3.Content.ReadFromJsonAsync<CreateScanResponse>(JsonOptions);
            Assert.NotNull(body3);
            Assert.True(body3.DefaultBranchUpdated);
            Assert.Equal(0, body3.Summary.NewFindings);
            Assert.Equal(1, body3.Summary.ResolvedFindings);
            Assert.Equal(1, body3.Summary.CriticalFindings);

            using (var scope = factory.Services.CreateScope())
            {
                var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
                var deps = await db.ProjectDependencies
                    .Include(d => d.Package)
                    .Where(d => d.ProjectId == createdProjectId.Value)
                    .ToListAsync();
                Assert.Equal(2, deps.Count);
                Assert.Contains(deps, d => d.Package.Name == pkgA && d.LastSeenScanId == body3.ScanId);
                Assert.Contains(deps, d => d.Package.Name == pkgC && d.LastSeenScanId == body3.ScanId);
                Assert.DoesNotContain(deps, d => d.Package.Name == pkgB);

                var findings = await db.Findings.Where(f => f.ProjectId == createdProjectId.Value).ToListAsync();
                Assert.Equal(3, findings.Count);

                var cve1 = findings.Single(f => f.ExternalId == "CVE-2025-1001");
                Assert.Equal(cve1Id, cve1.Id); // deduplicated, not duplicated
                Assert.Equal(FindingSeverity.Critical, cve1.Severity);
                Assert.Equal("1.0.2", cve1.FixedVersion);
                Assert.Equal(0.91234m, cve1.EpssScore);
                Assert.True(cve1.IsKev);
                Assert.Equal(FindingStatus.Open, cve1.Status);
                Assert.True(cve1.LastSeenAt > cve1.FirstSeenAt);

                var cve2 = findings.Single(f => f.ExternalId == "CVE-2025-1002");
                Assert.Equal(FindingStatus.Resolved, cve2.Status);

                var gpl = findings.Single(f => f.ExternalId == "GPL-3.0-only");
                Assert.Equal(FindingStatus.Suppressed, gpl.Status);
            }

            // Scan 4 (re-introducing CVE-2025-1002 reopens it from Resolved to Open)
            var scan4 = new CreateScanRequest(
                ProjectSlug: slug,
                ProjectName: null,
                DefaultBranch: null,
                RepositoryUrl: null,
                Branch: "main",
                CommitSha: "4444444444444444444444444444444444444444",
                Source: ScanSource.CI,
                ScannedAt: DateTimeOffset.UtcNow.AddSeconds(1),
                Packages: [new ScanPackageInput("npm", pkgB, "2.0.0", IsTransitive: true)],
                Findings: [new ScanFindingInput("npm", pkgB, "2.0.0", FindingType.Vulnerability, "CVE-2025-1002", FindingSeverity.Medium, "2.0.1")]);

            var resp4 = await PostScanAsync(client, scan4, globalKey.RawKey);
            Assert.Equal(HttpStatusCode.Created, resp4.StatusCode);

            using (var scope = factory.Services.CreateScope())
            {
                var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
                var cve2 = await db.Findings.SingleAsync(f =>
                    f.ProjectId == createdProjectId.Value && f.ExternalId == "CVE-2025-1002");
                Assert.Equal(FindingStatus.Open, cve2.Status);
            }
        }
        finally
        {
            await CleanupAsync(createdProjectId, apiKeyId, [pkgA, pkgB, pkgC]);
        }
    }

    [Fact]
    public async Task PostScan_EnforcesPipelineAuth_ProjectScopedKey_AndValidation()
    {
        var suffix = Guid.NewGuid().ToString("N")[..10];
        var allowedSlug = $"scoped-allowed-{suffix}";
        var otherSlug = $"scoped-other-{suffix}";
        var allowedProjectId = Guid.NewGuid();
        var scopedKeyId = Guid.NewGuid();
        var scopedKey = ApiKeyHasher.Generate();

        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            db.Projects.Add(new Project
            {
                Id = allowedProjectId,
                Slug = allowedSlug,
                Name = "Scoped Allowed",
                DefaultBranch = "main",
                CreatedAt = DateTimeOffset.UtcNow
            });
            await db.SaveChangesAsync();
        }

        await SeedApiKeyAsync(scopedKeyId, $"scoped-{suffix}", scopedKey.Prefix, scopedKey.Hash, allowedProjectId);

        try
        {
            using var client = factory.CreateClient();

            var validRequest = new CreateScanRequest(
                ProjectSlug: allowedSlug,
                ProjectName: null,
                DefaultBranch: null,
                RepositoryUrl: null,
                Branch: "main",
                CommitSha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");

            // No API key -> 401
            var noAuthResp = await client.PostAsJsonAsync("/api/v1/scans", validRequest, JsonOptions);
            Assert.Equal(HttpStatusCode.Unauthorized, noAuthResp.StatusCode);

            // Dev user header alone -> 401 (RequirePipeline only accepts ApiKey scheme)
            using (var devReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/scans"))
            {
                devReq.Headers.Add(AuthHeaders.DevRole, AuthRoles.Admin);
                devReq.Content = JsonContent.Create(validRequest, options: JsonOptions);
                var devResp = await client.SendAsync(devReq);
                Assert.Equal(HttpStatusCode.Unauthorized, devResp.StatusCode);
            }

            // Scoped API key on wrong project -> 403
            var wrongProjectReq = validRequest with { ProjectSlug = otherSlug };
            var forbiddenResp = await PostScanAsync(client, wrongProjectReq, scopedKey.RawKey);
            Assert.Equal(HttpStatusCode.Forbidden, forbiddenResp.StatusCode);

            var denied = await PostScanAsync(client, wrongProjectReq with { CreateProject = true }, scopedKey.RawKey);
            Assert.Equal(HttpStatusCode.Forbidden, denied.StatusCode);
            var problem = await denied.Content.ReadFromJsonAsync<JsonElement>();
            Assert.Equal("This API key is not authorized for the requested project.", problem.GetProperty("detail").GetString());
            using (var scope = factory.Services.CreateScope())
            {
                var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
                Assert.False(await db.Projects.AnyAsync(p => p.Slug == otherSlug));
            }

            // Scoped API key on allowed project -> 201
            var okResp = await PostScanAsync(client, validRequest, scopedKey.RawKey);
            Assert.Equal(HttpStatusCode.Created, okResp.StatusCode);
            var scoped = await PostScanAsync(client, validRequest with { CreateProject = true }, scopedKey.RawKey);
            Assert.Equal(HttpStatusCode.Created, scoped.StatusCode);
            Assert.False((await scoped.Content.ReadFromJsonAsync<CreateScanResponse>(JsonOptions))!.ProjectCreated);

            // Invalid payload -> 400 ProblemDetails
            var invalidReq = new CreateScanRequest(
                ProjectSlug: " ",
                ProjectName: null,
                DefaultBranch: null,
                RepositoryUrl: null,
                Branch: "",
                CommitSha: "",
                Findings:
                [
                    new ScanFindingInput("nuget", "Pkg", "1.0", FindingType.Vulnerability, "CVE-1", FindingSeverity.High, EpssScore: 1.5m)
                ]);
            var badResp = await PostScanAsync(client, invalidReq, scopedKey.RawKey);
            Assert.Equal(HttpStatusCode.BadRequest, badResp.StatusCode);
            Assert.Equal("application/problem+json", badResp.Content.Headers.ContentType?.MediaType);
        }
        finally
        {
            await CleanupAsync(allowedProjectId, scopedKeyId, []);
        }
    }

    [Fact]
    public async Task PostScan_ClampsFutureScannedAtToServerTime_SoBaselineIsNotPinned()
    {
        var suffix = Guid.NewGuid().ToString("N")[..10];
        var slug = $"ingest-clamp-{suffix}";
        var key = ApiKeyHasher.Generate();
        var apiKeyId = Guid.NewGuid();
        Guid? projectId = null;

        await SeedApiKeyAsync(apiKeyId, $"ingest-clamp-{suffix}", key.Prefix, key.Hash, projectId: null);

        try
        {
            using var client = factory.CreateClient();
            CreateScanRequest Scan(string sha, DateTimeOffset at) => new(
                ProjectSlug: slug, ProjectName: "Clamp", DefaultBranch: "main", RepositoryUrl: null,
                Branch: "main", CommitSha: sha, Source: ScanSource.CI, ScannedAt: at,
                Packages: [], Findings: []);

            var beforePost = DateTimeOffset.UtcNow;
            var future = await PostScanAsync(client, Scan(new string('a', 40), beforePost.AddDays(30)) with { CreateProject = true }, key.RawKey);
            Assert.Equal(HttpStatusCode.Created, future.StatusCode);
            var futureBody = await future.Content.ReadFromJsonAsync<CreateScanResponse>(JsonOptions);
            Assert.NotNull(futureBody);
            projectId = futureBody.ProjectId;
            Assert.True(futureBody.ScannedAt <= DateTimeOffset.UtcNow);

            var next = await PostScanAsync(client, Scan(new string('b', 40), DateTimeOffset.UtcNow), key.RawKey);
            Assert.Equal(HttpStatusCode.Created, next.StatusCode);
            var nextBody = await next.Content.ReadFromJsonAsync<CreateScanResponse>(JsonOptions);
            Assert.NotNull(nextBody);
            Assert.True(nextBody.DefaultBranchUpdated);
        }
        finally
        {
            await CleanupAsync(projectId, apiKeyId, []);
        }
    }

    [Theory]
    [InlineData(false, null)]
    [InlineData(false, false)]
    [InlineData(true, false)]
    public async Task MissingProject_RequiresOptInAndWritesNothing(bool legacy, bool? createProject)
    {
        var slug = $"missing-{Guid.NewGuid():N}";
        var key = ApiKeyHasher.Generate();
        var keyId = Guid.NewGuid();
        await SeedApiKeyAsync(keyId, slug, key.Prefix, key.Hash, null);
        try
        {
            await using var app = WithCreationSettings(legacy);
            using var client = app.CreateClient();
            client.DefaultRequestHeaders.Add(AuthHeaders.ApiKey, key.RawKey);
            var body = new Dictionary<string, object>
            {
                ["projectSlug"] = $" {slug.ToUpperInvariant()} ",
                ["branch"] = "main",
                ["commitSha"] = slug,
                ["packages"] = new[] { new ScanPackageInput("npm", slug, "1.0.0") }
            };
            if (createProject.HasValue) body["createProject"] = createProject.Value;

            var response = await client.PostAsJsonAsync("/api/v1/scans", body);
            Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
            Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
            var problem = await response.Content.ReadFromJsonAsync<JsonElement>();
            Assert.Equal(404, problem.GetProperty("status").GetInt32());
            Assert.Equal("Project not found", problem.GetProperty("title").GetString());
            Assert.Equal("project_not_found", problem.GetProperty("code").GetString());
            Assert.Equal(slug, problem.GetProperty("projectSlug").GetString());
            Assert.Equal($"Project '{slug}' does not exist. Create it in the portal (Admin > Projects, or POST /api/v1/projects) or upload with createProject=true (tromba --portal-create-project) using a global API key.",
                problem.GetProperty("detail").GetString());

            body["branch"] = "";
            Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsJsonAsync("/api/v1/scans", body)).StatusCode);

            using var scope = factory.Services.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            Assert.False(await db.Projects.AnyAsync(p => p.Slug == slug));
            Assert.False(await db.Scans.AnyAsync(s => s.CommitSha == slug));
            Assert.False(await db.Packages.AnyAsync(p => p.Name == slug));
            Assert.False(await db.AuditLogs.AnyAsync(a => a.Actor == "apikey:" + slug));
        }
        finally
        {
            await CleanupAsync(null, keyId, [slug]);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CreateProject_AuditsOnlyTheFirstUpload_AndWarnsOnlyForLegacyClients(bool legacy)
    {
        var slug = $"create-{Guid.NewGuid():N}";
        var key = ApiKeyHasher.Generate();
        var keyId = Guid.NewGuid();
        Guid? projectId = null;
        await SeedApiKeyAsync(keyId, slug, key.Prefix, key.Hash, null);
        try
        {
            await using var app = WithCreationSettings(legacy);
            using var client = app.CreateClient();
            client.DefaultRequestHeaders.Add(AuthHeaders.ApiKey, key.RawKey);
            var body = new Dictionary<string, object>
            {
                ["projectSlug"] = $" {slug.ToUpperInvariant()} ",
                ["projectName"] = "Payments",
                ["defaultBranch"] = "trunk",
                ["repositoryUrl"] = "https://example.test/payments",
                ["branch"] = "trunk",
                ["commitSha"] = "abc1234"
            };
            if (!legacy) body["createProject"] = true;

            var response = await client.PostAsJsonAsync("/api/v1/scans", body);
            Assert.Equal(HttpStatusCode.Created, response.StatusCode);
            var created = await response.Content.ReadFromJsonAsync<CreateScanResponse>(JsonOptions);
            Assert.NotNull(created);
            projectId = created.ProjectId;
            Assert.True(created.ProjectCreated);
            Assert.True(created.DefaultBranchUpdated);
            if (legacy)
            {
                Assert.Equal($"Project '{slug}' was created implicitly because this client did not send createProject. Implicit creation is deprecated and off by default; upgrade the CLI and pass --portal-create-project.",
                    Assert.Single(created.Warnings!));
            }
            else
            {
                Assert.Empty(created.Warnings!);
            }

            // Existing projects accept both legacy requests and explicit flags, without warning.
            foreach (var flag in new bool?[] { null, false, true })
            {
                if (flag.HasValue) body["createProject"] = flag.Value;
                else body.Remove("createProject");
                var again = await client.PostAsJsonAsync("/api/v1/scans", body);
                Assert.Equal(HttpStatusCode.Created, again.StatusCode);
                var json = await again.Content.ReadFromJsonAsync<JsonElement>();
                Assert.False(json.GetProperty("projectCreated").GetBoolean());
                Assert.Equal(projectId, json.GetProperty("projectId").GetGuid());
                Assert.Equal(0, json.GetProperty("warnings").GetArrayLength());
            }

            using var scope = factory.Services.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var project = await db.Projects.SingleAsync(p => p.Slug == slug);
            Assert.Equal(projectId, project.Id);
            Assert.Equal("Payments", project.Name);
            Assert.Equal("trunk", project.DefaultBranch);
            Assert.Equal("trunk", Assert.Single(project.ProtectedBranches));
            Assert.Equal("https://example.test/payments", project.RepositoryUrl);
            Assert.NotEqual(default, project.CreatedAt);
            var audit = await db.AuditLogs.SingleAsync(a => a.EntityId == project.Id.ToString());
            Assert.Equal("Project.Created", audit.Action);
            Assert.Equal("Project", audit.EntityType);
            Assert.Equal("apikey:" + slug, audit.Actor);
            var details = JsonSerializer.Deserialize<JsonElement>(audit.DetailsJson);
            Assert.Equal(slug, details.GetProperty("Slug").GetString());
            Assert.Equal("Payments", details.GetProperty("Name").GetString());
            Assert.Equal("trunk", details.GetProperty("DefaultBranch").GetString());
            Assert.Equal("trunk", details.GetProperty("ProtectedBranches")[0].GetString());
            Assert.Equal("scan-ingest", details.GetProperty("Source").GetString());
            Assert.Equal(keyId, details.GetProperty("ApiKeyId").GetGuid());
            Assert.DoesNotContain(key.RawKey, audit.DetailsJson);
        }
        finally
        {
            await CleanupAsync(projectId, keyId, []);
        }
    }

    [Fact]
    public async Task ConcurrentCreation_RetriesTheSlugConflict_AndCommitsBothScansWithOneAudit()
    {
        var slug = $"race-{Guid.NewGuid():N}";
        var key = ApiKeyHasher.Generate();
        var keyId = Guid.NewGuid();
        Guid? projectId = null;
        await SeedApiKeyAsync(keyId, slug, key.Prefix, key.Hash, null);
        try
        {
            var barrier = new ConcurrentProjectInserts();
            await using var app = factory.WithWebHostBuilder(builder => builder.ConfigureServices(services =>
                services.ConfigureDbContext<TrombaDbContext>(options => options.AddInterceptors(barrier))));
            using var client = app.CreateClient();
            var request = new CreateScanRequest(slug, null, null, null, "main", "abc1234", CreateProject: true);
            var responses = await Task.WhenAll(
                PostScanAsync(client, request, key.RawKey),
                PostScanAsync(client, request with { CommitSha = "def5678" }, key.RawKey));

            using var scope = factory.Services.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var project = await db.Projects.SingleAsync(p => p.Slug == slug);
            projectId = project.Id;
            Assert.Equal(slug, project.Name);
            Assert.Equal("main", Assert.Single(project.ProtectedBranches));
            Assert.All(responses, r => Assert.Equal(HttpStatusCode.Created, r.StatusCode));
            var scans = await Task.WhenAll(responses.Select(r => r.Content.ReadFromJsonAsync<CreateScanResponse>(JsonOptions)));
            Assert.Single(scans, s => s!.ProjectCreated);
            Assert.All(scans, s => Assert.Equal(projectId, s!.ProjectId));
            Assert.Equal(2, await db.Scans.CountAsync(s => s.ProjectId == project.Id));
            Assert.Equal(1, await db.AuditLogs.CountAsync(a => a.Actor == "apikey:" + slug && a.Action == "Project.Created"));
        }
        finally
        {
            await CleanupAsync(projectId, keyId, []);
        }
    }

    [Fact]
    public async Task RepeatedSlugConflict_Returns409AfterOneRetry_AndRollsBack()
    {
        var slug = $"conflict-{Guid.NewGuid():N}";
        var key = ApiKeyHasher.Generate();
        var keyId = Guid.NewGuid();
        await SeedApiKeyAsync(keyId, slug, key.Prefix, key.Hash, null);
        try
        {
            var duplicate = new DuplicateSlugOnSave(slug);
            await using var app = factory.WithWebHostBuilder(builder => builder.ConfigureServices(services =>
                services.ConfigureDbContext<TrombaDbContext>(options => options.AddInterceptors(duplicate))));
            using var client = app.CreateClient();
            var request = new CreateScanRequest(slug, null, null, null, "main", slug, CreateProject: true);
            var response = await PostScanAsync(client, request, key.RawKey);
            Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
            Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
            var problem = await response.Content.ReadFromJsonAsync<JsonElement>();
            Assert.Equal("Duplicate project", problem.GetProperty("title").GetString());
            Assert.Equal(2, duplicate.Attempts);

            using var scope = factory.Services.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            Assert.False(await db.Projects.AnyAsync(p => p.Slug == slug));
            Assert.False(await db.Scans.AnyAsync(s => s.CommitSha == slug));
            Assert.False(await db.AuditLogs.AnyAsync(a => a.Actor == "apikey:" + slug));
        }
        finally
        {
            await CleanupAsync(null, keyId, []);
        }
    }

    // Force the real unique index to reject both attempts, with no committed winner to find.
    private sealed class DuplicateSlugOnSave(string slug) : SaveChangesInterceptor
    {
        public int Attempts { get; private set; }

        public override ValueTask<InterceptionResult<int>> SavingChangesAsync(
            DbContextEventData eventData, InterceptionResult<int> result, CancellationToken cancellationToken = default)
        {
            var db = eventData.Context!;
            if (db.ChangeTracker.Entries<Project>().Any(e => e.State == EntityState.Added && e.Entity.Slug == slug))
            {
                Attempts++;
                db.Add(new Project { Id = Guid.NewGuid(), Slug = slug, Name = slug, CreatedAt = DateTimeOffset.UtcNow });
            }
            return ValueTask.FromResult(result);
        }
    }

    // Both requests must observe a missing slug before either INSERT reaches PostgreSQL.
    private sealed class ConcurrentProjectInserts : SaveChangesInterceptor
    {
        private readonly TaskCompletionSource bothReady = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int inserts;

        public override async ValueTask<InterceptionResult<int>> SavingChangesAsync(
            DbContextEventData eventData, InterceptionResult<int> result, CancellationToken cancellationToken = default)
        {
            if (eventData.Context!.ChangeTracker.Entries<Project>().Any(e => e.State == EntityState.Added))
            {
                if (Interlocked.Increment(ref inserts) == 2) bothReady.TrySetResult();
                await bothReady.Task.WaitAsync(TimeSpan.FromSeconds(15), cancellationToken);
            }
            return result;
        }
    }

    private WebApplicationFactory<Program> WithCreationSettings(bool legacy) =>
        factory.WithWebHostBuilder(builder =>
        {
            if (legacy) builder.UseSetting("Ingestion:ImplicitProjectCreation", "true");
        });

    private static Task<HttpResponseMessage> PostScanAsync(HttpClient client, CreateScanRequest body, string apiKey)
    {
        var req = new HttpRequestMessage(HttpMethod.Post, "/api/v1/scans")
        {
            Content = JsonContent.Create(body, options: JsonOptions)
        };
        req.Headers.Add(AuthHeaders.ApiKey, apiKey);
        return client.SendAsync(req);
    }

    private async Task SeedApiKeyAsync(Guid id, string name, string prefix, string hash, Guid? projectId)
    {
        using var scope = factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        db.ApiKeys.Add(new ApiKey
        {
            Id = id,
            Name = name,
            KeyPrefix = prefix,
            KeyHash = hash,
            ProjectId = projectId,
            CreatedBy = "test@local",
            CreatedAt = DateTimeOffset.UtcNow
        });
        await db.SaveChangesAsync();
    }

    private async Task CleanupAsync(Guid? projectId, Guid apiKeyId, string[] packageNames)
    {
        using var scope = factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();

        await db.ApiKeys.Where(k => k.Id == apiKeyId).ExecuteDeleteAsync();

        if (projectId is not null)
        {
            await db.AuditLogs.Where(a => a.EntityType == "Project" && a.EntityId == projectId.Value.ToString()).ExecuteDeleteAsync();
            await db.ProjectDependencies.Where(d => d.ProjectId == projectId.Value).ExecuteDeleteAsync();
            await db.Findings.Where(f => f.ProjectId == projectId.Value).ExecuteDeleteAsync();
            await db.Scans.Where(s => s.ProjectId == projectId.Value).ExecuteDeleteAsync();
            await db.Projects.Where(p => p.Id == projectId.Value).ExecuteDeleteAsync();
        }

        if (packageNames.Length > 0)
        {
            await db.Packages.Where(p => packageNames.Contains(p.Name)).ExecuteDeleteAsync();
        }
    }
}
