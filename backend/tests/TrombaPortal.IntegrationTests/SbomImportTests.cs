using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Npgsql;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Ingestion.Contracts;
using TrombaPortal.Modules.Ingestion.Sbom;
using Xunit;

namespace TrombaPortal.IntegrationTests;

public sealed class SbomImportTests(WebApplicationFactory<Program> root)
    : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly string _schema = "sbom_imp_" + Guid.NewGuid().ToString("N");
    private readonly DirectoryInfo _keys = Directory.CreateTempSubdirectory("trombudo-sbom-test-");
    private string _connection = null!;

    public async Task InitializeAsync()
    {
        using var scope = root.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        _connection = new NpgsqlConnectionStringBuilder(db.Database.GetConnectionString())
            { SearchPath = _schema, Pooling = false }.ConnectionString;
        await using var sql = new NpgsqlConnection(_connection);
        await sql.OpenAsync();
        await new NpgsqlCommand($"CREATE SCHEMA {_schema}", sql).ExecuteNonQueryAsync();
    }

    public async Task DisposeAsync()
    {
        if (_keys.Exists) _keys.Delete(true);
        await using var sql = new NpgsqlConnection(_connection);
        await sql.OpenAsync();
        await new NpgsqlCommand($"DROP SCHEMA {_schema} CASCADE", sql).ExecuteNonQueryAsync();
    }

    private sealed class FakeActiveScanNotifier(bool returnValue = true) : IActiveScanNotifier
    {
        public int Calls { get; private set; }
        public bool Requested(string trigger)
        {
            Calls++;
            return returnValue;
        }
    }

    private WebApplicationFactory<Program> Start(
        IActiveScanNotifier? notifier = null,
        Dictionary<string, string?>? extraSettings = null)
    {
        return root.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("ConnectionStrings:DefaultConnection", _connection);
            builder.UseSetting("Database:AutoMigrate", "true");
            builder.UseSetting("DataProtection:KeyDirectory", _keys.FullName);
            builder.UseSetting("Auth:EnableDevAuth", "true");
            builder.UseSetting("BackgroundJobs:FeedSync:Enabled", "false");
            builder.UseSetting("BackgroundJobs:ActiveScan:Enabled", "false");
            builder.UseSetting("BackgroundJobs:OutboxDispatcher:Enabled", "false");
            builder.UseSetting("BackgroundJobs:SlaAlerts:Enabled", "false");
            builder.UseSetting("BackgroundJobs:ReportGenerator:Enabled", "false");
            builder.UseSetting("BackgroundJobs:ReportCleanup:Enabled", "false");
            builder.UseSetting("BackgroundJobs:PackageHealthSync:Enabled", "false");
            if (extraSettings is not null)
            {
                foreach (var (k, v) in extraSettings)
                {
                    builder.UseSetting(k, v);
                }
            }
            if (notifier is not null)
            {
                builder.ConfigureServices(services =>
                {
                    services.RemoveAll<IActiveScanNotifier>();
                    services.AddSingleton(notifier);
                });
            }
        });
    }

    private static HttpClient CreateDevClient(WebApplicationFactory<Program> app, string role = "Admin")
    {
        var client = app.CreateClient();
        client.DefaultRequestHeaders.Add("X-Dev-Role", role);
        client.DefaultRequestHeaders.Add("X-Dev-User", $"{role.ToLowerInvariant()}@test.local");
        return client;
    }

    private static async Task<string> SeedApiKeyAsync(WebApplicationFactory<Program> app, Guid? projectId = null, string name = "ci-key")
    {
        var rawKey = "trmb_" + Guid.NewGuid().ToString("N");
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        db.ApiKeys.Add(new ApiKey
        {
            Id = Guid.NewGuid(),
            Name = name,
            KeyPrefix = rawKey[..12],
            KeyHash = ApiKeyHasher.Hash(rawKey),
            ProjectId = projectId,
            CreatedBy = "test",
            CreatedAt = DateTimeOffset.UtcNow
        });
        await db.SaveChangesAsync();
        return rawKey;
    }

    private static async Task<Project> SeedProjectAsync(WebApplicationFactory<Program> app, string slug, bool archived = false)
    {
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var project = new Project
        {
            Id = Guid.NewGuid(),
            Slug = slug,
            Name = slug,
            DefaultBranch = "main",
            ProtectedBranches = ["main"],
            IsArchived = archived,
            ArchivedAt = archived ? DateTimeOffset.UtcNow : null,
            CreatedAt = DateTimeOffset.UtcNow
        };
        db.Projects.Add(project);
        await db.SaveChangesAsync();
        return project;
    }

    private static MultipartFormDataContent BuildMultipart(
        string sbomJson,
        string fileName = "bom.json",
        Dictionary<string, string>? fields = null)
    {
        var form = new MultipartFormDataContent();
        var fileContent = new ByteArrayContent(Encoding.UTF8.GetBytes(sbomJson));
        fileContent.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        form.Add(fileContent, "file", fileName);
        if (fields is not null)
        {
            foreach (var (k, v) in fields)
            {
                form.Add(new StringContent(v, Encoding.UTF8), k);
            }
        }
        return form;
    }

    private static string CycloneDxJson(params (string Name, string Version, string Purl, string? License, bool Direct)[] items)
    {
        var components = items.Select(i => new Dictionary<string, object?>
        {
            ["bom-ref"] = i.Purl,
            ["type"] = "library",
            ["name"] = i.Name,
            ["version"] = i.Version,
            ["purl"] = i.Purl,
            ["licenses"] = i.License is null ? null : new object[] { new Dictionary<string, object?> { ["license"] = new Dictionary<string, object?> { ["id"] = i.License } } },
            ["hashes"] = new object[] { new Dictionary<string, object?> { ["alg"] = "SHA-256", ["content"] = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc" } }
        }).ToArray();

        var directRefs = items.Where(i => i.Direct).Select(i => i.Purl).ToArray();
        var doc = new Dictionary<string, object?>
        {
            ["bomFormat"] = "CycloneDX",
            ["specVersion"] = "1.5",
            ["metadata"] = new Dictionary<string, object?>
            {
                ["timestamp"] = "2026-12-21T10:00:00Z",
                ["tools"] = new Dictionary<string, object?>
                {
                    ["components"] = new object[] { new Dictionary<string, object?> { ["name"] = "syft", ["version"] = "1.18.1" } }
                },
                ["component"] = new Dictionary<string, object?>
                {
                    ["bom-ref"] = "subject-root",
                    ["type"] = "application",
                    ["name"] = "my-app",
                    ["version"] = "1.0.0"
                }
            },
            ["components"] = components,
            ["dependencies"] = new object[]
            {
                new Dictionary<string, object?>
                {
                    ["ref"] = "subject-root",
                    ["dependsOn"] = directRefs
                }
            }
        };
        return JsonSerializer.Serialize(doc);
    }

    [Fact]
    public async Task AdminImport_PopulatesInventoryProvenanceAudit_QueuesActiveScan_AndListsScanImportInfo()
    {
        var notifier = new FakeActiveScanNotifier(returnValue: true);
        using var app = Start(notifier);
        var project = await SeedProjectAsync(app, "admin-sbom-proj");
        var client = CreateDevClient(app, "Admin");

        var sbom = CycloneDxJson(
            ("lodash", "4.17.21", "pkg:npm/lodash@4.17.21", "MIT", true),
            ("ms", "2.1.3", "pkg:npm/ms@2.1.3", "MIT", false));

        using var form = BuildMultipart(sbom, "dir/sub/my-bom.json");
        var resp = await client.PostAsync($"/api/v1/projects/{project.Id}/sbom-imports", form);
        Assert.Equal(HttpStatusCode.Created, resp.StatusCode);

        var body = await resp.Content.ReadFromJsonAsync<SbomImportResponse>(JsonOptions);
        Assert.NotNull(body);
        Assert.True(body!.BaselineMoved);
        Assert.False(body.ProjectCreated);
        Assert.Equal("main", body.Branch);
        Assert.StartsWith("sbom-", body.CommitSha);
        Assert.Equal("CycloneDX", body.Format.Format);
        Assert.Equal("1.5", body.Format.SpecVersion);
        Assert.Equal("my-bom.json", body.Format.FileName);
        Assert.Equal("syft 1.18.1", body.Format.Generator);
        Assert.Equal(2, body.Counts.Imported);
        Assert.Equal(1, body.Counts.Direct);
        Assert.Equal(1, body.Counts.Transitive);
        Assert.True(body.VulnerabilityMatchQueued);
        Assert.Equal(1, notifier.Calls);

        // Verify DB rows & audit row
        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var scan = await db.Scans.AsNoTracking().SingleAsync(s => s.Id == body.ScanId);
            Assert.Equal(ScanSource.SbomImport, scan.Source);
            Assert.Equal("CycloneDX", scan.ImportFormat);
            Assert.Equal("1.5", scan.ImportSpecVersion);
            Assert.Equal(body.Format.Sha256, scan.ImportSha256?.Trim());
            Assert.Equal("my-bom.json", scan.ImportFileName);
            Assert.Equal("syft 1.18.1", scan.ImportGenerator);

            var deps = await db.ProjectDependencies.AsNoTracking()
                .Include(d => d.Package)
                .Where(d => d.ProjectId == project.Id)
                .ToListAsync();
            Assert.Equal(2, deps.Count);
            var lodash = deps.Single(d => d.Package.Name == "lodash");
            Assert.False(lodash.IsTransitive);
            Assert.Equal("MIT", lodash.License);
            Assert.Equal("sbom", lodash.LicenseSource);
            Assert.NotNull(lodash.Hashes);
            Assert.Contains(lodash.Hashes!, h => h.StartsWith("SHA-256:", StringComparison.Ordinal));

            var audit = await db.AuditLogs.AsNoTracking()
                .SingleAsync(a => a.Action == "Scan.SbomImported" && a.EntityId == body.ScanId.ToString());
            Assert.Equal("admin@test.local", audit.Actor);
        }

        // Verify GET /api/v1/projects/{id}/scans includes Import provenance
        var scansResp = await client.GetFromJsonAsync<PagedResponse<ScanListItem>>($"/api/v1/projects/{project.Id}/scans", JsonOptions);
        Assert.NotNull(scansResp);
        var scanItem = Assert.Single(scansResp!.Items);
        Assert.Equal(ScanSource.SbomImport, scanItem.Source);
        Assert.NotNull(scanItem.Import);
        Assert.Equal("CycloneDX", scanItem.Import!.Format);
        Assert.Equal("my-bom.json", scanItem.Import.FileName);
    }

    [Fact]
    public async Task InventoryOnlyReconciliation_ResolvesRemovedPackages_RetainsExistingAndHandlesReachability()
    {
        var notifier = new FakeActiveScanNotifier(returnValue: true);
        using var app = Start(notifier);
        var project = await SeedProjectAsync(app, "reconcile-proj");
        var apiKey = await SeedApiKeyAsync(app, project.Id);
        var client = CreateDevClient(app, "Admin");

        // Seed initial CLI scan with packages A@1 and B@1 and open findings (one Suppressed, one Open with reachability on commit-X).
        using var cliClient = app.CreateClient();
        cliClient.DefaultRequestHeaders.Add("X-Api-Key", apiKey);
        var initialScan = new CreateScanRequest(
            ProjectSlug: project.Slug,
            ProjectName: null,
            DefaultBranch: null,
            RepositoryUrl: null,
            Branch: "main",
            CommitSha: "commit-X-1111111",
            Source: ScanSource.CI,
            ScannedAt: DateTimeOffset.UtcNow.AddHours(-2),
            Packages:
            [
                new ScanPackageInput("npm", "pkg-a", "1.0.0"),
                new ScanPackageInput("npm", "pkg-b", "1.0.0")
            ],
            Findings:
            [
                new ScanFindingInput("npm", "pkg-a", "1.0.0", FindingType.Vulnerability, "CVE-2024-1111", FindingSeverity.High,
                    IsSuppressed: true, Reachability: new ReachabilityInput("reachable", "symbol")),
                new ScanFindingInput("npm", "pkg-b", "1.0.0", FindingType.Vulnerability, "CVE-2024-2222", FindingSeverity.Critical)
            ]);
        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            db.Suppressions.Add(new Suppression
            {
                Id = Guid.NewGuid(), ProjectId = project.Id, TargetType = SuppressionTargetType.Cve, TargetValue = "CVE-2024-1111",
                ReasonType = SuppressionReasonType.Temporary, Justification = "Accepted for now", Status = SuppressionStatus.Approved,
                ExpiresAt = DateTimeOffset.UtcNow.AddDays(1), RequestedBy = "auditor@local"
            });
            await db.SaveChangesAsync();
        }

        var cliResp = await cliClient.PostAsJsonAsync("/api/v1/scans", initialScan, JsonOptions);
        Assert.Equal(HttpStatusCode.Created, cliResp.StatusCode);

        // 1. Import SBOM with pkg-a@1.0.0 and pkg-b@2.0.0 on the SAME commit-X -> pkg-b@1 finding resolved, pkg-a@1 keeps Suppressed + reachability!
        var sbom1 = CycloneDxJson(
            ("pkg-a", "1.0.0", "pkg:npm/pkg-a@1.0.0", "MIT", true),
            ("pkg-b", "2.0.0", "pkg:npm/pkg-b@2.0.0", "MIT", true));
        using var form1 = BuildMultipart(sbom1, "bom1.json", new Dictionary<string, string> { ["commitSha"] = "commit-X-1111111" });
        var imp1Resp = await client.PostAsync($"/api/v1/projects/{project.Id}/sbom-imports", form1);
        Assert.Equal(HttpStatusCode.Created, imp1Resp.StatusCode);
        var imp1 = await imp1Resp.Content.ReadFromJsonAsync<SbomImportResponse>(JsonOptions);
        Assert.Equal(1, imp1!.ResolvedFindings);

        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var findings = await db.Findings.AsNoTracking().Where(f => f.ProjectId == project.Id).ToListAsync();
            Assert.Equal(2, findings.Count); // No new finding created
            var fA = findings.Single(f => f.ExternalId == "CVE-2024-1111");
            Assert.Equal(FindingStatus.Suppressed, fA.Status);
            Assert.Equal(FindingSeverity.High, fA.Severity);
            Assert.Equal(ReachabilityStatus.Reachable, fA.Reachability);
            var fB = findings.Single(f => f.ExternalId == "CVE-2024-2222");
            Assert.Equal(FindingStatus.Resolved, fB.Status);
        }

        // 2. Import again on a DIFFERENT commit-Y -> pkg-a@1 reachability verdict is cleared!
        using var form2 = BuildMultipart(sbom1, "bom2.json", new Dictionary<string, string> { ["commitSha"] = "commit-Y-2222222" });
        var imp2Resp = await client.PostAsync($"/api/v1/projects/{project.Id}/sbom-imports", form2);
        Assert.Equal(HttpStatusCode.Created, imp2Resp.StatusCode);

        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var fA = await db.Findings.AsNoTracking().SingleAsync(f => f.ProjectId == project.Id && f.ExternalId == "CVE-2024-1111");
            Assert.Equal(FindingStatus.Suppressed, fA.Status);
            Assert.Null(fA.Reachability);
        }
    }

    [Fact]
    public async Task QueueBehavior_DisabledNotifierWarns_UnprotectedBranchDoesNotQueue()
    {
        var disabledNotifier = new FakeActiveScanNotifier(returnValue: false);
        using var app = Start(disabledNotifier);
        var project = await SeedProjectAsync(app, "queue-proj");
        var client = CreateDevClient(app, "Admin");
        var sbom = CycloneDxJson(("lodash", "4.17.21", "pkg:npm/lodash@4.17.21", "MIT", true));

        // 1. Default branch with disabled notifier -> VulnerabilityMatchQueued == false + warning
        using var form1 = BuildMultipart(sbom);
        var r1 = await client.PostAsync($"/api/v1/projects/{project.Id}/sbom-imports", form1);
        Assert.Equal(HttpStatusCode.Created, r1.StatusCode);
        var b1 = await r1.Content.ReadFromJsonAsync<SbomImportResponse>(JsonOptions);
        Assert.True(b1!.BaselineMoved);
        Assert.False(b1.VulnerabilityMatchQueued);
        Assert.Equal(1, disabledNotifier.Calls);
        Assert.Contains(b1.Warnings, w => w.Contains("vulnerability match was not queued", StringComparison.OrdinalIgnoreCase));

        // 2. Unprotected branch -> BaselineMoved == false, notifier NOT called again
        using var form2 = BuildMultipart(sbom, fields: new Dictionary<string, string> { ["branch"] = "feature/test" });
        var r2 = await client.PostAsync($"/api/v1/projects/{project.Id}/sbom-imports", form2);
        Assert.Equal(HttpStatusCode.Created, r2.StatusCode);
        var b2 = await r2.Content.ReadFromJsonAsync<SbomImportResponse>(JsonOptions);
        Assert.False(b2!.BaselineMoved);
        Assert.False(b2.VulnerabilityMatchQueued);
        Assert.Equal(1, disabledNotifier.Calls);
    }

    [Fact]
    public async Task Refusals_WriteNothingToDatabase()
    {
        using var app = Start(extraSettings: new Dictionary<string, string?>
        {
            ["SbomImport:MaxFileBytes"] = "1024",
            ["SbomImport:MaxComponents"] = "2"
        });
        var project = await SeedProjectAsync(app, "refusal-proj");
        var client = CreateDevClient(app, "Admin");

        // 1. Unsupported format (XML) -> 400 sbom_unsupported_format
        using (var form = BuildMultipart("<bom></bom>", "bom.xml"))
        {
            var r = await client.PostAsync($"/api/v1/projects/{project.Id}/sbom-imports", form);
            Assert.Equal(HttpStatusCode.BadRequest, r.StatusCode);
            using var doc = JsonDocument.Parse(await r.Content.ReadAsStringAsync());
            Assert.Equal("sbom_unsupported_format", doc.RootElement.GetProperty("code").GetString());
        }

        // 2. Invalid JSON -> 400 sbom_invalid
        using (var form = BuildMultipart("{ \"bomFormat\": broken }", "bad.json"))
        {
            var r = await client.PostAsync($"/api/v1/projects/{project.Id}/sbom-imports", form);
            Assert.Equal(HttpStatusCode.BadRequest, r.StatusCode);
            using var doc = JsonDocument.Parse(await r.Content.ReadAsStringAsync());
            Assert.Equal("sbom_invalid", doc.RootElement.GetProperty("code").GetString());
        }

        // 3. Too large (> 1024 bytes) -> 413 sbom_too_large
        using (var form = BuildMultipart("{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.5\",\"pad\":\"" + new string('x', 1500) + "\"}"))
        {
            var r = await client.PostAsync($"/api/v1/projects/{project.Id}/sbom-imports", form);
            Assert.Equal(HttpStatusCode.RequestEntityTooLarge, r.StatusCode);
            using var doc = JsonDocument.Parse(await r.Content.ReadAsStringAsync());
            Assert.Equal("sbom_too_large", doc.RootElement.GetProperty("code").GetString());
        }

        // 4. Too many components (> 2) -> 400 sbom_too_many_components
        var three = """
        {"bomFormat":"CycloneDX","specVersion":"1.5","components":[
          {"type":"library","name":"a","version":"1","purl":"pkg:npm/a@1"},
          {"type":"library","name":"b","version":"1","purl":"pkg:npm/b@1"},
          {"type":"library","name":"c","version":"1","purl":"pkg:npm/c@1"}
        ]}
        """;
        using (var form = BuildMultipart(three))
        {
            var r = await client.PostAsync($"/api/v1/projects/{project.Id}/sbom-imports", form);
            Assert.Equal(HttpStatusCode.BadRequest, r.StatusCode);
            using var doc = JsonDocument.Parse(await r.Content.ReadAsStringAsync());
            Assert.Equal("sbom_too_many_components", doc.RootElement.GetProperty("code").GetString());
        }

        // 5. Empty importable packages (only pkg:gem) -> 422 sbom_empty
        var onlyGem = """{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":"rack","version":"3.0","purl":"pkg:gem/rack@3.0"}]}""";
        using (var form = BuildMultipart(onlyGem))
        {
            var r = await client.PostAsync($"/api/v1/projects/{project.Id}/sbom-imports", form);
            Assert.Equal(HttpStatusCode.UnprocessableEntity, r.StatusCode);
            using var doc = JsonDocument.Parse(await r.Content.ReadAsStringAsync());
            Assert.Equal("sbom_empty", doc.RootElement.GetProperty("code").GetString());
        }

        // Confirm ZERO scans, packages, dependencies, or SBOM audit rows were written.
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        Assert.Equal(0, await db.Scans.CountAsync(s => s.ProjectId == project.Id));
        Assert.Equal(0, await db.ProjectDependencies.CountAsync(d => d.ProjectId == project.Id));
        Assert.Equal(0, await db.Packages.CountAsync());
        Assert.Equal(0, await db.AuditLogs.CountAsync(a => a.Action == "Scan.SbomImported"));
    }

    [Fact]
    public async Task PipelineEndpoint_EnforcesScopeAndExplicitCreationRules()
    {
        // Even with Ingestion:ImplicitProjectCreation=true, SBOM import must NOT implicitly create projects (rule 3.8.3).
        using var app = Start(
            new FakeActiveScanNotifier(true),
            new Dictionary<string, string?> { ["Ingestion:ImplicitProjectCreation"] = "true" });

        var projA = await SeedProjectAsync(app, "pipe-proj-a");
        var projB = await SeedProjectAsync(app, "pipe-proj-b");
        var scopedKey = await SeedApiKeyAsync(app, projA.Id, "scoped-a");
        var globalKey = await SeedApiKeyAsync(app, null, "global-ci");

        var sbom = CycloneDxJson(("lodash", "4.17.21", "pkg:npm/lodash@4.17.21", "MIT", true));

        using var client = app.CreateClient();

        // 1. Scoped key into its own project -> 201
        client.DefaultRequestHeaders.Remove("X-Api-Key");
        client.DefaultRequestHeaders.Add("X-Api-Key", scopedKey);
        using (var form = BuildMultipart(sbom, fields: new Dictionary<string, string>
        {
            ["projectSlug"] = projA.Slug,
            ["branch"] = "main",
            ["commitSha"] = "abc1234"
        }))
        {
            var r = await client.PostAsync("/api/v1/sbom-imports", form);
            Assert.Equal(HttpStatusCode.Created, r.StatusCode);
        }

        // 2. Scoped key into another project -> 403
        using (var form = BuildMultipart(sbom, fields: new Dictionary<string, string>
        {
            ["projectSlug"] = projB.Slug,
            ["branch"] = "main",
            ["commitSha"] = "abc1234"
        }))
        {
            var r = await client.PostAsync("/api/v1/sbom-imports", form);
            Assert.Equal(HttpStatusCode.Forbidden, r.StatusCode);
        }

        // 3. Global key, unknown slug, no createProject -> 404 project_not_found (even with ImplicitProjectCreation=true)
        client.DefaultRequestHeaders.Remove("X-Api-Key");
        client.DefaultRequestHeaders.Add("X-Api-Key", globalKey);
        using (var form = BuildMultipart(sbom, fields: new Dictionary<string, string>
        {
            ["projectSlug"] = "new-sbom-proj",
            ["branch"] = "main",
            ["commitSha"] = "abc1234"
        }))
        {
            var r = await client.PostAsync("/api/v1/sbom-imports", form);
            Assert.Equal(HttpStatusCode.NotFound, r.StatusCode);
            using var doc = JsonDocument.Parse(await r.Content.ReadAsStringAsync());
            Assert.Equal("project_not_found", doc.RootElement.GetProperty("code").GetString());
        }

        // 4. Global key, unknown slug, createProject=true -> 201, ProjectCreated=true, Project.Created audit Source="sbom-import"
        using (var form = BuildMultipart(sbom, fields: new Dictionary<string, string>
        {
            ["projectSlug"] = "new-sbom-proj",
            ["projectName"] = "New SBOM Project",
            ["branch"] = "main",
            ["commitSha"] = "def5678",
            ["createProject"] = "true"
        }))
        {
            var r = await client.PostAsync("/api/v1/sbom-imports", form);
            Assert.Equal(HttpStatusCode.Created, r.StatusCode);
            var body = await r.Content.ReadFromJsonAsync<SbomImportResponse>(JsonOptions);
            Assert.True(body!.ProjectCreated);
            Assert.Equal("new-sbom-proj", body.ProjectSlug);

            using var scope = app.Services.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var audit = await db.AuditLogs.AsNoTracking()
                .SingleAsync(a => a.Action == "Project.Created" && a.EntityId == body.ProjectId.ToString());
            using var details = JsonDocument.Parse(audit.DetailsJson);
            Assert.Equal("sbom-import", details.RootElement.GetProperty("Source").GetString());
        }
    }

    [Fact]
    public async Task Authorization_Archived_And_ComponentTracked_AreRefused()
    {
        using var app = Start(new FakeActiveScanNotifier(true));
        var activeProj = await SeedProjectAsync(app, "auth-proj");
        var archivedProj = await SeedProjectAsync(app, "archived-proj", archived: true);
        var compProj = await SeedProjectAsync(app, "comp-tracked-proj");
        var sbom = CycloneDxJson(("lodash", "4.17.21", "pkg:npm/lodash@4.17.21", "MIT", true));

        // Seed a real component on compProj
        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            db.ProjectComponents.Add(new ProjectComponent
            {
                Id = Guid.NewGuid(),
                ProjectId = compProj.Id,
                Path = "src/Api/Api.csproj",
                Kind = ComponentKind.DotnetProject,
                Ecosystem = "nuget",
                Name = "Api",
                SuggestedClassification = ComponentClassification.Production,
                EffectiveClassification = ComponentClassification.Production,
                Status = ComponentStatus.Active,
                FirstSeenAt = DateTimeOffset.UtcNow,
                LastSeenAt = DateTimeOffset.UtcNow
            });
            await db.SaveChangesAsync();
        }

        // Dev & Auditor -> 403
        foreach (var role in new[] { "Dev", "Auditor" })
        {
            using var roleClient = CreateDevClient(app, role);
            using var form = BuildMultipart(sbom);
            var r = await roleClient.PostAsync($"/api/v1/projects/{activeProj.Id}/sbom-imports", form);
            Assert.Equal(HttpStatusCode.Forbidden, r.StatusCode);
        }

        using var adminClient = CreateDevClient(app, "Admin");

        // Archived -> 409
        using (var form = BuildMultipart(sbom))
        {
            var r = await adminClient.PostAsync($"/api/v1/projects/{archivedProj.Id}/sbom-imports", form);
            Assert.Equal(HttpStatusCode.Conflict, r.StatusCode);
        }

        // Component-tracked -> 409 code: "component_tracked_project" and writes nothing
        using (var form = BuildMultipart(sbom))
        {
            var r = await adminClient.PostAsync($"/api/v1/projects/{compProj.Id}/sbom-imports", form);
            Assert.Equal(HttpStatusCode.Conflict, r.StatusCode);
            using var doc = JsonDocument.Parse(await r.Content.ReadAsStringAsync());
            Assert.Equal("component_tracked_project", doc.RootElement.GetProperty("code").GetString());
        }

        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            Assert.Equal(0, await db.Scans.CountAsync(s => s.ProjectId == compProj.Id));
        }
    }

    [Fact]
    public async Task ScansEndpoint_SourceSbomImport_ReadAsCiWithWarning()
    {
        using var app = Start();
        var project = await SeedProjectAsync(app, "source-guard-proj");
        var apiKey = await SeedApiKeyAsync(app, project.Id);

        using var client = app.CreateClient();
        client.DefaultRequestHeaders.Add("X-Api-Key", apiKey);

        var rawBody = $$"""
        {
          "projectSlug": "{{project.Slug}}",
          "branch": "main",
          "commitSha": "abc1234",
          "source": "SbomImport",
          "packages": [{ "ecosystem": "npm", "name": "lodash", "version": "4.17.21" }],
          "findings": []
        }
        """;

        using var content = new StringContent(rawBody, Encoding.UTF8, "application/json");
        var r = await client.PostAsync("/api/v1/scans", content);
        Assert.Equal(HttpStatusCode.Created, r.StatusCode);

        var body = await r.Content.ReadFromJsonAsync<CreateScanResponse>(JsonOptions);
        Assert.Equal(ScanSource.CI, body!.Source);
        Assert.Contains(body.Warnings!, w => w.Contains("source 'SbomImport' is set only by the portal's SBOM import; read as CI.", StringComparison.Ordinal));
    }

    [Fact]
    public async Task NuGetCasing_ReusesExistingCatalogPackageRow()
    {
        using var app = Start(new FakeActiveScanNotifier(true));
        var project = await SeedProjectAsync(app, "nuget-case-proj");

        Guid existingPkgId;
        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var pkg = new Package
            {
                Id = Guid.NewGuid(),
                Ecosystem = "nuget",
                Name = "Newtonsoft.Json",
                Version = "13.0.1",
                License = "MIT"
            };
            db.Packages.Add(pkg);
            await db.SaveChangesAsync();
            existingPkgId = pkg.Id;
        }

        using var client = CreateDevClient(app, "Admin");
        var sbom = CycloneDxJson(("newtonsoft.json", "13.0.1", "pkg:nuget/newtonsoft.json@13.0.1", "MIT", true));
        using var form = BuildMultipart(sbom);
        var r = await client.PostAsync($"/api/v1/projects/{project.Id}/sbom-imports", form);
        Assert.Equal(HttpStatusCode.Created, r.StatusCode);

        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var nugetRows = await db.Packages.AsNoTracking().Where(p => p.Ecosystem == "nuget").ToListAsync();
            Assert.Single(nugetRows);
            Assert.Equal(existingPkgId, nugetRows[0].Id);
            Assert.Equal("Newtonsoft.Json", nugetRows[0].Name);

            var dep = await db.ProjectDependencies.AsNoTracking().SingleAsync(d => d.ProjectId == project.Id);
            Assert.Equal(existingPkgId, dep.PackageId);
        }
    }

    [Fact]
    public async Task Migration_AppliesAndReverts_AndOpenApiListsSbomEndpoints()
    {
        using var app = Start();

        // 1. Verify OpenAPI document lists both endpoints and SbomImport enum value
        using var client = app.CreateClient();
        var openApiJson = await client.GetStringAsync("/openapi/v1.json");
        using var doc = JsonDocument.Parse(openApiJson);
        var paths = doc.RootElement.GetProperty("paths");
        Assert.True(paths.TryGetProperty("/api/v1/projects/{id}/sbom-imports", out _));
        Assert.True(paths.TryGetProperty("/api/v1/sbom-imports", out _));
        Assert.Contains("\"SbomImport\"", openApiJson, StringComparison.Ordinal);

        // 2. Verify AddScanSbomImport migration reverts cleanly to AddProjectComponents and reapplies cleanly
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var migrator = db.GetInfrastructure().GetRequiredService<IMigrator>();
        var migrations = db.Database.GetMigrations().ToList();
        var sbomMigration = migrations.Single(m => m.EndsWith("_AddScanSbomImport", StringComparison.Ordinal));
        var previousMigration = migrations[migrations.IndexOf(sbomMigration) - 1];

        await migrator.MigrateAsync(previousMigration);
        await migrator.MigrateAsync(sbomMigration);
    }
}
