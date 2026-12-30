using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Ingestion.Reporting;
using TrombaPortal.Modules.Integrations.Services;
using Xunit;

namespace TrombaPortal.IntegrationTests;

public sealed class ReportingWorkspaceTests(WebApplicationFactory<Program> root)
    : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private readonly string schema = "reports_" + Guid.NewGuid().ToString("N");
    private readonly DirectoryInfo storageDir = Directory.CreateTempSubdirectory("tromba-reports-it-");
    private string connection = null!;

    public async Task InitializeAsync()
    {
        using var scope = root.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        connection = new NpgsqlConnectionStringBuilder(db.Database.GetConnectionString())
        {
            SearchPath = schema,
            Pooling = false
        }.ConnectionString;
        await using var sql = new NpgsqlConnection(connection);
        await sql.OpenAsync();
        await new NpgsqlCommand($"CREATE SCHEMA {schema}", sql).ExecuteNonQueryAsync();
    }

    public async Task DisposeAsync()
    {
        if (storageDir.Exists) storageDir.Delete(true);
        await using var sql = new NpgsqlConnection(connection);
        await sql.OpenAsync();
        await new NpgsqlCommand($"DROP SCHEMA {schema} CASCADE", sql).ExecuteNonQueryAsync();
    }

    private WebApplicationFactory<Program> Start()
    {
        return root.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("ConnectionStrings:DefaultConnection", connection);
            builder.UseSetting("Database:AutoMigrate", "true");
            builder.UseSetting("Reports:StorageDirectory", storageDir.FullName);
            builder.UseSetting("BackgroundJobs:FeedSync:Enabled", "false");
            builder.UseSetting("BackgroundJobs:ActiveScan:Enabled", "false");
            builder.UseSetting("BackgroundJobs:OutboxDispatcher:Enabled", "false");
            builder.UseSetting("BackgroundJobs:SlaAlerts:Enabled", "false");
            builder.UseSetting("BackgroundJobs:ReportGenerator:Enabled", "false");
            builder.UseSetting("BackgroundJobs:ReportCleanup:Enabled", "false");
        });
    }

    private static HttpClient Client(WebApplicationFactory<Program> app, string role, string user = "tester@example.com")
    {
        var client = app.CreateClient();
        client.DefaultRequestHeaders.Add(AuthHeaders.DevRole, role);
        client.DefaultRequestHeaders.Add(AuthHeaders.DevUser, user);
        return client;
    }

    private static async Task<Guid> SeedProjectAsync(TrombaDbContext db)
    {
        var now = DateTimeOffset.UtcNow;
        var project = new Project
        {
            Id = Guid.NewGuid(),
            Slug = "payments-api",
            Name = "Payments API",
            DefaultBranch = "main",
            OwnerTeam = "Payments",
            CriticalityTier = ProjectCriticalityTier.Tier1,
            LastScanAt = now,
            CreatedAt = now
        };
        var scan = new Scan
        {
            Id = Guid.NewGuid(),
            ProjectId = project.Id,
            Branch = "main",
            CommitSha = "deadbeef1234567",
            Source = ScanSource.CI,
            ScannedAt = now,
            AssessmentId = "assess-payments-1",
            SourceRevision = "deadbeef1234567",
            AssessmentStatus = AssessmentStatus.Complete
        };
        project.BaselineScanId = scan.Id;
        project.BaselineAssessmentStatus = AssessmentStatus.Complete;

        var pkg = new Package
        {
            Id = Guid.NewGuid(),
            Ecosystem = "nuget",
            Name = "Sample.Crypto",
            Version = "1.0.0",
            License = "GPL-3.0-only"
        };
        var dep = new ProjectDependency
        {
            ProjectId = project.Id,
            PackageId = pkg.Id,
            IsTransitive = false,
            LastSeenScanId = scan.Id,
            License = "GPL-3.0-only",
            LicenseSource = "nuspec",
            IsDev = false,
            IsTestProject = false,
            IsExcluded = false,
            Obligations = ["disclose-source"]
        };
        var finding = new Finding
        {
            Id = Guid.NewGuid(),
            ProjectId = project.Id,
            PackageId = pkg.Id,
            Type = FindingType.Vulnerability,
            ExternalId = "CVE-2026-4242",
            Severity = FindingSeverity.Critical,
            FixedVersion = "1.1.0",
            EpssScore = 0.85m,
            IsKev = true,
            Status = FindingStatus.Open,
            Reachability = ReachabilityStatus.Reachable,
            FirstSeenAt = now.AddDays(-5),
            LastSeenAt = now
        };
        var policy = new LicensePolicy
        {
            Id = Guid.NewGuid(),
            SpdxId = "GPL-3.0-only",
            Decision = LicenseDecision.Denied,
            UpdatedBy = "auditor@example.com",
            UpdatedAt = now
        };

        db.Projects.Add(project);
        db.Scans.Add(scan);
        db.Packages.Add(pkg);
        db.ProjectDependencies.Add(dep);
        db.Findings.Add(finding);
        db.LicensePolicies.Add(policy);
        await db.SaveChangesAsync();
        return project.Id;
    }

    private static async Task WaitForJobAsync(JobRunner runner, string jobName)
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        while (!await runner.JobRuns.AnyAsync(r => r.JobName == jobName && r.FinishedAt != null, cts.Token))
            await Task.Delay(50, cts.Token);
    }

    [Fact]
    public async Task ProjectPicker_PagesTiedNamesBySlug()
    {
        await using var app = Start();
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        using var client = Client(app, AuthRoles.Dev);
        foreach (var slug in new[] { "zulu", "bravo", "alpha" })
        {
            db.Projects.Add(new Project
            {
                Id = Guid.NewGuid(), Slug = slug, Name = "API", DefaultBranch = "main",
                CreatedAt = DateTimeOffset.UtcNow
            });
            await db.SaveChangesAsync();
        }

        var slugs = new List<string>();
        for (var page = 1; page <= 3; page++)
        {
            var result = await client.GetFromJsonAsync<JsonElement>($"/api/v1/projects?page={page}&pageSize=1");
            slugs.Add(result.GetProperty("items")[0].GetProperty("slug").GetString()!);
        }
        Assert.Equal(new[] { "alpha", "bravo", "zulu" }, slugs);
    }

    [Theory]
    [InlineData("spdx3", "application/spdx+json", "\"simplelicensing_licenseExpression\": \"{0}\"")]
    [InlineData("cyclonedx", "application/vnd.cyclonedx+json", "\"id\": \"{0}\"")]
    public async Task SbomForOneProject_IsTheSameFromEveryPath(string format, string contentType, string licenseText)
    {
        await using var app = Start();
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var projectId = await SeedProjectAsync(db);
        var project = await db.Projects.SingleAsync();
        project.OwnerEmail = "jane.doe@example.com";
        project.RepositoryUrl = "https://example.com/org/payments";
        project.BaselineReportView = "full";
        var scanId = project.BaselineScanId!.Value;
        void Add(string name, bool isDev, Action<Package, ProjectDependency> set)
        {
            var package = new Package { Id = Guid.NewGuid(), Ecosystem = "npm", Name = name, Version = "2.0.0" };
            var dependency = new ProjectDependency { ProjectId = projectId, PackageId = package.Id, LastSeenScanId = scanId, IsDev = isDev };
            set(package, dependency);
            db.AddRange(package, dependency);
        }

        Add("curated", false, (_, d) => (d.License, d.CurationStatus, d.CurationDetectedLicense) = ("MIT", LicenseCurationStatus.Curated, "ISC"));
        Add("identified", false, (p, _) => p.IdentifiedLicense = "0BSD");
        Add("dev-only", true, (_, d) => (d.License, d.IsTransitive) = ("BSD-3-Clause", true));
        db.CompanyProfiles.Add(new CompanyProfile { Name = "Example GmbH", ContactEmail = "security@example.com", UpdatedBy = "admin" });
        await db.SaveChangesAsync();
        using var dev = Client(app, AuthRoles.Dev, "dev@example.com");
        using var auditor = Client(app, AuthRoles.Auditor, "auditor@example.com");
        using var admin = Client(app, AuthRoles.Admin, "admin@example.com");

        var direct = await dev.GetAsync($"/api/v1/reports/sbom/{projectId}?format={format}-json");
        Assert.Equal(HttpStatusCode.OK, direct.StatusCode);
        Assert.Equal(contentType, direct.Content.Headers.ContentType?.MediaType);
        Assert.Contains($"payments-api-sbom-{format}-", direct.Content.Headers.ContentDisposition?.ToString());
        var expected = Comparable(await direct.Content.ReadAsStringAsync());
        Assert.Contains("Example GmbH", expected);
        Assert.Contains("\"deadbeef1234567\"", expected);
        Assert.DoesNotContain("jane.doe", expected);
        Assert.DoesNotContain("CVE-2026-4242", expected);
        Assert.Contains("\"complete\"", expected);
        // "identified" has only a concluded license, 0BSD.
        foreach (var license in new[] { "GPL-3.0-only", "MIT", "0BSD", "BSD-3-Clause" })
            Assert.Contains(string.Format(licenseText, license), expected);
        // What "curated" said before the curation.
        Assert.Contains("\"ISC\"", expected);

        var request = new GenerateReportRequest(ReportTypes.Sbom, format, ProjectId: projectId);
        var export = await dev.PostAsJsonAsync("/api/v1/reports/export", request);
        Assert.Equal(HttpStatusCode.OK, export.StatusCode);
        Assert.EndsWith($".{format}.json", export.Content.Headers.ContentDisposition?.FileName?.Trim('"'));
        Assert.Equal(expected, Comparable(await export.Content.ReadAsStringAsync()));

        var artifact = await (await dev.PostAsJsonAsync("/api/v1/reports/artifacts", request)).Content.ReadFromJsonAsync<ReportArtifactResponse>();
        await admin.PostAsync("/api/v1/admin/jobs/ReportGenerator/run", null);
        await WaitForJobAsync(scope.ServiceProvider.GetRequiredService<JobRunner>(), "ReportGenerator");
        Assert.Equal(expected, Comparable(await dev.GetStringAsync($"/api/v1/reports/artifacts/{artifact!.Id}/download")));

        // Leaving packages out makes the list incomplete.
        var withoutDev = await (await dev.PostAsJsonAsync("/api/v1/reports/export", request with { IncludeDev = false })).Content.ReadAsStringAsync();
        Assert.DoesNotContain("dev-only", withoutDev);
        Assert.Contains("\"incomplete\"", withoutDev);

        foreach (var route in new[] { "export", "artifacts" })
        {
            var several = await auditor.PostAsJsonAsync($"/api/v1/reports/{route}", request with { ProjectId = null });
            Assert.Equal(HttpStatusCode.BadRequest, several.StatusCode);
            Assert.Contains("one project", await several.Content.ReadAsStringAsync());
        }

        Assert.Equal(HttpStatusCode.Accepted, (await auditor.PostAsJsonAsync("/api/v1/reports/artifacts",
            request with { ProjectId = null, Format = "spdx" })).StatusCode);
        Assert.Contains("SPDX-2.3", await dev.GetStringAsync($"/api/v1/reports/sbom/{projectId}?format=spdx"));
        Assert.DoesNotContain("Example GmbH", await (await dev.PostAsJsonAsync("/api/v1/reports/export",
            request with { Format = "json" })).Content.ReadAsStringAsync(), StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Without what differs in every file: the random part of the IDs and the time.</summary>
    private static string Comparable(string spdx) => System.Text.RegularExpressions.Regex.Replace(
        spdx, "/[0-9a-f-]{36}#|urn:uuid:[0-9a-f-]{36}|\"(created|timestamp)\": \"[^\"]+\"", "");

    [Theory]
    [InlineData(ReportTypes.Technical, true, AuthRoles.Dev, AuthRoles.LicenseAuditor, AuthRoles.AppSecAuditor, AuthRoles.Auditor, AuthRoles.Admin)]
    [InlineData(ReportTypes.Sbom, true, AuthRoles.Dev, AuthRoles.LicenseAuditor, AuthRoles.AppSecAuditor, AuthRoles.Auditor, AuthRoles.Admin)]
    [InlineData(ReportTypes.Technical, false, AuthRoles.LicenseAuditor, AuthRoles.AppSecAuditor, AuthRoles.Auditor, AuthRoles.Admin)]
    [InlineData(ReportTypes.Sbom, false, AuthRoles.LicenseAuditor, AuthRoles.AppSecAuditor, AuthRoles.Auditor, AuthRoles.Admin)]
    [InlineData(ReportTypes.Executive, false, AuthRoles.LicenseAuditor, AuthRoles.AppSecAuditor, AuthRoles.Auditor, AuthRoles.Admin)]
    [InlineData(ReportTypes.Executive, true, AuthRoles.LicenseAuditor, AuthRoles.AppSecAuditor, AuthRoles.Auditor, AuthRoles.Admin)]
    [InlineData(ReportTypes.LicenseCompliance, true, AuthRoles.LicenseAuditor, AuthRoles.Auditor, AuthRoles.Admin)]
    [InlineData(ReportTypes.LicenseCompliance, false, AuthRoles.LicenseAuditor, AuthRoles.Auditor, AuthRoles.Admin)]
    public async Task EachReport_IsOnlyForItsReaders(string reportType, bool oneProject, params string[] readers)
    {
        await using var app = Start();
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        Guid? projectId = await SeedProjectAsync(db);
        if (!oneProject) projectId = null;
        var artifact = new ReportArtifact
        {
            Id = Guid.NewGuid(), ReportType = reportType, Format = "json", Title = "seeded", ProjectId = projectId, RequestedBy = "someone",
            CreatedAtUtc = DateTimeOffset.UtcNow, ExpiresAtUtc = DateTimeOffset.UtcNow.AddDays(5)
        };
        db.ReportArtifacts.Add(artifact);
        await db.SaveChangesAsync();

        foreach (var role in new[] { AuthRoles.Dev, AuthRoles.LicenseAuditor, AuthRoles.AppSecAuditor, AuthRoles.Auditor, AuthRoles.Admin })
        {
            using var client = Client(app, role, role + "@example.com");
            var allowed = readers.Contains(role);
            // Listed first, before this role requests one of its own.
            var list = await client.GetFromJsonAsync<ReportArtifactPageResponse>($"/api/v1/reports/artifacts?reportType={reportType}&pageSize=100");
            Assert.Equal((role, allowed), (role, list!.Items.Any(a => a.Id == artifact.Id)));
            if (!allowed) Assert.Equal((role, 0), (role, (int)list.TotalCount));

            // A report for several projects is only made in the background, and the seeded one is not finished.
            HttpStatusCode Expect(HttpStatusCode status) => allowed ? status : HttpStatusCode.Forbidden;
            var request = new GenerateReportRequest(reportType, "json", ProjectId: projectId);
            Assert.Equal((role, Expect(oneProject ? HttpStatusCode.OK : HttpStatusCode.BadRequest)),
                (role, (await client.PostAsJsonAsync("/api/v1/reports/export", request)).StatusCode));
            Assert.Equal((role, Expect(HttpStatusCode.Accepted)), (role, (await client.PostAsJsonAsync("/api/v1/reports/artifacts", request)).StatusCode));
            Assert.Equal((role, Expect(HttpStatusCode.OK)), (role, (await client.GetAsync($"/api/v1/reports/artifacts/{artifact.Id}")).StatusCode));
            Assert.Equal((role, Expect(HttpStatusCode.Conflict)), (role, (await client.GetAsync($"/api/v1/reports/artifacts/{artifact.Id}/download")).StatusCode));
        }
    }

    [Fact]
    public async Task SyncExport_AsyncReportGenerator_Authorization_AndIdempotentCleanup()
    {
        await using var app = Start();
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var runner = scope.ServiceProvider.GetRequiredService<JobRunner>();
        var projectId = await SeedProjectAsync(db);

        using var dev = Client(app, AuthRoles.Dev, "dev@example.com");
        using var auditor = Client(app, AuthRoles.Auditor, "auditor@example.com");
        using var admin = Client(app, AuthRoles.Admin, "admin@example.com");

        // 1. Sync small single-project Technical CSV export works for Dev
        var syncResp = await dev.PostAsJsonAsync("/api/v1/reports/export",
            new GenerateReportRequest(ReportTypes.Technical, ReportFormats.Csv, ProjectId: projectId));
        Assert.Equal(HttpStatusCode.OK, syncResp.StatusCode);
        var csv = await syncResp.Content.ReadAsStringAsync();
        Assert.Contains("CVE-2026-4242", csv);
        Assert.Contains("reachable", csv);

        // 2. Sync rejects PDF (must use async artifacts)
        var pdfSyncResp = await auditor.PostAsJsonAsync("/api/v1/reports/export",
            new GenerateReportRequest(ReportTypes.Technical, ReportFormats.Pdf, ProjectId: projectId));
        Assert.Equal(HttpStatusCode.BadRequest, pdfSyncResp.StatusCode);

        // 3. Dev cannot request Executive, LicenseCompliance, or multi-project artifacts (403)
        Assert.Equal(HttpStatusCode.Forbidden, (await dev.PostAsJsonAsync("/api/v1/reports/artifacts",
            new GenerateReportRequest(ReportTypes.Executive, ReportFormats.Pdf))).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await dev.PostAsJsonAsync("/api/v1/reports/artifacts",
            new GenerateReportRequest(ReportTypes.LicenseCompliance, ReportFormats.Html, ProjectId: projectId))).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await dev.PostAsJsonAsync("/api/v1/reports/artifacts",
            new GenerateReportRequest(ReportTypes.Technical, ReportFormats.Pdf, ProjectId: null))).StatusCode);

        // 4. Dev CAN request single-project Technical PDF; Auditor CAN request global Executive PDF
        var devArtResp = await dev.PostAsJsonAsync("/api/v1/reports/artifacts",
            new GenerateReportRequest(ReportTypes.Technical, ReportFormats.Pdf, ProjectId: projectId));
        Assert.Equal(HttpStatusCode.Accepted, devArtResp.StatusCode);
        var devArt = await devArtResp.Content.ReadFromJsonAsync<ReportArtifactResponse>();
        Assert.NotNull(devArt);
        Assert.Equal(ReportArtifactStatuses.Pending, devArt!.Status);

        var execArtResp = await auditor.PostAsJsonAsync("/api/v1/reports/artifacts",
            new GenerateReportRequest(ReportTypes.Executive, ReportFormats.Pdf));
        Assert.Equal(HttpStatusCode.Accepted, execArtResp.StatusCode);
        var execArt = await execArtResp.Content.ReadFromJsonAsync<ReportArtifactResponse>();
        Assert.NotNull(execArt);

        // 5. Admin triggers ReportGenerator via BG-01 endpoint
        Assert.Equal(HttpStatusCode.Accepted, (await admin.PostAsync("/api/v1/admin/jobs/ReportGenerator/run", null)).StatusCode);
        await WaitForJobAsync(runner, "ReportGenerator");
        var genRun = await runner.JobRuns.SingleAsync(r => r.JobName == "ReportGenerator");
        Assert.Equal("Succeeded", genRun.Status);
        Assert.Equal(2, genRun.ItemsProcessed);

        // 6. Verify completed artifact metadata & valid PDF download
        var devCompleted = await dev.GetFromJsonAsync<ReportArtifactResponse>($"/api/v1/reports/artifacts/{devArt.Id}");
        Assert.Equal(ReportArtifactStatuses.Completed, devCompleted!.Status);
        Assert.Equal("deadbeef1234567", devCompleted.SourceRevision);
        Assert.Equal("assess-payments-1", devCompleted.AssessmentId);
        Assert.True(devCompleted.FileSizeBytes > 100);

        var pdfDownload = await dev.GetAsync($"/api/v1/reports/artifacts/{devArt.Id}/download");
        Assert.Equal(HttpStatusCode.OK, pdfDownload.StatusCode);
        Assert.Equal("application/pdf", pdfDownload.Content.Headers.ContentType?.MediaType);
        var pdfBytes = await pdfDownload.Content.ReadAsByteArrayAsync();
        Assert.StartsWith("%PDF-1.4", Encoding.Latin1.GetString(pdfBytes));

        // 7. Authorization: Dev cannot view or download Auditor's global Executive artifact (403)
        Assert.Equal(HttpStatusCode.Forbidden, (await dev.GetAsync($"/api/v1/reports/artifacts/{execArt!.Id}")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await dev.GetAsync($"/api/v1/reports/artifacts/{execArt.Id}/download")).StatusCode);

        // Dev list only sees the single-project Technical artifact; Auditor sees both
        var devList = await dev.GetFromJsonAsync<ReportArtifactPageResponse>("/api/v1/reports/artifacts");
        Assert.Single(devList!.Items);
        Assert.Equal(devArt.Id, devList.Items[0].Id);

        var auditorList = await auditor.GetFromJsonAsync<ReportArtifactPageResponse>("/api/v1/reports/artifacts");
        Assert.Equal(2, auditorList!.TotalCount);

        // Auditor can download the Executive PDF
        var execDownload = await auditor.GetAsync($"/api/v1/reports/artifacts/{execArt.Id}/download");
        Assert.Equal(HttpStatusCode.OK, execDownload.StatusCode);

        // 8. Admin settings endpoint: 403 for Dev/Auditor, 200 for Admin
        Assert.Equal(HttpStatusCode.Forbidden, (await dev.GetAsync("/api/v1/reports/settings")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await auditor.GetAsync("/api/v1/reports/settings")).StatusCode);
        var updateSettings = await admin.PutAsJsonAsync("/api/v1/reports/settings", new UpdateReportSettingsRequest(90));
        Assert.Equal(HttpStatusCode.OK, updateSettings.StatusCode);
        var updated = await updateSettings.Content.ReadFromJsonAsync<ReportSettingsResponse>();
        Assert.Equal(90, updated!.RetentionDays);

        // 9. Audit logs recorded for export, request, download, and settings update
        var auditActions = await db.AuditLogs.AsNoTracking().Select(a => a.Action).ToListAsync();
        Assert.Contains("Report.Exported", auditActions);
        Assert.Contains("Report.ArtifactRequested", auditActions);
        Assert.Contains("Report.ArtifactDownloaded", auditActions);
        Assert.Contains("Report.SettingsUpdated", auditActions);

        // 10. ReportCleanup deletes file FIRST (idempotently even if file already gone), then marks DB row Expired
        var devRow = await db.ReportArtifacts.SingleAsync(a => a.Id == devArt.Id);
        var execRow = await db.ReportArtifacts.SingleAsync(a => a.Id == execArt.Id);
        var devDiskPath = Path.Combine(storageDir.FullName, devRow.StoragePath!);
        var execDiskPath = Path.Combine(storageDir.FullName, execRow.StoragePath!);
        Assert.True(File.Exists(devDiskPath));
        Assert.True(File.Exists(execDiskPath));

        // Pre-delete exec file to verify idempotency when storage file is already missing
        File.Delete(execDiskPath);

        devRow.ExpiresAtUtc = DateTimeOffset.UtcNow.AddMinutes(-5);
        execRow.CreatedAtUtc = devRow.CreatedAtUtc;
        await db.SaveChangesAsync();

        // Expiry applies before the next cleanup run, including filters, totals and detail.
        Assert.Equal(HttpStatusCode.Gone, (await dev.GetAsync($"/api/v1/reports/artifacts/{devArt.Id}/download")).StatusCode);
        var expired = await admin.GetFromJsonAsync<ReportArtifactPageResponse>("/api/v1/reports/artifacts?status=Expired");
        Assert.Equal(1, expired!.TotalCount);
        Assert.Equal(devArt.Id, Assert.Single(expired.Items).Id);
        var completed = await admin.GetFromJsonAsync<ReportArtifactPageResponse>("/api/v1/reports/artifacts?status=Completed");
        Assert.Equal(execArt.Id, Assert.Single(completed!.Items).Id);
        var detail = await dev.GetFromJsonAsync<ReportArtifactResponse>($"/api/v1/reports/artifacts/{devArt.Id}");
        Assert.Equal(ReportArtifactStatuses.Expired, detail!.Status);
        var first = await admin.GetFromJsonAsync<ReportArtifactPageResponse>("/api/v1/reports/artifacts?pageSize=1");
        var second = await admin.GetFromJsonAsync<ReportArtifactPageResponse>("/api/v1/reports/artifacts?page=2&pageSize=1");
        Assert.Equal(new[] { devArt.Id, execArt.Id }.Order(), new[] { first!.Items.Single().Id, second!.Items.Single().Id });
        Assert.True(File.Exists(devDiskPath));
        Assert.Equal(ReportArtifactStatuses.Completed, (await db.ReportArtifacts.AsNoTracking().SingleAsync(a => a.Id == devArt.Id)).Status);

        execRow.ExpiresAtUtc = DateTimeOffset.UtcNow.AddMinutes(-5);
        await db.SaveChangesAsync();

        Assert.Equal(HttpStatusCode.Accepted, (await admin.PostAsync("/api/v1/admin/jobs/ReportCleanup/run", null)).StatusCode);
        await WaitForJobAsync(runner, "ReportCleanup");
        var cleanupRun = await runner.JobRuns.SingleAsync(r => r.JobName == "ReportCleanup");
        Assert.Equal("Succeeded", cleanupRun.Status);
        Assert.Equal(2, cleanupRun.ItemsProcessed);

        Assert.False(File.Exists(devDiskPath));
        db.ChangeTracker.Clear();
        var afterCleanup = await db.ReportArtifacts.AsNoTracking().ToListAsync();
        Assert.All(afterCleanup, a =>
        {
            Assert.Equal(ReportArtifactStatuses.Expired, a.Status);
            Assert.Null(a.StoragePath);
            Assert.Null(a.FileSizeBytes);
        });

        Assert.Equal(HttpStatusCode.Gone, (await dev.GetAsync($"/api/v1/reports/artifacts/{devArt.Id}/download")).StatusCode);
    }

    [Fact]
    public async Task InteractiveHtmlReport_SyncAsyncInlineAndRbac_IncludesEnrichedMetadata()
    {
        await using var app = Start();
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var projectId = await SeedProjectAsync(db);

        // Enrich seeded finding + component dependency with summary, CVSS, alias, and dependencyPath.
        var finding = await db.Findings.SingleAsync();
        finding.Summary = "Critical crypto flaw allowing remote code execution";
        finding.CvssScore = 9.4m;
        finding.Aliases = ["GHSA-aaaa-bbbb-cccc"];

        var dep = await db.ProjectDependencies.SingleAsync();
        dep.IsTransitive = true;
        dep.DependencyPath = ["src/Api/Api.csproj", "Parent.Pkg@2.0.0", "Sample.Crypto@1.0.0"];

        var comp = new ProjectComponent
        {
            Id = Guid.NewGuid(),
            ProjectId = projectId,
            Path = "src/Api/Api.csproj",
            Kind = ComponentKind.DotnetProject,
            Ecosystem = "nuget",
            Name = "Api",
            SuggestedClassification = ComponentClassification.Production,
            EffectiveClassification = ComponentClassification.Production,
            Status = ComponentStatus.Active,
            FirstSeenAt = DateTimeOffset.UtcNow,
            LastSeenAt = DateTimeOffset.UtcNow
        };
        db.ProjectComponents.Add(comp);
        db.ComponentDependencies.Add(new ComponentDependency
        {
            ComponentId = comp.Id,
            PackageId = dep.PackageId,
            IsTransitive = true,
            DependencyPath = ["src/Api/Api.csproj", "Parent.Pkg@2.0.0", "Sample.Crypto@1.0.0"],
            LastSeenScanId = dep.LastSeenScanId
        });
        db.FindingComponents.Add(new FindingComponent
        {
            FindingId = finding.Id,
            ComponentId = comp.Id,
            IsDirect = false
        });
        await db.SaveChangesAsync();

        using var dev = Client(app, AuthRoles.Dev, "dev@example.com");
        using var appSec = Client(app, AuthRoles.AppSecAuditor, "appsec@example.com");
        using var auditor = Client(app, AuthRoles.Auditor, "auditor@example.com");
        using var admin = Client(app, AuthRoles.Admin, "admin@example.com");

        // 1. Sync single-project Technical Interactive Report for Dev succeeds and embeds enriched data.
        var syncResp = await dev.PostAsJsonAsync("/api/v1/reports/export",
            new GenerateReportRequest(ReportTypes.Technical, ReportFormats.InteractiveHtml, ProjectId: projectId));
        Assert.Equal(HttpStatusCode.OK, syncResp.StatusCode);
        Assert.Equal("text/html", syncResp.Content.Headers.ContentType?.MediaType);
        Assert.EndsWith(".interactive.html", syncResp.Content.Headers.ContentDisposition?.FileName?.Trim('"'));
        var html = await syncResp.Content.ReadAsStringAsync();
        Assert.Contains("tromba-report-data", html);
        Assert.Contains("Critical crypto flaw allowing remote code execution", html);
        Assert.Contains("9.4", html);
        Assert.Contains("src/Api/Api.csproj", html);
        Assert.Contains("Parent.Pkg@2.0.0", html);
        Assert.Contains("https://nvd.nist.gov/vuln/detail/CVE-2026-4242", html);
        Assert.Contains("https://github.com/advisories/GHSA-aaaa-bbbb-cccc", html);

        // 2. RBAC: Dev cannot request Executive, License & Compliance, or multi-project interactive reports; AppSec cannot request License.
        Assert.Equal(HttpStatusCode.Forbidden, (await dev.PostAsJsonAsync("/api/v1/reports/artifacts",
            new GenerateReportRequest(ReportTypes.Executive, ReportFormats.InteractiveHtml))).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await dev.PostAsJsonAsync("/api/v1/reports/artifacts",
            new GenerateReportRequest(ReportTypes.LicenseCompliance, ReportFormats.InteractiveHtml, ProjectId: projectId))).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await dev.PostAsJsonAsync("/api/v1/reports/artifacts",
            new GenerateReportRequest(ReportTypes.Technical, ReportFormats.InteractiveHtml))).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await appSec.PostAsJsonAsync("/api/v1/reports/artifacts",
            new GenerateReportRequest(ReportTypes.LicenseCompliance, ReportFormats.InteractiveHtml))).StatusCode);

        // 3. Async Executive & License interactive artifacts generate and stream inline via ?inline=true.
        var execArt = await (await auditor.PostAsJsonAsync("/api/v1/reports/artifacts",
            new GenerateReportRequest(ReportTypes.Executive, ReportFormats.InteractiveHtml))).Content.ReadFromJsonAsync<ReportArtifactResponse>();
        var licArt = await (await auditor.PostAsJsonAsync("/api/v1/reports/artifacts",
            new GenerateReportRequest(ReportTypes.LicenseCompliance, ReportFormats.InteractiveHtml))).Content.ReadFromJsonAsync<ReportArtifactResponse>();

        await admin.PostAsync("/api/v1/admin/jobs/ReportGenerator/run", null);
        await WaitForJobAsync(scope.ServiceProvider.GetRequiredService<JobRunner>(), "ReportGenerator");

        var execInline = await auditor.GetAsync($"/api/v1/reports/artifacts/{execArt!.Id}/download?inline=true");
        Assert.Equal(HttpStatusCode.OK, execInline.StatusCode);
        Assert.Null(execInline.Content.Headers.ContentDisposition);
        var execBody = await execInline.Content.ReadAsStringAsync();
        Assert.Contains("\"executive\":", execBody);
        Assert.Contains("https://nvd.nist.gov/vuln/detail/CVE-2026-4242", execBody);

        var licInline = await auditor.GetAsync($"/api/v1/reports/artifacts/{licArt!.Id}/download?inline=true");
        Assert.Equal(HttpStatusCode.OK, licInline.StatusCode);
        var licBody = await licInline.Content.ReadAsStringAsync();
        Assert.Contains("\"license\":", licBody);
        Assert.Contains("https://spdx.org/licenses/GPL-3.0-only.html", licBody);
    }
}
