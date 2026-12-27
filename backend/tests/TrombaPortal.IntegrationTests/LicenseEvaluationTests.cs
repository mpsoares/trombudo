using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Npgsql;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Modules.Governance.Contracts;
using TrombaPortal.Modules.Integrations.Services;
using TrombaPortal.Modules.Scanning.Services.LicenseEvaluation;
using Xunit;

namespace TrombaPortal.IntegrationTests;

public sealed class LicenseEvaluationTests(WebApplicationFactory<Program> root)
    : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly string _schema = "lic_eval_" + Guid.NewGuid().ToString("N");
    private readonly DirectoryInfo _keys = Directory.CreateTempSubdirectory("trombudo-liceval-test-");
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

    private sealed class FakeLicenseEvaluationNotifier : ILicenseEvaluationNotifier
    {
        public List<string> Triggers { get; } = [];
        public bool Requested(string trigger)
        {
            Triggers.Add(trigger);
            return true;
        }
    }

    private WebApplicationFactory<Program> Start(ILicenseEvaluationNotifier? notifier = null) =>
        root.WithWebHostBuilder(builder =>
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
            builder.UseSetting("BackgroundJobs:LicenseEvaluation:Enabled", "false");
            if (notifier is not null)
            {
                builder.ConfigureServices(services =>
                {
                    services.RemoveAll<ILicenseEvaluationNotifier>();
                    services.AddSingleton(notifier);
                });
            }
        });

    private static HttpClient CreateDevClient(WebApplicationFactory<Program> app, string role = "Admin")
    {
        var client = app.CreateClient();
        client.DefaultRequestHeaders.Add("X-Dev-Role", role);
        client.DefaultRequestHeaders.Add("X-Dev-User", $"{role.ToLowerInvariant()}@test.local");
        return client;
    }

    private static async Task<(Project Project, Dictionary<string, Package> Packages)> SeedProjectWithInventoryAsync(
        WebApplicationFactory<Program> app,
        string slug,
        ScanSource baselineSource,
        params (string Eco, string Name, string Version, string? DepLicense)[] packages)
    {
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var now = DateTimeOffset.UtcNow;

        var project = new Project
        {
            Id = Guid.NewGuid(),
            Slug = slug,
            Name = slug,
            DefaultBranch = "main",
            ProtectedBranches = ["main"],
            CreatedAt = now,
            LastScanAt = now
        };
        var scan = new Scan
        {
            Id = Guid.NewGuid(),
            ProjectId = project.Id,
            Branch = "main",
            CommitSha = baselineSource == ScanSource.SbomImport ? "sbom-1234567890ab" : "cli-commit-123",
            Source = baselineSource,
            ScannedAt = now,
            SummaryJson = "{}"
        };
        project.BaselineScanId = scan.Id;

        db.Projects.Add(project);
        db.Scans.Add(scan);

        var pkgMap = new Dictionary<string, Package>(StringComparer.Ordinal);
        foreach (var (eco, name, ver, lic) in packages)
        {
            var pkg = await db.Packages.FirstOrDefaultAsync(p => p.Ecosystem == eco && p.Name == name && p.Version == ver);
            if (pkg is null)
            {
                pkg = new Package
                {
                    Id = Guid.NewGuid(),
                    Ecosystem = eco,
                    Name = name,
                    Version = ver,
                    License = lic
                };
                db.Packages.Add(pkg);
            }
            pkgMap[name] = pkg;

            db.ProjectDependencies.Add(new ProjectDependency
            {
                ProjectId = project.Id,
                PackageId = pkg.Id,
                IsTransitive = false,
                LastSeenScanId = scan.Id,
                License = lic
            });
        }

        await db.SaveChangesAsync();
        return (project, pkgMap);
    }

    private static async Task<LicenseEvaluationRunResult> RunEvaluatorAsync(WebApplicationFactory<Program> app, string trigger = "Manual")
    {
        using var scope = app.Services.CreateScope();
        var coordinator = scope.ServiceProvider.GetRequiredService<LicenseEvaluationCoordinator>();
        return await coordinator.RunOnceAsync(CancellationToken.None, cadence: null, trigger: trigger);
    }

    [Fact]
    public async Task EvaluatesImportFedProject_DeniedReviewRequiredOverridesSuppressions_AndSkipsCliProjects()
    {
        using var app = Start();

        // Criteria #17 & #20: same 4 packages on an import-fed project AND a CLI-fed project.
        var (importProj, importPkgs) = await SeedProjectWithInventoryAsync(
            app, "import-fed-proj", ScanSource.SbomImport,
            ("npm", "gpl-pkg", "1.0.0", "GPL-3.0-only"),
            ("npm", "dual-pkg", "1.0.0", "MIT OR GPL-3.0-only"),
            ("npm", "lgpl-pkg", "1.0.0", "LGPL-2.1-only"),
            ("npm", "mit-pkg", "1.0.0", "MIT"));

        var (cliProj, _) = await SeedProjectWithInventoryAsync(
            app, "cli-fed-proj", ScanSource.CI,
            ("npm", "gpl-pkg", "1.0.0", "GPL-3.0-only"),
            ("npm", "lgpl-pkg", "1.0.0", "LGPL-2.1-only"));

        // Global Denied GPL-3.0-only, project ReviewRequired LGPL-2.1-only.
        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            db.LicensePolicies.AddRange(
                new LicensePolicy
                {
                    Id = Guid.NewGuid(),
                    SpdxId = "GPL-3.0-only",
                    ProjectId = null,
                    Decision = LicenseDecision.Denied,
                    UpdatedBy = "test",
                    UpdatedAt = DateTimeOffset.UtcNow
                },
                new LicensePolicy
                {
                    Id = Guid.NewGuid(),
                    SpdxId = "LGPL-2.1-only",
                    ProjectId = importProj.Id,
                    Decision = LicenseDecision.ReviewRequired,
                    UpdatedBy = "test",
                    UpdatedAt = DateTimeOffset.UtcNow
                });
            await db.SaveChangesAsync();
        }

        // Run #1: Criterion #17 & #20
        var run1 = await RunEvaluatorAsync(app);
        Assert.True(run1.LockAcquired);
        Assert.Equal(1, run1.ProjectsEvaluated);
        Assert.Equal(2, run1.Created);

        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var importFindings = await db.Findings.AsNoTracking()
                .Where(f => f.ProjectId == importProj.Id)
                .ToListAsync();
            Assert.Equal(2, importFindings.Count);

            var high = importFindings.Single(f => f.ExternalId == "GPL-3.0-only");
            Assert.Equal(FindingType.License, high.Type);
            Assert.Equal(FindingSeverity.High, high.Severity);
            Assert.Equal(FindingStatus.Open, high.Status);
            Assert.Equal(importPkgs["gpl-pkg"].Id, high.PackageId);

            var medium = importFindings.Single(f => f.ExternalId == "LGPL-2.1-only");
            Assert.Equal(FindingType.License, medium.Type);
            Assert.Equal(FindingSeverity.Medium, medium.Severity);
            Assert.Equal(FindingStatus.Open, medium.Status);

            // CLI-fed project completely untouched!
            Assert.Equal(0, await db.Findings.CountAsync(f => f.ProjectId == cliProj.Id));
        }

        // Criterion #18: project Approved rule for GPL-3.0-only resolves High finding; deleting it reopens it.
        Guid projectOverrideId;
        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var rule = new LicensePolicy
            {
                Id = Guid.NewGuid(),
                SpdxId = "GPL-3.0-only",
                ProjectId = importProj.Id,
                Decision = LicenseDecision.Approved,
                UpdatedBy = "test",
                UpdatedAt = DateTimeOffset.UtcNow
            };
            projectOverrideId = rule.Id;
            db.LicensePolicies.Add(rule);
            await db.SaveChangesAsync();
        }

        var run2 = await RunEvaluatorAsync(app, "PolicyChange");
        Assert.Equal(1, run2.Resolved);
        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var high = await db.Findings.AsNoTracking().SingleAsync(f => f.ProjectId == importProj.Id && f.ExternalId == "GPL-3.0-only");
            Assert.Equal(FindingStatus.Resolved, high.Status);

            // Delete the project override -> next run reopens it!
            var rule = await db.LicensePolicies.SingleAsync(p => p.Id == projectOverrideId);
            db.LicensePolicies.Remove(rule);
            await db.SaveChangesAsync();
        }

        var run3 = await RunEvaluatorAsync(app, "PolicyChange");
        Assert.Equal(1, run3.Reopened);
        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var high = await db.Findings.AsNoTracking().SingleAsync(f => f.ProjectId == importProj.Id && f.ExternalId == "GPL-3.0-only");
            Assert.Equal(FindingStatus.Open, high.Status);
        }

        // Criterion #19: approved License suppression -> Suppressed; expiry -> Open on next run.
        Guid supId;
        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var sup = new Suppression
            {
                Id = Guid.NewGuid(),
                ProjectId = importProj.Id,
                TargetType = SuppressionTargetType.License,
                TargetValue = "GPL-3.0-only",
                ReasonType = SuppressionReasonType.Temporary,
                Justification = "Accepted temporarily",
                Status = SuppressionStatus.Approved,
                ExpiresAt = DateTimeOffset.UtcNow.AddDays(30),
                RequestedBy = "test",
                ReviewedBy = "test",
                ReviewedAt = DateTimeOffset.UtcNow
            };
            supId = sup.Id;
            db.Suppressions.Add(sup);
            await db.SaveChangesAsync();
        }

        var run4 = await RunEvaluatorAsync(app, "PolicyChange");
        Assert.Equal(1, run4.Suppressed);
        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var high = await db.Findings.AsNoTracking().SingleAsync(f => f.ProjectId == importProj.Id && f.ExternalId == "GPL-3.0-only");
            Assert.Equal(FindingStatus.Suppressed, high.Status);

            // Expire suppression -> next run re-opens finding!
            var sup = await db.Suppressions.SingleAsync(s => s.Id == supId);
            sup.ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(-5);
            await db.SaveChangesAsync();
        }

        await RunEvaluatorAsync(app, "Scheduled");
        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var high = await db.Findings.AsNoTracking().SingleAsync(f => f.ProjectId == importProj.Id && f.ExternalId == "GPL-3.0-only");
            Assert.Equal(FindingStatus.Open, high.Status);
        }
    }

    [Fact]
    public async Task ApprovingOneOfTwoDeniedLicenses_LiftsNothing_AndTheTimedCheckAgrees()
    {
        using var app = Start();
        var (project, _) = await SeedProjectWithInventoryAsync(app, "combined-license", ScanSource.SbomImport,
            ("npm", "combined", "1.0.0", "GPL-3.0-only AND AGPL-3.0-only"), ("npm", "single", "1.0.0", "GPL-3.0-only"));
        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            foreach (var id in new[] { "GPL-3.0-only", "AGPL-3.0-only" })
                db.LicensePolicies.Add(new LicensePolicy { Id = Guid.NewGuid(), SpdxId = id, Decision = LicenseDecision.Denied });
            db.Suppressions.Add(new Suppression
            {
                Id = Guid.NewGuid(), TargetType = SuppressionTargetType.License, TargetValue = "GPL-3.0-only",
                ReasonType = SuppressionReasonType.Temporary, Justification = "Accepted temporarily", Status = SuppressionStatus.Approved,
                ExpiresAt = DateTimeOffset.UtcNow.AddDays(30), RequestedBy = "test"
            });
            await db.SaveChangesAsync();
        }

        async Task<string> Statuses()
        {
            using var scope = app.Services.CreateScope();
            var findings = await scope.ServiceProvider.GetRequiredService<TrombaDbContext>().Findings.AsNoTracking()
                .Where(f => f.ProjectId == project.Id).OrderBy(f => f.Package.Name).Select(f => new { f.Package.Name, f.Status }).ToListAsync();
            return string.Join(" ", findings.Select(f => $"{f.Name}={f.Status}"));
        }

        for (var run = 0; run < 2; run++)
        {
            await RunEvaluatorAsync(app, "Scheduled");
            Assert.Equal("combined=Open single=Suppressed", await Statuses());
            using var scope = app.Services.CreateScope();
            await ApprovedSuppressions.ReopenEndedAsync(scope.ServiceProvider.GetRequiredService<TrombaDbContext>(), null, DateTimeOffset.UtcNow, CancellationToken.None);
            Assert.Equal("combined=Open single=Suppressed", await Statuses());
        }
    }

    [Fact]
    public async Task ProjectSwitchedFromCliToImport_ResolvesUnconfirmedCliLicenseFindings_AndKeepsConfirmedIdentity()
    {
        using var app = Start();

        // Criterion #21: project now has SbomImport baseline, carrying pre-existing CLI License findings.
        var (project, pkgs) = await SeedProjectWithInventoryAsync(
            app, "switched-proj", ScanSource.SbomImport,
            ("npm", "gpl-pkg", "1.0.0", "GPL-3.0-only"),
            ("npm", "mit-pkg", "1.0.0", "MIT"));

        var originalFirstSeen = DateTimeOffset.UtcNow.AddDays(-10);
        Guid confirmedId;
        Guid unconfirmedId;

        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            db.LicensePolicies.Add(new LicensePolicy
            {
                Id = Guid.NewGuid(),
                SpdxId = "GPL-3.0-only",
                ProjectId = null,
                Decision = LicenseDecision.Denied,
                UpdatedBy = "test",
                UpdatedAt = DateTimeOffset.UtcNow
            });

            var confirmed = new Finding
            {
                Id = Guid.NewGuid(),
                ProjectId = project.Id,
                PackageId = pkgs["gpl-pkg"].Id,
                Type = FindingType.License,
                ExternalId = "GPL-3.0-only",
                Severity = FindingSeverity.High,
                Status = FindingStatus.Open,
                FirstSeenAt = originalFirstSeen,
                LastSeenAt = originalFirstSeen
            };
            confirmedId = confirmed.Id;

            var unconfirmed = new Finding
            {
                Id = Guid.NewGuid(),
                ProjectId = project.Id,
                PackageId = pkgs["mit-pkg"].Id,
                Type = FindingType.License,
                ExternalId = "MIT",
                Severity = FindingSeverity.Medium,
                Status = FindingStatus.Open,
                FirstSeenAt = originalFirstSeen,
                LastSeenAt = originalFirstSeen
            };
            unconfirmedId = unconfirmed.Id;

            db.Findings.AddRange(confirmed, unconfirmed);
            await db.SaveChangesAsync();
        }

        var run = await RunEvaluatorAsync(app);
        Assert.Equal(1, run.Resolved);
        Assert.Equal(0, run.Created);

        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var confirmed = await db.Findings.AsNoTracking().SingleAsync(f => f.Id == confirmedId);
            Assert.Equal(FindingStatus.Open, confirmed.Status);
            Assert.Equal(originalFirstSeen.ToUnixTimeSeconds(), confirmed.FirstSeenAt.ToUnixTimeSeconds());

            var unconfirmed = await db.Findings.AsNoTracking().SingleAsync(f => f.Id == unconfirmedId);
            Assert.Equal(FindingStatus.Resolved, unconfirmed.Status);
        }
    }

    [Fact]
    public async Task AdminJobsListing_ManualRun_JobRunsRecord_AndNotifiersOnImportAndPolicyChange()
    {
        var fakeNotifier = new FakeLicenseEvaluationNotifier();
        using var app = Start(fakeNotifier);

        Assert.Equal(728391052L, LicenseEvaluationCoordinator.AdvisoryLockKey);
        Assert.Equal(AdvisoryLockKeys.LicenseEvaluation, LicenseEvaluationCoordinator.AdvisoryLockKey);

        using var client = CreateDevClient(app, "Admin");

        // 1. Appears in GET /api/v1/admin/jobs
        var jobsJson = await client.GetStringAsync("/api/v1/admin/jobs");
        Assert.Contains("\"LicenseEvaluation\"", jobsJson, StringComparison.Ordinal);

        // 2. Manual trigger returns 202 and executes via PortalWorker, writing a Succeeded job_runs row
        var manualResp = await client.PostAsync("/api/v1/admin/jobs/LicenseEvaluation/run", content: null);
        Assert.Equal(HttpStatusCode.Accepted, manualResp.StatusCode);

        JobRun? runRow = null;
        for (var i = 0; i < 40; i++)
        {
            using var scope = app.Services.CreateScope();
            var runner = scope.ServiceProvider.GetRequiredService<JobRunner>();
            runRow = await runner.JobRuns.OrderByDescending(r => r.StartedAt)
                .FirstOrDefaultAsync(r => r.JobName == "LicenseEvaluation" && r.Status == "Succeeded");
            if (runRow is not null) break;
            await Task.Delay(100);
        }

        Assert.NotNull(runRow);
        Assert.Equal("Succeeded", runRow!.Status);
        Assert.Equal("Manual", runRow.Trigger);

        // 4. Queued after SBOM import (SbomImport) and after license policy change (PolicyChange)
        var (proj, _) = await SeedProjectWithInventoryAsync(app, "notify-proj", ScanSource.SbomImport);
        var sbomJson = """{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":"lodash","version":"4.17.21","purl":"pkg:npm/lodash@4.17.21"}]}""";
        using (var form = new MultipartFormDataContent())
        {
            var file = new ByteArrayContent(Encoding.UTF8.GetBytes(sbomJson));
            file.Headers.ContentType = new MediaTypeHeaderValue("application/json");
            form.Add(file, "file", "bom.json");
            var impResp = await client.PostAsync($"/api/v1/projects/{proj.Id}/sbom-imports", form);
            Assert.Equal(HttpStatusCode.Created, impResp.StatusCode);
        }
        Assert.Contains("SbomImport", fakeNotifier.Triggers);

        var polResp = await client.PostAsJsonAsync("/api/v1/license-policies",
            new CreateLicensePolicyRequest("GPL-3.0-only", null, LicenseDecision.Denied, "Copyleft denied globally"), JsonOptions);
        Assert.Equal(HttpStatusCode.Created, polResp.StatusCode);
        Assert.Contains("PolicyChange", fakeNotifier.Triggers);
    }
}
