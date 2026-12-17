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
using TrombaPortal.Modules.Integrations.Contracts;
using Xunit;

namespace TrombaPortal.IntegrationTests;

public sealed class Phase3ComplianceReportsTests(WebApplicationFactory<Program> factory)
    : IClassFixture<WebApplicationFactory<Program>>
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    [Fact]
    public async Task ComplianceReports_Sbom_Notices_Executive_FindingsSarif_SuppressionRegister_AndDigest_WorkEndToEnd()
    {
        var suffix = Guid.NewGuid().ToString("N")[..10];
        var actor = $"p3c-admin-{suffix}@company.test";
        var projectSlug = $"p3c-app-{suffix}";
        var pkgName = $"P3C.Lib.{suffix}";
        var cveId = $"CVE-2026-7{suffix[..4]}";

        Guid? projectId = null;
        Guid? suppressionId = null;
        Guid? digestOutboxId = null;

        try
        {
            using var client = factory.CreateClient();

            // 1. Seed a project with a dependency, finding, and suppression
            var createProj = await SendJsonAsync(client, HttpMethod.Post, "/api/v1/projects",
                new CreateProjectRequest(projectSlug, $"Compliance App {suffix}", "main", "https://github.com/org/comp-app", null, "Compliance", null, ProjectCriticalityTier.Tier1, ["soc2"]),
                AuthRoles.Admin, actor);
            Assert.Equal(HttpStatusCode.Created, createProj.StatusCode);
            var proj = await createProj.Content.ReadFromJsonAsync<ProjectDetailResponse>(JsonOptions);
            projectId = proj!.Id;

            var now = DateTimeOffset.UtcNow;
            using (var scope = factory.Services.CreateScope())
            {
                var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
                var pkg = new Package
                {
                    Id = Guid.NewGuid(),
                    Ecosystem = "npm",
                    Name = pkgName,
                    Version = "3.1.4",
                    License = "Apache-2.0"
                };
                db.Packages.Add(pkg);

                var scan = new Scan
                {
                    Id = Guid.NewGuid(),
                    ProjectId = projectId.Value,
                    Branch = "main",
                    CommitSha = "cc33cc33",
                    Source = ScanSource.CI,
                    ScannedAt = now,
                    SummaryJson = "{}"
                };
                db.Scans.Add(scan);

                var dbProj = await db.Projects.FirstAsync(p => p.Id == projectId.Value);
                dbProj.LastScanAt = now;

                db.ProjectDependencies.Add(new ProjectDependency
                {
                    ProjectId = projectId.Value,
                    PackageId = pkg.Id,
                    IsTransitive = false,
                    LastSeenScanId = scan.Id
                });

                db.Findings.Add(new Finding
                {
                    Id = Guid.NewGuid(),
                    ProjectId = projectId.Value,
                    PackageId = pkg.Id,
                    Type = FindingType.Vulnerability,
                    ExternalId = cveId,
                    Severity = FindingSeverity.High,
                    FixedVersion = "3.2.0",
                    EpssScore = 0.45m,
                    IsKev = false,
                    Status = FindingStatus.Open,
                    FirstSeenAt = now.AddDays(-3),
                    LastSeenAt = now
                });

                var sup = new Suppression
                {
                    Id = Guid.NewGuid(),
                    ProjectId = projectId.Value,
                    TargetType = SuppressionTargetType.Cve,
                    TargetValue = cveId,
                    ReasonType = SuppressionReasonType.Mitigated,
                    Justification = "WAF rule mitigates exploit path",
                    Status = SuppressionStatus.Approved,
                    RequestedBy = actor,
                    ReviewedBy = actor,
                    ReviewedAt = now,
                    ReviewComment = "Verified WAF coverage",
                    ExpiresAt = now.AddDays(30)
                };
                db.Suppressions.Add(sup);
                suppressionId = sup.Id;

                await db.SaveChangesAsync();
            }

            // 2. SBOM exports: CycloneDX 1.5 JSON, SPDX 2.3 JSON, CSV
            var cdxResp = await SendAsync(client, HttpMethod.Get, $"/api/v1/reports/sbom/{projectId}?format=cyclonedx-json", AuthRoles.Dev, actor);
            Assert.Equal(HttpStatusCode.OK, cdxResp.StatusCode);
            using (var cdxDoc = JsonDocument.Parse(await cdxResp.Content.ReadAsStringAsync()))
            {
                Assert.Equal("CycloneDX", cdxDoc.RootElement.GetProperty("bomFormat").GetString());
                Assert.Equal("1.5", cdxDoc.RootElement.GetProperty("specVersion").GetString());
                var comp = Assert.Single(cdxDoc.RootElement.GetProperty("components").EnumerateArray());
                Assert.Equal(pkgName, comp.GetProperty("name").GetString());
                Assert.Equal($"pkg:npm/{pkgName}@3.1.4", comp.GetProperty("purl").GetString());
            }

            var spdxResp = await SendAsync(client, HttpMethod.Get, $"/api/v1/reports/sbom/{projectId}?format=spdx-json", AuthRoles.Dev, actor);
            Assert.Equal(HttpStatusCode.OK, spdxResp.StatusCode);
            using (var spdxDoc = JsonDocument.Parse(await spdxResp.Content.ReadAsStringAsync()))
            {
                Assert.Equal("SPDX-2.3", spdxDoc.RootElement.GetProperty("spdxVersion").GetString());
                Assert.Contains(spdxDoc.RootElement.GetProperty("packages").EnumerateArray(),
                    p => p.GetProperty("name").GetString() == pkgName);
            }

            var sbomCsvResp = await SendAsync(client, HttpMethod.Get, $"/api/v1/reports/sbom/{projectId}?format=csv", AuthRoles.Dev, actor);
            Assert.Equal(HttpStatusCode.OK, sbomCsvResp.StatusCode);
            var sbomCsv = await sbomCsvResp.Content.ReadAsStringAsync();
            Assert.Contains($"npm,{pkgName},3.1.4,Direct,Apache-2.0", sbomCsv, StringComparison.Ordinal);

            // 3. Third-Party Notices (Markdown & HTML)
            var noticesMdResp = await SendAsync(client, HttpMethod.Get, $"/api/v1/reports/third-party-notices/{projectId}?format=markdown", AuthRoles.Dev, actor);
            Assert.Equal(HttpStatusCode.OK, noticesMdResp.StatusCode);
            var noticesMd = await noticesMdResp.Content.ReadAsStringAsync();
            Assert.Contains("Apache-2.0", noticesMd, StringComparison.Ordinal);
            Assert.Contains(pkgName, noticesMd, StringComparison.Ordinal);

            var noticesHtmlResp = await SendAsync(client, HttpMethod.Get, $"/api/v1/reports/third-party-notices/{projectId}?format=html", AuthRoles.Dev, actor);
            Assert.Equal(HttpStatusCode.OK, noticesHtmlResp.StatusCode);
            var noticesHtml = await noticesHtmlResp.Content.ReadAsStringAsync();
            Assert.Contains("Print / Save as PDF", noticesHtml, StringComparison.Ordinal);

            // 4. Executive Report (HTML & Markdown)
            var execHtmlResp = await SendAsync(client, HttpMethod.Get, "/api/v1/reports/executive?format=html&days=30", AuthRoles.Dev, actor);
            Assert.Equal(HttpStatusCode.OK, execHtmlResp.StatusCode);
            Assert.Contains("Executive Security &amp; Compliance Report", await execHtmlResp.Content.ReadAsStringAsync(), StringComparison.Ordinal);

            var execMdResp = await SendAsync(client, HttpMethod.Get, "/api/v1/reports/executive?format=markdown&days=30", AuthRoles.Dev, actor);
            Assert.Equal(HttpStatusCode.OK, execMdResp.StatusCode);
            Assert.Contains("Security Health Grade", await execMdResp.Content.ReadAsStringAsync(), StringComparison.Ordinal);

            // 5. Findings Export (SARIF 2.1.0 & CSV)
            var sarifResp = await SendAsync(client, HttpMethod.Get, $"/api/v1/reports/findings/export?projectId={projectId}&format=sarif", AuthRoles.Dev, actor);
            Assert.Equal(HttpStatusCode.OK, sarifResp.StatusCode);
            using (var sarifDoc = JsonDocument.Parse(await sarifResp.Content.ReadAsStringAsync()))
            {
                Assert.Equal("2.1.0", sarifDoc.RootElement.GetProperty("version").GetString());
                var results = sarifDoc.RootElement.GetProperty("runs")[0].GetProperty("results").EnumerateArray().ToList();
                var r = Assert.Single(results);
                Assert.Equal(cveId, r.GetProperty("ruleId").GetString());
            }

            var findingsCsvResp = await SendAsync(client, HttpMethod.Get, $"/api/v1/reports/findings/export?projectId={projectId}&format=csv", AuthRoles.Dev, actor);
            Assert.Equal(HttpStatusCode.OK, findingsCsvResp.StatusCode);
            Assert.Contains(cveId, await findingsCsvResp.Content.ReadAsStringAsync(), StringComparison.Ordinal);

            // 6. Suppression Risk-Acceptance Register (CSV & HTML)
            var regHtmlResp = await SendAsync(client, HttpMethod.Get, $"/api/v1/reports/suppressions/register?projectId={projectId}&format=html", AuthRoles.Dev, actor);
            Assert.Equal(HttpStatusCode.OK, regHtmlResp.StatusCode);
            var regHtml = await regHtmlResp.Content.ReadAsStringAsync();
            Assert.Contains("WAF rule mitigates exploit path", regHtml, StringComparison.Ordinal);

            var regCsvResp = await SendAsync(client, HttpMethod.Get, $"/api/v1/reports/suppressions/register?projectId={projectId}&format=csv", AuthRoles.Dev, actor);
            Assert.Equal(HttpStatusCode.OK, regCsvResp.StatusCode);
            Assert.Contains(cveId, await regCsvResp.Content.ReadAsStringAsync(), StringComparison.Ordinal);

            // 7. Weekly Executive Digest settings & Send Now (Admin only)
            var devGetDigest = await SendAsync(client, HttpMethod.Get, "/api/v1/integrations/executive-digest", AuthRoles.Dev, actor);
            Assert.Equal(HttpStatusCode.Forbidden, devGetDigest.StatusCode);

            var putDigest = await SendJsonAsync(client, HttpMethod.Put, "/api/v1/integrations/executive-digest",
                new UpdateExecutiveDigestSettingsRequest(true, DayOfWeek.Wednesday, 9, 14),
                AuthRoles.Admin, actor);
            Assert.Equal(HttpStatusCode.OK, putDigest.StatusCode);
            var digestSettings = await putDigest.Content.ReadFromJsonAsync<ExecutiveDigestSettingsResponse>(JsonOptions);
            Assert.NotNull(digestSettings);
            Assert.True(digestSettings.Enabled);
            Assert.Equal(DayOfWeek.Wednesday, digestSettings.DayOfWeek);
            Assert.Equal(9, digestSettings.HourUtc);

            var sendNowResp = await SendAsync(client, HttpMethod.Post, "/api/v1/integrations/executive-digest/send-now", AuthRoles.Admin, actor);
            Assert.Equal(HttpStatusCode.OK, sendNowResp.StatusCode);
            var sendResult = await sendNowResp.Content.ReadFromJsonAsync<SendExecutiveDigestResponse>(JsonOptions);
            Assert.NotNull(sendResult);
            digestOutboxId = sendResult.OutboxMessageId;
            Assert.True(sendResult.Snapshot.ActiveProjectsCount >= 1);
        }
        finally
        {
            using var scope = factory.Services.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            if (suppressionId.HasValue)
            {
                await db.Suppressions.Where(s => s.Id == suppressionId.Value).ExecuteDeleteAsync();
            }
            if (projectId.HasValue)
            {
                await db.Projects.Where(p => p.Id == projectId.Value).ExecuteDeleteAsync();
            }
            if (digestOutboxId.HasValue)
            {
                await db.OutboxMessages.Where(m => m.Id == digestOutboxId.Value).ExecuteDeleteAsync();
            }
            await db.Packages.Where(p => p.Name == pkgName).ExecuteDeleteAsync();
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
