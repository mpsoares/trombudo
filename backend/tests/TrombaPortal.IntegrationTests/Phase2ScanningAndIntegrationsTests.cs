using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Npgsql;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Integrations.Contracts;
using TrombaPortal.Modules.Integrations.Services;
using TrombaPortal.Modules.Scanning;
using TrombaPortal.Modules.Scanning.Services;
using Xunit;

namespace TrombaPortal.IntegrationTests;

public sealed class Phase2ScanningAndIntegrationsTests(WebApplicationFactory<Program> baseFactory)
    : IClassFixture<WebApplicationFactory<Program>>
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    [Fact]
    public async Task ActiveScan_Outbox_TeamsWebhook_AndAzureDevOps_WorkEndToEnd()
    {
        var suffix = Guid.NewGuid().ToString("N")[..10];
        var projectId = Guid.NewGuid();
        var projectSlug = $"p2-proj-{suffix}";
        var packageId = Guid.NewGuid();
        var packageName = $"P2.Vuln.Pkg.{suffix}";
        var seedScanId = Guid.NewGuid();
        var expiringSupId = Guid.NewGuid();
        var secondFindingId = Guid.NewGuid();
        var cveCritical = $"CVE-2026-9{suffix[..4]}";
        var actor = $"p2-admin-{suffix}@company.test";

        var teamsCalls = new ConcurrentQueue<(Uri Uri, string Body)>();
        var azdoCalls = new ConcurrentQueue<(Uri Uri, string Body)>();
        var nextWorkItemId = 9000;

        var fakeFeed = new FakeVulnerabilityFeedClient(
            packageId,
            new FeedAdvisory(cveCritical, FindingSeverity.Critical, "2.0.0", cveCritical),
            epssScore: 0.88000m,
            isKev: true);

        await using var factory = baseFactory.WithWebHostBuilder(builder =>
        {
            builder.ConfigureServices(services =>
            {
                services.RemoveAll<IVulnerabilityFeedClient>();
                services.AddSingleton<IVulnerabilityFeedClient>(fakeFeed);

                services.AddHttpClient(TeamsWebhookConnector.HttpClientName)
                    .ConfigurePrimaryHttpMessageHandler(() => new StubHttpHandler((req, body) =>
                    {
                        teamsCalls.Enqueue((req.RequestUri!, body));
                        return new HttpResponseMessage(HttpStatusCode.OK)
                        {
                            Content = new StringContent("1", Encoding.UTF8, "text/plain")
                        };
                    }));

                services.AddHttpClient(AzureDevOpsConnector.HttpClientName)
                    .ConfigurePrimaryHttpMessageHandler(() => new StubHttpHandler((req, body) =>
                    {
                        if (req.RequestUri!.AbsolutePath.EndsWith("/wiql", StringComparison.Ordinal))
                            return new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(new { workItems = Array.Empty<int>() }) };
                        azdoCalls.Enqueue((req.RequestUri!, body));
                        var id = Interlocked.Increment(ref nextWorkItemId);
                        var json = $$"""
                            {
                              "id": {{id}},
                              "_links": {
                                "html": { "href": "https://dev.azure.com/contoso/Security/_workitems/edit/{{id}}" }
                              }
                            }
                            """;
                        return new HttpResponseMessage(HttpStatusCode.OK)
                        {
                            Content = new StringContent(json, Encoding.UTF8, "application/json")
                        };
                    }));
            });
        });

        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var now = DateTimeOffset.UtcNow;

            await db.SelectAzureDevOpsAsync();
            db.Projects.Add(new Project
            {
                Id = projectId,
                Slug = projectSlug,
                Name = $"Phase 2 Project {suffix}",
                DefaultBranch = "main",
                CreatedAt = now
            });
            db.Packages.Add(new Package
            {
                Id = packageId,
                Ecosystem = "nuget",
                Name = packageName,
                Version = "1.0.0"
            });
            db.Scans.Add(new Scan
            {
                Id = seedScanId,
                ProjectId = projectId,
                Branch = "main",
                CommitSha = "1111111111111111111111111111111111111111",
                Source = ScanSource.CI,
                ScannedAt = now.AddHours(-1),
                SummaryJson = "{}"
            });
            await db.SaveChangesAsync();

            db.ProjectDependencies.Add(new ProjectDependency
            {
                ProjectId = projectId,
                PackageId = packageId,
                IsTransitive = false,
                LastSeenScanId = seedScanId
            });

            var component = new ProjectComponent
            {
                Id = Guid.NewGuid(), ProjectId = projectId, Path = "src/Api/Api.csproj", Name = "Api",
                Kind = ComponentKind.DotnetProject, FirstSeenAt = now, LastSeenAt = now
            };
            db.AddRange(component, new ComponentDependency
            {
                ComponentId = component.Id, PackageId = packageId, IsTransitive = false, LastSeenScanId = seedScanId
            });

            db.Suppressions.Add(new Suppression
            {
                Id = expiringSupId,
                ProjectId = projectId,
                TargetType = SuppressionTargetType.Cve,
                TargetValue = $"CVE-EXPIRING-{suffix}",
                ReasonType = SuppressionReasonType.Temporary,
                Justification = "Expiring soon",
                Status = SuppressionStatus.Approved,
                ExpiresAt = now.AddDays(2),
                RequestedBy = actor,
                ReviewedBy = actor,
                ReviewedAt = now.AddDays(-5)
            });

            db.Findings.Add(new Finding
            {
                Id = secondFindingId,
                ProjectId = projectId,
                PackageId = packageId,
                Type = FindingType.Vulnerability,
                ExternalId = $"CVE-MANUAL-{suffix}",
                Severity = FindingSeverity.High,
                Status = FindingStatus.Open,
                FirstSeenAt = now,
                LastSeenAt = now
            });

            await db.SaveChangesAsync();
        }

        try
        {
            using var client = factory.CreateClient();

            // 1. Configure Teams & Azure DevOps for this project (Admin required)
            var devTeamsResp = await SendJsonAsync(
                client,
                HttpMethod.Put,
                "/api/v1/integrations/teams",
                new UpsertTeamsIntegrationRequest(projectId, true, "https://teams.webhook.test/hook"),
                AuthRoles.Dev,
                actor);
            Assert.Equal(HttpStatusCode.Forbidden, devTeamsResp.StatusCode);

            var teamsUpsertResp = await SendJsonAsync(
                client,
                HttpMethod.Put,
                "/api/v1/integrations/teams",
                new UpsertTeamsIntegrationRequest(
                    projectId,
                    Enabled: true,
                    WebhookUrl: "https://teams.webhook.test/hook",
                    MinimumSeverity: FindingSeverity.High,
                    EpssThreshold: 0.5m,
                    NotifyOnSuppressionRequested: true,
                    NotifyOnSuppressionExpiringSoon: true),
                AuthRoles.Admin,
                actor);
            Assert.Equal(HttpStatusCode.OK, teamsUpsertResp.StatusCode);

            var testTeamsResp = await SendJsonAsync(
                client,
                HttpMethod.Post,
                "/api/v1/integrations/teams/test",
                new TestTeamsWebhookRequest(projectId),
                AuthRoles.Admin,
                actor);
            Assert.Equal(HttpStatusCode.OK, testTeamsResp.StatusCode);
            Assert.Single(teamsCalls);
            teamsCalls.Clear();

            var azdoUpsertResp = await SendJsonAsync(
                client,
                HttpMethod.Put,
                "/api/v1/integrations/azure-devops",
                new UpsertAzureDevOpsIntegrationRequest(
                    projectId,
                    Enabled: true,
                    OrganizationUrl: "https://dev.azure.com/contoso",
                    AzureProject: "Security",
                    WorkItemType: "Bug",
                    AreaPath: "Security\\AppSec",
                    PersonalAccessToken: "super-secret-pat-value",
                    AutoCreateEnabled: true,
                    AutoCreateMinSeverity: FindingSeverity.Critical,
                    AutoCreateOnKev: true,
                    AutoCreateEpssThreshold: 0.7m),
                AuthRoles.Admin,
                actor);
            Assert.Equal(HttpStatusCode.OK, azdoUpsertResp.StatusCode);
            var azdoBody = await azdoUpsertResp.Content.ReadAsStringAsync();
            Assert.DoesNotContain("super-secret-pat-value", azdoBody, StringComparison.Ordinal);
            var azdoCfg = JsonSerializer.Deserialize<AzureDevOpsIntegrationResponse>(azdoBody, JsonOptions);
            Assert.NotNull(azdoCfg);
            Assert.True(azdoCfg.HasPersonalAccessToken);

            // 2. Verify PostgreSQL advisory lock skips active scan when lock is held externally
            string connString;
            using (var scope = factory.Services.CreateScope())
            {
                connString = scope.ServiceProvider.GetRequiredService<TrombaDbContext>().Database.GetConnectionString()!;
            }

            await using (var lockHolder = new NpgsqlConnection(connString))
            {
                await lockHolder.OpenAsync();
                await using (var lockCmd = new NpgsqlCommand("SELECT pg_advisory_lock(@k)", lockHolder))
                {
                    lockCmd.Parameters.AddWithValue("k", ActiveScanCoordinator.AdvisoryLockKey);
                    await lockCmd.ExecuteScalarAsync();
                }

                var skippedResp = await SendAsync(client, HttpMethod.Post, "/api/v1/scanning/run", AuthRoles.Admin, actor);
                Assert.Equal(HttpStatusCode.OK, skippedResp.StatusCode);
                var skipped = await skippedResp.Content.ReadFromJsonAsync<ActiveScanRunResponse>(JsonOptions);
                Assert.NotNull(skipped);
                Assert.False(skipped.LockAcquired);

                await using (var unlockCmd = new NpgsqlCommand("SELECT pg_advisory_unlock(@k)", lockHolder))
                {
                    unlockCmd.Parameters.AddWithValue("k", ActiveScanCoordinator.AdvisoryLockKey);
                    await unlockCmd.ExecuteScalarAsync();
                }
            }

            // 3. Run Active Scan (acquires advisory lock, discovers Critical+KEV finding, enqueues outbox events)
            var scanResp = await SendAsync(client, HttpMethod.Post, "/api/v1/scanning/run", AuthRoles.Admin, actor);
            Assert.Equal(HttpStatusCode.OK, scanResp.StatusCode);
            var scanResult = await scanResp.Content.ReadFromJsonAsync<ActiveScanRunResponse>(JsonOptions);
            Assert.NotNull(scanResult);
            Assert.True(scanResult.LockAcquired);
            Assert.True(scanResult.NewFindings >= 1);
            Assert.True(scanResult.OutboxEventsEnqueued >= 2);

            Guid autoCreatedFindingId;
            using (var scope = factory.Services.CreateScope())
            {
                var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
                var finding = await db.Findings.SingleAsync(f => f.ProjectId == projectId && f.ExternalId == cveCritical);
                autoCreatedFindingId = finding.Id;
                Assert.Equal(FindingSeverity.Critical, finding.Severity);
                Assert.True(finding.IsKev);
                Assert.Equal(0.88000m, finding.EpssScore);
            }

            // 4. The outbox delivers only to Azure DevOps. Local reminders stay in the portal.
            var dispatchResp = await SendAsync(client, HttpMethod.Post, "/api/v1/integrations/outbox/dispatch", AuthRoles.Admin, actor);
            Assert.Equal(HttpStatusCode.OK, dispatchResp.StatusCode);
            var dispatch = await dispatchResp.Content.ReadFromJsonAsync<OutboxDispatchResponse>(JsonOptions);
            Assert.NotNull(dispatch);
            Assert.True(dispatch.Dispatched >= 2);
            Assert.Equal(0, dispatch.Failed);

            Assert.Empty(teamsCalls);
            var autoTicket = WorkItemContextTests.Description(Assert.Single(azdoCalls).Body);
            Assert.Contains("src/Api/Api.csproj (direct)", autoTicket);
            Assert.Contains("Fix by:", autoTicket);

            using (var scope = factory.Services.CreateScope())
            {
                var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
                var finding = await db.Findings.SingleAsync(f => f.Id == autoCreatedFindingId);
                Assert.Equal("9001", finding.WorkItemId);
            }

            // 5. Manual work item trigger: idempotent for existing ticket (#9001), creates new ticket (#9002) for secondFindingId
            var idempotentResp = await SendAsync(client, HttpMethod.Post, $"/api/v1/findings/{autoCreatedFindingId}/work-item", AuthRoles.Dev, actor);
            Assert.Equal(HttpStatusCode.OK, idempotentResp.StatusCode);
            var idempotentBody = await idempotentResp.Content.ReadFromJsonAsync<CreateWorkItemResponse>(JsonOptions);
            Assert.NotNull(idempotentBody);
            Assert.True(idempotentBody.AlreadyExisted);
            Assert.Equal("9001", idempotentBody.WorkItemId);
            Assert.Single(azdoCalls); // No second HTTP call made

            var manualResp = await SendAsync(client, HttpMethod.Post, $"/api/v1/findings/{secondFindingId}/work-item", AuthRoles.Dev, actor);
            Assert.Equal(HttpStatusCode.Created, manualResp.StatusCode);
            var manualBody = await manualResp.Content.ReadFromJsonAsync<CreateWorkItemResponse>(JsonOptions);
            Assert.NotNull(manualBody);
            Assert.False(manualBody.AlreadyExisted);
            Assert.Equal("9002", manualBody.WorkItemId);
            Assert.Equal(2, azdoCalls.Count);

            // 6. Verify OpenAPI exposes all Phase 2 routes
            var openApiResp = await client.GetAsync("/openapi/v1.json");
            Assert.Equal(HttpStatusCode.OK, openApiResp.StatusCode);
            using var doc = JsonDocument.Parse(await openApiResp.Content.ReadAsStringAsync());
            var paths = doc.RootElement.GetProperty("paths");
            Assert.True(paths.TryGetProperty("/api/v1/scanning/run", out _));
            Assert.True(paths.TryGetProperty("/api/v1/integrations/teams", out _));
            Assert.True(paths.TryGetProperty("/api/v1/integrations/teams/test", out _));
            Assert.True(paths.TryGetProperty("/api/v1/integrations/azure-devops", out _));
            Assert.True(paths.TryGetProperty("/api/v1/findings/{findingId}/work-item", out _));
            Assert.True(paths.TryGetProperty("/api/v1/integrations/outbox/dispatch", out _));
        }
        finally
        {
            using var scope = factory.Services.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            await db.AuditLogs.Where(a => a.Actor == actor || a.Actor == "system:auto-create").ExecuteDeleteAsync();
            await db.OutboxMessages.Where(m => m.ProjectId == projectId).ExecuteDeleteAsync();
            await db.ProjectTeamsIntegrations.Where(c => c.ProjectId == projectId).ExecuteDeleteAsync();
            await db.ProjectAzureDevOpsIntegrations.Where(c => c.ProjectId == projectId).ExecuteDeleteAsync();
            await db.Suppressions.Where(s => s.Id == expiringSupId).ExecuteDeleteAsync();
            await db.ProjectDependencies.Where(d => d.ProjectId == projectId).ExecuteDeleteAsync();
            await db.Findings.Where(f => f.ProjectId == projectId).ExecuteDeleteAsync();
            await db.ProjectComponents.Where(c => c.ProjectId == projectId).ExecuteDeleteAsync();
            await db.Scans.Where(s => s.ProjectId == projectId).ExecuteDeleteAsync();
            await db.Projects.Where(p => p.Id == projectId).ExecuteDeleteAsync();
            await db.Packages.Where(p => p.Id == packageId).ExecuteDeleteAsync();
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

    private sealed class FakeVulnerabilityFeedClient(Guid targetPackageId, FeedAdvisory advisory, decimal epssScore, bool isKev)
        : IVulnerabilityFeedClient
    {
        public Task<Dictionary<Guid, IReadOnlyList<FeedAdvisory>>> QueryOsvAsync(
            IReadOnlyList<FeedPackageQuery> packages,
            CancellationToken ct)
        {
            var map = new Dictionary<Guid, IReadOnlyList<FeedAdvisory>>();
            if (packages.Any(p => p.PackageId == targetPackageId))
            {
                map[targetPackageId] = [advisory];
            }
            return Task.FromResult(map);
        }

        public Task<HashSet<string>> FetchKevCvesAsync(CancellationToken ct) =>
            Task.FromResult(isKev && advisory.CveId is not null
                ? new HashSet<string>(StringComparer.OrdinalIgnoreCase) { advisory.CveId }
                : new HashSet<string>(StringComparer.OrdinalIgnoreCase));

        public Task<Dictionary<string, decimal>> FetchEpssScoresAsync(IReadOnlyList<string> cves, CancellationToken ct)
        {
            var dict = new Dictionary<string, decimal>(StringComparer.OrdinalIgnoreCase);
            if (advisory.CveId is not null && cves.Contains(advisory.CveId, StringComparer.OrdinalIgnoreCase))
            {
                dict[advisory.CveId] = epssScore;
            }
            return Task.FromResult(dict);
        }
    }

    private sealed class StubHttpHandler(Func<HttpRequestMessage, string, HttpResponseMessage> responder)
        : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var body = request.Content is null ? "" : await request.Content.ReadAsStringAsync(cancellationToken);
            return responder(request, body);
        }
    }
}
