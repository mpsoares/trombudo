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
using TrombaPortal.Modules.Governance.Contracts;
using Xunit;

namespace TrombaPortal.IntegrationTests;

public sealed class GovernanceEndpointsTests(WebApplicationFactory<Program> factory)
    : IClassFixture<WebApplicationFactory<Program>>
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    /// <summary>GOV-09: a policy without a decision must not allow the license, and an unknown number is not a decision.</summary>
    [Theory]
    [InlineData("")]
    [InlineData(""", "decision": null""")]
    [InlineData(""", "decision": 7""")]
    public async Task ALicensePolicyWithoutAValidDecision_IsRefused_AndChangesNothing(string decision)
    {
        using var client = factory.CreateClient();
        var actor = "gov09-auditor@company.test";
        var spdxId = $"LicenseRef-{Guid.NewGuid():N}";
        async Task<HttpResponseMessage> Send(HttpMethod method, string path, string body)
        {
            using var request = new HttpRequestMessage(method, path) { Content = new StringContent(body, System.Text.Encoding.UTF8, "application/json") };
            request.Headers.Add(AuthHeaders.DevRole, AuthRoles.Auditor);
            return await client.SendAsync(request);
        }

        var created = await Send(HttpMethod.Post, "/api/v1/license-policies", $$"""{ "spdxId": "{{spdxId}}", "projectId": null, "reason": "Test policy reason"{{decision}} }""");
        var valid = await SendJsonAsync(client, HttpMethod.Post, "/api/v1/license-policies",
            new CreateLicensePolicyRequest(spdxId, null, LicenseDecision.Denied, "Test policy reason"), AuthRoles.Auditor, actor);
        try
        {
            Assert.Equal(HttpStatusCode.BadRequest, created.StatusCode);
            Assert.Contains("Decision", await created.Content.ReadAsStringAsync());
            // 409 here would mean that the refused request was saved after all.
            Assert.Equal(HttpStatusCode.Created, valid.StatusCode);
            var policy = await valid.Content.ReadFromJsonAsync<LicensePolicyResponse>(JsonOptions);

            var updated = await Send(HttpMethod.Put, $"/api/v1/license-policies/{policy!.Id}", $$"""{ "reason": "Updated test policy reason"{{decision}} }""");

            Assert.Equal(HttpStatusCode.BadRequest, updated.StatusCode);
            using var scope = factory.Services.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            Assert.Equal(LicenseDecision.Denied, (await db.LicensePolicies.SingleAsync(p => p.SpdxId == spdxId)).Decision);
        }
        finally
        {
            using var scope = factory.Services.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            await db.LicensePolicies.Where(p => p.SpdxId == spdxId).ExecuteDeleteAsync();
        }
    }

    [Fact]
    public async Task SimulateLicensePolicy_ValidatesAccessScopeAndAction()
    {
        using var client = factory.CreateClient();
        const string url = "/api/v1/license-policies/simulate";
        var create = new SimulateLicensePolicyRequest($"Test-{Guid.NewGuid():N}", null, LicenseDecision.Denied);
        Assert.Equal(HttpStatusCode.Forbidden,
            (await SendJsonAsync(client, HttpMethod.Post, url, create, AuthRoles.Dev)).StatusCode);
        foreach (var invalid in new[]
        {
            create with { SpdxId = "  " }, create with { SpdxId = new string('a', 101) },
            create with { Decision = null }, create with { Decision = (LicenseDecision)99 },
            create with { ProjectId = Guid.NewGuid() }, create with { Remove = true },
            create with { Remove = true, Decision = null }
        })
            Assert.Equal(HttpStatusCode.BadRequest,
                (await SendJsonAsync(client, HttpMethod.Post, url, invalid, AuthRoles.Auditor)).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await SendJsonAsync(client, HttpMethod.Post, url,
            create with { PolicyId = Guid.NewGuid() }, AuthRoles.Auditor)).StatusCode);
        var response = await SendJsonAsync(client, HttpMethod.Post, url, create, AuthRoles.Admin);
        var empty = await response.EnsureSuccessStatusCode().Content.ReadFromJsonAsync<LicensePolicySimulation>(JsonOptions);
        Assert.Null(empty!.Before);
        Assert.Equal(LicenseDecision.Denied, empty.After);
        Assert.Empty(empty.Projects);
    }

    [Fact]
    public async Task SimulateLicensePolicy_UsesEffectiveRulesAndCurrentInventory_WithoutWriting()
    {
        using var scope = factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var id = Guid.NewGuid().ToString("N")[..10];
        var spdx = $"Test-{id}";
        var actor = $"sim-{id}@example.test";
        var now = DateTimeOffset.UtcNow;
        var projects = Enumerable.Range(0, 5).Select(i => new Project
        {
            Id = Guid.NewGuid(), Slug = $"sim-{id}-{i}", Name = $"Example {i}", CreatedAt = now,
            CriticalityTier = i == 0 ? ProjectCriticalityTier.Tier1 : ProjectCriticalityTier.Tier2,
            IsArchived = i == 4
        }).ToArray();
        var packages = new[] { spdx.ToUpperInvariant(), spdx, $"({spdx} OR MIT)", spdx + "-other" }
            .Select((license, i) => new Package
            {
                Id = Guid.NewGuid(), Name = $"sim-{id}-{i}", Version = "1.0", Ecosystem = "nuget", License = license
            }).ToArray();
        var global = new LicensePolicy { Id = Guid.NewGuid(), SpdxId = spdx, Decision = LicenseDecision.Approved,
            UpdatedBy = actor, UpdatedAt = now };
        var local = new LicensePolicy { Id = Guid.NewGuid(), ProjectId = projects[2].Id, SpdxId = spdx.ToLowerInvariant(),
            Decision = LicenseDecision.ReviewRequired, UpdatedBy = actor, UpdatedAt = now };
        db.LicensePolicies.AddRange(global, local);
        foreach (var project in projects)
        {
            var scan = new Scan { Id = Guid.NewGuid(), Project = project, Branch = "main", CommitSha = id, ScannedAt = now };
            foreach (var pkg in packages)
                db.ProjectDependencies.Add(new ProjectDependency
                {
                    Project = project, Package = pkg, LastSeenScan = scan, IsTransitive = pkg == packages[0]
                });
        }
        void Except(Project? project, SuppressionTargetType type, string target, int days, SuppressionStatus status)
            => db.Suppressions.Add(new Suppression
            {
                Id = Guid.NewGuid(), Project = project, TargetType = type, TargetValue = target, Status = status,
                RequestedBy = actor, ReviewedBy = actor, ReviewedAt = now, Justification = "Test", ExpiresAt = now.AddDays(days)
            });
        Except(projects[3], SuppressionTargetType.License, spdx, 1, SuppressionStatus.Approved);
        Except(projects[0], SuppressionTargetType.License, spdx, -1, SuppressionStatus.Approved);
        Except(projects[1], SuppressionTargetType.License, spdx, 1, SuppressionStatus.Pending);
        Except(null, SuppressionTargetType.Package, $"nuget:{packages[1].Name}@1.0", 1, SuppressionStatus.Approved);
        await db.SaveChangesAsync();
        var projectIds = projects.Select(p => p.Id).ToArray();
        var packageIds = packages.Select(p => p.Id).ToArray();
        using var client = factory.CreateClient();
        const string url = "/api/v1/license-policies/simulate";
        async Task<LicensePolicySimulation> Preview(SimulateLicensePolicyRequest request)
        {
            var result = await SendJsonAsync(client, HttpMethod.Post, url, request, AuthRoles.Auditor, actor);
            return (await result.EnsureSuccessStatusCode().Content.ReadFromJsonAsync<LicensePolicySimulation>(JsonOptions))!;
        }

        try
        {
            var change = new SimulateLicensePolicyRequest(" " + spdx + " ", null, LicenseDecision.Denied, global.Id);
            var impact = await Preview(change);
            Assert.Equal(LicenseDecision.Approved, impact.Before);
            Assert.Equal(LicenseDecision.Denied, impact.After);
            Assert.Equal(8, impact.MatchingUses);
            Assert.Equal(2, impact.OverriddenUses);
            Assert.Equal(4, impact.SuppressedUses);
            Assert.Equal(1, impact.AffectedPackageVersions);
            Assert.Equal(2, impact.Projects.Count);
            Assert.Equal(ProjectCriticalityTier.Tier1, impact.Projects[0].CriticalityTier);
            Assert.True(Assert.Single(impact.Projects[1].Packages).IsTransitive);
            Assert.Equal($"({spdx} OR MIT)", Assert.Single(impact.RelatedExpressions));
            Assert.Empty((await Preview(change with { Decision = LicenseDecision.Approved })).Projects);
            var add = await Preview(change with { ProjectId = projects[1].Id, PolicyId = null });
            Assert.Equal(LicenseDecision.Approved, add.Before);
            Assert.Equal(projects[1].Slug, Assert.Single(add.Projects).ProjectSlug);
            var remove = await Preview(new(spdx, projects[2].Id, null, local.Id, true));
            Assert.Equal(LicenseDecision.ReviewRequired, remove.Before);
            Assert.Equal(LicenseDecision.Approved, remove.After);
            Assert.Equal(projects[2].Slug, Assert.Single(remove.Projects).ProjectSlug);
            Assert.Null((await Preview(change with { Decision = null, Remove = true })).After);
            Assert.Equal(HttpStatusCode.Conflict, (await SendJsonAsync(client, HttpMethod.Post, url,
                change with { PolicyId = null }, AuthRoles.Auditor, actor)).StatusCode);

            db.ChangeTracker.Clear();
            Assert.Equal(2, await db.LicensePolicies.CountAsync(p => p.UpdatedBy == actor));
            Assert.Equal(LicenseDecision.Approved, (await db.LicensePolicies.SingleAsync(p => p.Id == global.Id)).Decision);
            Assert.False(await db.AuditLogs.AnyAsync(a => a.Actor == actor));
            Assert.False(await db.Findings.AnyAsync(f => projectIds.Contains(f.ProjectId)));
        }
        finally
        {
            await db.Suppressions.Where(s => s.RequestedBy == actor).ExecuteDeleteAsync();
            await db.LicensePolicies.Where(p => p.UpdatedBy == actor).ExecuteDeleteAsync();
            await db.ProjectDependencies.Where(d => projectIds.Contains(d.ProjectId)).ExecuteDeleteAsync();
            await db.Scans.Where(s => projectIds.Contains(s.ProjectId)).ExecuteDeleteAsync();
            await db.Projects.Where(p => projectIds.Contains(p.Id)).ExecuteDeleteAsync();
            await db.Packages.Where(p => packageIds.Contains(p.Id)).ExecuteDeleteAsync();
        }
    }

    [Fact]
    public async Task LicensePoliciesAndSuppressions_CrudEnforcesAuthValidationAndRecordsAuditLogs()
    {
        var suffix = Guid.NewGuid().ToString("N")[..10];
        var actor = $"auditor-{suffix}@company.test";
        var spdxGlobal = $"MIT-TEST-{suffix}";
        var projectId = Guid.NewGuid();
        var projectSlug = $"gov-crud-{suffix}";
        var createdPolicyIds = new List<Guid>();
        var createdSuppressionIds = new List<Guid>();

        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            db.Projects.Add(new Project
            {
                Id = projectId,
                Slug = projectSlug,
                Name = $"Gov CRUD {suffix}",
                DefaultBranch = "main",
                CreatedAt = DateTimeOffset.UtcNow
            });
            await db.SaveChangesAsync();
        }

        try
        {
            using var client = factory.CreateClient();

            // Dev cannot create license policies (403)
            var devCreateResp = await SendJsonAsync(
                client,
                HttpMethod.Post,
                "/api/v1/license-policies",
                new CreateLicensePolicyRequest(spdxGlobal, null, LicenseDecision.Approved, "Test global policy"),
                AuthRoles.Dev,
                $"dev-{suffix}@company.test");
            Assert.Equal(HttpStatusCode.Forbidden, devCreateResp.StatusCode);

            // Auditor creates global license policy -> 201
            var createGlobalResp = await SendJsonAsync(
                client,
                HttpMethod.Post,
                "/api/v1/license-policies",
                new CreateLicensePolicyRequest(spdxGlobal, null, LicenseDecision.Approved, "Approved for org-wide use"),
                AuthRoles.Auditor,
                actor);
            Assert.Equal(HttpStatusCode.Created, createGlobalResp.StatusCode);
            var globalPolicy = await createGlobalResp.Content.ReadFromJsonAsync<LicensePolicyResponse>(JsonOptions);
            Assert.NotNull(globalPolicy);
            createdPolicyIds.Add(globalPolicy.Id);
            Assert.Equal(spdxGlobal, globalPolicy.SpdxId);
            Assert.Null(globalPolicy.ProjectId);
            Assert.Equal(LicenseDecision.Approved, globalPolicy.Decision);
            Assert.Equal(actor, globalPolicy.UpdatedBy);
            Assert.Equal("Approved for org-wide use", globalPolicy.Reason);

            // Duplicate global policy -> 409 Conflict
            var dupResp = await SendJsonAsync(
                client,
                HttpMethod.Post,
                "/api/v1/license-policies",
                new CreateLicensePolicyRequest(spdxGlobal, null, LicenseDecision.Denied, "Duplicate test"),
                AuthRoles.Auditor,
                actor);
            Assert.Equal(HttpStatusCode.Conflict, dupResp.StatusCode);

            // Project-scoped policy with same SPDX ID succeeds -> 201
            var createProjResp = await SendJsonAsync(
                client,
                HttpMethod.Post,
                "/api/v1/license-policies",
                new CreateLicensePolicyRequest(spdxGlobal, projectId, LicenseDecision.ReviewRequired, "Requires project legal review"),
                AuthRoles.Auditor,
                actor);
            Assert.Equal(HttpStatusCode.Created, createProjResp.StatusCode);
            var projPolicy = await createProjResp.Content.ReadFromJsonAsync<LicensePolicyResponse>(JsonOptions);
            Assert.NotNull(projPolicy);
            createdPolicyIds.Add(projPolicy.Id);
            Assert.Equal(projectSlug, projPolicy.ProjectSlug);

            // Dev can list and read license policies
            var listPoliciesResp = await SendAsync(client, HttpMethod.Get, $"/api/v1/license-policies?search={spdxGlobal}", AuthRoles.Dev);
            Assert.Equal(HttpStatusCode.OK, listPoliciesResp.StatusCode);
            var policiesPage = await listPoliciesResp.Content.ReadFromJsonAsync<GovernancePagedResponse<LicensePolicyResponse>>(JsonOptions);
            Assert.NotNull(policiesPage);
            Assert.Equal(2, policiesPage.TotalCount);

            // Update and Delete project policy
            var updatePolicyResp = await SendJsonAsync(
                client,
                HttpMethod.Put,
                $"/api/v1/license-policies/{projPolicy.Id}",
                new UpdateLicensePolicyRequest(LicenseDecision.Denied, "Denied after project legal review"),
                AuthRoles.Auditor,
                actor);
            Assert.Equal(HttpStatusCode.OK, updatePolicyResp.StatusCode);
            var updatedPolicy = await updatePolicyResp.Content.ReadFromJsonAsync<LicensePolicyResponse>(JsonOptions);
            Assert.NotNull(updatedPolicy);
            Assert.Equal(LicenseDecision.Denied, updatedPolicy.Decision);
            Assert.Equal("Denied after project legal review", updatedPolicy.Reason);

            var deletePolicyResp = await SendJsonAsync(
                client,
                HttpMethod.Delete,
                $"/api/v1/license-policies/{projPolicy.Id}",
                new DeleteLicensePolicyRequest("Policy superseded by global rule"),
                AuthRoles.Auditor,
                actor);
            Assert.Equal(HttpStatusCode.NoContent, deletePolicyResp.StatusCode);
            Assert.Equal(HttpStatusCode.NotFound, (await SendAsync(client, HttpMethod.Get, $"/api/v1/license-policies/{projPolicy.Id}", AuthRoles.Dev)).StatusCode);

            // Suppressions: missing or past ExpiresAt rejected with 400
            var missingExpiryResp = await SendJsonAsync(
                client,
                HttpMethod.Post,
                "/api/v1/suppressions",
                new CreateSuppressionRequest(projectId, SuppressionTargetType.Cve, $"CVE-2025-{suffix}", SuppressionReasonType.NotExploitable, "Not reachable", ExpiresAt: null),
                AuthRoles.Auditor,
                actor);
            Assert.Equal(HttpStatusCode.BadRequest, missingExpiryResp.StatusCode);
            Assert.Equal("application/problem+json", missingExpiryResp.Content.Headers.ContentType?.MediaType);

            var pastExpiryResp = await SendJsonAsync(
                client,
                HttpMethod.Post,
                "/api/v1/suppressions",
                new CreateSuppressionRequest(projectId, SuppressionTargetType.Cve, $"CVE-2025-{suffix}", SuppressionReasonType.NotExploitable, "Not reachable", ExpiresAt: DateTimeOffset.UtcNow.AddMinutes(-5)),
                AuthRoles.Auditor,
                actor);
            Assert.Equal(HttpStatusCode.BadRequest, pastExpiryResp.StatusCode);

            // Valid suppression CRUD
            var futureExpiry = DateTimeOffset.UtcNow.AddDays(30);
            var createSupResp = await SendJsonAsync(
                client,
                HttpMethod.Post,
                "/api/v1/suppressions",
                new CreateSuppressionRequest(projectId, SuppressionTargetType.Cve, $"CVE-2025-{suffix}", SuppressionReasonType.Mitigated, "WAF rule active", futureExpiry),
                AuthRoles.Auditor,
                actor);
            Assert.Equal(HttpStatusCode.Created, createSupResp.StatusCode);
            var sup = await createSupResp.Content.ReadFromJsonAsync<SuppressionResponse>(JsonOptions);
            Assert.NotNull(sup);
            createdSuppressionIds.Add(sup.Id);
            Assert.Equal(SuppressionStatus.Approved, sup.Status);
            Assert.Equal(actor, sup.RequestedBy);
            Assert.Equal(actor, sup.ReviewedBy);

            var updateSupResp = await SendJsonAsync(
                client,
                HttpMethod.Put,
                $"/api/v1/suppressions/{sup.Id}",
                new UpdateSuppressionRequest(SuppressionReasonType.Temporary, "Upgrade scheduled next sprint", DateTimeOffset.UtcNow.AddDays(14), ReviewComment: "Shortened window"),
                AuthRoles.Auditor,
                actor);
            Assert.Equal(HttpStatusCode.OK, updateSupResp.StatusCode);
            var updatedSup = await updateSupResp.Content.ReadFromJsonAsync<SuppressionResponse>(JsonOptions);
            Assert.NotNull(updatedSup);
            Assert.Equal(SuppressionReasonType.Temporary, updatedSup.ReasonType);
            Assert.Equal("Shortened window", updatedSup.ReviewComment);

            var deleteSupResp = await SendAsync(client, HttpMethod.Delete, $"/api/v1/suppressions/{sup.Id}", AuthRoles.Auditor, actor);
            Assert.Equal(HttpStatusCode.NoContent, deleteSupResp.StatusCode);

            // Audit logs endpoint: Dev -> 403, Auditor -> filtered logs
            var devAuditResp = await SendAsync(client, HttpMethod.Get, "/api/v1/audit-logs", AuthRoles.Dev);
            Assert.Equal(HttpStatusCode.Forbidden, devAuditResp.StatusCode);

            var badRangeResp = await SendAsync(
                client,
                HttpMethod.Get,
                $"/api/v1/audit-logs?from={Uri.EscapeDataString(DateTimeOffset.UtcNow.AddHours(1).ToString("O"))}&to={Uri.EscapeDataString(DateTimeOffset.UtcNow.ToString("O"))}",
                AuthRoles.Auditor,
                actor);
            Assert.Equal(HttpStatusCode.BadRequest, badRangeResp.StatusCode);

            var auditResp = await SendAsync(
                client,
                HttpMethod.Get,
                $"/api/v1/audit-logs?actor={Uri.EscapeDataString(actor)}&page=1&pageSize=20",
                AuthRoles.Auditor,
                actor);
            Assert.Equal(HttpStatusCode.OK, auditResp.StatusCode);
            var auditPage = await auditResp.Content.ReadFromJsonAsync<GovernancePagedResponse<AuditLogResponse>>(JsonOptions);
            Assert.NotNull(auditPage);
            Assert.Equal(7, auditPage.TotalCount); // 2 policy creates + 1 update + 1 delete + 1 sup create + 1 update + 1 delete

            var supAuditsResp = await SendAsync(
                client,
                HttpMethod.Get,
                $"/api/v1/audit-logs?actor={Uri.EscapeDataString(actor)}&entityType=Suppression&entityId={sup.Id}",
                AuthRoles.Auditor,
                actor);
            var supAudits = await supAuditsResp.Content.ReadFromJsonAsync<GovernancePagedResponse<AuditLogResponse>>(JsonOptions);
            Assert.NotNull(supAudits);
            Assert.Equal(3, supAudits.TotalCount);
            Assert.Contains(supAudits.Items, a => a.Action == "Suppression.Created");
            Assert.Contains(supAudits.Items, a => a.Action == "Suppression.Updated");
            Assert.Contains(supAudits.Items, a => a.Action == "Suppression.Deleted");
        }
        finally
        {
            using var scope = factory.Services.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            await db.AuditLogs.Where(a => a.Actor == actor).ExecuteDeleteAsync();
            await db.Suppressions.Where(s => createdSuppressionIds.Contains(s.Id)).ExecuteDeleteAsync();
            await db.LicensePolicies.Where(p => createdPolicyIds.Contains(p.Id)).ExecuteDeleteAsync();
            await db.Projects.Where(p => p.Id == projectId).ExecuteDeleteAsync();
        }
    }

    [Fact]
    public async Task PolicySyncEndpoint_MergesGlobalAndProjectRules_FiltersSuppressions_SupportsETagCacheAndScopedKeys()
    {
        var suffix = Guid.NewGuid().ToString("N")[..10];
        var actor = $"policy-auditor-{suffix}@company.test";
        var projectAId = Guid.NewGuid();
        var projectBId = Guid.NewGuid();
        var slugA = $"policy-a-{suffix}";
        var slugB = $"policy-b-{suffix}";
        var spdxOverride = $"GPL-TEST-{suffix}";
        var spdxGlobalOnly = $"APACHE-TEST-{suffix}";

        var globalKey = ApiKeyHasher.Generate();
        var scopedKeyA = ApiKeyHasher.Generate();
        var globalKeyId = Guid.NewGuid();
        var scopedKeyAId = Guid.NewGuid();

        var createdPolicyIds = new List<Guid>();
        var createdSuppressionIds = new List<Guid>();

        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var now = DateTimeOffset.UtcNow;

            db.Projects.AddRange(
                new Project { Id = projectAId, Slug = slugA, Name = "Policy Project A", DefaultBranch = "main", CreatedAt = now },
                new Project { Id = projectBId, Slug = slugB, Name = "Policy Project B", DefaultBranch = "main", CreatedAt = now });

            db.ApiKeys.AddRange(
                new ApiKey { Id = globalKeyId, Name = $"pol-global-{suffix}", KeyPrefix = globalKey.Prefix, KeyHash = globalKey.Hash, CreatedBy = actor, CreatedAt = now },
                new ApiKey { Id = scopedKeyAId, Name = $"pol-scoped-a-{suffix}", KeyPrefix = scopedKeyA.Prefix, KeyHash = scopedKeyA.Hash, ProjectId = projectAId, CreatedBy = actor, CreatedAt = now });

            // Seed expired and non-approved suppressions directly to verify filtering
            var expiredId = Guid.NewGuid();
            var pendingId = Guid.NewGuid();
            var otherProjectSupId = Guid.NewGuid();
            createdSuppressionIds.AddRange([expiredId, pendingId, otherProjectSupId]);

            db.Suppressions.AddRange(
                new Suppression
                {
                    Id = expiredId,
                    ProjectId = projectAId,
                    TargetType = SuppressionTargetType.Cve,
                    TargetValue = $"CVE-EXPIRED-{suffix}",
                    ReasonType = SuppressionReasonType.Temporary,
                    Justification = "Old temporary exception",
                    Status = SuppressionStatus.Approved,
                    ExpiresAt = now.AddMinutes(-10),
                    RequestedBy = actor,
                    ReviewedBy = actor,
                    ReviewedAt = now.AddDays(-1)
                },
                new Suppression
                {
                    Id = pendingId,
                    ProjectId = projectAId,
                    TargetType = SuppressionTargetType.Cve,
                    TargetValue = $"CVE-PENDING-{suffix}",
                    ReasonType = SuppressionReasonType.FalsePositive,
                    Justification = "Awaiting review",
                    Status = SuppressionStatus.Pending,
                    ExpiresAt = now.AddDays(10),
                    RequestedBy = "dev@company.test"
                },
                new Suppression
                {
                    Id = otherProjectSupId,
                    ProjectId = projectBId,
                    TargetType = SuppressionTargetType.Package,
                    TargetValue = $"other-pkg-{suffix}",
                    ReasonType = SuppressionReasonType.Mitigated,
                    Justification = "Only for project B",
                    Status = SuppressionStatus.Approved,
                    ExpiresAt = now.AddDays(10),
                    RequestedBy = actor,
                    ReviewedBy = actor,
                    ReviewedAt = now
                });

            await db.SaveChangesAsync();
        }

        try
        {
            using var client = factory.CreateClient();

            // Create policies via API so cache invalidation is exercised too
            var pGlobalOnly = await (await SendJsonAsync(
                client, HttpMethod.Post, "/api/v1/license-policies",
                new CreateLicensePolicyRequest(spdxGlobalOnly, null, LicenseDecision.Approved, "Standard permissive license"),
                AuthRoles.Auditor, actor)).Content.ReadFromJsonAsync<LicensePolicyResponse>(JsonOptions);
            Assert.NotNull(pGlobalOnly);
            createdPolicyIds.Add(pGlobalOnly.Id);

            var pGlobalOverride = await (await SendJsonAsync(
                client, HttpMethod.Post, "/api/v1/license-policies",
                new CreateLicensePolicyRequest(spdxOverride, null, LicenseDecision.Denied, "Copyleft restricted globally"),
                AuthRoles.Auditor, actor)).Content.ReadFromJsonAsync<LicensePolicyResponse>(JsonOptions);
            Assert.NotNull(pGlobalOverride);
            createdPolicyIds.Add(pGlobalOverride.Id);

            var pProjectOverride = await (await SendJsonAsync(
                client, HttpMethod.Post, "/api/v1/license-policies",
                new CreateLicensePolicyRequest(spdxOverride, projectAId, LicenseDecision.Approved, "Approved for Project A"),
                AuthRoles.Auditor, actor)).Content.ReadFromJsonAsync<LicensePolicyResponse>(JsonOptions);
            Assert.NotNull(pProjectOverride);
            createdPolicyIds.Add(pProjectOverride.Id);

            // Create active global & project-A suppressions via API
            var supGlobal = await (await SendJsonAsync(
                client, HttpMethod.Post, "/api/v1/suppressions",
                new CreateSuppressionRequest(null, SuppressionTargetType.Cve, $"CVE-GLOBAL-{suffix}", SuppressionReasonType.FalsePositive, "Global FP", DateTimeOffset.UtcNow.AddDays(30)),
                AuthRoles.Auditor, actor)).Content.ReadFromJsonAsync<SuppressionResponse>(JsonOptions);
            Assert.NotNull(supGlobal);
            createdSuppressionIds.Add(supGlobal.Id);

            var supProjA = await (await SendJsonAsync(
                client, HttpMethod.Post, "/api/v1/suppressions",
                new CreateSuppressionRequest(projectAId, SuppressionTargetType.License, $"LGPL-{suffix}", SuppressionReasonType.Mitigated, "Dynamic linking", DateTimeOffset.UtcNow.AddDays(20)),
                AuthRoles.Auditor, actor)).Content.ReadFromJsonAsync<SuppressionResponse>(JsonOptions);
            Assert.NotNull(supProjA);
            createdSuppressionIds.Add(supProjA.Id);

            // 1. Fetch effective policy for Project A with global API key
            var policyResp = await SendWithApiKeyAsync(client, $"/api/v1/policy?project={slugA}", globalKey.RawKey);
            Assert.Equal(HttpStatusCode.OK, policyResp.StatusCode);
            var etag1 = policyResp.Headers.ETag?.Tag;
            Assert.False(string.IsNullOrWhiteSpace(etag1));

            var policy = await policyResp.Content.ReadFromJsonAsync<EffectivePolicyResponse>(JsonOptions);
            Assert.NotNull(policy);
            Assert.Equal(slugA, policy.ProjectSlug);
            Assert.Equal(projectAId, policy.ProjectId);

            var overrideRule = policy.LicenseRules.Single(r => r.SpdxId == spdxOverride);
            Assert.Equal(LicenseDecision.Approved, overrideRule.Decision);
            Assert.Equal("Project", overrideRule.Scope);

            var globalRule = policy.LicenseRules.Single(r => r.SpdxId == spdxGlobalOnly);
            Assert.Equal(LicenseDecision.Approved, globalRule.Decision);
            Assert.Equal("Global", globalRule.Scope);

            // Active approved suppressions for Global + Project A included; expired/pending/Project B excluded
            Assert.Contains(policy.Suppressions, s => s.TargetValue == $"CVE-GLOBAL-{suffix}" && s.Scope == "Global");
            Assert.Contains(policy.Suppressions, s => s.TargetValue == $"LGPL-{suffix}" && s.Scope == "Project");
            Assert.DoesNotContain(policy.Suppressions, s => s.TargetValue == $"CVE-EXPIRED-{suffix}");
            Assert.DoesNotContain(policy.Suppressions, s => s.TargetValue == $"CVE-PENDING-{suffix}");
            Assert.DoesNotContain(policy.Suppressions, s => s.TargetValue == $"other-pkg-{suffix}");

            // 2. Conditional GET with matching ETag returns 304 Not Modified
            var notModifiedResp = await SendWithApiKeyAsync(client, $"/api/v1/policy?project={slugA}", globalKey.RawKey, ifNoneMatch: etag1);
            Assert.Equal(HttpStatusCode.NotModified, notModifiedResp.StatusCode);
            Assert.Equal(etag1, notModifiedResp.Headers.ETag?.Tag);

            // 3. Mutating a policy invalidates cache and changes ETag
            var mutateResp = await SendJsonAsync(
                client, HttpMethod.Put, $"/api/v1/license-policies/{pProjectOverride.Id}",
                new UpdateLicensePolicyRequest(LicenseDecision.ReviewRequired, "Needs annual re-review"),
                AuthRoles.Auditor, actor);
            Assert.Equal(HttpStatusCode.OK, mutateResp.StatusCode);

            var refreshedResp = await SendWithApiKeyAsync(client, $"/api/v1/policy?project={slugA}", globalKey.RawKey, ifNoneMatch: etag1);
            Assert.Equal(HttpStatusCode.OK, refreshedResp.StatusCode);
            var etag2 = refreshedResp.Headers.ETag?.Tag;
            Assert.False(string.IsNullOrWhiteSpace(etag2));
            Assert.NotEqual(etag1, etag2);

            var refreshedPolicy = await refreshedResp.Content.ReadFromJsonAsync<EffectivePolicyResponse>(JsonOptions);
            Assert.NotNull(refreshedPolicy);
            Assert.Equal(LicenseDecision.ReviewRequired, refreshedPolicy.LicenseRules.Single(r => r.SpdxId == spdxOverride).Decision);

            // 4. Scoped API key allowed for Project A, forbidden for Project B or missing project
            Assert.Equal(HttpStatusCode.OK, (await SendWithApiKeyAsync(client, $"/api/v1/policy?project={slugA}", scopedKeyA.RawKey)).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await SendWithApiKeyAsync(client, $"/api/v1/policy?project={slugB}", scopedKeyA.RawKey)).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await SendWithApiKeyAsync(client, "/api/v1/policy", scopedKeyA.RawKey)).StatusCode);

            // Unknown project with global key -> 404
            Assert.Equal(HttpStatusCode.NotFound, (await SendWithApiKeyAsync(client, $"/api/v1/policy?project=missing-{suffix}", globalKey.RawKey)).StatusCode);

            // 5. OpenAPI spec exposes all Governance endpoints
            var openApiResp = await client.GetAsync("/openapi/v1.json");
            Assert.Equal(HttpStatusCode.OK, openApiResp.StatusCode);
            using var doc = JsonDocument.Parse(await openApiResp.Content.ReadAsStringAsync());
            var paths = doc.RootElement.GetProperty("paths");
            Assert.True(paths.TryGetProperty("/api/v1/license-policies", out _));
            Assert.True(paths.TryGetProperty("/api/v1/license-policies/{id}", out _));
            Assert.True(paths.TryGetProperty("/api/v1/suppressions", out _));
            Assert.True(paths.TryGetProperty("/api/v1/suppressions/{id}", out _));
            Assert.True(paths.TryGetProperty("/api/v1/suppressions/request", out _));
            Assert.True(paths.TryGetProperty("/api/v1/suppressions/{id}/review", out _));
            Assert.True(paths.TryGetProperty("/api/v1/policy", out _));
            Assert.True(paths.TryGetProperty("/api/v1/audit-logs", out _));
        }
        finally
        {
            using var scope = factory.Services.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            await db.AuditLogs.Where(a => a.Actor == actor).ExecuteDeleteAsync();
            await db.Suppressions.Where(s => createdSuppressionIds.Contains(s.Id)).ExecuteDeleteAsync();
            await db.LicensePolicies.Where(p => createdPolicyIds.Contains(p.Id)).ExecuteDeleteAsync();
            await db.ApiKeys.Where(k => k.Id == globalKeyId || k.Id == scopedKeyAId).ExecuteDeleteAsync();
            await db.Projects.Where(p => p.Id == projectAId || p.Id == projectBId).ExecuteDeleteAsync();
        }
    }

    [Fact]
    public async Task SuppressionRequestAndReviewWorkflow_EnforcesRolesTransitionsAuditAndPolicySync()
    {
        var suffix = Guid.NewGuid().ToString("N")[..10];
        var devActor = $"dev-{suffix}@company.test";
        var auditorActor = $"auditor-{suffix}@company.test";
        var projectId = Guid.NewGuid();
        var projectSlug = $"wf-proj-{suffix}";
        var createdSuppressionIds = new List<Guid>();

        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            db.Projects.Add(new Project
            {
                Id = projectId,
                Slug = projectSlug,
                Name = $"Workflow Project {suffix}",
                DefaultBranch = "main",
                CreatedAt = DateTimeOffset.UtcNow
            });
            await db.SaveChangesAsync();
        }

        try
        {
            using var client = factory.CreateClient();

            // 1. Dev requests suppression -> 201 Pending
            var req1Resp = await SendJsonAsync(
                client,
                HttpMethod.Post,
                "/api/v1/suppressions/request",
                new RequestSuppressionRequest(
                    projectId,
                    SuppressionTargetType.Cve,
                    $"CVE-REQ-APPROVE-{suffix}",
                    SuppressionReasonType.NotExploitable,
                    "Feature flag disabled in prod",
                    DateTimeOffset.UtcNow.AddDays(30)),
                AuthRoles.Dev,
                devActor);
            Assert.Equal(HttpStatusCode.Created, req1Resp.StatusCode);
            var req1 = await req1Resp.Content.ReadFromJsonAsync<SuppressionResponse>(JsonOptions);
            Assert.NotNull(req1);
            createdSuppressionIds.Add(req1.Id);
            Assert.Equal(SuppressionStatus.Pending, req1.Status);
            Assert.Equal(devActor, req1.RequestedBy);
            Assert.Null(req1.ReviewedBy);

            // Pending suppression is not in effective policy
            var policyBefore = await (await SendAsync(client, HttpMethod.Get, $"/api/v1/policy?project={projectSlug}", AuthRoles.Dev, devActor))
                .Content.ReadFromJsonAsync<EffectivePolicyResponse>(JsonOptions);
            Assert.NotNull(policyBefore);
            Assert.DoesNotContain(policyBefore.Suppressions, s => s.Id == req1.Id);

            // 2. Dev cannot review -> 403
            var devReviewResp = await SendJsonAsync(
                client,
                HttpMethod.Post,
                $"/api/v1/suppressions/{req1.Id}/review",
                new ReviewSuppressionRequest(SuppressionReviewDecision.Approve, "Self-approve"),
                AuthRoles.Dev,
                devActor);
            Assert.Equal(HttpStatusCode.Forbidden, devReviewResp.StatusCode);

            // 3. Auditor approves -> 200 Approved & now visible in effective policy
            var approveResp = await SendJsonAsync(
                client,
                HttpMethod.Post,
                $"/api/v1/suppressions/{req1.Id}/review",
                new ReviewSuppressionRequest(SuppressionReviewDecision.Approve, "Verified mitigation"),
                AuthRoles.Auditor,
                auditorActor);
            Assert.Equal(HttpStatusCode.OK, approveResp.StatusCode);
            var approved = await approveResp.Content.ReadFromJsonAsync<SuppressionResponse>(JsonOptions);
            Assert.NotNull(approved);
            Assert.Equal(SuppressionStatus.Approved, approved.Status);
            Assert.Equal(auditorActor, approved.ReviewedBy);
            Assert.Equal("Verified mitigation", approved.ReviewComment);

            var policyAfter = await (await SendAsync(client, HttpMethod.Get, $"/api/v1/policy?project={projectSlug}", AuthRoles.Dev, devActor))
                .Content.ReadFromJsonAsync<EffectivePolicyResponse>(JsonOptions);
            Assert.NotNull(policyAfter);
            Assert.Contains(policyAfter.Suppressions, s => s.Id == req1.Id);

            // 4. Re-reviewing already-approved suppression -> 409 Conflict
            var reReviewResp = await SendJsonAsync(
                client,
                HttpMethod.Post,
                $"/api/v1/suppressions/{req1.Id}/review",
                new ReviewSuppressionRequest(SuppressionReviewDecision.Reject, "Too late"),
                AuthRoles.Auditor,
                auditorActor);
            Assert.Equal(HttpStatusCode.Conflict, reReviewResp.StatusCode);

            // 5. Second request rejected (comment required)
            var req2 = await (await SendJsonAsync(
                client,
                HttpMethod.Post,
                "/api/v1/suppressions/request",
                new RequestSuppressionRequest(
                    projectId,
                    SuppressionTargetType.Cve,
                    $"CVE-REQ-REJECT-{suffix}",
                    SuppressionReasonType.Temporary,
                    "Want to skip upgrade",
                    DateTimeOffset.UtcNow.AddDays(15)),
                AuthRoles.Dev,
                devActor)).Content.ReadFromJsonAsync<SuppressionResponse>(JsonOptions);
            Assert.NotNull(req2);
            createdSuppressionIds.Add(req2.Id);

            var rejectNoComment = await SendJsonAsync(
                client,
                HttpMethod.Post,
                $"/api/v1/suppressions/{req2.Id}/review",
                new ReviewSuppressionRequest(SuppressionReviewDecision.Reject, Comment: " "),
                AuthRoles.Auditor,
                auditorActor);
            Assert.Equal(HttpStatusCode.BadRequest, rejectNoComment.StatusCode);

            var rejectResp = await SendJsonAsync(
                client,
                HttpMethod.Post,
                $"/api/v1/suppressions/{req2.Id}/review",
                new ReviewSuppressionRequest(SuppressionReviewDecision.Reject, "Patch is already available"),
                AuthRoles.Auditor,
                auditorActor);
            Assert.Equal(HttpStatusCode.OK, rejectResp.StatusCode);
            var rejected = await rejectResp.Content.ReadFromJsonAsync<SuppressionResponse>(JsonOptions);
            Assert.NotNull(rejected);
            Assert.Equal(SuppressionStatus.Rejected, rejected.Status);
            Assert.Equal("Patch is already available", rejected.ReviewComment);

            // 6. Audit logs record Requested, Approved, and Rejected
            var auditPage = await (await SendAsync(
                client,
                HttpMethod.Get,
                $"/api/v1/audit-logs?entityType=Suppression&entityId={req1.Id}",
                AuthRoles.Auditor,
                auditorActor)).Content.ReadFromJsonAsync<GovernancePagedResponse<AuditLogResponse>>(JsonOptions);
            Assert.NotNull(auditPage);
            Assert.Contains(auditPage.Items, a => a.Action == "Suppression.Requested" && a.Actor == devActor);
            Assert.Contains(auditPage.Items, a => a.Action == "Suppression.Approved" && a.Actor == auditorActor);
        }
        finally
        {
            using var scope = factory.Services.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            await db.AuditLogs.Where(a => a.Actor == devActor || a.Actor == auditorActor).ExecuteDeleteAsync();
            await db.Suppressions.Where(s => createdSuppressionIds.Contains(s.Id)).ExecuteDeleteAsync();
            await db.Projects.Where(p => p.Id == projectId).ExecuteDeleteAsync();
        }
    }

    private static Task<HttpResponseMessage> SendAsync(
        HttpClient client,
        HttpMethod method,
        string path,
        string role,
        string? user = null)
    {
        var req = new HttpRequestMessage(method, path);
        req.Headers.Add(AuthHeaders.DevRole, role);
        if (!string.IsNullOrWhiteSpace(user))
        {
            req.Headers.Add(AuthHeaders.DevUser, user);
        }
        return client.SendAsync(req);
    }

    private static Task<HttpResponseMessage> SendJsonAsync<T>(
        HttpClient client,
        HttpMethod method,
        string path,
        T body,
        string role,
        string? user = null)
    {
        var req = new HttpRequestMessage(method, path)
        {
            Content = JsonContent.Create(body, options: JsonOptions)
        };
        req.Headers.Add(AuthHeaders.DevRole, role);
        if (!string.IsNullOrWhiteSpace(user))
        {
            req.Headers.Add(AuthHeaders.DevUser, user);
        }
        return client.SendAsync(req);
    }

    private static Task<HttpResponseMessage> SendWithApiKeyAsync(
        HttpClient client,
        string path,
        string apiKey,
        string? ifNoneMatch = null)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, path);
        req.Headers.Add(AuthHeaders.ApiKey, apiKey);
        if (!string.IsNullOrWhiteSpace(ifNoneMatch))
        {
            req.Headers.TryAddWithoutValidation("If-None-Match", ifNoneMatch);
        }
        return client.SendAsync(req);
    }
}
