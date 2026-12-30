using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Integrations.Contracts;
using TrombaPortal.Modules.Integrations.Services;
using TrombaPortal.Modules.Scanning.Reviews;
using Xunit;

namespace TrombaPortal.IntegrationTests;

public sealed class AiReviewTriageTests(WebApplicationFactory<Program> root) : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private const string AdminAiUrl = "/api/v1/admin/ai-review";
    private const string PipelineUrl = "/api/v1/projects/triage-proj/pr-reviews";
    private const string OrgUrl = "https://dev.azure.test/triageorg";

    private readonly Guid _projectId = Guid.NewGuid();
    private readonly Guid _secondProjectId = Guid.NewGuid();
    private string ProjectAiUrl => $"/api/v1/projects/{_projectId}/ai-review/settings";
    private readonly UpdateAiReviewSettings _globalSettings = new(true, "https://provider.invalid/v1", Model: "model-v1", ApiKey: "fake-llm-key", SnippetRetentionMode: "FlaggedSnippets");

    private readonly string _schema = "aitriage_" + Guid.NewGuid().ToString("N");
    private string _connection = null!;
    private WebApplicationFactory<Program> _app = null!;
    private IServiceScope _scope = null!;
    private TrombaDbContext _db = null!;
    private HttpClient _admin = null!;
    private HttpClient _appSec = null!;
    private HttpClient _dev = null!;
    private HttpClient _licenseAuditor = null!;
    private HttpClient _pipeline = null!;

    private Func<HttpRequestMessage, Task<HttpResponseMessage>> _llmRespond = _ => Task.FromResult(LlmAnswer());
    private readonly FakeAdoWorkItemServer _ado = new();

    public async Task InitializeAsync()
    {
        using var scope = root.Services.CreateScope();
        _connection = new NpgsqlConnectionStringBuilder(
                scope.ServiceProvider.GetRequiredService<TrombaDbContext>().Database.GetConnectionString())
            { SearchPath = _schema, Pooling = false }.ConnectionString;
        await ExecuteSqlAsync($"CREATE SCHEMA {_schema}");

        _app = root.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("ConnectionStrings:DefaultConnection", _connection);
            builder.UseSetting("Database:AutoMigrate", "true");
            builder.UseSetting("Portal:PublicUrl", "https://portal.example.test");
            builder.UseSetting("BackgroundJobs:OutboxDispatcher:Enabled", "false");
            builder.UseSetting("AiReview:QueueCapacity", "16");
            builder.UseSetting("AiReview:MaxConcurrency", "2");
            builder.ConfigureServices(services =>
            {
                services.AddHttpClient("AiReview").ConfigurePrimaryHttpMessageHandler(() => new LlmMockHandler(this));
                services.AddHttpClient(AzureDevOpsConnector.HttpClientName).ConfigurePrimaryHttpMessageHandler(() => new AdoMockHandler(_ado));
            });
        });

        _scope = _app.Services.CreateScope();
        _db = _scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        await _db.SelectAzureDevOpsAsync();
        _admin = MakeClient(AuthRoles.Admin, "admin@example.test");
        _appSec = MakeClient(AuthRoles.AppSecAuditor, "appsec@example.test");
        _dev = MakeClient(AuthRoles.Dev, "dev@example.test");
        _licenseAuditor = MakeClient(AuthRoles.LicenseAuditor, "license@example.test");
        _pipeline = _app.CreateClient();
        _pipeline.DefaultRequestHeaders.Add(AuthHeaders.ApiKey, "triage-key");

        _db.AddRange(
            new Project { Id = _projectId, Slug = "triage-proj", Name = "Triage Project" },
            new Project { Id = _secondProjectId, Slug = "second-proj", Name = "Second Project" },
            new ApiKey
            {
                Id = Guid.NewGuid(),
                KeyHash = ApiKeyHasher.Hash("triage-key"),
                KeyPrefix = "tria",
                Name = "key",
                CreatedBy = "tests",
                ProjectId = _projectId,
                CreatedAt = DateTimeOffset.UtcNow
            });
        await _db.SaveChangesAsync();
    }

    public async Task DisposeAsync()
    {
        _scope.Dispose();
        await _app.DisposeAsync();
        await ExecuteSqlAsync($"DROP SCHEMA {_schema} CASCADE");
    }

    [Theory]
    [InlineData(AuthRoles.Dev, "dev@example.test")]
    [InlineData(AuthRoles.AppSecAuditor, "appsec@example.test")]
    public async Task ReviewerTriagesViewsPrecisionAndQueuesWorkItemDeliveredWithoutCodeContent(string role, string actor)
    {
        using var reviewer = MakeClient(role, actor);
        // Verify upgraded BackgroundJobs.sql routes AiReviewFindingTicket -> AzureDevOps.
        await ExecuteSqlAsync("""
            ALTER TABLE outbox_messages DROP COLUMN "Destination";
            ALTER TABLE outbox_messages ADD COLUMN "Destination" text GENERATED ALWAYS AS (
                CASE WHEN "EventType" = 'EmailReminder' THEN 'Email' ELSE 'Unsupported' END) STORED;
            """);
        using (var initScope = _app.Services.CreateScope())
        {
            await JobRunner.InitializeAsync(initScope.ServiceProvider.GetRequiredService<TrombaDbContext>(), CancellationToken.None);
        }

        await EnableProjectAsync();
        (await _admin.PutAsJsonAsync("/api/v1/integrations/azure-devops", new UpsertAzureDevOpsIntegrationRequest(
            ProjectId: null,
            Enabled: true,
            OrganizationUrl: OrgUrl,
            AzureProject: "Security",
            PersonalAccessToken: "ado-work-pat"))).EnsureSuccessStatusCode();

        const string secretSnippet = "var query = \"SELECT * FROM users WHERE id = \" + userId;";
        const string modelExplanation = "Sensitive explanation quoting secret code";
        const string modelFix = "Sensitive suggested fix with query rewrite";

        _llmRespond = _ => Task.FromResult(LlmAnswer(JsonSerializer.Serialize(new
        {
            findings = new object[]
            {
                new { filePath = "src/Db.cs", startLine = 10, endLine = 12, title = "SQL injection risk", category = "CodeSecurity", severity = "Critical", confidence = "High", cweId = "CWE-89", explanation = modelExplanation, suggestedFix = modelFix },
                new { filePath = "src/Log.cs", startLine = 20, endLine = 21, title = "Noisy log warning", category = "CodeSecurity", severity = "Low", confidence = "Low", cweId = "CWE-117", explanation = "Log noise", suggestedFix = "Sanitize log" }
            }
        })));

        var sub = await SubmitAsync(MakeRequest("sha11111", prId: "12", diff: "@@ -1,30 +1,30 @@\n+" + secretSnippet));
        await WaitForReviewAsync(sub.ReviewId, "Completed");

        var findings = await _db.Set<AiReviewFinding>().AsNoTracking().OrderBy(f => f.StartLine).ToListAsync();
        Assert.Equal(2, findings.Count);
        var sqli = findings[0];
        var noise = findings[1];

        foreach (var client in new[] { _pipeline, _licenseAuditor })
        {
            Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/api/v1/ai-reviews/findings")).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await client.PatchAsJsonAsync($"/api/v1/ai-reviews/findings/{sqli.Id}", new TriageAiReviewFindingRequest("Confirmed"))).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsync($"/api/v1/ai-reviews/findings/{sqli.Id}/work-item", null)).StatusCode);
        }

        // Cannot queue work item before confirming (400).
        var unconfirmed = await reviewer.PostAsync($"/api/v1/ai-reviews/findings/{sqli.Id}/work-item", null);
        Assert.Equal(HttpStatusCode.BadRequest, unconfirmed.StatusCode);
        Assert.Contains("finding_not_confirmed", await unconfirmed.Content.ReadAsStringAsync());

        // Confirm one finding and dismiss the other.
        var confirmResp = await reviewer.PatchAsJsonAsync($"/api/v1/ai-reviews/findings/{sqli.Id}",
            new TriageAiReviewFindingRequest("Confirmed", "Exploitable via public search endpoint"));
        confirmResp.EnsureSuccessStatusCode();
        var confirmedItem = await confirmResp.Content.ReadFromJsonAsync<AiReviewFindingQueueItem>();
        Assert.Equal("Confirmed", confirmedItem!.TriageStatus);
        Assert.Equal("Exploitable via public search endpoint", confirmedItem.TriageNote);
        Assert.Equal(actor, confirmedItem.TriagedBy);
        Assert.True(confirmedItem.HasContent);
        Assert.Equal(modelExplanation, confirmedItem.Explanation);

        (await reviewer.PatchAsJsonAsync($"/api/v1/ai-reviews/findings/{noise.Id}",
            new TriageAiReviewFindingRequest("FalsePositive", "Internal debug log only"))).EnsureSuccessStatusCode();

        Assert.Equal(2, await _db.AuditLogs.CountAsync(a => a.Action == "AiReviewFinding.Triaged"));

        // Queue endpoint returns precision metrics (1 Confirmed, 1 FalsePositive => 0.5) and supports filtering.
        var queue = await reviewer.GetFromJsonAsync<AiReviewFindingsQueueResponse>("/api/v1/ai-reviews/findings?days=30&status=Confirmed");
        Assert.Equal(1, queue!.Total);
        Assert.Equal(sqli.Id, Assert.Single(queue.Items).Id);
        Assert.Equal(2, queue.Precision.TotalFindings);
        Assert.Equal(1, queue.Precision.ConfirmedCount);
        Assert.Equal(1, queue.Precision.FalsePositiveCount);
        Assert.Equal(0.5, queue.Precision.PrecisionRate);
        Assert.Equal(1, queue.Precision.ReviewsCount);
        var modelBucket = Assert.Single(queue.Precision.ByModel);
        Assert.Equal("model-v1", modelBucket.Model);
        Assert.Equal(0.5, modelBucket.PrecisionRate);
        var projBucket = Assert.Single(queue.Precision.ByProject);
        Assert.Equal(_projectId, projBucket.ProjectId);
        Assert.Equal(0.5, projBucket.PrecisionRate);

        // Queue work item via Outbox (202 Accepted) and verify duplicate returns 409 Conflict.
        var queueTicket = await reviewer.PostAsync($"/api/v1/ai-reviews/findings/{sqli.Id}/work-item", null);
        Assert.Equal(HttpStatusCode.Accepted, queueTicket.StatusCode);
        var duplicateTicket = await reviewer.PostAsync($"/api/v1/ai-reviews/findings/{sqli.Id}/work-item", null);
        Assert.Equal(HttpStatusCode.Conflict, duplicateTicket.StatusCode);
        Assert.True(await _db.AuditLogs.AnyAsync(a => a.Action == "AiReviewFinding.WorkItemQueued" && a.Actor == actor));

        Assert.Equal("AzureDevOps", await ScalarAsync("""
            SELECT "Destination" FROM outbox_messages WHERE "EventType" = 'AiReviewFindingTicket'
            """));

        // Before delivery, detail and queue show WorkItemStatus == "Queued".
        var detailQueued = await reviewer.GetFromJsonAsync<ReviewDetail>($"/api/v1/ai-reviews/{sub.ReviewId}");
        Assert.Equal("Queued", detailQueued!.Findings.Single(f => f.Finding.Id == sqli.Id).WorkItemStatus);

        // Dispatch Outbox -> Azure DevOps work item is really created and attached.
        var dispatchResp = await _admin.PostAsync("/api/v1/integrations/outbox/dispatch", null);
        dispatchResp.EnsureSuccessStatusCode();
        var dispatched = await dispatchResp.Content.ReadFromJsonAsync<OutboxDispatchResponse>();
        Assert.Equal(1, dispatched!.Dispatched);

        var createdTicketPayload = Assert.Single(_ado.CreatedWorkItemBodies);
        Assert.Contains("SQL injection risk", createdTicketPayload);
        Assert.Contains($"https://portal.example.test/projects/{_projectId:D}/ai-reviews/{sub.ReviewId:D}", createdTicketPayload);
        // Privacy guarantee: ticket NEVER contains FlaggedSnippet, Explanation or SuggestedFix.
        Assert.DoesNotContain(secretSnippet, createdTicketPayload);
        Assert.DoesNotContain(modelExplanation, createdTicketPayload);
        Assert.DoesNotContain(modelFix, createdTicketPayload);

        var updatedFinding = await _db.Set<AiReviewFinding>().AsNoTracking().SingleAsync(f => f.Id == sqli.Id);
        Assert.Equal("901", updatedFinding.WorkItemId);
        Assert.Equal($"{OrgUrl}/Security/_workitems/edit/901", updatedFinding.WorkItemUrl);

        // After delivery, duplicate still returns 409, and detail shows WorkItemStatus == "Created".
        Assert.Equal(HttpStatusCode.Conflict, (await reviewer.PostAsync($"/api/v1/ai-reviews/findings/{sqli.Id}/work-item", null)).StatusCode);
        var detailCreated = await reviewer.GetFromJsonAsync<ReviewDetail>($"/api/v1/ai-reviews/{sub.ReviewId}");
        Assert.Equal("Created", detailCreated!.Findings.Single(f => f.Finding.Id == sqli.Id).WorkItemStatus);
    }

    [Fact]
    public async Task ExplicitDevClaimAddsAiTriageWithoutGrantingAppSecAuthority()
    {
        var auth = _scope.ServiceProvider.GetRequiredService<IAuthorizationService>();
        var identity = new ClaimsIdentity("test");
        var user = new ClaimsPrincipal(identity);
        identity.AddClaim(new Claim(ClaimTypes.Role, AuthRoles.LicenseAuditor));
        Assert.False((await auth.AuthorizeAsync(user, AuthPolicies.RequireAiReviewTriage)).Succeeded);
        identity.AddClaim(new Claim(ClaimTypes.Role, AuthRoles.Dev));
        Assert.True((await auth.AuthorizeAsync(user, AuthPolicies.RequireAiReviewTriage)).Succeeded);
        Assert.False((await auth.AuthorizeAsync(user, AuthPolicies.RequireAppSecAuditor)).Succeeded);
        Assert.False(user.CanDecideAppSec());
        identity.AddClaim(new Claim(AuthClaimTypes.MustChangePassword, "true"));
        Assert.False((await auth.AuthorizeAsync(user, AuthPolicies.RequireAiReviewTriage)).Succeeded);
    }

    [Fact]
    public async Task DevCanReviewAcrossProjectsButOnlyAppSecRolesCanSetOrChangeAcceptedRisk()
    {
        await EnableProjectAsync();
        (await _admin.PutAsJsonAsync($"/api/v1/projects/{_secondProjectId}/ai-review/settings",
            new UpdateProjectAiReviewSettings(true, StoreFlaggedSnippets: true))).EnsureSuccessStatusCode();
        var now = DateTimeOffset.UtcNow;
        foreach (var project in new[] { _projectId, _secondProjectId })
        {
            var review = new AiReview { ProjectId = project, Status = "Completed", RequestedAt = now, PullRequestKey = "pr42" };
            var finding = new AiReviewFinding
            {
                ProjectId = project, FirstReviewId = review.Id, LastReviewId = review.Id,
                PullRequestKey = review.PullRequestKey, CreatedAt = now, Severity = "High", Confidence = "High",
                Category = "CodeSecurity", FlaggedSnippet = $"snippet-{project}", ContentExpiresAt = now.AddDays(1),
                Explanation = "explanation", SuggestedFix = "fix"
            };
            _db.AddRange(review, finding, new AiReviewFindingSighting
            {
                ReviewId = review.Id, FindingId = finding.Id, Severity = finding.Severity, Confidence = finding.Confidence
            });
        }
        await _db.SaveChangesAsync();

        const string queueUrl = "/api/v1/ai-reviews/findings";
        var queue = await _dev.GetFromJsonAsync<AiReviewFindingsQueueResponse>(queueUrl);
        Assert.Equal(2, queue!.Total);
        foreach (var project in new[] { _projectId, _secondProjectId })
        {
            var item = queue.Items.Single(i => i.ProjectId == project);
            var snippet = $"snippet-{project}";
            Assert.Equal(snippet, item.FlaggedSnippet);
            Assert.Equal("explanation", item.Explanation);
            Assert.Equal("fix", item.SuggestedFix);
            var detailUrl = $"/api/v1/ai-reviews/{item.FirstReviewId}";
            Assert.Contains(snippet, await _dev.GetStringAsync(detailUrl));
            Assert.DoesNotContain(snippet, await _licenseAuditor.GetStringAsync(detailUrl));
        }

        var id = queue.Items.Single(i => i.ProjectId == _secondProjectId).Id;
        Task<HttpResponseMessage> Change(HttpClient client, string status, string note) =>
            client.PatchAsJsonAsync($"{queueUrl}/{id}", new TriageAiReviewFindingRequest(status, note));
        foreach (var status in new[] { "Fixed", "Open" })
            (await Change(_dev, status, "Dev note")).EnsureSuccessStatusCode();
        Assert.Equal(HttpStatusCode.Forbidden, (await Change(_dev, "RiskAccepted", "Attempt")).StatusCode);
        Assert.Equal(2, await _db.AuditLogs.CountAsync(a => a.Action == "AiReviewFinding.Triaged"));

        using var auditor = MakeClient(AuthRoles.Auditor, "auditor@example.test");
        foreach (var reviewer in new[] { _appSec, auditor, _admin })
        {
            (await Change(reviewer, "RiskAccepted", "Approved")).EnsureSuccessStatusCode();
            var count = await _db.AuditLogs.CountAsync(a => a.Action == "AiReviewFinding.Triaged");
            foreach (var status in new[] { "RiskAccepted", "Open", "Confirmed", "FalsePositive", "Fixed" })
                Assert.Equal(HttpStatusCode.Forbidden, (await Change(_dev, status, "Overwrite")).StatusCode);
            var stored = await _db.Set<AiReviewFinding>().AsNoTracking().SingleAsync(f => f.Id == id);
            Assert.Equal("RiskAccepted", stored.TriageStatus);
            Assert.Equal("Approved", stored.TriageNote);
            Assert.Equal(reviewer.DefaultRequestHeaders.GetValues(AuthHeaders.DevUser).Single(), stored.TriagedBy);
            Assert.Equal(count, await _db.AuditLogs.CountAsync(a => a.Action == "AiReviewFinding.Triaged"));
            (await Change(reviewer, "Open", "Reassess")).EnsureSuccessStatusCode();
        }
    }

    [Fact]
    public async Task RepeatedPushesCountOnceInQueueAndPrecisionAndPreserveFalsePositiveTriage()
    {
        await EnableProjectAsync();

        for (var push = 1; push <= 5; push++)
        {
            var title = $"Repeated warning variant {push}";
            _llmRespond = _ => Task.FromResult(LlmAnswer(JsonSerializer.Serialize(new
            {
                findings = new object[]
                {
                    new { filePath = "src/Db.cs", startLine = 10 + push, endLine = 12 + push, title, category = "CodeSecurity", severity = "High", confidence = "High", cweId = "CWE-79" }
                }
            })));

            var sub = await SubmitAsync(MakeRequest($"sha0000{push}", prId: "99", diff: $"@@ -1,30 +1,30 @@\n+var x = {push};"));
            await WaitForReviewAsync(sub.ReviewId, "Completed");
        }

        // Reported by 5 pushes => exactly 1 finding row, 5 sightings, counted once in queue & precision.
        var beforeTriage = await _appSec.GetFromJsonAsync<AiReviewFindingsQueueResponse>("/api/v1/ai-reviews/findings");
        Assert.Equal(1, beforeTriage!.Total);
        var item = Assert.Single(beforeTriage.Items);
        Assert.Equal(5, item.SightingsCount);
        Assert.Equal(1, beforeTriage.Precision.TotalFindings);
        Assert.Equal(1, beforeTriage.Precision.OpenCount);
        Assert.Equal(5, beforeTriage.Precision.ReviewsCount);

        // Triage as FalsePositive.
        (await _appSec.PatchAsJsonAsync($"/api/v1/ai-reviews/findings/{item.Id}",
            new TriageAiReviewFindingRequest("FalsePositive", "Safe template encoding"))).EnsureSuccessStatusCode();

        // Push #6 (even with a newer model) reports the same problem -> stays FalsePositive and keeps first review's model!
        (await _admin.PutAsJsonAsync(AdminAiUrl + "/settings", _globalSettings with { Model = "model-v2" })).EnsureSuccessStatusCode();
        _llmRespond = _ => Task.FromResult(LlmAnswer(JsonSerializer.Serialize(new
        {
            findings = new object[]
            {
                new { filePath = "src/Db.cs", startLine = 16, endLine = 18, title = "Reworded on push 6", category = "CodeSecurity", severity = "High", confidence = "High", cweId = "CWE-79" }
            }
        })));

        var push6 = await SubmitAsync(MakeRequest("sha00006", prId: "99", diff: "@@ -1,30 +1,30 @@\n+var x = 6;"));
        await WaitForReviewAsync(push6.ReviewId, "Completed");

        var afterPush6 = await _appSec.GetFromJsonAsync<AiReviewFindingsQueueResponse>("/api/v1/ai-reviews/findings");
        Assert.Equal(1, afterPush6!.Total);
        var kept = Assert.Single(afterPush6.Items);
        Assert.Equal(item.Id, kept.Id);
        Assert.Equal("FalsePositive", kept.TriageStatus);
        Assert.Equal(6, kept.SightingsCount);
        Assert.Equal("model-v1", kept.Model);
        Assert.Equal(1, afterPush6.Precision.TotalFindings);
        Assert.Equal(1, afterPush6.Precision.FalsePositiveCount);
        Assert.Equal(0.0, afterPush6.Precision.PrecisionRate);
        Assert.Equal("model-v1", Assert.Single(afterPush6.Precision.ByModel).Model);
        Assert.Empty(afterPush6.Precision.FalsePositivePatterns);
    }

    private AiReviewFinding AddFinding(Guid projectId, string? pr, string status = "Open", int ageDays = 1)
    {
        var date = DateTimeOffset.UtcNow.AddDays(-ageDays);
        var review = new AiReview
        {
            ProjectId = projectId, RequestedAt = date, Status = "Completed", Model = "first-model",
            PullRequestId = pr, PullRequestKey = pr == null ? "branch:feature" : $"AzureDevOps:repo:{pr}"
        };
        var finding = new AiReviewFinding
        {
            ProjectId = projectId, FirstReviewId = review.Id, LastReviewId = review.Id, CreatedAt = date,
            PullRequestKey = review.PullRequestKey, Category = "CodeSecurity", CweId = "CWE-79",
            TriageStatus = status, ValidationOutcome = status is "Confirmed" or "FalsePositive" ? status : "Unknown"
        };
        _db.AddRange(review, finding);
        return finding;
    }

    [Fact]
    public async Task ValidationSurvivesRemediationAndReopeningAndCanBeCorrected()
    {
        const string url = "/api/v1/ai-reviews/findings";
        var finding = AddFinding(_projectId, "1");
        await _db.SaveChangesAsync();
        var path = $"{url}/{finding.Id}";
        async Task<AiReviewPrecisionSummary> Change(string status, string expected, string? outcome = null)
        {
            var response = await _dev.PatchAsJsonAsync(path, new TriageAiReviewFindingRequest(status, "reviewed", outcome));
            response.EnsureSuccessStatusCode();
            var item = await response.Content.ReadFromJsonAsync<AiReviewFindingQueueItem>();
            Assert.Equal(status, item!.TriageStatus);
            Assert.Equal(expected, item.ValidationOutcome);
            var queue = await _dev.GetFromJsonAsync<AiReviewFindingsQueueResponse>(url);
            Assert.Equal(expected, Assert.Single(queue!.Items).ValidationOutcome);
            var summary = queue.Precision;
            double? rate = expected switch { "Confirmed" => 1, "FalsePositive" => 0, _ => null };
            Assert.Equal(rate, summary.PrecisionRate);
            Assert.Equal(rate, Assert.Single(summary.ByProject).PrecisionRate);
            Assert.Equal(rate, Assert.Single(summary.ByModel).PrecisionRate);
            return summary;
        }

        Assert.Equal(1, (await Change("Fixed", "Unknown")).UnknownCount);
        await Change("Confirmed", "Confirmed");
        var fixedResult = await Change("Fixed", "Confirmed");
        Assert.Equal(1, fixedResult.FixedCount);
        Assert.Equal(1, fixedResult.ConfirmedCount);
        Assert.Equal(HttpStatusCode.BadRequest, (await _dev.PostAsync(path + "/work-item", null)).StatusCode);
        Assert.Equal(1, (await Change("Open", "Confirmed")).OpenCount);
        await Change("FalsePositive", "FalsePositive");
        await Change("Open", "Unknown");
        await Change("Fixed", "Confirmed", "Confirmed");
        await Change("Fixed", "Unknown", "Unknown");
        var audits = await _db.AuditLogs.Where(a => a.Action == "AiReviewFinding.Triaged").ToListAsync();
        Assert.Contains(audits, a =>
        {
            using var details = JsonDocument.Parse(a.DetailsJson!);
            return details.RootElement.GetProperty("previousOutcome").GetString() == "Confirmed" &&
                details.RootElement.GetProperty("newOutcome").GetString() == "FalsePositive";
        });
        foreach (var request in new[] { new TriageAiReviewFindingRequest("Confirmed", null, "Unknown"),
            new("Fixed", null, "FalsePositive"), new("Open", null, "Invalid"), new("FalsePositive", null, "Confirmed") })
            Assert.Equal(HttpStatusCode.BadRequest, (await _dev.PatchAsJsonAsync(path, request)).StatusCode);
        Assert.Equal(audits.Count, await _db.AuditLogs.CountAsync(a => a.Action == "AiReviewFinding.Triaged"));
    }

    [Fact]
    public async Task PatternsRequireDistinctPrsInOneProjectAndWindowAndNeverChangeGuidance()
    {
        const string url = "/api/v1/ai-reviews/findings";
        AddFinding(_projectId, "1", "FalsePositive");
        AddFinding(_projectId, "1", "FalsePositive");
        AddFinding(_projectId, null, "FalsePositive");
        AddFinding(_secondProjectId, "2", "FalsePositive");
        var later = AddFinding(_projectId, "3", "FalsePositive", 45);
        AddFinding(_projectId, "4", "FalsePositive").CweId = null;
        AddFinding(_projectId, "5", "FalsePositive").Category = "DependencyRisk";
        await _db.SaveChangesAsync();
        async Task<AiReviewFalsePositivePattern[]> Patterns(string query) =>
            (await _dev.GetFromJsonAsync<AiReviewFindingsQueueResponse>(url + query))!.Precision.FalsePositivePatterns;
        Assert.Empty(await Patterns("?days=30"));
        Assert.Empty(await Patterns($"?days=90&projectId={_secondProjectId}"));
        var pattern = Assert.Single(await Patterns("?days=90&status=Open"));
        Assert.Equal(new AiReviewFalsePositivePattern(_projectId, "Triage Project", "CodeSecurity", "CWE-79", 3, 2), pattern);
        (await _dev.PatchAsJsonAsync($"{url}/{later.Id}", new TriageAiReviewFindingRequest("Confirmed"))).EnsureSuccessStatusCode();
        Assert.Empty(await Patterns("?days=90"));
        Assert.Empty(await _db.Set<ProjectAiReviewGuidance>().ToListAsync());
    }

    [Fact]
    public async Task MigrationPreservesOnlyExplicitHistoricalVerdicts()
    {
        foreach (var status in new[] { "Open", "Fixed", "RiskAccepted", "Confirmed", "FalsePositive" })
            AddFinding(_projectId, status, status);
        await _db.SaveChangesAsync();
        var migrator = _db.GetService<IMigrator>();
        await migrator.MigrateAsync("20261229143048_AddAiReviewCoverage");
        await migrator.MigrateAsync();
        var rows = await _db.Set<AiReviewFinding>().AsNoTracking().ToListAsync();
        Assert.Equal(5, rows.Count);
        foreach (var row in rows)
            Assert.Equal(row.TriageStatus is "Confirmed" or "FalsePositive" ? row.TriageStatus : "Unknown", row.ValidationOutcome);
    }

    private HttpClient MakeClient(string role, string user)
    {
        var client = _app.CreateClient();
        client.DefaultRequestHeaders.Add(AuthHeaders.DevRole, role);
        client.DefaultRequestHeaders.Add(AuthHeaders.DevUser, user);
        return client;
    }

    private async Task EnableProjectAsync()
    {
        (await _admin.PutAsJsonAsync(AdminAiUrl + "/settings", _globalSettings)).EnsureSuccessStatusCode();
        (await _admin.PutAsJsonAsync(ProjectAiUrl, new UpdateProjectAiReviewSettings(
            Enabled: true,
            StoreFlaggedSnippets: true,
            DailyReviewLimit: 50))).EnsureSuccessStatusCode();
    }

    private static SubmitPrReviewRequest MakeRequest(string commitSha, string prId, string diff) =>
        new("AzureDevOps", "feature/triage", "main", commitSha,
            [new("src/Db.cs", "SecurityHotspot", diff), new("src/Log.cs", "General", diff)],
            PullRequestId: prId, RepositoryId: "repo-1");

    private async Task<SubmitPrReviewResponse> SubmitAsync(SubmitPrReviewRequest request)
    {
        var resp = await _pipeline.PostAsJsonAsync(PipelineUrl, request);
        Assert.True(resp.StatusCode is HttpStatusCode.Accepted or HttpStatusCode.OK, $"{resp.StatusCode}: {await resp.Content.ReadAsStringAsync()}");
        return (await resp.Content.ReadFromJsonAsync<SubmitPrReviewResponse>())!;
    }

    private async Task<AiReview> WaitForReviewAsync(Guid reviewId, string expectedStatus)
    {
        for (var i = 0; i < 150; i++)
        {
            var review = await _db.Set<AiReview>().AsNoTracking().SingleAsync(r => r.Id == reviewId);
            if (review.Status == expectedStatus) return review;
            if (review.Status is not ("Queued" or "Running")) Assert.Fail($"Unexpected status {review.Status} ({review.SkipOrErrorReason})");
            await Task.Delay(35);
        }
        throw new TimeoutException();
    }

    private static HttpResponseMessage LlmAnswer(string content = """{"findings":[]}""") =>
        new(HttpStatusCode.OK)
        {
            Content = JsonContent.Create(new
            {
                choices = new[] { new { finish_reason = "stop", message = new { content } } },
                usage = new { prompt_tokens = 25, completion_tokens = 15 }
            })
        };

    private async Task ExecuteSqlAsync(string sql)
    {
        await using var conn = new NpgsqlConnection(_connection);
        await conn.OpenAsync();
        await new NpgsqlCommand(sql, conn).ExecuteNonQueryAsync();
    }

    private async Task<string?> ScalarAsync(string sql)
    {
        await using var conn = new NpgsqlConnection(_connection);
        await conn.OpenAsync();
        return (await new NpgsqlCommand(sql, conn).ExecuteScalarAsync())?.ToString();
    }

    private sealed class LlmMockHandler(AiReviewTriageTests owner) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
            owner._llmRespond(request);
    }

    private sealed class AdoMockHandler(FakeAdoWorkItemServer server) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
            server.HandleAsync(request, ct);
    }

    private sealed class FakeAdoWorkItemServer
    {
        public ConcurrentBag<string> CreatedWorkItemBodies { get; } = [];

        public async Task<HttpResponseMessage> HandleAsync(HttpRequestMessage req, CancellationToken ct)
        {
            var uri = req.RequestUri!.AbsoluteUri;
            if (uri.Contains("/wiql", StringComparison.Ordinal))
            {
                return new(HttpStatusCode.OK) { Content = JsonContent.Create(new { workItems = Array.Empty<object>() }) };
            }

            if (uri.Contains("/workitems/$", StringComparison.Ordinal))
            {
                var body = await req.Content!.ReadAsStringAsync(ct);
                CreatedWorkItemBodies.Add(body);
                return new(HttpStatusCode.OK) { Content = JsonContent.Create(new { id = 901 }) };
            }

            return new(HttpStatusCode.NotFound);
        }
    }
}
