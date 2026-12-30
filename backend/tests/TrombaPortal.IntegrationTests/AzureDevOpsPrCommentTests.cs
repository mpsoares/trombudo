using System.Collections.Concurrent;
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
using TrombaPortal.Modules.Integrations.Contracts;
using TrombaPortal.Modules.Integrations.Services;
using TrombaPortal.Modules.Scanning.Reviews;
using Xunit;

namespace TrombaPortal.IntegrationTests;

public sealed class AzureDevOpsPrCommentTests(WebApplicationFactory<Program> root) : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private const string AdminAiUrl = "/api/v1/admin/ai-review";
    private const string PipelineUrl = "/api/v1/projects/test-ado-pr/pr-reviews";
    private const string OrgUrl = "https://dev.azure.test/myorg";
    private const string BoundProject = "SecurityProject";
    private const string BoundRepoId = "repo-bound-guid-123";
    private const string MyIdentityId = "11111111-1111-1111-1111-111111111111";
    private const string OtherIdentityId = "22222222-2222-2222-2222-222222222222";

    private readonly Guid _projectId = Guid.NewGuid();
    private string ProjectAiUrl => $"/api/v1/projects/{_projectId}/ai-review/settings";
    private readonly UpdateAiReviewSettings _globalSettings = new(true, "https://provider.invalid/v1", Model: "test-model", ApiKey: "fake-llm-key");

    private readonly string _schema = "adopr_" + Guid.NewGuid().ToString("N");
    private string _connection = null!;
    private WebApplicationFactory<Program> _app = null!;
    private IServiceScope _scope = null!;
    private TrombaDbContext _db = null!;
    private HttpClient _admin = null!;
    private HttpClient _pipeline = null!;

    private Func<HttpRequestMessage, Task<HttpResponseMessage>> _llmRespond = _ => Task.FromResult(LlmAnswer());
    private readonly FakeAdoPrServer _ado = new();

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
            builder.UseSetting("AiReview:QueueCapacity", "8");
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
        _admin = _app.CreateClient();
        _admin.DefaultRequestHeaders.Add(AuthHeaders.DevRole, AuthRoles.Admin);
        _admin.DefaultRequestHeaders.Add(AuthHeaders.DevUser, "admin@example.test");
        _pipeline = _app.CreateClient();
        _pipeline.DefaultRequestHeaders.Add(AuthHeaders.ApiKey, "ado-pr-key");

        _db.Add(new Project { Id = _projectId, Slug = "test-ado-pr", Name = "ADO PR Project" });
        _db.Add(new ApiKey
        {
            Id = Guid.NewGuid(),
            KeyHash = ApiKeyHasher.Hash("ado-pr-key"),
            KeyPrefix = "adop",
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

    [Fact]
    public async Task CompletedReviewEnqueuesUpgradedOutboxCreatesSummaryAndInlineAndUpdatesInPlaceWithoutDuplicates()
    {
        // Downgrade Destination column to an old rule (pre-AI-03) and re-run JobRunner.InitializeAsync to prove upgrade path.
        await ExecuteSqlAsync("""
            ALTER TABLE outbox_messages DROP COLUMN "Destination";
            ALTER TABLE outbox_messages ADD COLUMN "Destination" text GENERATED ALWAYS AS (
                CASE WHEN "EventType" = 'EmailReminder' THEN 'Email' ELSE 'Unsupported' END) STORED;
            """);
        using (var initScope = _app.Services.CreateScope())
        {
            await JobRunner.InitializeAsync(initScope.ServiceProvider.GetRequiredService<TrombaDbContext>(), CancellationToken.None);
        }

        await ConfigureAllAsync(maxInline: 2, minSeverity: "High", storeContent: true, prPat: "pr-only-pat-secret");

        // Verify PR PAT is encrypted, never returned, and used in preference to work-item PAT.
        var savedAdo = await _db.ProjectAzureDevOpsIntegrations.AsNoTracking().SingleAsync();
        Assert.StartsWith("dp:v1:", savedAdo.PrCommentPersonalAccessToken);
        var adoListJson = await _admin.GetStringAsync("/api/v1/integrations/azure-devops");
        Assert.Contains("\"hasPrCommentPat\":true", adoListJson);
        Assert.DoesNotContain("pr-only-pat-secret", adoListJson);

        // Return 3 High/Critical High-confidence findings + 1 Medium + 1 Low-confidence High.
        // Cap MaxInlineComments = 2 => only top 2 High-confidence findings get inline threads.
        _llmRespond = _ => Task.FromResult(LlmAnswer(JsonSerializer.Serialize(new
        {
            findings = new object[]
            {
                new { filePath = "src/Auth.cs", startLine = 10, endLine = 12, title = "SQL injection in login", category = "CodeSecurity", severity = "Critical", confidence = "High", cweId = "CWE-89", explanation = "Unsanitized SQL", suggestedFix = "Use parameters" },
                new { filePath = "src/Api.cs", startLine = 20, endLine = 22, title = "SSRF on outbound fetch", category = "CodeSecurity", severity = "High", confidence = "High", cweId = "CWE-918", explanation = "User URL fetched", suggestedFix = "Validate host" },
                new { filePath = "src/Crypto.cs", startLine = 30, endLine = 31, title = "Weak hash", category = "CodeSecurity", severity = "High", confidence = "High", cweId = "CWE-328", explanation = "MD5 used", suggestedFix = "Use SHA-256" },
                new { filePath = "src/View.cs", startLine = 40, endLine = 41, title = "Missing CSP", category = "CodeSecurity", severity = "Medium", confidence = "High", cweId = "CWE-693", explanation = "Header missing", suggestedFix = "Add CSP" },
                new { filePath = "src/Util.cs", startLine = 50, endLine = 51, title = "Possible path issue", category = "CodeSecurity", severity = "High", confidence = "Low", cweId = "CWE-22", explanation = "Uncertain", suggestedFix = "Check path" }
            }
        })));

        var first = await SubmitAsync(MakeRequest("commit11111", prId: "42", repoId: BoundRepoId));
        Assert.Empty(first.Warnings);
        await WaitForReviewAsync(first.ReviewId, "Completed");

        Assert.Equal("AzureDevOpsPrComment", await ScalarAsync("""
            SELECT "Destination" FROM outbox_messages WHERE "EventType" = 'AiPrReviewCompleted'
            """));

        var beforeDispatch = await _admin.GetFromJsonAsync<ReviewDetail>($"/api/v1/ai-reviews/{first.ReviewId}");
        Assert.Equal("Queued", beforeDispatch!.Review.PrCommentStatus);

        var dispatch1 = await DispatchOutboxAsync();
        Assert.Equal(1, dispatch1.Dispatched);

        // Auth used the dedicated PR comment PAT, not the work-item PAT.
        var expectedAuth = "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes(":pr-only-pat-secret"));
        Assert.All(_ado.RecordedAuthHeaders, h => Assert.Equal(expectedAuth, h));

        // URL targeted the bound project & repo.
        Assert.All(_ado.ThreadRequestUrls, u => Assert.Contains($"/{BoundProject}/_apis/git/repositories/{BoundRepoId}/pullRequests/42/", u));

        // 1 summary thread + 2 capped inline threads (Critical CWE-89 and High CWE-918).
        Assert.Equal(3, _ado.Threads.Count);
        var summaryThread = Assert.Single(_ado.Threads, t => t.Comments[0].Content.StartsWith(AzureDevOpsPrCommentPoster.SummaryMarker, StringComparison.Ordinal));
        Assert.Contains("commit11", summaryThread.Comments[0].Content);
        Assert.Contains("5", summaryThread.Comments[0].Content);
        Assert.Contains($"https://portal.example.test/projects/{_projectId:D}/ai-reviews/{first.ReviewId:D}", summaryThread.Comments[0].Content);

        var inlineThreads = _ado.Threads.Where(t => t.Id != summaryThread.Id).ToList();
        Assert.Equal(2, inlineThreads.Count);
        Assert.Contains(inlineThreads, t => t.FilePath == "/src/Auth.cs" && t.Comments[0].Content.Contains("Unsanitized SQL"));
        Assert.Contains(inlineThreads, t => t.FilePath == "/src/Api.cs" && t.Comments[0].Content.Contains("User URL fetched"));

        var afterDispatch = await _admin.GetFromJsonAsync<ReviewDetail>($"/api/v1/ai-reviews/{first.ReviewId}");
        Assert.Equal("Delivered", afterDispatch!.Review.PrCommentStatus);

        // Push 2: same 2 top findings with reworded titles and slightly shifted lines.
        _llmRespond = _ => Task.FromResult(LlmAnswer(JsonSerializer.Serialize(new
        {
            findings = new object[]
            {
                new { filePath = "src/Auth.cs", startLine = 12, endLine = 14, title = "Reworded SQL injection title", category = "CodeSecurity", severity = "Critical", confidence = "High", cweId = "CWE-89", explanation = "Still unsanitized", suggestedFix = "Use parameters" },
                new { filePath = "src/Api.cs", startLine = 21, endLine = 23, title = "Reworded SSRF title", category = "CodeSecurity", severity = "High", confidence = "High", cweId = "CWE-918", explanation = "Still SSRF", suggestedFix = "Validate host" }
            }
        })));

        var second = await SubmitAsync(MakeRequest("commit22222", prId: "42", repoId: BoundRepoId, diffSuffix: "// push 2"));
        await WaitForReviewAsync(second.ReviewId, "Completed");

        var dispatch2 = await DispatchOutboxAsync();
        Assert.Equal(1, dispatch2.Dispatched);

        // Still 3 threads total: summary updated in place, no duplicate inline threads added for known findings.
        Assert.Equal(3, _ado.Threads.Count);
        Assert.Contains("commit22", summaryThread.Comments[0].Content);
        Assert.Contains("Reworded SQL injection title", summaryThread.Comments[0].Content);
        Assert.Contains($"/ai-reviews/{second.ReviewId:D}", summaryThread.Comments[0].Content);
    }

    [Fact]
    public async Task ZeroFindingsAndFailedReviewsRespectExistingThreadsAndSkippedCounts()
    {
        await ConfigureAllAsync(maxInline: 5, minSeverity: "High", storeContent: false);

        // PR #100 with zero findings and no prior thread => posts nothing.
        _llmRespond = _ => Task.FromResult(LlmAnswer("""{"findings":[]}"""));
        var cleanFirst = await SubmitAsync(MakeRequest("aaaa1111", prId: "100", repoId: BoundRepoId, skippedByBudget: 2));
        await WaitForReviewAsync(cleanFirst.ReviewId, "Completed");
        await DispatchOutboxAsync();
        Assert.Empty(_ado.Threads);

        // Push 2 on PR #100 finds a High issue => creates summary + 1 inline thread (MetadataOnly => no explanation).
        _llmRespond = _ => Task.FromResult(LlmAnswer(JsonSerializer.Serialize(new
        {
            findings = new object[]
            {
                new { filePath = "src/Auth.cs", startLine = 10, endLine = 11, title = "Broken access check", category = "CodeSecurity", severity = "High", confidence = "High", cweId = "CWE-862", explanation = "Secret code quote", suggestedFix = "Fix check" }
            }
        })));
        var withIssue = await SubmitAsync(MakeRequest("bbbb2222", prId: "100", repoId: BoundRepoId, diffSuffix: "// issue"));
        await WaitForReviewAsync(withIssue.ReviewId, "Completed");
        await DispatchOutboxAsync();
        Assert.Equal(2, _ado.Threads.Count);
        var inline = Assert.Single(_ado.Threads, t => t.FilePath == "/src/Auth.cs");
        Assert.DoesNotContain("Secret code quote", inline.Comments[0].Content);

        // Push 3 on PR #100 has zero findings with 3 skipped files => updates existing summary thread.
        _llmRespond = _ => Task.FromResult(LlmAnswer("""{"findings":[]}"""));
        var cleared = await SubmitAsync(MakeRequest("cccc3333", prId: "100", repoId: BoundRepoId, diffSuffix: "// clean", skippedByBudget: 3));
        await WaitForReviewAsync(cleared.ReviewId, "Completed");
        await DispatchOutboxAsync();
        var summary = Assert.Single(_ado.Threads, t => t.Comments[0].Content.StartsWith(AzureDevOpsPrCommentPoster.SummaryMarker, StringComparison.Ordinal));
        Assert.Contains("No findings in the review of `cccc3333`", summary.Comments[0].Content);
        Assert.Contains("Partial coverage", summary.Comments[0].Content);
        Assert.Contains("Eligible: unknown", summary.Comments[0].Content);
        Assert.Contains("Files skipped by budget: 3", summary.Comments[0].Content);

        // Push 4 on PR #100 fails => updates existing summary thread.
        _llmRespond = _ => Task.FromResult(LlmAnswer("not-json"));
        var failed = await SubmitAsync(MakeRequest("dddd4444", prId: "100", repoId: BoundRepoId, diffSuffix: "// fail"));
        await WaitForReviewAsync(failed.ReviewId, "Failed");
        await DispatchOutboxAsync();
        Assert.Contains("review of `dddd4444` failed", summary.Comments[0].Content);
        Assert.Contains("No completed review", summary.Comments[0].Content);
        Assert.Contains("Files reviewed: 0", summary.Comments[0].Content);
        Assert.Contains("invalid\\_model\\_output", summary.Comments[0].Content);
    }

    [Fact]
    public async Task RepositoryBindingEnforcedOnSettingsAndSubmission()
    {
        await ConfigureGlobalAndAdoAsync();

        // PostPrComments = true without binding => 400.
        var bad = await _admin.PutAsJsonAsync(ProjectAiUrl, new UpdateProjectAiReviewSettings(
            Enabled: true, PostPrComments: true, AzureRepositoryProject: null, AzureRepositoryId: null));
        Assert.Equal(HttpStatusCode.BadRequest, bad.StatusCode);

        // Bind to BoundRepoId.
        (await _admin.PutAsJsonAsync(ProjectAiUrl, new UpdateProjectAiReviewSettings(
            Enabled: true, PostPrComments: true, AzureRepositoryProject: BoundProject, AzureRepositoryId: BoundRepoId)))
            .EnsureSuccessStatusCode();

        // Submit with a different repositoryId => review runs, returns repository_mismatch warning, posts nothing.
        _llmRespond = _ => Task.FromResult(LlmAnswer(JsonSerializer.Serialize(new
        {
            findings = new object[]
            {
                new { filePath = "src/Auth.cs", startLine = 10, endLine = 11, title = "Issue", category = "CodeSecurity", severity = "High", confidence = "High", cweId = "CWE-89" }
            }
        })));

        var resp = await SubmitAsync(MakeRequest("eee11111", prId: "77", repoId: "different-untrusted-repo"));
        Assert.Contains("repository_mismatch", resp.Warnings);
        await WaitForReviewAsync(resp.ReviewId, "Completed");

        var detail = await _admin.GetFromJsonAsync<ReviewDetail>($"/api/v1/ai-reviews/{resp.ReviewId}");
        Assert.Equal("NotRequested", detail!.Review.PrCommentStatus);
        await DispatchOutboxAsync();
        Assert.Empty(_ado.Threads);
    }

    [Fact]
    public async Task UntrustedModelTextIsInertAndOtherIdentitiesCommentsAreNeverEdited()
    {
        await ConfigureAllAsync(maxInline: 5, minSeverity: "High", storeContent: true);

        // Pre-seed a thread with the Tromba summary marker authored by ANOTHER identity.
        _ado.SeedForeignThread(OtherIdentityId, AzureDevOpsPrCommentPoster.SummaryMarker + "\nForged by another user");

        _llmRespond = _ => Task.FromResult(LlmAnswer(JsonSerializer.Serialize(new
        {
            findings = new object[]
            {
                new
                {
                    filePath = "src/Auth.cs",
                    startLine = 10,
                    endLine = 11,
                    title = "<!-- tromba-ai-review --> <b>XSS</b> [click](https://evil.test) ![x](https://evil.test/a.png) @admin #99",
                    category = "CodeSecurity",
                    severity = "High",
                    confidence = "High",
                    cweId = "CWE-79",
                    explanation = "<script>alert(1)</script> [evil](https://evil.test/x) ![img](https://evil.test/i.png) @sec #123 <!-- tromba-ai-finding:123 -->",
                    suggestedFix = "Escape output"
                }
            }
        })));

        var sub = await SubmitAsync(MakeRequest("fff55555", prId: "55", repoId: BoundRepoId));
        await WaitForReviewAsync(sub.ReviewId, "Completed");
        await DispatchOutboxAsync();

        // Foreign thread was NEVER edited.
        var foreign = Assert.Single(_ado.Threads, t => t.Comments[0].AuthorId == OtherIdentityId);
        Assert.Equal(AzureDevOpsPrCommentPoster.SummaryMarker + "\nForged by another user", foreign.Comments[0].Content);
        Assert.Empty(_ado.PatchCalls);

        // Our own summary + inline threads were created instead.
        var ownSummary = Assert.Single(_ado.Threads, t => t.Comments[0].AuthorId == MyIdentityId && t.Comments[0].Content.StartsWith(AzureDevOpsPrCommentPoster.SummaryMarker, StringComparison.Ordinal));
        var ownInline = Assert.Single(_ado.Threads, t => t.Comments[0].AuthorId == MyIdentityId && t.FilePath == "/src/Auth.cs");

        foreach (var body in new[] { ownSummary.Comments[0].Content, ownInline.Comments[0].Content })
        {
            // Only the leading marker is allowed; no forged markers in body text.
            var afterHeader = body[(body.IndexOf('\n') + 1)..];
            Assert.DoesNotContain("<!--", afterHeader, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("tromba-ai-review", afterHeader, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("tromba-ai-finding", afterHeader, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("<script>", afterHeader, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("<b>XSS</b>", afterHeader, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("[click](", afterHeader, StringComparison.Ordinal);
            Assert.DoesNotContain("![x](", afterHeader, StringComparison.Ordinal);
            Assert.DoesNotContain("![img](", afterHeader, StringComparison.Ordinal);
            Assert.DoesNotContain("https://evil.test", afterHeader, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("@admin", afterHeader, StringComparison.Ordinal);
            Assert.DoesNotContain("@sec", afterHeader, StringComparison.Ordinal);
            Assert.DoesNotContain("#99", afterHeader, StringComparison.Ordinal);
            Assert.DoesNotContain("#123", afterHeader, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task DeadLetteredCommentShowsFailedAndBecomesDeliveredAfterRetry()
    {
        await ConfigureAllAsync(maxInline: 5, minSeverity: "High", storeContent: false);

        _llmRespond = _ => Task.FromResult(LlmAnswer(JsonSerializer.Serialize(new
        {
            findings = new object[]
            {
                new { filePath = "src/Auth.cs", startLine = 10, endLine = 11, title = "Auth flaw", category = "CodeSecurity", severity = "High", confidence = "High", cweId = "CWE-287" }
            }
        })));

        // Force 403 Forbidden from Azure DevOps -> immediate DeadLetter.
        _ado.FailWithStatus = HttpStatusCode.Forbidden;

        var sub = await SubmitAsync(MakeRequest("dead1234", prId: "88", repoId: BoundRepoId));
        await WaitForReviewAsync(sub.ReviewId, "Completed");

        var firstDispatch = await DispatchOutboxAsync();
        Assert.Equal(1, firstDispatch.Failed);

        var detailFailed = await _admin.GetFromJsonAsync<ReviewDetail>($"/api/v1/ai-reviews/{sub.ReviewId}");
        Assert.Equal("Failed", detailFailed!.Review.PrCommentStatus);

        var listFailed = await _admin.GetFromJsonAsync<ReviewPage>($"/api/v1/projects/{_projectId}/ai-reviews");
        Assert.Equal("Failed", listFailed!.Items.Single(r => r.Id == sub.ReviewId).PrCommentStatus);

        var deadLetters = await _admin.GetFromJsonAsync<DeadLetterPage>("/api/v1/admin/outbox/dead-letter");
        var dead = Assert.Single(deadLetters!.Items, d => d.Destination == "AzureDevOpsPrComment");

        // Fix permissions, retry via admin endpoint, and dispatch again.
        _ado.FailWithStatus = null;
        var retryResp = await _admin.PostAsync($"/api/v1/admin/outbox/{dead.Id}/retry", null);
        Assert.Equal(HttpStatusCode.Accepted, retryResp.StatusCode);

        var detailQueued = await _admin.GetFromJsonAsync<ReviewDetail>($"/api/v1/ai-reviews/{sub.ReviewId}");
        Assert.Equal("Queued", detailQueued!.Review.PrCommentStatus);

        var secondDispatch = await DispatchOutboxAsync();
        Assert.Equal(1, secondDispatch.Dispatched);

        var detailDelivered = await _admin.GetFromJsonAsync<ReviewDetail>($"/api/v1/ai-reviews/{sub.ReviewId}");
        Assert.Equal("Delivered", detailDelivered!.Review.PrCommentStatus);
        Assert.Equal(2, _ado.Threads.Count);
    }

    [Fact]
    public async Task ChangingOrganizationUrlRequiresReenteringPrCommentPatOrClearingIt()
    {
        await ConfigureGlobalAndAdoAsync(prPat: "dedicated-pr-pat");

        var changedWithoutPrPat = new UpsertAzureDevOpsIntegrationRequest(
            ProjectId: null,
            Enabled: true,
            OrganizationUrl: "https://dev.azure.test/otherorg",
            AzureProject: BoundProject,
            PersonalAccessToken: "new-work-pat",
            PrCommentPersonalAccessToken: null,
            ClearPrCommentPersonalAccessToken: false);

        var rejected = await _admin.PutAsJsonAsync("/api/v1/integrations/azure-devops", changedWithoutPrPat);
        Assert.Equal(HttpStatusCode.BadRequest, rejected.StatusCode);

        // Clearing PR PAT while changing Org URL succeeds.
        var cleared = await _admin.PutAsJsonAsync("/api/v1/integrations/azure-devops",
            changedWithoutPrPat with { ClearPrCommentPersonalAccessToken = true });
        cleared.EnsureSuccessStatusCode();
        using var doc = JsonDocument.Parse(await cleared.Content.ReadAsStringAsync());
        Assert.False(doc.RootElement.GetProperty("hasPrCommentPat").GetBoolean());
    }

    [Fact]
    public async Task FalsePositivesAreExcludedAndLateDeliveryRendersNewestReviewOnly()
    {
        await ConfigureAllAsync(maxInline: 5, minSeverity: "High", storeContent: false);

        // Push 1 finds 2 High issues (do NOT dispatch outbox yet).
        _llmRespond = _ => Task.FromResult(LlmAnswer(JsonSerializer.Serialize(new
        {
            findings = new object[]
            {
                new { filePath = "src/Auth.cs", startLine = 10, endLine = 11, title = "Issue Alpha", category = "CodeSecurity", severity = "High", confidence = "High", cweId = "CWE-89" },
                new { filePath = "src/Api.cs", startLine = 20, endLine = 21, title = "Issue Beta", category = "CodeSecurity", severity = "High", confidence = "High", cweId = "CWE-918" }
            }
        })));
        var first = await SubmitAsync(MakeRequest("1111aaaa", prId: "64", repoId: BoundRepoId));
        await WaitForReviewAsync(first.ReviewId, "Completed");

        // Mark Issue Alpha as FalsePositive before push 2.
        var alpha = await _db.Set<AiReviewFinding>().SingleAsync(f => f.CweId == "CWE-89");
        alpha.TriageStatus = "FalsePositive";
        await _db.SaveChangesAsync();

        // Push 2 reports the same 2 issues on a newer commit; now dispatch BOTH queued outbox rows.
        var second = await SubmitAsync(MakeRequest("2222bbbb", prId: "64", repoId: BoundRepoId, diffSuffix: "// newer"));
        await WaitForReviewAsync(second.ReviewId, "Completed");

        var dispatch = await DispatchOutboxAsync();
        Assert.Equal(2, dispatch.Dispatched);

        // Summary reflects newest commit (2222bbbb), excludes FalsePositive (Issue Alpha), and only posts inline for Issue Beta.
        var summary = Assert.Single(_ado.Threads, t => t.Comments[0].Content.StartsWith(AzureDevOpsPrCommentPoster.SummaryMarker, StringComparison.Ordinal));
        Assert.Contains("2222bbbb", summary.Comments[0].Content);
        Assert.DoesNotContain("1111aaaa", summary.Comments[0].Content);
        Assert.DoesNotContain("Issue Alpha", summary.Comments[0].Content);
        Assert.Contains("Issue Beta", summary.Comments[0].Content);
        Assert.Equal(2, _ado.Threads.Count); // 1 summary + 1 inline (Issue Beta only)
        Assert.Contains(_ado.Threads, t => t.FilePath == "/src/Api.cs");
    }

    private async Task ConfigureGlobalAndAdoAsync(bool storeContent = false, string? prPat = null)
    {
        (await _admin.PutAsJsonAsync(AdminAiUrl + "/settings", _globalSettings with
        {
            SnippetRetentionMode = storeContent ? "FlaggedSnippets" : "MetadataOnly"
        })).EnsureSuccessStatusCode();

        (await _admin.PutAsJsonAsync("/api/v1/integrations/azure-devops", new UpsertAzureDevOpsIntegrationRequest(
            ProjectId: null,
            Enabled: true,
            OrganizationUrl: OrgUrl,
            AzureProject: BoundProject,
            PersonalAccessToken: "work-item-pat",
            PrCommentPersonalAccessToken: prPat))).EnsureSuccessStatusCode();
    }

    private async Task ConfigureAllAsync(int maxInline, string minSeverity, bool storeContent, string? prPat = null)
    {
        await ConfigureGlobalAndAdoAsync(storeContent, prPat);
        (await _admin.PutAsJsonAsync(ProjectAiUrl, new UpdateProjectAiReviewSettings(
            Enabled: true,
            StoreFlaggedSnippets: storeContent,
            PostPrComments: true,
            AzureRepositoryProject: BoundProject,
            AzureRepositoryId: BoundRepoId,
            MinInlineCommentSeverity: minSeverity,
            MaxInlineComments: maxInline))).EnsureSuccessStatusCode();
    }

    private static SubmitPrReviewRequest MakeRequest(string commitSha, string prId, string repoId, string diffSuffix = "", int skippedByBudget = 0) =>
        new(
            Provider: "AzureDevOps",
            SourceBranch: "feature/test",
            TargetBranch: "main",
            CommitSha: commitSha,
            Files:
            [
                new("src/Auth.cs", "SecurityHotspot", "@@ -1,30 +1,30 @@\n+var a = 1;" + diffSuffix),
                new("src/Api.cs", "SecurityHotspot", "@@ -1,30 +1,30 @@\n+var b = 2;" + diffSuffix),
                new("src/Crypto.cs", "SecurityHotspot", "@@ -1,40 +1,40 @@\n+var c = 3;" + diffSuffix),
                new("src/View.cs", "General", "@@ -1,50 +1,50 @@\n+var d = 4;" + diffSuffix),
                new("src/Util.cs", "General", "@@ -1,60 +1,60 @@\n+var e = 5;" + diffSuffix)
            ],
            PullRequestId: prId,
            RepositoryId: repoId,
            FilesSkippedByBudget: skippedByBudget);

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

    private async Task<OutboxDispatchResponse> DispatchOutboxAsync()
    {
        var resp = await _admin.PostAsync("/api/v1/integrations/outbox/dispatch", null);
        resp.EnsureSuccessStatusCode();
        return (await resp.Content.ReadFromJsonAsync<OutboxDispatchResponse>())!;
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

    private sealed class LlmMockHandler(AzureDevOpsPrCommentTests owner) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
            owner._llmRespond(request);
    }

    private sealed class AdoMockHandler(FakeAdoPrServer server) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
            server.HandleAsync(request, ct);
    }

    private sealed class FakeAdoPrServer
    {
        private int _nextThreadId = 1;
        public HttpStatusCode? FailWithStatus { get; set; }
        public List<FakeThread> Threads { get; } = [];
        public ConcurrentBag<string> RecordedAuthHeaders { get; } = [];
        public ConcurrentBag<string> ThreadRequestUrls { get; } = [];
        public List<string> PatchCalls { get; } = [];

        public void SeedForeignThread(string authorId, string content)
        {
            Threads.Add(new FakeThread(_nextThreadId++, null, [new FakeComment(1, authorId, content)]));
        }

        public async Task<HttpResponseMessage> HandleAsync(HttpRequestMessage req, CancellationToken ct)
        {
            if (req.Headers.Authorization is { } auth)
                RecordedAuthHeaders.Add($"{auth.Scheme} {auth.Parameter}");

            if (FailWithStatus is { } status)
                return new HttpResponseMessage(status);

            var uri = req.RequestUri!.AbsoluteUri;
            if (uri.Contains("/_apis/connectionData", StringComparison.Ordinal))
            {
                return JsonResponse(new { authenticatedUser = new { id = MyIdentityId } });
            }

            if (uri.Contains("/threads", StringComparison.Ordinal))
            {
                ThreadRequestUrls.Add(uri);
                if (req.Method == HttpMethod.Get)
                {
                    return JsonResponse(new
                    {
                        value = Threads.Select(t => new
                        {
                            id = t.Id,
                            isDeleted = false,
                            status = "active",
                            comments = t.Comments.Select(c => new
                            {
                                id = c.Id,
                                isDeleted = false,
                                content = c.Content,
                                author = new { id = c.AuthorId }
                            })
                        })
                    });
                }

                var raw = await req.Content!.ReadAsStringAsync(ct);
                using var doc = JsonDocument.Parse(raw);

                if (req.Method == HttpMethod.Post)
                {
                    var content = doc.RootElement.GetProperty("comments")[0].GetProperty("content").GetString()!;
                    string? filePath = null;
                    if (doc.RootElement.TryGetProperty("threadContext", out var ctx)
                        && ctx.TryGetProperty("filePath", out var fp))
                    {
                        filePath = fp.GetString();
                    }
                    var thread = new FakeThread(_nextThreadId++, filePath, [new FakeComment(1, MyIdentityId, content)]);
                    Threads.Add(thread);
                    return JsonResponse(new { id = thread.Id });
                }

                if (req.Method == HttpMethod.Patch)
                {
                    PatchCalls.Add(uri);
                    var content = doc.RootElement.GetProperty("content").GetString()!;
                    var parts = req.RequestUri.AbsolutePath.Split('/');
                    var tid = int.Parse(parts[^3]);
                    var cid = int.Parse(parts[^1]);
                    var thread = Threads.Single(t => t.Id == tid);
                    var comment = thread.Comments.Single(c => c.Id == cid);
                    comment.Content = content;
                    return JsonResponse(new { id = comment.Id, content });
                }
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        }

        private static HttpResponseMessage JsonResponse(object payload) =>
            new(HttpStatusCode.OK) { Content = JsonContent.Create(payload) };

        public sealed record FakeThread(int Id, string? FilePath, List<FakeComment> Comments);
        public sealed class FakeComment(int id, string authorId, string content)
        {
            public int Id { get; } = id;
            public string AuthorId { get; } = authorId;
            public string Content { get; set; } = content;
        }
    }
}
