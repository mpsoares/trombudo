using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using TrombaPortal.Api.Auth;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Scanning.AiFix;
using TrombaPortal.Modules.Scanning.Reviews;
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>AI-14: PAT-only AI Fix gateway, all three modes, redaction, revision-aware findings, Admin budgets and separate usage.</summary>
public sealed class AiFixEndpointsTests(WebApplicationFactory<Program> root)
    : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private const string SameOrigin = "http://localhost";
    private const string Password = "correct-horse-battery-1";
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly string _schema = "aifix_" + Guid.NewGuid().ToString("N");
    private string _connection = null!;
    private WebApplicationFactory<Program> _app = null!;
    private IServiceScope _scope = null!;
    private TrombaDbContext _db = null!;
    private readonly ConcurrentQueue<string> _calls = new();
    private Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> _respond = (_, _) => Task.FromResult(OkAnswer());

    public async Task InitializeAsync()
    {
        using var scope = root.Services.CreateScope();
        _connection = new NpgsqlConnectionStringBuilder(
                scope.ServiceProvider.GetRequiredService<TrombaDbContext>().Database.GetConnectionString())
            { SearchPath = _schema, Pooling = false }.ConnectionString;
        await ExecuteSqlAsync($"CREATE SCHEMA {_schema}");

        _app = root.WithWebHostBuilder(builder =>
        {
            builder.UseEnvironment("Development");
            builder.UseSetting("ConnectionStrings:DefaultConnection", _connection);
            builder.UseSetting("Database:AutoMigrate", "true");
            builder.UseSetting("AUTH_MODE", "Local");
            builder.UseSetting("Auth:CookieSecure", "false");
            builder.UseSetting("Auth:EnableDevAuth", "false");
            builder.UseSetting("AiReview:RequestTimeoutSeconds", "5");
            builder.ConfigureServices(services =>
                services.AddHttpClient("AiReview").ConfigurePrimaryHttpMessageHandler(() => new MockHandler(this)));
        });

        _scope = _app.Services.CreateScope();
        _db = _scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
    }

    public async Task DisposeAsync()
    {
        _scope.Dispose();
        await _app.DisposeAsync();
        await ExecuteSqlAsync($"DROP SCHEMA {_schema} CASCADE");
    }

    [Fact]
    public async Task AuthPolicy_RequiresEligiblePat_AndRejectsSessionsPipelineKeysDevAndLicenseAuditor()
    {
        var adminId = await SeedUserAsync("admin@fix.test", UserRole.Admin, monthlyBudget: 500_000);
        var devId = await SeedUserAsync("dev@fix.test", UserRole.Dev, monthlyBudget: 500_000);
        var licId = await SeedUserAsync("lic@fix.test", UserRole.LicenseAuditor, monthlyBudget: 500_000);
        var projectId = await SeedProjectAsync("demo-fix");

        var devPat = await SeedPatAsync(devId);
        var licPat = await SeedPatAsync(licId);
        var apiKey = await SeedPipelineKeyAsync(projectId);

        // Local cookie session is rejected with 403 on all three CLI routes.
        using var adminSession = _app.CreateClient();
        await LoginOkAsync(adminSession, "admin@fix.test");
        Assert.Equal(HttpStatusCode.Forbidden, (await adminSession.GetAsync("/api/v1/ai-fix/budget")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await adminSession.GetAsync("/api/v1/projects/demo-fix/ai-fix/findings")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await PostJsonAsync(adminSession, "/api/v1/ai-fix/propose", SampleLocalScan(), SameOrigin)).StatusCode);

        // Pipeline API key is rejected with 403.
        using var pipeClient = _app.CreateClient();
        pipeClient.DefaultRequestHeaders.Add(AuthHeaders.ApiKey, apiKey);
        Assert.Equal(HttpStatusCode.Forbidden, (await pipeClient.GetAsync("/api/v1/ai-fix/budget")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await pipeClient.GetAsync("/api/v1/projects/demo-fix/ai-fix/findings")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await PostJsonAsync(pipeClient, "/api/v1/ai-fix/propose", SampleLocalScan())).StatusCode);

        // LicenseAuditor PAT is rejected with 403.
        using var licClient = PatClient(licPat);
        Assert.Equal(HttpStatusCode.Forbidden, (await licClient.GetAsync("/api/v1/ai-fix/budget")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await licClient.GetAsync("/api/v1/projects/demo-fix/ai-fix/findings")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await PostJsonAsync(licClient, "/api/v1/ai-fix/propose", SampleLocalScan())).StatusCode);

        // Missing or bogus PAT returns 401.
        using var anon = _app.CreateClient();
        Assert.Equal(HttpStatusCode.Unauthorized, (await anon.GetAsync("/api/v1/ai-fix/budget")).StatusCode);
        using var badPat = PatClient("tromba_pat_" + new string('x', 43));
        Assert.Equal(HttpStatusCode.Unauthorized, (await badPat.GetAsync("/api/v1/ai-fix/budget")).StatusCode);

        // Eligible Dev PAT succeeds on budget (zero-budget preflight) and findings.
        using var devClient = PatClient(devPat);
        var budgetRes = await devClient.GetAsync("/api/v1/ai-fix/budget");
        Assert.Equal(HttpStatusCode.OK, budgetRes.StatusCode);
        var budget = await budgetRes.Content.ReadFromJsonAsync<AiFixBudgetResponse>(Json);
        Assert.NotNull(budget);
        Assert.False(budget.Configured);
        Assert.False(budget.HasBudget);

        // Unconfigured provider returns 403 ai_fix_unconfigured without calling provider.
        var unconfRes = await PostJsonAsync(devClient, "/api/v1/ai-fix/propose", SampleLocalScan());
        Assert.Equal(HttpStatusCode.Forbidden, unconfRes.StatusCode);
        Assert.Equal("ai_fix_unconfigured", await ProblemCodeAsync(unconfRes));
        Assert.Empty(_calls);

        // Configure provider with global AiFixMonthlyTokenLimit = 0 -> 403 ai_fix_no_budget without calling provider.
        await ConfigureProviderAsync(adminSession, globalAiFixLimit: 0, reviewEnabled: false);
        var noBudgetRes = await PostJsonAsync(devClient, "/api/v1/ai-fix/propose", SampleLocalScan());
        Assert.Equal(HttpStatusCode.Forbidden, noBudgetRes.StatusCode);
        Assert.Equal("ai_fix_no_budget", await ProblemCodeAsync(noBudgetRes));
        Assert.Empty(_calls);

        // Dev header auth mode is also rejected with 403 on AI Fix routes.
        await using var devModeApp = root.WithWebHostBuilder(b =>
        {
            b.UseEnvironment("Development");
            b.UseSetting("ConnectionStrings:DefaultConnection", _connection);
            b.UseSetting("Database:AutoMigrate", "false");
            b.UseSetting("AUTH_MODE", "Dev");
            b.UseSetting("Auth:EnableDevAuth", "true");
        });
        using var devHeaderClient = devModeApp.CreateClient();
        devHeaderClient.DefaultRequestHeaders.Add(AuthHeaders.DevRole, AuthRoles.Admin);
        Assert.Equal(HttpStatusCode.Forbidden, (await devHeaderClient.GetAsync("/api/v1/ai-fix/budget")).StatusCode);
        _ = adminId;
    }

    [Fact]
    public async Task AllThreeModes_Redaction_Validation_Errors_AndMetadataOnlyStorage()
    {
        await SeedUserAsync("admin@fix.test", UserRole.Admin);
        var devId = await SeedUserAsync("dev@fix.test", UserRole.Dev, monthlyBudget: 500_000, dailyLimit: 50);
        var projectId = await SeedProjectAsync("payments-api");
        var findingId = await SeedReviewFindingAsync(projectId, "feature/fix", "sha111", "src/Auth.cs", 12, 16, "Open", storeContent: false);

        using var adminSession = _app.CreateClient();
        await LoginOkAsync(adminSession, "admin@fix.test");
        // Notice CI reviewEnabled = false: AI Fix works independently of CI review toggle!
        await ConfigureProviderAsync(adminSession, globalAiFixLimit: 2_000_000, reviewEnabled: false, aiFixModel: "coder-v1");

        var devPat = await SeedPatAsync(devId);
        using var devClient = PatClient(devPat);

        // 1. UpgradeRepair with embedded secret -> scrubbed in prompt & output; metadata only in DB.
        const string fakeSecret = "ghp_1234567890abcdef1234567890abcdef1234";
        _respond = (_, _) => Task.FromResult(OkAnswer(
            $$"""{"patches":[{"path":"src/Reader.cs","search":"JsonConvert.Old()","replace":"JsonConvert.New() // {{fakeSecret}}","rationale":"Migrated API"}],"findings":[]}""",
            promptTokens: 300, completionTokens: 80));

        var upgradeReq = new AiFixProposeRequest(
            "payments-api",
            AiFixMode.UpgradeRepair,
            [new("src/Reader.cs", 10, $"var key = \"{fakeSecret}\";\nJsonConvert.Old();")],
            Upgrades: [new("nuget", "Newtonsoft.Json", "12.0.3", "13.0.3")],
            Diagnostics: [$"src/Reader.cs(11,1): error CS0117 with token {fakeSecret}"]);

        var upgradeRes = await PostJsonAsync(devClient, "/api/v1/ai-fix/propose", upgradeReq);
        Assert.Equal(HttpStatusCode.OK, upgradeRes.StatusCode);
        var upgradeBody = await upgradeRes.Content.ReadFromJsonAsync<AiFixProposeResponse>(Json);
        Assert.NotNull(upgradeBody);
        Assert.Equal("coder-v1", upgradeBody.Model);
        Assert.Equal(AiFixMode.UpgradeRepair, upgradeBody.Mode);
        Assert.Single(upgradeBody.Patches);
        Assert.DoesNotContain(fakeSecret, upgradeBody.Patches[0].Replace);
        Assert.Contains("[REDACTED_SECRET]", upgradeBody.Patches[0].Replace);
        Assert.Equal(300, upgradeBody.Usage.InputTokens);
        Assert.Equal(80, upgradeBody.Usage.OutputTokens);
        Assert.Equal(500_000 - 380, upgradeBody.RemainingUserMonthlyTokens);

        // Verify prompt sent to provider scrubbed the secret and wrapped untrusted code in a random delimiter.
        Assert.True(_calls.TryDequeue(out var sentBody));
        Assert.DoesNotContain(fakeSecret, sentBody);
        using (var sentDoc = JsonDocument.Parse(sentBody))
        {
            Assert.Equal("coder-v1", sentDoc.RootElement.GetProperty("model").GetString());
            var userMsg = sentDoc.RootElement.GetProperty("messages")[1].GetProperty("content").GetString()!;
            Assert.StartsWith("<untrusted_code_", userMsg);
            Assert.DoesNotContain(fakeSecret, userMsg);
        }

        // 2. SecurityFix mode with valid Portal finding + empty patches response (valid).
        _respond = (_, _) => Task.FromResult(OkAnswer("""{"patches":[],"findings":[]}""", promptTokens: 120, completionTokens: 10));
        var secReq = new AiFixProposeRequest(
            "payments-api",
            AiFixMode.SecurityFix,
            [new("src/Auth.cs", 10, "var sql = $\"SELECT * FROM t WHERE id = {id}\";")],
            Finding: new AiFixFindingInput(findingId, "src/Auth.cs", 12, 16));
        var secRes = await PostJsonAsync(devClient, "/api/v1/ai-fix/propose", secReq);
        Assert.Equal(HttpStatusCode.OK, secRes.StatusCode);
        var secBody = await secRes.Content.ReadFromJsonAsync<AiFixProposeResponse>(Json);
        Assert.Empty(secBody!.Patches);
        Assert.Empty(secBody.Findings);

        // 3. LocalSecurityScan mode returns both findings and patches.
        _respond = (_, _) => Task.FromResult(OkAnswer(
            """{"findings":[{"path":"src/Auth.cs","startLine":10,"endLine":10,"title":"SQL injection","severity":"High","cweId":89}],"patches":[{"path":"src/Auth.cs","search":"SELECT *","replace":"SELECT id","rationale":"Narrow query"}]}""",
            promptTokens: 200, completionTokens: 50));
        var localRes = await PostJsonAsync(devClient, "/api/v1/ai-fix/propose", new AiFixProposeRequest(
            null, AiFixMode.LocalSecurityScan, [new("src/Auth.cs", 10, "var sql = \"SELECT *\";")]));
        Assert.Equal(HttpStatusCode.OK, localRes.StatusCode);
        var localBody = await localRes.Content.ReadFromJsonAsync<AiFixProposeResponse>(Json);
        Assert.Equal("CWE-89", Assert.Single(localBody!.Findings).CweId);
        Assert.Single(localBody.Patches);

        // 4. Validation errors: incompatible fields, unsafe path, unknown finding, oversized payload.
        Assert.Equal(HttpStatusCode.BadRequest, (await PostJsonAsync(devClient, "/api/v1/ai-fix/propose",
            new AiFixProposeRequest("payments-api", AiFixMode.LocalSecurityScan, [new("src/Auth.cs", 1, "x")],
                Upgrades: [new("nuget", "Pkg", "1", "2")]))).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await PostJsonAsync(devClient, "/api/v1/ai-fix/propose",
            new AiFixProposeRequest(null, AiFixMode.LocalSecurityScan, [new("../etc/passwd", 1, "x")]))).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await PostJsonAsync(devClient, "/api/v1/ai-fix/propose",
            new AiFixProposeRequest("payments-api", AiFixMode.SecurityFix, [new("src/Auth.cs", 1, "x")],
                Finding: new AiFixFindingInput(Guid.NewGuid())))).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await PostJsonAsync(devClient, "/api/v1/ai-fix/propose",
            new AiFixProposeRequest(null, AiFixMode.LocalSecurityScan, [new("src/Big.cs", 1, new string('a', 70_000))]))).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await PostJsonAsync(devClient, "/api/v1/ai-fix/propose",
            new AiFixProposeRequest("does-not-exist", AiFixMode.LocalSecurityScan, [new("src/Auth.cs", 1, "x")]))).StatusCode);

        // 5. Provider error mappings: 500 -> 502, length -> 502 output_truncated, hallucinated path -> 502 invalid_model_output.
        _respond = (_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.InternalServerError));
        var errRes = await PostJsonAsync(devClient, "/api/v1/ai-fix/propose", SampleLocalScan());
        Assert.Equal(HttpStatusCode.BadGateway, errRes.StatusCode);
        Assert.Equal("ai_fix_provider_error", await ProblemCodeAsync(errRes));

        _respond = (_, _) => Task.FromResult(OkAnswer("""{"patches":[]}""", reason: "length", promptTokens: 100, completionTokens: 4000));
        var truncRes = await PostJsonAsync(devClient, "/api/v1/ai-fix/propose", SampleLocalScan());
        Assert.Equal(HttpStatusCode.BadGateway, truncRes.StatusCode);
        Assert.Equal("ai_fix_output_truncated", await ProblemCodeAsync(truncRes));

        _respond = (_, _) => Task.FromResult(OkAnswer("""{"patches":[{"path":"src/NotSubmitted.cs","search":"a","replace":"b","rationale":"r"}],"findings":[]}"""));
        var badPathRes = await PostJsonAsync(devClient, "/api/v1/ai-fix/propose", SampleLocalScan());
        Assert.Equal(HttpStatusCode.BadGateway, badPathRes.StatusCode);
        Assert.Equal("ai_fix_invalid_model_output", await ProblemCodeAsync(badPathRes));

        // 6. Metadata-only storage & completely separate Admin usage totals (zero rows in ai_usage_logs).
        Assert.Equal(0, await _db.Set<AiUsageLog>().CountAsync());
        var fixLogs = await _db.AiFixUsageLogs.AsNoTracking().ToListAsync();
        Assert.Equal(6, fixLogs.Count);
        Assert.All(fixLogs, l => Assert.Equal(devId, l.UserId));

        // Admin updates developer budget and audits User.AiFixBudgetUpdated.
        var budgetPut = await PutJsonAsync(adminSession, $"/api/v1/admin/users/{devId}/ai-fix-budget",
            new { monthlyTokenLimit = 750_000, dailyRequestLimit = 25 }, SameOrigin);
        Assert.Equal(HttpStatusCode.OK, budgetPut.StatusCode);
        var updatedUser = await budgetPut.Content.ReadFromJsonAsync<AdminUserResponse>(Json);
        Assert.Equal(750_000, updatedUser!.AiFixMonthlyTokenLimit);
        Assert.Equal(25, updatedUser.AiFixDailyRequestLimit);
        Assert.True(updatedUser.AiFixMonthlyTokensUsed > 0);
        Assert.True(await _db.AuditLogs.AnyAsync(a => a.Action == "User.AiFixBudgetUpdated" && a.EntityId == devId.ToString()));

        // Separate Admin usage endpoint reports AI Fix usage while AI Review usage stays 0.
        var fixUsage = await adminSession.GetFromJsonAsync<AiFixUsageResponse>("/api/v1/admin/ai-fix/usage?days=30", Json);
        Assert.NotNull(fixUsage);
        Assert.Equal(2_000_000, fixUsage.MonthlyTokenLimit);
        Assert.True(fixUsage.Tokens > 0);
        Assert.Single(fixUsage.Developers);

        var reviewUsage = await adminSession.GetFromJsonAsync<ReviewUsage>("/api/v1/admin/ai-review/usage?days=30", Json);
        Assert.Equal(0, reviewUsage!.Tokens);
    }

    [Fact]
    public async Task FindingsLookup_FiltersByBranchPrFindingIdSeverity_AndRespectsRetentionExpiry()
    {
        await SeedUserAsync("admin@fix.test", UserRole.Admin);
        var devId = await SeedUserAsync("dev@fix.test", UserRole.Dev, monthlyBudget: 100_000);
        var projectId = await SeedProjectAsync("shop-api");

        // Enable FlaggedSnippets globally and on project.
        _db.Set<AiReviewSettings>().Add(new AiReviewSettings
        {
            Id = 1,
            SnippetRetentionMode = "FlaggedSnippets",
            AiFixMonthlyTokenLimit = 1_000_000,
            BaseUrl = "https://provider.invalid/v1",
            Model = "test-model"
        });
        _db.Set<ProjectAiReviewSettings>().Add(new ProjectAiReviewSettings
        {
            ProjectId = projectId,
            Enabled = true,
            StoreFlaggedSnippets = true
        });
        await _db.SaveChangesAsync();

        var freshHighId = await SeedReviewFindingAsync(projectId, "feat/checkout", "sha-fresh", "src/Cart.cs", 20, 25, "Open",
            severity: "High", storeContent: true, expiresAt: DateTimeOffset.UtcNow.AddDays(5));
        var expiredMedId = await SeedReviewFindingAsync(projectId, "refs/heads/feat/checkout", "sha-old", "src/Coupon.cs", 40, 44, "Confirmed",
            severity: "Medium", storeContent: true, expiresAt: DateTimeOffset.UtcNow.AddMinutes(-5));
        var fixedId = await SeedReviewFindingAsync(projectId, "feat/checkout", "sha-fixed", "src/Done.cs", 5, 6, "Fixed",
            severity: "Critical", storeContent: true, expiresAt: DateTimeOffset.UtcNow.AddDays(5));
        var otherBranchId = await SeedReviewFindingAsync(projectId, "feat/other", "sha-other", "src/Other.cs", 8, 9, "Open",
            severity: "High", storeContent: true, expiresAt: DateTimeOffset.UtcNow.AddDays(5));

        using var devClient = PatClient(await SeedPatAsync(devId));

        // Filter by branch: returns freshHigh and expiredMed (excludes Fixed and otherBranch); expired content is null.
        var byBranch = await devClient.GetFromJsonAsync<List<AiFixFindingItem>>("/api/v1/projects/shop-api/ai-fix/findings?branch=feat/checkout", Json);
        Assert.Equal(2, byBranch!.Count);
        var fresh = byBranch.Single(f => f.Id == freshHighId);
        Assert.Equal("sha-fresh", fresh.CommitSha);
        Assert.Equal("Sample explanation", fresh.Explanation);
        Assert.Equal("Use parameterized SQL", fresh.SuggestedFix);
        var expired = byBranch.Single(f => f.Id == expiredMedId);
        Assert.Null(expired.Explanation);
        Assert.Null(expired.SuggestedFix);
        Assert.Null(expired.FlaggedSnippet);

        var byRef = await devClient.GetFromJsonAsync<List<AiFixFindingItem>>(
            "/api/v1/projects/shop-api/ai-fix/findings?branch=refs/heads/feat/checkout", Json);
        Assert.Equal(byBranch.Select(f => f.Id).Order(), byRef!.Select(f => f.Id).Order());
        foreach (var other in new[] { "feat/Checkout", "checkout", "refs/tags/feat/checkout" })
        {
            var unmatched = await devClient.GetFromJsonAsync<List<AiFixFindingItem>>(
                $"/api/v1/projects/shop-api/ai-fix/findings?branch={other}", Json);
            Assert.Empty(unmatched!);
        }

        // Filter by minSeverity=High excludes Medium.
        var highOnly = await devClient.GetFromJsonAsync<List<AiFixFindingItem>>("/api/v1/projects/shop-api/ai-fix/findings?branch=feat/checkout&minSeverity=High", Json);
        Assert.Equal(freshHighId, Assert.Single(highOnly!).Id);

        // Filter by repeated findingId returns only requested open/confirmed items.
        var byIds = await devClient.GetFromJsonAsync<List<AiFixFindingItem>>(
            $"/api/v1/projects/shop-api/ai-fix/findings?findingId={freshHighId}&findingId={otherBranchId}&findingId={fixedId}", Json);
        Assert.Equal(2, byIds!.Count);
        Assert.DoesNotContain(byIds, f => f.Id == fixedId);

        // Unknown project -> 404.
        Assert.Equal(HttpStatusCode.NotFound, (await devClient.GetAsync("/api/v1/projects/missing/ai-fix/findings")).StatusCode);
    }

    // ---- helpers ---------------------------------------------------------------------------------------------

    private sealed class MockHandler(AiFixEndpointsTests owner) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            owner._calls.Enqueue(await request.Content!.ReadAsStringAsync(ct));
            return await owner._respond(request, ct);
        }
    }

    private static HttpResponseMessage OkAnswer(string content = """{"patches":[],"findings":[]}""", string reason = "stop",
        int promptTokens = 50, int completionTokens = 20) =>
        new(HttpStatusCode.OK)
        {
            Content = JsonContent.Create(new
            {
                choices = new[] { new { finish_reason = reason, message = new { content } } },
                usage = new { prompt_tokens = promptTokens, completion_tokens = completionTokens }
            })
        };

    private static AiFixProposeRequest SampleLocalScan() =>
        new(null, AiFixMode.LocalSecurityScan, [new("src/App.cs", 1, "Console.WriteLine(input);")]);

    private HttpClient PatClient(string rawPat)
    {
        var client = _app.CreateClient();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", rawPat);
        return client;
    }

    private async Task<Guid> SeedUserAsync(string email, UserRole role, long monthlyBudget = 0, int? dailyLimit = 50)
    {
        var hasher = _scope.ServiceProvider.GetRequiredService<IPasswordHasher<User>>();
        var now = DateTimeOffset.UtcNow;
        var user = new User
        {
            Id = Guid.NewGuid(),
            Email = User.NormalizeEmail(email),
            DisplayName = email,
            AuthProvider = UserAuthProvider.Local,
            Role = role,
            IsActive = true,
            MustChangePassword = false,
            SecurityStamp = User.NewSecurityStamp(),
            AiFixMonthlyTokenLimit = monthlyBudget,
            AiFixDailyRequestLimit = dailyLimit,
            CreatedAtUtc = now,
            UpdatedAtUtc = now
        };
        user.PasswordHash = hasher.HashPassword(user, Password);
        _db.Users.Add(user);
        await _db.SaveChangesAsync();
        return user.Id;
    }

    private async Task<string> SeedPatAsync(Guid userId)
    {
        var (raw, prefix, hash) = ApiKeyHasher.GenerateUserPat();
        _db.UserPersonalTokens.Add(new UserPersonalToken
        {
            Id = Guid.NewGuid(),
            UserId = userId,
            Name = "test-pat",
            TokenPrefix = prefix,
            TokenHash = hash,
            CreatedAtUtc = DateTimeOffset.UtcNow,
            ExpiresAtUtc = DateTimeOffset.UtcNow.AddDays(30)
        });
        await _db.SaveChangesAsync();
        return raw;
    }

    private async Task<Guid> SeedProjectAsync(string slug)
    {
        var id = Guid.NewGuid();
        _db.Projects.Add(new Project { Id = id, Slug = slug, Name = slug });
        await _db.SaveChangesAsync();
        return id;
    }

    private async Task<string> SeedPipelineKeyAsync(Guid projectId)
    {
        var (raw, prefix, hash) = ApiKeyHasher.Generate();
        _db.ApiKeys.Add(new ApiKey
        {
            Id = Guid.NewGuid(),
            Name = "ci-key",
            KeyPrefix = prefix,
            KeyHash = hash,
            ProjectId = projectId,
            CreatedBy = "tests",
            CreatedAt = DateTimeOffset.UtcNow
        });
        await _db.SaveChangesAsync();
        return raw;
    }

    private async Task<Guid> SeedReviewFindingAsync(
        Guid projectId,
        string branch,
        string commitSha,
        string filePath,
        int startLine,
        int endLine,
        string triageStatus,
        string severity = "High",
        bool storeContent = false,
        DateTimeOffset? expiresAt = null)
    {
        var reviewId = Guid.NewGuid();
        var findingId = Guid.NewGuid();
        var prKey = $"branch:{branch}";
        _db.Set<AiReview>().Add(new AiReview
        {
            Id = reviewId,
            ProjectId = projectId,
            Provider = "GitHub",
            PullRequestKey = prKey,
            SourceBranch = branch,
            TargetBranch = "main",
            CommitSha = commitSha,
            Model = "test-model",
            PromptVersion = "v2",
            Status = "Completed",
            RequestedAt = DateTimeOffset.UtcNow,
            CompletedAt = DateTimeOffset.UtcNow
        });
        _db.Set<AiReviewFinding>().Add(new AiReviewFinding
        {
            Id = findingId,
            FirstReviewId = reviewId,
            LastReviewId = reviewId,
            PullRequestKey = prKey,
            ProjectId = projectId,
            Category = "CodeSecurity",
            Severity = severity,
            Confidence = "High",
            CweId = "CWE-89",
            FilePath = filePath,
            StartLine = startLine,
            EndLine = endLine,
            Title = "SQL injection risk",
            TriageStatus = triageStatus,
            Explanation = storeContent ? "Sample explanation" : null,
            SuggestedFix = storeContent ? "Use parameterized SQL" : null,
            FlaggedSnippet = storeContent ? "+var sql = ..." : null,
            ContentExpiresAt = storeContent ? expiresAt : null,
            CreatedAt = DateTimeOffset.UtcNow
        });
        _db.Set<AiReviewFindingSighting>().Add(new AiReviewFindingSighting
        {
            ReviewId = reviewId,
            FindingId = findingId,
            Severity = severity,
            Confidence = "High",
            StartLine = startLine,
            EndLine = endLine
        });
        await _db.SaveChangesAsync();
        return findingId;
    }

    private async Task ConfigureProviderAsync(HttpClient adminSession, long globalAiFixLimit, bool reviewEnabled, string? aiFixModel = null)
    {
        var res = await PutJsonAsync(adminSession, "/api/v1/admin/ai-review/settings", new
        {
            enabled = reviewEnabled,
            baseUrl = "https://provider.invalid/v1",
            model = "review-model",
            authHeaderName = "Authorization",
            outputTokenParameter = "max_tokens",
            temperature = 0,
            snippetRetentionMode = "MetadataOnly",
            snippetRetentionDays = 30,
            monthlyTokenLimit = 2_000_000,
            maxDiffBytes = 40960,
            maxFilesPerReview = 15,
            maxOutputTokens = 4000,
            allowCodeContext = false,
            maxContextBytes = 16384,
            maxContextEntries = 10,
            inputCostPerMillionUsd = 1.0,
            outputCostPerMillionUsd = 2.0,
            apiKey = "fake-provider-key",
            aiFixMonthlyTokenLimit = globalAiFixLimit,
            aiFixModel = aiFixModel ?? "",
            aiFixMaxOutputTokens = 4000,
            aiFixMaxPatchFiles = 8,
            aiFixMaxPayloadBytes = 65536
        }, SameOrigin);
        Assert.Equal(HttpStatusCode.OK, res.StatusCode);
    }

    private static async Task LoginOkAsync(HttpClient client, string email)
    {
        var res = await PostJsonAsync(client, "/api/v1/auth/login", new { email, password = Password }, SameOrigin);
        Assert.Equal(HttpStatusCode.OK, res.StatusCode);
    }

    private static Task<HttpResponseMessage> PostJsonAsync(HttpClient client, string url, object body, string? origin = null) =>
        client.SendAsync(JsonRequest(HttpMethod.Post, url, body, origin));

    private static Task<HttpResponseMessage> PutJsonAsync(HttpClient client, string url, object body, string? origin = null) =>
        client.SendAsync(JsonRequest(HttpMethod.Put, url, body, origin));

    private static HttpRequestMessage JsonRequest(HttpMethod method, string url, object body, string? origin)
    {
        var req = new HttpRequestMessage(method, url)
        {
            Content = new StringContent(JsonSerializer.Serialize(body, Json), Encoding.UTF8, new MediaTypeHeaderValue("application/json"))
        };
        if (origin is not null) req.Headers.Add("Origin", origin);
        return req;
    }

    private static async Task<string?> ProblemCodeAsync(HttpResponseMessage response)
    {
        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        return doc.RootElement.TryGetProperty("code", out var c) ? c.GetString() : null;
    }

    private async Task ExecuteSqlAsync(string sql)
    {
        await using var conn = new NpgsqlConnection(_connection);
        await conn.OpenAsync();
        await new NpgsqlCommand(sql, conn).ExecuteNonQueryAsync();
    }
}
