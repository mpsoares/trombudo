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
using Microsoft.Extensions.DependencyInjection.Extensions;
using Npgsql;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Scanning.AiFix;
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>AI-14: quota exact-fit, reservations, concurrency, UTC rollover, UsageEstimated, malformed output billing and 503 ledger failure.</summary>
public sealed class AiFixQuotaTests(WebApplicationFactory<Program> root)
    : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly string _schema = "aifixq_" + Guid.NewGuid().ToString("N");
    private readonly MutableClock _clock = new(new DateTimeOffset(2026, 12, 31, 23, 50, 0, TimeSpan.Zero));
    private string _connection = null!;
    private WebApplicationFactory<Program> _app = null!;
    private IServiceScope _scope = null!;
    private TrombaDbContext _db = null!;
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
            {
                services.Replace(ServiceDescriptor.Singleton<TimeProvider>(_clock));
                services.AddHttpClient("AiReview").ConfigurePrimaryHttpMessageHandler(() => new MockHandler(this));
            });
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
    public async Task BudgetRequiresRoomForInputAboveOutputReservationInBothPools()
    {
        const int maxOutput = 256;
        await SeedSettingsAsync(10_000, maxOutput);
        var id = await SeedUserAsync("preflight@fix.test", 10_000, 50);
        using var client = PatClient(await SeedPatAsync(id));

        foreach (var userLimited in new[] { true, false })
        foreach (var balance in new long[] { maxOutput - 1, maxOutput, maxOutput + 1 })
        {
            var userLimit = userLimited ? balance : 10_000;
            var globalLimit = userLimited ? 10_000 : balance;
            await _db.Users.Where(u => u.Id == id).ExecuteUpdateAsync(s => s.SetProperty(u => u.AiFixMonthlyTokenLimit, userLimit));
            await _db.Set<AiReviewSettings>().Where(x => x.Id == 1).ExecuteUpdateAsync(s => s.SetProperty(x => x.AiFixMonthlyTokenLimit, globalLimit));
            var budget = await client.GetFromJsonAsync<AiFixBudgetResponse>("/api/v1/ai-fix/budget", Json);
            Assert.Equal(balance > maxOutput, budget!.HasBudget);
        }
    }

    [Fact]
    public async Task ExactFit_Admits_AndOneTokenOver_RejectsWithoutCallingProvider()
    {
        var req = SampleReq("var x = 1;");
        var prompt = AiFixPrompt.Build(req, null);
        const int maxOut = 256;
        var exactReservation = prompt.PromptUtf8Bytes + maxOut;

        await SeedSettingsAsync(globalLimit: exactReservation, maxOutputTokens: maxOut);
        var devId = await SeedUserAsync("exact@fix.test", monthlyLimit: exactReservation - 1, dailyLimit: 50);
        using var client = PatClient(await SeedPatAsync(devId));

        // 1 token below reservation -> 429 ai_fix_user_quota_exceeded and logs QuotaExceeded (0 tokens).
        var rejected = await PostJsonAsync(client, "/api/v1/ai-fix/propose", req);
        Assert.Equal(HttpStatusCode.TooManyRequests, rejected.StatusCode);
        Assert.Equal("ai_fix_user_quota_exceeded", await ProblemCodeAsync(rejected));
        var deniedLog = await _db.AiFixUsageLogs.AsNoTracking().SingleAsync();
        Assert.Equal("QuotaExceeded", deniedLog.Outcome);
        Assert.Equal(0, deniedLog.InputTokens + deniedLog.OutputTokens);

        // Bump user limit to exact fit -> admitted (200 OK).
        await _db.Users.Where(u => u.Id == devId).ExecuteUpdateAsync(s => s.SetProperty(u => u.AiFixMonthlyTokenLimit, exactReservation));
        _respond = (_, _) => Task.FromResult(OkAnswer(promptTokens: 40, completionTokens: 10));
        var admitted = await PostJsonAsync(client, "/api/v1/ai-fix/propose", req);
        Assert.Equal(HttpStatusCode.OK, admitted.StatusCode);

        // CI review usage ledger untouched.
        Assert.Equal(0, await _db.Set<AiUsageLog>().CountAsync());
    }

    [Fact]
    public async Task ConcurrentSameDeveloper_ReturnsAiFixBusy_AndGlobalRaceNeverExceedsPool()
    {
        var req = SampleReq("var y = 2;");
        var prompt = AiFixPrompt.Build(req, null);
        const int maxOut = 256;
        var oneReservation = prompt.PromptUtf8Bytes + maxOut;

        // Global pool fits exactly 1 reservation (not 2!).
        await SeedSettingsAsync(globalLimit: oneReservation, maxOutputTokens: maxOut);
        var dev1 = await SeedUserAsync("dev1@fix.test", monthlyLimit: oneReservation * 5, dailyLimit: 50);
        var dev2 = await SeedUserAsync("dev2@fix.test", monthlyLimit: oneReservation * 5, dailyLimit: 50);
        using var c1 = PatClient(await SeedPatAsync(dev1));
        using var c2 = PatClient(await SeedPatAsync(dev2));

        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        _respond = async (_, ct) =>
        {
            entered.TrySetResult();
            await release.Task.WaitAsync(ct);
            return OkAnswer(promptTokens: 100, completionTokens: 50);
        };

        var first = PostJsonAsync(c1, "/api/v1/ai-fix/propose", req);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));

        // Same developer while first is in flight -> 429 ai_fix_busy with zero QuotaExceeded log written.
        var busyRes = await PostJsonAsync(c1, "/api/v1/ai-fix/propose", req);
        Assert.Equal(HttpStatusCode.TooManyRequests, busyRes.StatusCode);
        Assert.Equal("ai_fix_busy", await ProblemCodeAsync(busyRes));
        Assert.Equal(0, await _db.AiFixUsageLogs.AsNoTracking().CountAsync());

        // Second developer racing the same global pool while first reservation is held -> 429 ai_fix_global_quota_exceeded.
        var globalRes = await PostJsonAsync(c2, "/api/v1/ai-fix/propose", req);
        Assert.Equal(HttpStatusCode.TooManyRequests, globalRes.StatusCode);
        Assert.Equal("ai_fix_global_quota_exceeded", await ProblemCodeAsync(globalRes));

        async Task<long> ReadUsageAsync()
        {
            var budget = await c1.GetFromJsonAsync<AiFixBudgetResponse>("/api/v1/ai-fix/budget", Json);
            Assert.Equal(1, budget!.UserDailyRequestsUsed);
            Assert.Equal(oneReservation - budget.UserMonthlyTokensUsed, budget.GlobalMonthlyTokensRemaining);
            return budget.UserMonthlyTokensUsed;
        }

        Assert.Equal(oneReservation, await ReadUsageAsync());
        var duringCommit = ReadUsageAsync();
        release.SetResult();
        var firstRes = await first;
        Assert.Equal(HttpStatusCode.OK, firstRes.StatusCode);
        Assert.Contains(await duringCommit, new[] { oneReservation, 150L });
        Assert.Equal(150L, await ReadUsageAsync());
    }

    [Fact]
    public async Task DailyLimit_AndUtcDayAndMonthRollover_ResetWindowsCleanly()
    {
        await SeedSettingsAsync(globalLimit: 500_000, maxOutputTokens: 256);
        var devId = await SeedUserAsync("rollover@fix.test", monthlyLimit: 500_000, dailyLimit: 1);
        using var client = PatClient(await SeedPatAsync(devId));

        _respond = (_, _) => Task.FromResult(OkAnswer(promptTokens: 100, completionTokens: 20));
        Assert.Equal(HttpStatusCode.OK, (await PostJsonAsync(client, "/api/v1/ai-fix/propose", SampleReq())).StatusCode);

        // Second request on 2026-12-31 hits daily limit of 1.
        var second = await PostJsonAsync(client, "/api/v1/ai-fix/propose", SampleReq());
        Assert.Equal(HttpStatusCode.TooManyRequests, second.StatusCode);
        Assert.Equal("ai_fix_daily_limit_exceeded", await ProblemCodeAsync(second));

        // Advance past UTC midnight & month boundary to 2027-01-01 00:05 UTC: both daily and monthly windows reset!
        _clock.Advance(TimeSpan.FromMinutes(15));
        var budget = await client.GetFromJsonAsync<AiFixBudgetResponse>("/api/v1/ai-fix/budget", Json);
        Assert.Equal(0, budget!.UserDailyRequestsUsed);
        Assert.Equal(0, budget.UserMonthlyTokensUsed);
        Assert.True(budget.HasBudget);

        Assert.Equal(HttpStatusCode.OK, (await PostJsonAsync(client, "/api/v1/ai-fix/propose", SampleReq())).StatusCode);
    }

    [Fact]
    public async Task MissingUsage_ChargesReservationAsUsageEstimated_AndMalformedOutputStillBillsReportedUsage()
    {
        var req = SampleReq("var z = 3;");
        var prompt = AiFixPrompt.Build(req, null);
        const int maxOut = 256;

        await SeedSettingsAsync(globalLimit: 500_000, maxOutputTokens: maxOut);
        var devId = await SeedUserAsync("billing@fix.test", monthlyLimit: 500_000, dailyLimit: 50);
        using var client = PatClient(await SeedPatAsync(devId));

        // 1. Dispatched response omits `usage` -> bills reserved input + output separately with Reason = UsageEstimated.
        _respond = (_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = JsonContent.Create(new
            {
                choices = new[] { new { finish_reason = "stop", message = new { content = """{"patches":[],"findings":[]}""" } } }
            })
        });
        var estRes = await PostJsonAsync(client, "/api/v1/ai-fix/propose", req);
        Assert.Equal(HttpStatusCode.OK, estRes.StatusCode);

        var estLog = await _db.AiFixUsageLogs.AsNoTracking().SingleAsync();
        Assert.Equal("Completed", estLog.Outcome);
        Assert.Equal("UsageEstimated", estLog.Reason);
        Assert.Equal((int)prompt.PromptUtf8Bytes, estLog.InputTokens);
        Assert.Equal(maxOut, estLog.OutputTokens);

        // 2. Malformed model output WITH reported usage -> returns 502 AND charges reported usage.
        _respond = (_, _) => Task.FromResult(OkAnswer("not valid json {{{", promptTokens: 77, completionTokens: 33));
        var badRes = await PostJsonAsync(client, "/api/v1/ai-fix/propose", req);
        Assert.Equal(HttpStatusCode.BadGateway, badRes.StatusCode);
        Assert.Equal("ai_fix_invalid_model_output", await ProblemCodeAsync(badRes));

        var badLog = await _db.AiFixUsageLogs.AsNoTracking().OrderByDescending(x => x.OccurredAtUtc).FirstAsync(x => x.Outcome == "InvalidOutput");
        Assert.Equal(77, badLog.InputTokens);
        Assert.Equal(33, badLog.OutputTokens);
    }

    [Fact]
    public async Task LedgerPersistenceFailure_KeepsReservationCounted_AndReturns503()
    {
        var req = SampleReq("var k = 9;");
        var prompt = AiFixPrompt.Build(req, null);
        const int maxOut = 256;
        var oneReservation = prompt.PromptUtf8Bytes + maxOut;

        await SeedSettingsAsync(globalLimit: oneReservation, maxOutputTokens: maxOut);
        var devId = await SeedUserAsync("ledger@fix.test", monthlyLimit: oneReservation, dailyLimit: 50);
        using var client = PatClient(await SeedPatAsync(devId));

        // Simulate ledger table outage right before committing usage.
        _respond = async (_, _) =>
        {
            await ExecuteSqlAsync($"ALTER TABLE {_schema}.ai_fix_usage_logs RENAME TO ai_fix_usage_logs_down");
            return OkAnswer(promptTokens: 50, completionTokens: 10);
        };

        var failed = await PostJsonAsync(client, "/api/v1/ai-fix/propose", req);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, failed.StatusCode);
        Assert.Equal("ai_fix_usage_unavailable", await ProblemCodeAsync(failed));

        // Restore the ledger table; the failed call's reservation MUST STILL be counted in budget and admission!
        await ExecuteSqlAsync($"ALTER TABLE {_schema}.ai_fix_usage_logs_down RENAME TO ai_fix_usage_logs");
        var budget = await client.GetFromJsonAsync<AiFixBudgetResponse>("/api/v1/ai-fix/budget", Json);
        Assert.Equal(oneReservation, budget!.UserMonthlyTokensUsed);
        Assert.Equal(0, budget.UserMonthlyTokensRemaining);
        Assert.False(budget.HasBudget);

        var next = await PostJsonAsync(client, "/api/v1/ai-fix/propose", req);
        Assert.Equal(HttpStatusCode.TooManyRequests, next.StatusCode);
        Assert.Equal("ai_fix_user_quota_exceeded", await ProblemCodeAsync(next));
    }

    // ---- helpers ---------------------------------------------------------------------------------------------

    private sealed class MutableClock(DateTimeOffset current) : TimeProvider
    {
        private DateTimeOffset _now = current;
        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(TimeSpan delta) => _now = _now.Add(delta);
    }

    private sealed class MockHandler(AiFixQuotaTests owner) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
            owner._respond(request, ct);
    }

    private static HttpResponseMessage OkAnswer(string content = """{"patches":[],"findings":[]}""",
        int promptTokens = 50, int completionTokens = 20) =>
        new(HttpStatusCode.OK)
        {
            Content = JsonContent.Create(new
            {
                choices = new[] { new { finish_reason = "stop", message = new { content } } },
                usage = new { prompt_tokens = promptTokens, completion_tokens = completionTokens }
            })
        };

    private static AiFixProposeRequest SampleReq(string code = "Console.WriteLine(1);") =>
        new(null, AiFixMode.LocalSecurityScan, [new("src/App.cs", 1, code)]);

    private HttpClient PatClient(string rawPat)
    {
        var client = _app.CreateClient();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", rawPat);
        return client;
    }

    private async Task SeedSettingsAsync(long globalLimit, int maxOutputTokens)
    {
        _db.Set<AiReviewSettings>().Add(new AiReviewSettings
        {
            Id = 1,
            Enabled = false,
            BaseUrl = "https://provider.invalid/v1",
            Model = "test-model",
            AiFixMonthlyTokenLimit = globalLimit,
            AiFixMaxOutputTokens = maxOutputTokens,
            AiFixMaxPatchFiles = 8,
            AiFixMaxPayloadBytes = 65536
        });
        await _db.SaveChangesAsync();
    }

    private async Task<Guid> SeedUserAsync(string email, long monthlyLimit, int? dailyLimit)
    {
        var hasher = _scope.ServiceProvider.GetRequiredService<IPasswordHasher<User>>();
        var now = _clock.GetUtcNow();
        var user = new User
        {
            Id = Guid.NewGuid(),
            Email = User.NormalizeEmail(email),
            DisplayName = email,
            AuthProvider = UserAuthProvider.Local,
            Role = UserRole.Dev,
            IsActive = true,
            MustChangePassword = false,
            SecurityStamp = User.NewSecurityStamp(),
            AiFixMonthlyTokenLimit = monthlyLimit,
            AiFixDailyRequestLimit = dailyLimit,
            CreatedAtUtc = now,
            UpdatedAtUtc = now
        };
        user.PasswordHash = hasher.HashPassword(user, "correct-horse-battery-1");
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
            Name = "quota-pat",
            TokenPrefix = prefix,
            TokenHash = hash,
            CreatedAtUtc = _clock.GetUtcNow(),
            ExpiresAtUtc = _clock.GetUtcNow().AddDays(30)
        });
        await _db.SaveChangesAsync();
        return raw;
    }

    private static Task<HttpResponseMessage> PostJsonAsync(HttpClient client, string url, object body) =>
        client.SendAsync(new HttpRequestMessage(HttpMethod.Post, url)
        {
            Content = new StringContent(JsonSerializer.Serialize(body, Json), Encoding.UTF8, new MediaTypeHeaderValue("application/json"))
        });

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
