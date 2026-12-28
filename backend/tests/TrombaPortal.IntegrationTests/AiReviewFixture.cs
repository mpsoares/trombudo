using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Scanning.Reviews;
using Xunit;

namespace TrombaPortal.IntegrationTests;

public abstract class AiReviewFixture(WebApplicationFactory<Program> root) : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    protected const string AdminUrl = "/api/v1/admin/ai-review";
    protected const string PipelineUrl = "/api/v1/projects/test-ai/pr-reviews";
    protected const string Quote = "some private identifier in the changed code";
    protected readonly Guid ProjectId = Guid.NewGuid();
    protected string ProjectUrl => $"/api/v1/projects/{ProjectId}/ai-review/settings";
    protected readonly UpdateAiReviewSettings Settings = new(true, "https://provider.invalid/v1", Model: "test-model", ApiKey: "fake-key");
    protected HttpClient Admin = null!, Pipeline = null!;
    protected TrombaDbContext Db = null!;
    protected readonly ConcurrentQueue<string> Calls = new();
    protected Func<HttpRequestMessage, Task<HttpResponseMessage>> Respond = _ => Task.FromResult(Answer());
    private readonly string _schema = "ai_" + Guid.NewGuid().ToString("N");
    private string _connection = null!;
    private WebApplicationFactory<Program> _app = null!;
    private IServiceScope _scope = null!;

    public async Task InitializeAsync()
    {
        using var scope = root.Services.CreateScope();
        _connection = new NpgsqlConnectionStringBuilder(
                scope.ServiceProvider.GetRequiredService<TrombaDbContext>().Database.GetConnectionString())
            { SearchPath = _schema, Pooling = false }.ConnectionString;
        await Execute($"CREATE SCHEMA {_schema}");
        _app = Start();
        _scope = _app.Services.CreateScope();
        Db = _scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        Admin = Client(AuthRoles.Admin);
        Pipeline = _app.CreateClient();
        Pipeline.DefaultRequestHeaders.Add(AuthHeaders.ApiKey, "test-key");
        var other = Guid.NewGuid();
        Db.Add(new Project { Id = ProjectId, Slug = "test-ai", Name = "AI" });
        Db.Add(new Project { Id = other, Slug = "other", Name = "Other" });
        Db.Add(new ApiKey
        {
            Id = Guid.NewGuid(), KeyHash = ApiKeyHasher.Hash("test-key"), KeyPrefix = "test",
            Name = "key", CreatedBy = "tests", ProjectId = ProjectId, CreatedAt = DateTimeOffset.UtcNow
        });
        await Db.SaveChangesAsync();
    }

    protected WebApplicationFactory<Program> Start() => root.WithWebHostBuilder(builder =>
    {
        builder.UseSetting("ConnectionStrings:DefaultConnection", _connection);
        builder.UseSetting("Database:AutoMigrate", "true");
        builder.UseSetting("AiReview:QueueCapacity", "2");
        builder.UseSetting("AiReview:MaxConcurrency", "2");
        builder.ConfigureServices(services =>
            services.AddHttpClient("AiReview").ConfigurePrimaryHttpMessageHandler(() => new MockHandler(this)));
    });

    private sealed class MockHandler(AiReviewFixture fixture) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            fixture.Calls.Enqueue(await request.Content!.ReadAsStringAsync(ct));
            return await fixture.Respond(request).WaitAsync(TimeSpan.FromSeconds(15), ct);
        }
    }

    protected HttpClient Client(string role)
    {
        var client = _app.CreateClient();
        client.DefaultRequestHeaders.Add(AuthHeaders.DevRole, role);
        client.DefaultRequestHeaders.Add(AuthHeaders.DevUser, "review@example.test");
        return client;
    }

    protected static HttpResponseMessage Answer(string content = """{"findings":[]}""", string reason = "stop") =>
        new(HttpStatusCode.OK)
        {
            Content = JsonContent.Create(new
            {
                choices = new[] { new { finish_reason = reason, message = new { content } } },
                usage = new { prompt_tokens = 20, completion_tokens = 10 }
            })
        };

    protected static SubmitPrReviewRequest Request(string text = Quote, string pr = "1") =>
        new("AzureDevOps", "topic", "main", "abc", [new("A.cs", "General", "@@ -1,100 +1,100 @@\n+" + text)],
            pr, "repo", AddedPackages: [new("nuget", "NewLibrary", "1.0")]);

    protected async Task Enable(bool content = false, int daily = 20)
    {
        (await Admin.PutAsJsonAsync(AdminUrl + "/settings", Settings with
            { SnippetRetentionMode = content ? "FlaggedSnippets" : "MetadataOnly" })).EnsureSuccessStatusCode();
        (await Admin.PutAsJsonAsync(ProjectUrl, new UpdateProjectAiReviewSettings(true, StoreFlaggedSnippets: content,
            DailyReviewLimit: daily))).EnsureSuccessStatusCode();
    }

    protected async Task<SubmitPrReviewResponse> Submit(SubmitPrReviewRequest request, HttpStatusCode expected = HttpStatusCode.Accepted)
    {
        var result = await Pipeline.PostAsJsonAsync(PipelineUrl, request);
        Assert.True(expected == result.StatusCode, $"{result.StatusCode} {await result.Content.ReadAsStringAsync()}");
        return (await result.Content.ReadFromJsonAsync<SubmitPrReviewResponse>())!;
    }

    protected async Task<AiReview> Wait(Guid id, string status = "Completed")
    {
        for (var i = 0; i < 150; i++)
        {
            var review = await Db.Set<AiReview>().AsNoTracking().SingleAsync(r => r.Id == id);
            if (review.Status == status) return review;
            if (review.Status is not ("Queued" or "Running")) Assert.Fail($"{review.Status} {review.SkipOrErrorReason}");
            await Task.Delay(35);
        }
        throw new TimeoutException();
    }

    protected async Task AddCve()
    {
        Db.Add(new Finding
        {
            ProjectId = ProjectId, Package = new Package { Ecosystem = "nuget", Name = "Widget", Version = "1" },
            ExternalId = "CVE-2026-0001", IsKev = true, Severity = FindingSeverity.High,
            FirstSeenAt = DateTimeOffset.UtcNow, LastSeenAt = DateTimeOffset.UtcNow
        });
        await Db.SaveChangesAsync();
    }

    public async Task DisposeAsync()
    {
        _scope.Dispose();
        await _app.DisposeAsync();
        await Execute($"DROP SCHEMA {_schema} CASCADE");
    }

    private async Task Execute(string text)
    {
        await using var sql = new NpgsqlConnection(_connection);
        await sql.OpenAsync();
        await new NpgsqlCommand(text, sql).ExecuteNonQueryAsync();
    }
}
