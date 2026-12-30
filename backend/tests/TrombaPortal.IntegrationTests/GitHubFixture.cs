using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Integrations.Contracts;
using TrombaPortal.Modules.Integrations.Services;
using TrombaPortal.Modules.Scanning.Services;
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>A portal with its own schema, and a GitHub that keeps repositories, issues and comments in memory.</summary>
public abstract class GitHubFixture(WebApplicationFactory<Program> root) : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    protected const long PaymentsRepo = 101, ShopRepo = 102, CentralRepo = 900;
    protected static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { Converters = { new JsonStringEnumConverter() } };
    private static readonly string PrivateKey = CreateKey();

    protected readonly FakeGitHub GitHub = new();
    protected readonly ConcurrentQueue<string> AzureCalls = new();
    protected string LlmFindings = """{"findings":[]}""";
    protected HttpClient Admin = null!;
    protected HttpClient Dev = null!;
    protected WebApplicationFactory<Program> App = null!;
    private readonly string _schema = "gh_" + Guid.NewGuid().ToString("N");
    protected string Connection = null!;

    private static string CreateKey()
    {
        using var rsa = RSA.Create(2048);
        return rsa.ExportRSAPrivateKeyPem();
    }

    protected static string Key => PrivateKey;

    public async Task InitializeAsync()
    {
        using (var scope = root.Services.CreateScope())
        {
            Connection = new NpgsqlConnectionStringBuilder(scope.ServiceProvider.GetRequiredService<TrombaDbContext>().Database.GetConnectionString())
                { SearchPath = _schema, Pooling = false }.ConnectionString;
        }
        await SqlAsync($"CREATE SCHEMA {_schema}");
        App = root.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("ConnectionStrings:DefaultConnection", Connection);
            builder.UseSetting("Database:AutoMigrate", "true");
            builder.UseSetting("Portal:PublicUrl", "https://portal.example.test");
            foreach (var job in new[] { "FeedSync", "ActiveScan", "OutboxDispatcher", "SlaAlerts", "ReportGenerator", "ReportCleanup", "PackageHealthSync" })
                builder.UseSetting($"BackgroundJobs:{job}:Enabled", "false");
            builder.ConfigureServices(services =>
            {
                services.AddHttpClient(GitHubAppClient.HttpClientName).ConfigurePrimaryHttpMessageHandler(() => new Handler(GitHub.HandleAsync));
                services.AddHttpClient(AzureDevOpsConnector.HttpClientName).ConfigurePrimaryHttpMessageHandler(() => new Handler(request =>
                {
                    AzureCalls.Enqueue(request.RequestUri!.AbsolutePath);
                    return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        Content = JsonContent.Create<object>(request.RequestUri.AbsolutePath.EndsWith("/wiql", StringComparison.Ordinal)
                            ? new { workItems = Array.Empty<int>() } : new { id = 777 })
                    });
                }));
                foreach (var feed in new[] { AdvisoryService.ClientName, HttpVulnerabilityFeedClient.HttpClientName })
                    services.AddHttpClient(feed).ConfigurePrimaryHttpMessageHandler(() => new Handler(_ => Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound))));
                services.AddHttpClient("AiReview").ConfigurePrimaryHttpMessageHandler(() => new Handler(_ => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = JsonContent.Create(new
                    {
                        choices = new[] { new { finish_reason = "stop", message = new { content = LlmFindings } } },
                        usage = new { prompt_tokens = 25, completion_tokens = 15 }
                    })
                })));
            });
        });
        Admin = Client(AuthRoles.Admin);
        Dev = Client(AuthRoles.Dev);
        GitHub.Repositories[PaymentsRepo] = new("acme/payments");
        GitHub.Repositories[ShopRepo] = new("acme/shop");
        GitHub.Repositories[CentralRepo] = new("acme/security");
    }

    public async Task DisposeAsync()
    {
        await App.DisposeAsync();
        await SqlAsync($"DROP SCHEMA {_schema} CASCADE");
    }

    protected HttpClient Client(string role)
    {
        var client = App.CreateClient();
        client.DefaultRequestHeaders.Add(AuthHeaders.DevRole, role);
        client.DefaultRequestHeaders.Add(AuthHeaders.DevUser, $"{role.ToLowerInvariant()}@example.test");
        return client;
    }

    private sealed class Handler(Func<HttpRequestMessage, Task<HttpResponseMessage>> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) => respond(request);
    }

    protected async Task SqlAsync(string sql)
    {
        await using var connection = new NpgsqlConnection(Connection);
        await connection.OpenAsync();
        await new NpgsqlCommand(sql, connection).ExecuteNonQueryAsync();
    }

    protected async Task<T> DbAsync<T>(Func<TrombaDbContext, Task<T>> read)
    {
        using var scope = App.Services.CreateScope();
        return await read(scope.ServiceProvider.GetRequiredService<TrombaDbContext>());
    }

    protected Task SeedAsync(params object[] rows) => DbAsync(async db =>
    {
        db.AddRange(rows);
        return await db.SaveChangesAsync();
    });

    // ---- Settings ----

    protected async Task<GitHubSettingsResponse> SettingsAsync() => (await Admin.GetFromJsonAsync<GitHubSettingsResponse>("/api/v1/integrations/github", Json))!;

    protected async Task<HttpResponseMessage> PutSettingsAsync(Func<UpdateGitHubSettingsRequest, UpdateGitHubSettingsRequest> change)
    {
        var now = await SettingsAsync();
        return await Admin.PutAsJsonAsync("/api/v1/integrations/github", change(new(now.Revision, now.AppId, now.InstallationId,
            CentralRepositoryId: now.Central.RepositoryId, AllowPublicCentralIssues: now.PublicCentralIssuesAllowed,
            AutoCreateAdvisoryIssues: now.AutoCreateAdvisoryIssues)), Json);
    }

    protected async Task ConnectAsync(long? central = null) =>
        await OkAsync(await PutSettingsAsync(r => r with { AppId = 7, InstallationId = 70, PrivateKey = Key, CentralRepositoryId = central }));

    protected async Task<HttpResponseMessage> SwitchAsync(string provider)
    {
        var now = await Admin.GetFromJsonAsync<IntegrationProviderResponse>("/api/v1/integrations/provider", Json);
        return await Admin.PutAsJsonAsync("/api/v1/integrations/provider", new UpdateIntegrationProviderRequest(provider, now!.Revision, true), Json);
    }

    protected async Task UseGitHubAsync(long? central = null)
    {
        await ConnectAsync(central);
        await OkAsync(await SwitchAsync("GitHub"));
    }

    protected async Task<HttpResponseMessage> BindAsync(Guid project, Func<UpdateGitHubProjectRequest, UpdateGitHubProjectRequest> change)
    {
        var now = await Admin.GetFromJsonAsync<GitHubProjectResponse>($"/api/v1/integrations/github/projects/{project}", Json);
        return await Admin.PutAsJsonAsync($"/api/v1/integrations/github/projects/{project}", change(new(now!.Revision, now.Source.RepositoryId, now.IssueTarget,
            now.PostPrComments, now.AutoCreateEnabled, now.AutoCreateMinSeverity, now.AutoCreateOnKev, now.AutoCreateEpssThreshold,
            now.PublicIssuesAllowed, now.PublicPrCommentsAllowed)), Json);
    }

    protected static async Task OkAsync(HttpResponseMessage response) =>
        Assert.True(response.IsSuccessStatusCode, $"{(int)response.StatusCode}: {await response.Content.ReadAsStringAsync()}");

    protected static async Task<string> RefusedAsync(HttpStatusCode status, HttpResponseMessage response)
    {
        var text = await response.Content.ReadAsStringAsync();
        Assert.True(response.StatusCode == status, $"{(int)response.StatusCode}: {text}");
        return text;
    }

    // ---- Data ----

    protected async Task<Project> ProjectAsync(string slug)
    {
        var project = new Project { Id = Guid.NewGuid(), Slug = slug, Name = "Project " + slug, OwnerTeam = "Team-" + slug, CreatedAt = DateTimeOffset.UtcNow };
        await SeedAsync(project);
        return project;
    }

    protected async Task<Finding> FindingAsync(Project project, string advisory, FindingSeverity severity = FindingSeverity.Critical, int daysOld = 0)
    {
        var seen = DateTimeOffset.UtcNow.AddDays(-daysOld);
        var package = new Package { Id = Guid.NewGuid(), Ecosystem = "npm", Name = "lib-" + Guid.NewGuid().ToString("N")[..8], Version = "1.0.0" };
        var finding = new Finding
        {
            Id = Guid.NewGuid(), ProjectId = project.Id, PackageId = package.Id, ExternalId = advisory, Type = FindingType.Vulnerability,
            Severity = severity, FixedVersion = "2.0.0", FirstSeenAt = seen, LastSeenAt = seen
        };
        await SeedAsync(package, finding);
        return finding;
    }

    protected Task<Finding> ReadAsync(Finding finding) => DbAsync(db => db.Findings.AsNoTracking().SingleAsync(f => f.Id == finding.Id));

    protected async Task<OutboxMessage> QueueAsync(string eventType, Guid? project, object payload)
    {
        var now = DateTimeOffset.UtcNow;
        var message = new OutboxMessage
        {
            Id = Guid.NewGuid(), EventType = eventType, ProjectId = project, DeduplicationKey = Guid.NewGuid().ToString(),
            PayloadJson = JsonSerializer.Serialize(payload), CreatedAt = now, NextAttemptAt = now
        };
        await SeedAsync(message);
        return message;
    }

    protected async Task<OutboxDispatchResponse> DispatchAsync()
    {
        var response = await Admin.PostAsync("/api/v1/integrations/outbox/dispatch", null);
        await OkAsync(response);
        return (await response.Content.ReadFromJsonAsync<OutboxDispatchResponse>(Json))!;
    }

    protected async Task<DeadLetter[]> DeadAsync() => (await Admin.GetFromJsonAsync<DeadLetterPage>("/api/v1/admin/outbox/dead-letter", Json))!.Items;

    protected Task<HttpResponseMessage> CreateAsync(Finding finding) => Dev.PostAsync($"/api/v1/findings/{finding.Id}/work-item", null);
}

public sealed record FakeRepository(string Name, long Owner = 55, string Visibility = "private", bool Archived = false, bool HasIssues = true, bool Installed = true);

public sealed class FakeComment
{
    public long Id { get; init; }
    public string User { get; init; } = FakeGitHub.Bot;
    public string Body { get; set; } = "";
    public string? Path { get; init; }
    public int? Line { get; init; }
}

public sealed record FakeIssue(long Number, string Repository, string Title, string Body, string User = FakeGitHub.Bot, bool IsPullRequest = false, string State = "open");

public sealed partial class FakeGitHub
{
    public const string Bot = "tromba-test[bot]";
    public ConcurrentDictionary<long, FakeRepository> Repositories { get; } = new();
    public List<FakeIssue> Issues { get; } = [];
    public List<FakeComment> Comments { get; } = [];
    public List<FakeComment> ReviewComments { get; } = [];
    public ConcurrentQueue<string> Writes { get; } = new();
    public ConcurrentQueue<string> TokenRequests { get; } = new();
    public ConcurrentQueue<string> Hosts { get; } = new();
    public string HeadSha { get; set; } = "";
    public string PullState { get; set; } = "open";
    public long? BaseRepo { get; set; }
    public long? HeadRepo { get; set; }
    public JsonArray Files { get; set; } = [];
    public Dictionary<string, string> Permissions { get; } = new() { ["metadata"] = "read", ["issues"] = "write", ["pull_requests"] = "write" };
    /// <summary>Runs after a write was stored. A result replaces the real answer, like a response lost on the way.</summary>
    public Func<HttpRequestMessage, HttpResponseMessage?> AfterWrite { get; set; } = _ => null;
    /// <summary>Runs first. A result means that GitHub did nothing.</summary>
    public Func<HttpRequestMessage, HttpResponseMessage?> Intercept { get; set; } = _ => null;
    private long _next = 1000;

    [GeneratedRegex(@"^/repos/(?<repo>[^/]+/[^/]+)/(?<rest>.+)$")]
    private static partial Regex RepoPath();

    public async Task<HttpResponseMessage> HandleAsync(HttpRequestMessage request)
    {
        Hosts.Enqueue(request.RequestUri!.Host);
        if (Intercept(request) is { } early) return early;
        var path = request.RequestUri.AbsolutePath;
        var body = request.Content is null ? "" : await request.Content.ReadAsStringAsync();
        lock (this)
        {
            if (path == "/app") return Answer(new { id = 7, slug = "tromba-test" });
            if (path == "/app/installations/70/access_tokens")
            {
                TokenRequests.Enqueue(body);
                var ids = JsonNode.Parse(body)?["repository_ids"]?.AsArray().Select(i => i!.GetValue<long>()).ToArray() ?? [];
                if (ids.Any(id => !Repositories.TryGetValue(id, out var r) || !r.Installed)) return new(HttpStatusCode.UnprocessableEntity);
                return Answer(new { token = "ghs_" + string.Join('-', ids) + ".secret-token" }, HttpStatusCode.Created);
            }
            if (path.StartsWith("/app/installations/", StringComparison.Ordinal))
                return path.EndsWith("/70", StringComparison.Ordinal)
                    ? Answer(new { app_id = 7, account = new { login = "acme" }, permissions = Permissions, suspended_at = (string?)null })
                    : new(HttpStatusCode.NotFound);
            if (path == "/installation/repositories")
            {
                var scope = request.Headers.Authorization!.Parameter!["ghs_".Length..].Split('.')[0];
                var rows = Repositories.Where(r => r.Value.Installed && (scope.Length == 0 || scope.Split('-').Contains(r.Key.ToString())))
                    .Select(r => new
                    {
                        id = r.Key, full_name = r.Value.Name, owner = new { id = r.Value.Owner }, visibility = r.Value.Visibility,
                        archived = r.Value.Archived, disabled = false, has_issues = r.Value.HasIssues
                    }).ToArray();
                return Answer(new { total_count = rows.Length, repositories = rows });
            }

            var match = RepoPath().Match(path);
            if (!match.Success) return new(HttpStatusCode.NotFound);
            var (repo, rest) = (match.Groups["repo"].Value, match.Groups["rest"].Value);
            if (request.Method == HttpMethod.Get)
            {
                if (rest == "issues")
                    return Answer(Issues.Where(i => i.Repository == repo).Select(i => new Dictionary<string, object?>
                    {
                        ["number"] = i.Number, ["body"] = i.Body, ["user"] = new { login = i.User }, ["state"] = i.State
                    }.Concat(i.IsPullRequest ? [new("pull_request", new { })] : Array.Empty<KeyValuePair<string, object?>>()).ToDictionary()).ToArray());
                if (rest.EndsWith("/files", StringComparison.Ordinal)) return Answer(Files);
                if (rest.StartsWith("pulls/", StringComparison.Ordinal) && rest.EndsWith("/comments", StringComparison.Ordinal)) return Answer(List(ReviewComments));
                if (rest.StartsWith("issues/", StringComparison.Ordinal)) return Answer(List(Comments));
                var id = Repositories.Single(r => r.Value.Name == repo).Key;
                var head = HeadRepo ?? id;
                return Answer(new
                {
                    state = PullState, @base = new { repo = new { id = BaseRepo ?? id } },
                    head = new { sha = HeadSha, repo = head == 0 ? null : new { id = head } }
                });
            }

            Writes.Enqueue($"{request.Method} {path}\n{body}");
            var json = JsonNode.Parse(body)!;
            object result;
            if (request.Method == HttpMethod.Patch)
            {
                var id = long.Parse(rest.Split('/')[^1]);
                Comments.Single(c => c.Id == id).Body = json["body"]!.GetValue<string>();
                result = new { id };
            }
            else if (rest == "issues")
            {
                var issue = new FakeIssue(Issues.Count(i => i.Repository == repo) + 1, repo, json["title"]!.GetValue<string>(), json["body"]!.GetValue<string>());
                Issues.Add(issue);
                result = new { number = issue.Number, html_url = "https://evil.example/not-used" };
            }
            else
            {
                var comment = new FakeComment
                {
                    Id = ++_next, Body = json["body"]!.GetValue<string>(), Path = json["path"]?.GetValue<string>(), Line = json["line"]?.GetValue<int>()
                };
                (rest.StartsWith("pulls/", StringComparison.Ordinal) ? ReviewComments : Comments).Add(comment);
                result = new { id = comment.Id };
            }
            return AfterWrite(request) ?? Answer(result, HttpStatusCode.Created);
        }
    }

    private static object List(List<FakeComment> comments) => comments.Select(c => new { id = c.Id, body = c.Body, user = new { login = c.User } }).ToArray();

    private static HttpResponseMessage Answer(object body, HttpStatusCode status = HttpStatusCode.OK) =>
        new(status) { Content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json") };
}
