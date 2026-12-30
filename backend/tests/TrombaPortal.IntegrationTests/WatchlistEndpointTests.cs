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
using TrombaPortal.Modules.Scanning.Contracts;
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>Covers acceptance criteria 15–16 and rule/advisory/notification/work-item endpoints of plan/specs/watchlist.md.</summary>
public sealed class WatchlistEndpointTests(WebApplicationFactory<Program> root)
    : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private readonly string _schema = "wl_api_" + Guid.NewGuid().ToString("N");
    private readonly DirectoryInfo _keys = Directory.CreateTempSubdirectory("trombudo-wlapi-");
    private string _connection = null!;
    private WebApplicationFactory<Program> _app = null!;

    public async Task InitializeAsync()
    {
        using var scope = root.Services.CreateScope();
        _connection = new NpgsqlConnectionStringBuilder(
                scope.ServiceProvider.GetRequiredService<TrombaDbContext>().Database.GetConnectionString())
            { SearchPath = _schema, Pooling = false }.ConnectionString;
        await ExecuteAsync($"CREATE SCHEMA {_schema}");
        _app = root.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("ConnectionStrings:DefaultConnection", _connection);
            builder.UseSetting("Database:AutoMigrate", "true");
            builder.UseSetting("DataProtection:KeyDirectory", _keys.FullName);
            foreach (var job in new[]
            {
                "FeedSync", "ActiveScan", "OutboxDispatcher", "SlaAlerts", "CraDeadlines",
                "ReportGenerator", "ReportCleanup", "PackageHealthSync", "LicenseEvaluation", "WatchlistSync"
            })
            {
                builder.UseSetting($"BackgroundJobs:{job}:Enabled", "false");
            }

            builder.ConfigureServices(services =>
            {
                services.AddHttpClient(AzureDevOpsConnector.HttpClientName)
                    .ConfigurePrimaryHttpMessageHandler(() => new StubHandler(req =>
                        req.RequestUri!.AbsolutePath.Contains("/wiql")
                            ? Json("""{"workItems":[]}""")
                            : Json("""{"id":9001}""")));
            });
        });
    }

    public async Task DisposeAsync()
    {
        await _app.DisposeAsync();
        if (_keys.Exists) _keys.Delete(true);
        await ExecuteAsync($"DROP SCHEMA IF EXISTS {_schema} CASCADE");
    }

    private async Task ExecuteAsync(string sqlText)
    {
        await using var conn = new NpgsqlConnection(_connection);
        await conn.OpenAsync();
        await new NpgsqlCommand(sqlText, conn).ExecuteNonQueryAsync();
    }

    // AC #15
    [Fact]
    public async Task AuthorizationAndDismissValidation_AndWorkItemAndNotifications_WorkAsSpecified()
    {
        using var dev = Client(AuthRoles.Dev);
        using var auditor = Client(AuthRoles.Auditor);
        using var admin = Client(AuthRoles.Admin);

        // Only Admin can create, update, or delete rules.
        Assert.Equal(HttpStatusCode.Forbidden, (await dev.PostAsJsonAsync("/api/v1/watchlist-rules", new { keyword = "keycloak" })).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await auditor.PostAsJsonAsync("/api/v1/watchlist-rules", new { keyword = "keycloak" })).StatusCode);

        var createdResp = await admin.PostAsJsonAsync("/api/v1/watchlist-rules", new
        {
            keyword = "  KeyCloak  ",
            minSeverity = "High",
            requireKev = false,
            createWorkItem = false,
            targetAreaPath = @"Platform\IAM",
            targetTags = "iam, infra",
            isEnabled = true
        });
        Assert.Equal(HttpStatusCode.Created, createdResp.StatusCode);
        var rule = await createdResp.Content.ReadFromJsonAsync<WatchlistRuleResponse>(JsonOptions);
        Assert.NotNull(rule);
        Assert.Equal("keycloak", rule!.Keyword);
        Assert.Equal(4, rule.SyncStates.Count);

        Assert.Equal(HttpStatusCode.Forbidden, (await dev.PutAsJsonAsync($"/api/v1/watchlist-rules/{rule.Id}", new { minSeverity = "Medium", requireKev = false, createWorkItem = false, isEnabled = true })).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await auditor.DeleteAsync($"/api/v1/watchlist-rules/{rule.Id}")).StatusCode);

        // Seed an advisory and a portal notification event for it.
        var advisoryId = Guid.NewGuid();
        var now = DateTimeOffset.UtcNow;
        using (var scope = _app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            db.SystemAdvisories.Add(new SystemAdvisory
            {
                Id = advisoryId,
                ExternalId = "CVE-2026-15001",
                Aliases = ["EUVD-2026-15001"],
                Title = "Keycloak session hijack",
                Summary = "Improper token validation in Keycloak",
                Vendor = "Red Hat",
                Product = "Keycloak",
                Severity = FindingSeverity.High,
                CvssScore = 8.1m,
                IsKev = false,
                Sources = ["Nvd", "Euvd"],
                PublishedAt = now.AddDays(-1),
                Status = SystemAdvisoryStatus.New,
                MatchedRuleId = rule.Id,
                MatchedKeyword = rule.Keyword,
                FirstSeenAt = now,
                LastSeenAt = now,
                UpdatedBy = "system:watchlist-sync",
                UpdatedAt = now
            });
            db.OutboxMessages.Add(new OutboxMessage
            {
                Id = Guid.NewGuid(),
                EventType = DomainEventTypes.SystemAdvisoryMatched,
                DeduplicationKey = $"watchlist:{advisoryId:D}",
                PayloadJson = JsonSerializer.Serialize(new { destination = "Portal", advisoryId, ruleId = rule.Id, keyword = rule.Keyword, externalId = "CVE-2026-15001", kind = "match" }),
                CreatedAt = now,
                NextAttemptAt = now
            });
            await db.SaveChangesAsync();
        }

        // Dev reads rules, advisories (including search), and notifications; gets 403 on PATCH.
        var rulesList = await dev.GetFromJsonAsync<List<WatchlistRuleResponse>>("/api/v1/watchlist-rules", JsonOptions);
        Assert.Single(rulesList!);
        Assert.Equal(1, rulesList![0].AdvisoryCount);

        var advPage = await dev.GetFromJsonAsync<SystemAdvisoryPageResponse>("/api/v1/system-advisories?search=EUVD-2026-15001", JsonOptions);
        var adv = Assert.Single(advPage!.Items);
        Assert.Equal("CVE-2026-15001", adv.ExternalId);
        Assert.Contains(adv.Links, l => l.Source == "NVD" && l.Url.StartsWith("https://"));
        Assert.Contains(adv.Links, l => l.Source == "EUVD" && l.Url.StartsWith("https://"));

        var notifications = await dev.GetFromJsonAsync<NotificationItem[]>("/api/v1/notifications", JsonOptions);
        var notif = Assert.Single(notifications!, n => n.Kind == NotificationKind.SystemAdvisoryMatched);
        Assert.Equal(1, notif.Count);
        Assert.Equal("keycloak", notif.Subject);

        Assert.Equal(HttpStatusCode.Forbidden, (await dev.PatchAsJsonAsync($"/api/v1/system-advisories/{advisoryId}", new { status = "Acknowledged" })).StatusCode);

        // Dismissing without notes is 400.
        Assert.Equal(HttpStatusCode.BadRequest, (await auditor.PatchAsJsonAsync($"/api/v1/system-advisories/{advisoryId}", new { status = "Dismissed" })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await auditor.PatchAsJsonAsync($"/api/v1/system-advisories/{advisoryId}", new { status = "Dismissed", notes = "   " })).StatusCode);

        // Dismissing with notes succeeds and writes audit rows.
        var dismissed = await auditor.PatchAsJsonAsync($"/api/v1/system-advisories/{advisoryId}", new { status = "Dismissed", notes = "Older version only" });
        Assert.Equal(HttpStatusCode.OK, dismissed.StatusCode);
        var dismissedBody = await dismissed.Content.ReadFromJsonAsync<SystemAdvisoryResponse>(JsonOptions);
        Assert.Equal(SystemAdvisoryStatus.Dismissed, dismissedBody!.Status);
        Assert.Equal("Older version only", dismissedBody.Notes);

        // A notes-only patch must preserve the explanation while the advisory remains dismissed.
        Assert.Equal(HttpStatusCode.BadRequest, (await auditor.PatchAsJsonAsync(
            $"/api/v1/system-advisories/{advisoryId}", new { notes = "  " })).StatusCode);
        var edited = await auditor.PatchAsJsonAsync($"/api/v1/system-advisories/{advisoryId}", new { notes = "Reviewed again" });
        Assert.Equal(HttpStatusCode.OK, edited.StatusCode);
        Assert.Equal(SystemAdvisoryStatus.Dismissed, (await edited.Content.ReadFromJsonAsync<SystemAdvisoryResponse>(JsonOptions))!.Status);

        // Manual work item: 400 before global AzDO is configured.
        Assert.Equal(HttpStatusCode.BadRequest, (await dev.PostAsync($"/api/v1/system-advisories/{advisoryId}/work-item", null)).StatusCode);

        // Configure global AzDO -> 201 on first call, 200 on second call.
        using (var scope = _app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            await db.SelectAzureDevOpsAsync();
            db.ProjectAzureDevOpsIntegrations.Add(new ProjectAzureDevOpsIntegration
            {
                Id = Guid.NewGuid(),
                ProjectId = null,
                Enabled = true,
                OrganizationUrl = "https://dev.azure.com/contoso",
                AzureProject = "Platform",
                WorkItemType = "Bug",
                UpdatedBy = "admin@test.example",
                UpdatedAt = now
            });
            await db.SaveChangesAsync();
        }

        var wi1 = await dev.PostAsync($"/api/v1/system-advisories/{advisoryId}/work-item", null);
        Assert.Equal(HttpStatusCode.Created, wi1.StatusCode);
        var wi1Body = await wi1.Content.ReadFromJsonAsync<CreateAdvisoryWorkItemResponse>(JsonOptions);
        Assert.Equal("9001", wi1Body!.WorkItemId);
        Assert.False(wi1Body.AlreadyExisted);

        var wi2 = await dev.PostAsync($"/api/v1/system-advisories/{advisoryId}/work-item", null);
        Assert.Equal(HttpStatusCode.OK, wi2.StatusCode);
        var wi2Body = await wi2.Content.ReadFromJsonAsync<CreateAdvisoryWorkItemResponse>(JsonOptions);
        Assert.True(wi2Body!.AlreadyExisted);

        // Status change after work item exists is 409; notes update is still allowed.
        Assert.Equal(HttpStatusCode.Conflict, (await auditor.PatchAsJsonAsync($"/api/v1/system-advisories/{advisoryId}", new { status = "Acknowledged" })).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await auditor.PatchAsJsonAsync($"/api/v1/system-advisories/{advisoryId}", new { notes = "Ticket tracked" })).StatusCode);

        // Deleting the rule keeps its advisory, notes, and work item (§3.1 rule 4).
        Assert.Equal(HttpStatusCode.NoContent, (await admin.DeleteAsync($"/api/v1/watchlist-rules/{rule.Id}")).StatusCode);
        var afterDelete = await dev.GetFromJsonAsync<SystemAdvisoryPageResponse>("/api/v1/system-advisories", JsonOptions);
        var kept = Assert.Single(afterDelete!.Items);
        Assert.Null(kept.MatchedRuleId);
        Assert.Equal("keycloak", kept.MatchedKeyword);
        Assert.Equal("Ticket tracked", kept.Notes);
        Assert.Equal("9001", kept.WorkItemId);
    }

    // AC #16
    [Fact]
    public async Task DuplicateKeywordCaseInsensitive_And51stEnabledRule_Return409()
    {
        using var admin = Client(AuthRoles.Admin);

        Assert.Equal(HttpStatusCode.Created, (await admin.PostAsJsonAsync("/api/v1/watchlist-rules", new { keyword = "Microsoft IIS", isEnabled = true })).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await admin.PostAsJsonAsync("/api/v1/watchlist-rules", new { keyword = "  microsoft   iis ", isEnabled = true })).StatusCode);

        // Add 49 more enabled rules to reach 50 enabled total.
        for (var i = 2; i <= 50; i++)
        {
            var res = await admin.PostAsJsonAsync("/api/v1/watchlist-rules", new { keyword = $"product-{i:D2}", isEnabled = true });
            Assert.Equal(HttpStatusCode.Created, res.StatusCode);
        }

        // 51st enabled rule -> 409 Conflict.
        Assert.Equal(HttpStatusCode.Conflict, (await admin.PostAsJsonAsync("/api/v1/watchlist-rules", new { keyword = "product-51", isEnabled = true })).StatusCode);

        // 51st rule disabled -> 201 Created, then enabling it via PUT -> 409 Conflict.
        var disabledResp = await admin.PostAsJsonAsync("/api/v1/watchlist-rules", new { keyword = "product-51", isEnabled = false });
        Assert.Equal(HttpStatusCode.Created, disabledResp.StatusCode);
        var disabledRule = await disabledResp.Content.ReadFromJsonAsync<WatchlistRuleResponse>(JsonOptions);

        var enableResp = await admin.PutAsJsonAsync($"/api/v1/watchlist-rules/{disabledRule!.Id}", new
        {
            minSeverity = "High",
            requireKev = false,
            createWorkItem = false,
            targetAreaPath = (string?)null,
            targetTags = (string?)null,
            isEnabled = true
        });
        Assert.Equal(HttpStatusCode.Conflict, enableResp.StatusCode);
    }

    // WL-01 AC #10, #11, #12
    [Fact]
    public async Task RuleRefinements_ValidationStartOverAuditAndVersionMatchFilter_WorkAsSpecified()
    {
        using var admin = Client(AuthRoles.Admin);
        using var dev = Client(AuthRoles.Dev);

        // AC #10: invalid vendor (1 char), invalid product (1 char), invalid versionScope ("16") -> 400 naming fields.
        var badResp = await admin.PostAsJsonAsync("/api/v1/watchlist-rules", new
        {
            keyword = "postgresql",
            vendor = "x",
            product = "y",
            versionScope = "16"
        });
        Assert.Equal(HttpStatusCode.BadRequest, badResp.StatusCode);
        var badBody = await badResp.Content.ReadAsStringAsync();
        Assert.Contains("vendor", badBody);
        Assert.Contains("product", badBody);
        Assert.Contains("versionScope", badBody);

        // Create rule without refinements first.
        var createResp = await admin.PostAsJsonAsync("/api/v1/watchlist-rules", new
        {
            keyword = "postgresql",
            minSeverity = "High",
            isEnabled = true
        });
        Assert.Equal(HttpStatusCode.Created, createResp.StatusCode);
        var created = await createResp.Content.ReadFromJsonAsync<WatchlistRuleResponse>(JsonOptions);
        Assert.NotNull(created);
        Assert.Null(created!.Vendor);
        Assert.Null(created.Product);
        Assert.Null(created.VersionScope);

        // Seed a sync state so we can observe whether PUT clears it.
        var initialStartedAt = created.StartedAt;
        using (var scope = _app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            db.WatchlistSyncStates.Add(new WatchlistSyncState
            {
                RuleId = created.Id,
                Source = WatchlistSource.Nvd,
                LastSucceededAt = initialStartedAt
            });
            await db.SaveChangesAsync();
        }

        // AC #11: pure tightening (null -> non-null) does NOT reset StartedAt or clear sync states.
        await Task.Delay(25);
        var tightenResp = await admin.PutAsJsonAsync($"/api/v1/watchlist-rules/{created.Id}", new
        {
            minSeverity = "High",
            requireKev = false,
            createWorkItem = false,
            targetAreaPath = (string?)null,
            targetTags = (string?)null,
            isEnabled = true,
            vendor = "  PostgreSQL  ",
            product = "  PostgreSQL  ",
            versionScope = "16.*"
        });
        Assert.Equal(HttpStatusCode.OK, tightenResp.StatusCode);
        var tightened = await tightenResp.Content.ReadFromJsonAsync<WatchlistRuleResponse>(JsonOptions);
        Assert.Equal("postgresql", tightened!.Vendor);
        Assert.Equal("postgresql", tightened.Product);
        Assert.Equal("16.x", tightened.VersionScope);
        Assert.True((tightened.StartedAt - initialStartedAt).Duration() < TimeSpan.FromMilliseconds(1));
        Assert.Contains(tightened.SyncStates, s => s.Source == WatchlistSource.Nvd && s.LastSucceededAt.HasValue);

        // AC #11: changing versionScope (16.x -> 17.x) DOES reset StartedAt and clear sync states.
        await Task.Delay(25);
        var changeResp = await admin.PutAsJsonAsync($"/api/v1/watchlist-rules/{created.Id}", new
        {
            minSeverity = "High",
            requireKev = false,
            createWorkItem = false,
            targetAreaPath = (string?)null,
            targetTags = (string?)null,
            isEnabled = true,
            vendor = "postgresql",
            product = "postgresql",
            versionScope = "17.x"
        });
        Assert.Equal(HttpStatusCode.OK, changeResp.StatusCode);
        var changed = await changeResp.Content.ReadFromJsonAsync<WatchlistRuleResponse>(JsonOptions);
        Assert.Equal("17.x", changed!.VersionScope);
        Assert.True(changed.StartedAt > tightened.StartedAt);
        Assert.All(changed.SyncStates, s => Assert.Null(s.LastSucceededAt));

        // AC #10: audit log records Vendor, Product, VersionScope.
        using (var scope = _app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            var audits = await db.AuditLogs.AsNoTracking()
                .Where(a => a.EntityId == created.Id.ToString() && a.Action == "WatchlistRule.Updated")
                .ToListAsync();
            Assert.Contains(audits, a =>
            {
                using var doc = JsonDocument.Parse(a.DetailsJson);
                return doc.RootElement.TryGetProperty("StartedOver", out var so) && so.GetBoolean()
                    && doc.RootElement.TryGetProperty("Current", out var cur)
                    && cur.GetProperty("VersionScope").GetString() == "17.x"
                    && cur.GetProperty("Vendor").GetString() == "postgresql"
                    && cur.GetProperty("Product").GetString() == "postgresql";
            });

            var now = DateTimeOffset.UtcNow;
            db.SystemAdvisories.AddRange(
                new SystemAdvisory
                {
                    Id = Guid.NewGuid(),
                    ExternalId = "CVE-2026-9901",
                    Title = "PG 17 flaw",
                    Vendor = "postgresql",
                    Product = "postgresql",
                    AffectedVersions = ">= 17.0, < 17.2",
                    VersionMatch = SystemAdvisoryVersionMatch.Confirmed,
                    Severity = FindingSeverity.High,
                    Sources = ["Nvd"],
                    Status = SystemAdvisoryStatus.New,
                    MatchedRuleId = created.Id,
                    MatchedKeyword = created.Keyword,
                    FirstSeenAt = now,
                    LastSeenAt = now,
                    UpdatedBy = "system:watchlist-sync",
                    UpdatedAt = now
                },
                new SystemAdvisory
                {
                    Id = Guid.NewGuid(),
                    ExternalId = "CVE-2026-9902",
                    Title = "PG unanalyzed flaw",
                    VersionMatch = SystemAdvisoryVersionMatch.Unconfirmed,
                    Severity = FindingSeverity.High,
                    Sources = ["Nvd"],
                    Status = SystemAdvisoryStatus.New,
                    MatchedRuleId = created.Id,
                    MatchedKeyword = created.Keyword,
                    FirstSeenAt = now,
                    LastSeenAt = now,
                    UpdatedBy = "system:watchlist-sync",
                    UpdatedAt = now
                });
            await db.SaveChangesAsync();
        }

        // AC #12: GET /api/v1/system-advisories returns affectedVersions & versionMatch and filters by versionMatch.
        var confirmedPage = await dev.GetFromJsonAsync<SystemAdvisoryPageResponse>("/api/v1/system-advisories?versionMatch=Confirmed", JsonOptions);
        var confirmed = Assert.Single(confirmedPage!.Items);
        Assert.Equal("CVE-2026-9901", confirmed.ExternalId);
        Assert.Equal(">= 17.0, < 17.2", confirmed.AffectedVersions);
        Assert.Equal(SystemAdvisoryVersionMatch.Confirmed, confirmed.VersionMatch);

        var unconfirmedPage = await dev.GetFromJsonAsync<SystemAdvisoryPageResponse>("/api/v1/system-advisories?versionMatch=Unconfirmed", JsonOptions);
        var unconfirmed = Assert.Single(unconfirmedPage!.Items);
        Assert.Equal("CVE-2026-9902", unconfirmed.ExternalId);
        Assert.Equal(SystemAdvisoryVersionMatch.Unconfirmed, unconfirmed.VersionMatch);
    }

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new System.Text.Json.Serialization.JsonStringEnumConverter() }
    };

    private HttpClient Client(string role)
    {
        var client = _app.CreateClient();
        client.DefaultRequestHeaders.Add(AuthHeaders.DevRole, role);
        client.DefaultRequestHeaders.Add(AuthHeaders.DevUser, $"wlapi-{role.ToLowerInvariant()}@test.example");
        return client;
    }

    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(respond(request));
    }

    private static HttpResponseMessage Json(string body) =>
        new(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
}
