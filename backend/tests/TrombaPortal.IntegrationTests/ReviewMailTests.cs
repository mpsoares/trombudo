using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using TrombaPortal.Api;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Modules.Integrations.Services;
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>Rules: <c>plan/specs/email-users.md</c>, sections 3.1 to 3.3 and 3.5.</summary>
public sealed class ReviewMailTests(WebApplicationFactory<Program> root)
    : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private const string Admin = "admin@example.com";
    private const string Auditor = "auditor@example.com";
    private const string Dev = "dev@example.com";
    private const string Password = "password-of-the-test-user";
    private const string Undecided = "/api/v1/package-approvals?permission=Pending&pageSize=200";

    private readonly string _schema = "review_" + Guid.NewGuid().ToString("N");
    private readonly DirectoryInfo _keys = Directory.CreateTempSubdirectory("trombudo-review-");
    private readonly MailServer _server = new();
    private string _connection = null!;
    private WebApplicationFactory<Program>? _app;

    public async Task InitializeAsync()
    {
        using var scope = root.Services.CreateScope();
        _connection = new NpgsqlConnectionStringBuilder(
                scope.ServiceProvider.GetRequiredService<TrombaDbContext>().Database.GetConnectionString())
            { SearchPath = _schema, Pooling = false }.ConnectionString;
        await ExecuteAsync($"CREATE SCHEMA {_schema}");
    }

    public async Task DisposeAsync()
    {
        if (_app is not null) await _app.DisposeAsync();
        await _server.DisposeAsync();
        if (_keys.Exists) _keys.Delete(true);
        await ExecuteAsync($"DROP SCHEMA {_schema} CASCADE");
    }

    [Fact]
    public async Task NewRequests_GiveEveryReviewerOneMail_ThatNamesNothing()
    {
        await StartAsync();
        await AddUserAsync("disabled@example.com", "Admin", isActive: false);
        using (var admin = await SignInAsync(Admin))
            Assert.Equal(HttpStatusCode.Created, (await SendAsync(admin, HttpMethod.Post, "/api/v1/admin/email-contacts", new { name = "Team", address = "contact@example.com" })).StatusCode);
        await SeedRequestAsync("CVE-1");
        await SeedRequestAsync("CVE-2");
        await SeedRequestAsync("CVE-3", branch: "main");
        await RunAsync();
        await RunAsync();

        Assert.Equal([Admin, Auditor], _server.Mails.Select(m => m.To).Order());
        var text = _server.Mails.First().Text;
        Assert.Contains("Subject: Tromba Portal: suppression requests to review\n", text);
        // The whole text, so that no detail can slip in.
        Assert.Equal("""
            New since the last e-mail: 3. Waiting in total: 3.

            Until a request is approved, its finding stays open and can fail builds.

            Open the queue: https://portal.example.com/suppressions

            This e-mail leaves out the details on purpose. Sign in to the portal to see them. There you can also switch off these e-mails, under "E-mails" at the top.
            """.ReplaceLineEndings("\n"), Body(text));
    }

    [Fact]
    public async Task ALaterRequest_WaitsForTheHour_AndTheTotalCountsAll()
    {
        await StartAsync();
        await SeedRequestAsync("CVE-1");
        await RunAsync();
        _server.Mails.Clear();
        await SeedRequestAsync("CVE-2");
        await PassTimeAsync("10 minutes");
        await RunAsync();
        Assert.Empty(_server.Mails);
        await PassTimeAsync("51 minutes");
        await RunAsync();
        Assert.Equal(2, _server.Mails.Count);
        Assert.Contains("New since the last e-mail: 1. Waiting in total: 2.", Body(_server.Mails.First().Text));
    }

    [Fact]
    public async Task WhatNobodyHasToDecideAnyMore_IsNotMailed()
    {
        await StartAsync();
        await SeedRequestAsync("CVE-1");
        await SeedRequestAsync("CVE-2");
        await EnqueueAsync();
        await ExecuteAsync("""
            UPDATE suppressions SET "Status" = 'Rejected' WHERE "TargetValue" = 'CVE-1';
            UPDATE suppressions SET "ExpiresAt" = now() WHERE "TargetValue" = 'CVE-2';
            """);
        await DispatchAsync();
        Assert.Empty(_server.Mails);
        Assert.Equal(2L, await ScalarAsync("""SELECT count(*) FROM outbox_messages WHERE "EventType" = 'UserEmail' AND "LastError" = 'No longer needed'"""));
    }

    [Fact]
    public async Task AReviewerGetsNoMailAboutOnlyTheirOwnRequests()
    {
        await StartAsync();
        using (var auditor = await SignInAsync(Auditor))
            Assert.Equal(HttpStatusCode.Created, (await SendAsync(auditor, HttpMethod.Post, "/api/v1/suppressions/request", new
            {
                targetType = "Cve", targetValue = "CVE-1", reasonType = "FalsePositive", justification = "Not used", expiresAt = DateTimeOffset.UtcNow.AddDays(30)
            })).StatusCode);
        await RunAsync();
        Assert.Equal(Admin, Assert.Single(_server.Mails).To);

        // A file that claims to come from the auditor is not their own request.
        await SeedRequestAsync("CVE-2", branch: "main", requestedBy: Auditor);
        await PassTimeAsync("2 hours");
        _server.Mails.Clear();
        await RunAsync();
        Assert.Equal(2, _server.Mails.Count);
    }

    [Fact]
    public async Task UndecidedLicenses_AreCountedOnce_AndThePageOfTheLinkShowsThem()
    {
        await StartAsync();
        await SeedPolicyAsync("MIT", LicenseDecision.Approved);
        await SeedPolicyAsync("GPL-3.0-only", LicenseDecision.Denied);
        var project = await SeedProjectAsync();
        await SeedPackageAsync(project, "a", "Apache-2.0");
        await SeedPackageAsync(project, "b", "Apache-2.0");
        await SeedPackageAsync(project, "c", null);
        await SeedPackageAsync(project, "allowed", "MIT");
        await SeedPackageAsync(project, "denied", "GPL-3.0-only");
        await RunAsync();
        await RunAsync();

        Assert.Equal([Admin, Auditor], _server.Mails.Select(m => m.To).Order());
        var text = _server.Mails.First().Text;
        Assert.Contains("Subject: Tromba Portal: licenses to review\n", text);
        Assert.Equal("""
            New since the last e-mail, without a rule that approves or denies them:

            Licenses: 1
            Packages without a known license: 1

            Builds go on, but nobody has decided whether you may use them.

            Open the list: https://portal.example.com/licenses?view=approvals&permission=Pending

            This e-mail leaves out the details on purpose. Sign in to the portal to see them. There you can also switch off these e-mails, under "E-mails" at the top.
            """.ReplaceLineEndings("\n"), Body(text));

        using var auditor = await SignInAsync(Auditor);
        var listed = (await auditor.GetFromJsonAsync<JsonElement>(Undecided)).GetProperty("items").EnumerateArray();
        Assert.Equal(["a", "b", "c"], listed.Select(i => i.GetProperty("name").GetString()).Order());
    }

    [Fact]
    public async Task ANewLicense_WaitsForTheNextDay_AndOneThatIsUndecidedAgainCountsAsNew()
    {
        await StartAsync();
        var project = await SeedProjectAsync();
        await SeedPackageAsync(project, "a", "Apache-2.0");
        await RunAsync();
        _server.Mails.Clear();

        await SeedPackageAsync(project, "b", "ISC");
        await PassTimeAsync("23 hours");
        await RunAsync();
        Assert.Empty(_server.Mails);
        await PassTimeAsync("61 minutes");
        await RunAsync();
        Assert.Equal(2, _server.Mails.Count);
        _server.Mails.Clear();

        await SeedPolicyAsync("ISC", LicenseDecision.Approved);
        await RunAsync();
        await ExecuteAsync("DELETE FROM license_policies");
        await PassTimeAsync("2 days");
        await RunAsync();
        Assert.Equal(2, _server.Mails.Count);
        Assert.Contains("Licenses: 1\nPackages without a known license: 0", Body(_server.Mails.First().Text));
    }

    [Fact]
    public async Task LicensesDecidedBeforeSending_AreNotMailed()
    {
        await StartAsync();
        await SeedPackageAsync(await SeedProjectAsync(), "a", "Apache-2.0");
        await EnqueueAsync();
        await SeedPolicyAsync("Apache-2.0", LicenseDecision.Denied);
        await DispatchAsync();
        Assert.Empty(_server.Mails);
    }

    [Fact]
    public async Task WhoSwitchedItOff_OrIsNoReviewerAnyMore_GetsNothing()
    {
        await StartAsync();
        await AddUserAsync("former@example.com", "Auditor");
        await SeedRequestAsync("CVE-1");
        await EnqueueAsync();
        Assert.Equal(3L, await ScalarAsync("""SELECT count(*) FROM outbox_messages WHERE "EventType" = 'UserEmail'"""));

        await ExecuteAsync("""UPDATE users SET "Role" = 'Dev' WHERE "Email" = 'former@example.com'""");
        using var auditor = await SignInAsync(Auditor);
        Assert.True((await SettingsAsync(auditor)).GetProperty("reviews").GetBoolean());
        Assert.Equal(HttpStatusCode.BadRequest, (await SendAsync(auditor, HttpMethod.Put, "/api/v1/auth/email-settings", new { })).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await SendAsync(auditor, HttpMethod.Put, "/api/v1/auth/email-settings", new { reviews = false })).StatusCode);
        Assert.False((await SettingsAsync(auditor)).GetProperty("reviews").GetBoolean());
        Assert.Equal(1L, await ScalarAsync("""SELECT count(*) FROM audit_logs WHERE "Action" = 'User.EmailSettingsChanged'"""));
        await DispatchAsync();
        Assert.Equal(Admin, Assert.Single(_server.Mails).To);

        // Only the caller's own setting changed.
        using var admin = await SignInAsync(Admin);
        Assert.True((await SettingsAsync(admin)).GetProperty("reviews").GetBoolean());
        Assert.False(await OptedOutAsync(admin));
        await SendAsync(admin, HttpMethod.Put, "/api/v1/auth/email-settings", new { reviews = false });
        Assert.True(await OptedOutAsync(admin));

        // Nobody is left to tell, so the next request stays unmarked until somebody is.
        await PassTimeAsync("2 hours");
        await SeedRequestAsync("CVE-2");
        await RunAsync();
        await SendAsync(admin, HttpMethod.Put, "/api/v1/auth/email-settings", new { reviews = true });
        _server.Mails.Clear();
        await RunAsync();
        Assert.Contains("New since the last e-mail: 1.", Body(Assert.Single(_server.Mails).Text));
    }

    /// <summary>Rules: <c>plan/specs/auditor-roles.md</c>, section 3.7.</summary>
    [Fact]
    public async Task EachReviewer_HearsOnlyAboutTheirArea()
    {
        await StartAsync();
        await AddUserAsync("license@example.com", "LicenseAuditor");
        await AddUserAsync("appsec@example.com", "AppSecAuditor");
        await SeedRequestAsync("CVE-1");
        await SeedRequestAsync("CVE-2");
        await SeedRequestAsync("GPL-3.0-only", type: SuppressionTargetType.License);
        await SeedRequestAsync("npm:a", type: SuppressionTargetType.Package);
        await RunAsync();
        Assert.Equal(["admin 4", "appsec 2", "auditor 4", "license 1"], _server.Mails.Select(m =>
            $"{m.To.Split('@')[0]} {Enumerable.Range(0, 9).Single(n => Body(m.Text).Contains($"New since the last e-mail: {n}. Waiting in total: {n}."))}").Order());

        _server.Mails.Clear();
        await SeedPackageAsync(await SeedProjectAsync(), "a", "Apache-2.0");
        await EnqueueAsync();
        await AddUserAsync("moved@example.com", "LicenseAuditor");
        await DispatchAsync();
        Assert.Equal([Admin, Auditor, "license@example.com"], _server.Mails.Select(m => m.To).Order());
    }

    [Fact]
    public async Task WhoMovedToTheOtherArea_GetsNoMailQueuedForTheOldOne()
    {
        await StartAsync();
        await AddUserAsync("moved@example.com", "LicenseAuditor");
        await SeedRequestAsync("GPL-3.0-only", type: SuppressionTargetType.License);
        await SeedPackageAsync(await SeedProjectAsync(), "a", "Apache-2.0");
        await EnqueueAsync();
        await ExecuteAsync("""UPDATE users SET "Role" = 'AppSecAuditor' WHERE "Email" = 'moved@example.com'""");
        await DispatchAsync();
        Assert.Equal(4, _server.Mails.Count);
        Assert.DoesNotContain("moved@example.com", _server.Mails.Select(m => m.To));
    }

    [Fact]
    public async Task ARequestThatNobodyInItsAreaIsToldAbout_IsMailedLater()
    {
        await StartAsync();
        await AddUserAsync("appsec@example.com", "AppSecAuditor");
        using var admin = await SignInAsync(Admin);
        Assert.False(await OptedOutAsync(admin));
        await ExecuteAsync("""UPDATE users SET "EmailReviews" = false WHERE "Role" IN ('Admin', 'Auditor')""");
        // Nobody is told about license requests, although one reviewer still gets e-mail.
        Assert.True(await OptedOutAsync(admin));
        using (var appSec = await SignInAsync("appsec@example.com")) Assert.False(await OptedOutAsync(appSec));

        await SeedRequestAsync("CVE-1");
        await SeedRequestAsync("GPL-3.0-only", type: SuppressionTargetType.License);
        await RunAsync();
        Assert.Equal("appsec@example.com", Assert.Single(_server.Mails).To);

        await ExecuteAsync("""UPDATE users SET "EmailReviews" = true WHERE "Role" = 'Admin'""");
        await PassTimeAsync("2 hours");
        _server.Mails.Clear();
        await RunAsync();
        var mail = Assert.Single(_server.Mails);
        Assert.Equal(Admin, mail.To);
        Assert.Contains("New since the last e-mail: 1. Waiting in total: 2.", Body(mail.Text));
    }

    [Fact]
    public async Task WithoutEmail_TheBacklogWaits_UntilItWorks()
    {
        await StartAsync(("Email:Host", ""));
        await SeedRequestAsync("CVE-1");
        await SeedPackageAsync(await SeedProjectAsync(), "a", "Apache-2.0");
        await RunAsync();
        Assert.Equal(0L, await ScalarAsync("""SELECT count(*) FROM outbox_messages WHERE "EventType" = 'UserEmail'"""));
        await _app!.DisposeAsync();
        await StartAsync();
        await RunAsync();
        Assert.Equal(4, _server.Mails.Count);
    }

    [Fact]
    public async Task TheJobQueuesTheMails_AndTheSettingsNeedAnAccount()
    {
        await StartAsync();
        await SeedRequestAsync("CVE-1");
        using var admin = await SignInAsync(Admin);
        Assert.Equal(HttpStatusCode.Accepted, (await SendAsync(admin, HttpMethod.Post, "/api/v1/admin/jobs/UserEmails/run", new { })).StatusCode);
        for (var i = 0; i < 100 && (long)(await ScalarAsync("""SELECT count(*) FROM job_runs WHERE "JobName" = 'UserEmails' AND "Status" = 'Succeeded'"""))! == 0; i++)
            await Task.Delay(100);
        await DispatchAsync();
        Assert.Equal(2, _server.Mails.Count);

        using var nobody = _app!.CreateClient();
        Assert.Equal(HttpStatusCode.Unauthorized, (await nobody.GetAsync("/api/v1/auth/email-settings")).StatusCode);
        using var devMode = root.CreateClient();
        devMode.DefaultRequestHeaders.Add("X-Dev-Role", "Admin");
        Assert.Equal(HttpStatusCode.NotFound, (await devMode.GetAsync("/api/v1/auth/email-settings")).StatusCode);
    }

    [Fact]
    public async Task AnExistingDatabase_RoutesUserMails()
    {
        await StartAsync();
        await ExecuteAsync("""
            ALTER TABLE outbox_messages DROP COLUMN "Destination";
            ALTER TABLE outbox_messages ADD COLUMN "Destination" text GENERATED ALWAYS AS (
                CASE WHEN "EventType" IN ('EmailReminder', 'AccountEmail') THEN 'Email' WHEN "EventType" IN ('SystemAdvisoryMatched', 'CraDeadline') THEN 'AzureDevOps' ELSE 'Unsupported' END) STORED;
            """);
        using (var scope = _app!.Services.CreateScope())
            await JobRunner.InitializeAsync(scope.ServiceProvider.GetRequiredService<TrombaDbContext>(), default);
        await SeedRequestAsync("CVE-1");
        await EnqueueAsync();
        Assert.Equal("Email", await ScalarAsync("""SELECT DISTINCT "Destination" FROM outbox_messages"""));
    }

    private async Task StartAsync(params (string Key, string Value)[] settings)
    {
        _app = root.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("ConnectionStrings:DefaultConnection", _connection);
            builder.UseSetting("Database:AutoMigrate", "true");
            builder.UseSetting("DataProtection:KeyDirectory", _keys.FullName);
            builder.UseSetting("AUTH_MODE", "Local");
            builder.UseSetting("AUTH_COOKIE_SECURE", "false");
            builder.UseSetting("AUTH_BOOTSTRAP_ADMIN_EMAIL", Admin);
            builder.UseSetting("AUTH_BOOTSTRAP_ADMIN_PASSWORD", Password);
            foreach (var job in new[] { "FeedSync", "ActiveScan", "OutboxDispatcher", "SlaAlerts", "CraDeadlines", "UserEmails", "ReportGenerator", "ReportCleanup", "PackageHealthSync", "LicenseEvaluation", "WatchlistSync" })
                builder.UseSetting($"BackgroundJobs:{job}:Enabled", "false");
            builder.UseSetting("Email:Host", "127.0.0.1");
            builder.UseSetting("Email:Port", _server.Port.ToString());
            builder.UseSetting("Email:Security", "None");
            builder.UseSetting("Email:From", "portal@example.com");
            builder.UseSetting("Portal:PublicUrl", "https://portal.example.com");
            foreach (var (key, value) in settings) builder.UseSetting(key, value);
        });
        _ = _app.Services;
        if ((long)(await ScalarAsync("SELECT count(*) FROM users"))! > 1) return;
        await ExecuteAsync("""UPDATE users SET "MustChangePassword" = false""");
        await AddUserAsync(Auditor, "Auditor");
        await AddUserAsync(Dev, "Dev");
    }

    private Task AddUserAsync(string email, string role, bool isActive = true) => ExecuteAsync($"""
        INSERT INTO users ("Id","Email","DisplayName","AuthProvider","PasswordHash","Role","IsActive","SecurityStamp","CreatedAtUtc","UpdatedAtUtc")
        SELECT gen_random_uuid(), '{email}', 'Display Name', 'Local', "PasswordHash", '{role}', {isActive}, gen_random_uuid()::text, now(), now() FROM users WHERE "Email" = '{Admin}'
        """);

    private async Task<HttpClient> SignInAsync(string email)
    {
        var client = _app!.CreateClient();
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(client, HttpMethod.Post, "/api/v1/auth/login", new { email, password = Password })).StatusCode);
        return client;
    }

    private static async Task<HttpResponseMessage> SendAsync(HttpClient client, HttpMethod method, string url, object body)
    {
        using var request = new HttpRequestMessage(method, url) { Content = JsonContent.Create(body) };
        request.Headers.Add("Origin", "http://localhost");
        return await client.SendAsync(request);
    }

    private static Task<JsonElement> SettingsAsync(HttpClient client) => client.GetFromJsonAsync<JsonElement>("/api/v1/auth/email-settings");

    private static async Task<bool> OptedOutAsync(HttpClient client) =>
        (await client.GetFromJsonAsync<JsonElement>("/api/v1/email/status")).GetProperty("allReviewersOptedOut").GetBoolean();

    private Task SeedRequestAsync(string cve, string? branch = null, string requestedBy = Dev,
        SuppressionTargetType type = SuppressionTargetType.Cve) => SeedAsync(new Suppression
    {
        Id = Guid.NewGuid(), TargetType = type, TargetValue = cve, ReasonType = SuppressionReasonType.FalsePositive,
        Justification = "Secret detail", Status = SuppressionStatus.Pending, ExpiresAt = DateTimeOffset.UtcNow.AddDays(30), RequestedBy = requestedBy, RequestedFromBranch = branch
    });

    private Task SeedPolicyAsync(string license, LicenseDecision decision) => SeedAsync(new LicensePolicy
    {
        Id = Guid.NewGuid(), SpdxId = license, Decision = decision, UpdatedBy = "test", UpdatedAt = DateTimeOffset.UtcNow
    });

    private async Task<Guid> SeedProjectAsync()
    {
        var id = Guid.NewGuid();
        await SeedAsync(new Project { Id = id, Slug = id.ToString("N"), Name = "demo", CreatedAt = DateTimeOffset.UtcNow });
        return id;
    }

    private async Task SeedPackageAsync(Guid project, string name, string? license)
    {
        var (scan, package) = (Guid.NewGuid(), Guid.NewGuid());
        await SeedAsync(new Scan { Id = scan, ProjectId = project, Branch = "main", CommitSha = "1", Source = ScanSource.CI, ScannedAt = DateTimeOffset.UtcNow, SummaryJson = "{}" });
        await SeedAsync(new Package { Id = package, Ecosystem = "npm", Name = name, Version = "1.0.0" });
        await SeedAsync(new ProjectDependency { ProjectId = project, PackageId = package, LastSeenScanId = scan, License = license });
    }

    private async Task SeedAsync(object entity)
    {
        using var scope = _app!.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        db.Add(entity);
        await db.SaveChangesAsync();
    }

    /// <summary>One run of the job and one of the dispatcher.</summary>
    private async Task RunAsync()
    {
        await EnqueueAsync();
        await DispatchAsync();
    }

    private async Task EnqueueAsync()
    {
        using var scope = _app!.Services.CreateScope();
        await scope.ServiceProvider.GetRequiredService<ReviewEmails>().EnqueueAsync(checkLicenses: true, default);
    }

    private async Task DispatchAsync()
    {
        using var scope = _app!.Services.CreateScope();
        await scope.ServiceProvider.GetRequiredService<OutboxDispatcherService>().DispatchBatchAsync(default);
    }

    private Task PassTimeAsync(string time) => ExecuteAsync($"""UPDATE outbox_messages SET "CreatedAt" = "CreatedAt" - interval '{time}'""");

    /// <summary>The text without headers and without the line breaks that quoted-printable adds.</summary>
    private static string Body(string mail) => mail[(mail.IndexOf("\n\n", StringComparison.Ordinal) + 2)..].Replace("=\n", "").Replace("=3D", "=").TrimEnd('\n');

    private async Task ExecuteAsync(string sql)
    {
        await using var connection = new NpgsqlConnection(_connection);
        await connection.OpenAsync();
        await using var command = new NpgsqlCommand(sql, connection);
        await command.ExecuteNonQueryAsync();
    }

    private async Task<object?> ScalarAsync(string sql)
    {
        await using var connection = new NpgsqlConnection(_connection);
        await connection.OpenAsync();
        await using var command = new NpgsqlCommand(sql, connection);
        return await command.ExecuteScalarAsync();
    }
}
