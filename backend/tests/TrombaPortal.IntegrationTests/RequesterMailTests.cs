using System.Globalization;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using TrombaPortal.Api;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Modules.Integrations.Services;
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>Rules: <c>plan/specs/email-users.md</c>, sections 3.4 to 3.7 and 10 (AC #10-#14).</summary>
public sealed class RequesterMailTests(WebApplicationFactory<Program> root)
    : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private const string Admin = "admin@example.com";
    private const string Auditor = "auditor@example.com";
    private const string Dev = "dev@example.com";
    private const string DevTwo = "dev2@example.com";
    private const string Password = "password-of-the-test-user";
    private const string PreviousMigration = "20261228205323_AddAzureDevOpsPrCommentPat";

    private readonly string _schema = "requester_" + Guid.NewGuid().ToString("N");
    private readonly DirectoryInfo _keys = Directory.CreateTempSubdirectory("trombudo-requester-");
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
    public async Task Decisions_AreBatchedIntoOneMail_WithoutDetails_AndWaitFifteenMinutes()
    {
        await StartAsync();
        using var dev = await SignInAsync(Dev);
        using var auditor = await SignInAsync(Auditor);

        var id1 = await RequestSuppressionAsync(dev, "CVE-2026-1001", "Confidential internal rationale 1");
        var id2 = await RequestSuppressionAsync(dev, "CVE-2026-1002", "Confidential internal rationale 2");
        var id3 = await RequestSuppressionAsync(dev, "CVE-2026-1003", "Confidential internal rationale 3");

        Assert.Equal(HttpStatusCode.OK, (await SendAsync(auditor, HttpMethod.Post, $"/api/v1/suppressions/{id1}/review",
            new { decision = "Approve", comment = "Secret reviewer note A" })).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(auditor, HttpMethod.Post, $"/api/v1/suppressions/{id2}/review",
            new { decision = "Approve", comment = "Secret reviewer note B" })).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(auditor, HttpMethod.Post, $"/api/v1/suppressions/{id3}/review",
            new { decision = "Reject", comment = "Secret rejection reason C" })).StatusCode);

        await RunAsync();
        await RunAsync();

        var mail = Assert.Single(_server.Mails);
        Assert.Equal(Dev, mail.To);
        Assert.Contains("Subject: Tromba Portal: your suppression requests were decided\n", mail.Text);
        Assert.Equal("""
            Approved: 2. Rejected: 1.

            Open the portal to see the reasons: https://portal.example.com/findings

            This e-mail leaves out the details on purpose. Sign in to the portal to see them. There you can also switch off these e-mails, under "E-mails" at the top.
            """.ReplaceLineEndings("\n"), Body(mail.Text));
        Assert.DoesNotContain("Secret", mail.Text);
        Assert.DoesNotContain("Confidential", mail.Text);
        Assert.DoesNotContain("CVE-2026", mail.Text);

        // A decision 5 minutes later waits for the 15-minute window, while another user's mail is not blocked.
        _server.Mails.Clear();
        var id4 = await RequestSuppressionAsync(dev, "CVE-2026-1004", "Another secret");
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(auditor, HttpMethod.Post, $"/api/v1/suppressions/{id4}/review",
            new { decision = "Approve", comment = "Later approval" })).StatusCode);

        using var dev2 = await SignInAsync(DevTwo);
        var otherId = await RequestSuppressionAsync(dev2, "CVE-2026-1005", "Other user");
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(auditor, HttpMethod.Post, $"/api/v1/suppressions/{otherId}/review",
            new { decision = "Reject", comment = "No" })).StatusCode);

        await PassTimeAsync("5 minutes");
        await RunAsync();
        var otherMail = Assert.Single(_server.Mails);
        Assert.Equal(DevTwo, otherMail.To);
        Assert.Contains("Approved: 0. Rejected: 1.", Body(otherMail.Text));

        _server.Mails.Clear();
        await PassTimeAsync("11 minutes");
        await RunAsync();
        var laterMail = Assert.Single(_server.Mails);
        Assert.Equal(Dev, laterMail.To);
        Assert.Contains("Approved: 1. Rejected: 0.", Body(laterMail.Text));
    }

    [Fact]
    public async Task DecisionOnRuleFileRequest_IsNotMailed_EvenWhenNameMatchesUserEmail()
    {
        await StartAsync();
        var ruleId = Guid.NewGuid();
        await SeedAsync(new Suppression
        {
            Id = ruleId,
            TargetType = SuppressionTargetType.Cve,
            TargetValue = "CVE-2026-2001",
            ReasonType = SuppressionReasonType.FalsePositive,
            Justification = "From repo file",
            Status = SuppressionStatus.Pending,
            ExpiresAt = DateTimeOffset.UtcNow.AddDays(30),
            RequestedBy = Dev,
            RequestedFromBranch = "main"
        });

        using var auditor = await SignInAsync(Auditor);
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(auditor, HttpMethod.Post, $"/api/v1/suppressions/{ruleId}/review",
            new { decision = "Approve", comment = "Approved" })).StatusCode);

        await RunAsync();
        Assert.Empty(_server.Mails);
    }

    [Fact]
    public async Task SelfDecidedRequests_AreNotMailed()
    {
        await StartAsync();
        using var admin = await SignInAsync(Admin);

        var approvedId = await RequestSuppressionAsync(admin, "CVE-2026-3001", "Own request 1");
        var rejectedId = await RequestSuppressionAsync(admin, "CVE-2026-3002", "Own request 2");

        Assert.Equal(HttpStatusCode.OK, (await SendAsync(admin, HttpMethod.Post, $"/api/v1/suppressions/{approvedId}/review",
            new { decision = "Approve", comment = "Self approved" })).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(admin, HttpMethod.Post, $"/api/v1/suppressions/{rejectedId}/review",
            new { decision = "Reject", comment = "Self rejected" })).StatusCode);

        await RunAsync();
        Assert.Empty(_server.Mails);
    }

    [Fact]
    public async Task PreUpgradeResults_AreMarkedByMigration_AndNotMailed()
    {
        // Build the schema up to the migration just before AddRequesterMails.
        var dbOptions = new DbContextOptionsBuilder<TrombaDbContext>().UseNpgsql(_connection).Options;
        await using (var preDb = new TrombaDbContext(dbOptions))
        {
            await preDb.Database.GetService<IMigrator>().MigrateAsync(PreviousMigration);
            await JobRunner.InitializeAsync(preDb, default);
        }

        // Seed a user, an already-decided suppression, and already-finished reports as they exist before the upgrade.
        var devId = Guid.NewGuid();
        var oldCreated = DateTimeOffset.UtcNow.AddMinutes(-10);
        var oldDone = DateTimeOffset.UtcNow.AddMinutes(-5);
        await ExecuteAsync($$"""
            INSERT INTO users ("Id","Email","DisplayName","AuthProvider","PasswordHash","Role","IsActive","SecurityStamp","CreatedAtUtc","UpdatedAtUtc")
            VALUES ('{{devId}}', '{{Dev}}', 'Dev User', 'Local', 'hash', 'Dev', true, 'stamp', now(), now());

            INSERT INTO suppressions ("Id","TargetType","TargetValue","ReasonType","Justification","Status","ExpiresAt","RequestedBy","RequestedByUserId","ReviewedBy","ReviewedAt")
            VALUES (gen_random_uuid(), 'Cve', 'CVE-2025-9999', 'FalsePositive', 'Old', 'Approved', now() + interval '30 days', '{{Dev}}', '{{devId}}', '{{Auditor}}', now());

            INSERT INTO report_artifacts ("Id","ReportType","Format","Title","ScopeJson","Status","RequestedByUserId","RequestedBy","ExpiresAtUtc","CreatedAtUtc","CompletedAtUtc")
            VALUES
              (gen_random_uuid(), 'technical', 'pdf', 'Old Ready', '{}', 'Completed', '{{devId}}', '{{Dev}}', now() + interval '30 days', '{{oldCreated:O}}', '{{oldDone:O}}'),
              (gen_random_uuid(), 'technical', 'pdf', 'Old Failed', '{}', 'Failed', '{{devId}}', '{{Dev}}', now() + interval '30 days', '{{oldCreated:O}}', '{{oldDone:O}}');
            """);

        // Start the upgraded app, which applies AddRequesterMails automatically, then run the mailer.
        await StartAsync();

        Assert.Equal(0L, await ScalarAsync("""SELECT count(*) FROM suppressions WHERE "DecisionMailId" IS NULL"""));
        Assert.Equal(0L, await ScalarAsync("""SELECT count(*) FROM report_artifacts WHERE "MailId" IS NULL"""));

        await RunAsync();
        Assert.Empty(_server.Mails);
    }

    [Fact]
    public async Task Reports_FailedOrSlowAreMailed_FastOrExpiredAreNot_WithNoDetailsOrAttachment()
    {
        await StartAsync();
        var devId = await UserIdAsync(Dev);
        var slowStart = new DateTimeOffset(2026, 12, 29, 8, 15, 0, TimeSpan.Zero);
        var failedStart = new DateTimeOffset(2026, 12, 29, 8, 20, 0, TimeSpan.Zero);
        var fastStart = new DateTimeOffset(2026, 12, 29, 8, 25, 0, TimeSpan.Zero);
        var expiringStart = new DateTimeOffset(2026, 12, 29, 8, 30, 0, TimeSpan.Zero);

        // Completed report taking 3 minutes -> mailed.
        await SeedAsync(new ReportArtifact
        {
            Id = Guid.NewGuid(),
            ReportType = "technical",
            Format = "pdf",
            Title = "TopSecretProjectAlpha PDF",
            Status = ReportArtifactStatuses.Completed,
            RequestedByUserId = devId,
            RequestedBy = Dev,
            CreatedAtUtc = slowStart,
            CompletedAtUtc = slowStart.AddMinutes(3),
            ExpiresAtUtc = DateTimeOffset.UtcNow.AddDays(30)
        });

        // Failed report (even fast) -> mailed.
        await SeedAsync(new ReportArtifact
        {
            Id = Guid.NewGuid(),
            ReportType = "technical",
            Format = "pdf",
            Title = "ConfidentialProjectBeta",
            Status = ReportArtifactStatuses.Failed,
            ErrorMessage = "Internal stack trace secret",
            RequestedByUserId = devId,
            RequestedBy = Dev,
            CreatedAtUtc = failedStart,
            CompletedAtUtc = failedStart.AddSeconds(5),
            ExpiresAtUtc = DateTimeOffset.UtcNow.AddDays(30)
        });

        // Completed report taking 10 seconds -> NOT mailed.
        await SeedAsync(new ReportArtifact
        {
            Id = Guid.NewGuid(),
            ReportType = "technical",
            Format = "pdf",
            Title = "FastReport",
            Status = ReportArtifactStatuses.Completed,
            RequestedByUserId = devId,
            RequestedBy = Dev,
            CreatedAtUtc = fastStart,
            CompletedAtUtc = fastStart.AddSeconds(10),
            ExpiresAtUtc = DateTimeOffset.UtcNow.AddDays(30)
        });

        await RunAsync();
        await RunAsync();

        Assert.Equal(2, _server.Mails.Count);
        Assert.All(_server.Mails, m =>
        {
            Assert.Equal(Dev, m.To);
            Assert.DoesNotContain("TopSecretProjectAlpha", m.Text);
            Assert.DoesNotContain("ConfidentialProjectBeta", m.Text);
            Assert.DoesNotContain("Internal stack trace secret", m.Text);
            Assert.DoesNotContain("Content-Disposition: attachment", m.Text, StringComparison.OrdinalIgnoreCase);
        });

        var readyMail = Assert.Single(_server.Mails, m => m.Text.Contains("Subject: Tromba Portal: your report is ready\n"));
        var slowStamp = slowStart.UtcDateTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);
        Assert.Equal($"""
            A report that you requested on {slowStamp} UTC is ready.

            Open your reports: https://portal.example.com/reports

            This e-mail leaves out the details on purpose. Sign in to the portal to see them. There you can also switch off these e-mails, under "E-mails" at the top.
            """.ReplaceLineEndings("\n"), Body(readyMail.Text));

        var failedMail = Assert.Single(_server.Mails, m => m.Text.Contains("Subject: Tromba Portal: your report failed\n"));
        var failedStamp = failedStart.UtcDateTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);
        Assert.Equal($"""
            A report that you requested on {failedStamp} UTC could not be created.

            Open your reports: https://portal.example.com/reports

            This e-mail leaves out the details on purpose. Sign in to the portal to see them. There you can also switch off these e-mails, under "E-mails" at the top.
            """.ReplaceLineEndings("\n"), Body(failedMail.Text));

        // A report that expires after queuing but before sending is not mailed.
        _server.Mails.Clear();
        var expiringId = Guid.NewGuid();
        await SeedAsync(new ReportArtifact
        {
            Id = expiringId,
            ReportType = "technical",
            Format = "pdf",
            Title = "ExpiringReport",
            Status = ReportArtifactStatuses.Completed,
            RequestedByUserId = devId,
            RequestedBy = Dev,
            CreatedAtUtc = expiringStart,
            CompletedAtUtc = expiringStart.AddMinutes(4),
            ExpiresAtUtc = DateTimeOffset.UtcNow.AddDays(1)
        });

        await EnqueueAsync();
        await ExecuteAsync($"""UPDATE report_artifacts SET "Status" = 'Expired' WHERE "Id" = '{expiringId}'""");
        await DispatchAsync();

        Assert.Empty(_server.Mails);
        Assert.Equal(1L, await ScalarAsync("""SELECT count(*) FROM outbox_messages WHERE "EventType" = 'UserEmail' AND "LastError" = 'No longer needed'"""));
    }

    [Fact]
    public async Task EachSettingControlsOnlyItsOwnKind_AndUsersOnlyChangeTheirOwn()
    {
        await StartAsync();
        using var dev = await SignInAsync(Dev);
        using var auditor = await SignInAsync(Auditor);
        using var admin = await SignInAsync(Admin);

        // Dev can read and update their own settings; defaults are all true.
        var devDefaults = await SettingsAsync(dev);
        Assert.True(devDefaults.GetProperty("emailReady").GetBoolean());
        Assert.True(devDefaults.GetProperty("reviews").GetBoolean());
        Assert.True(devDefaults.GetProperty("decisions").GetBoolean());
        Assert.True(devDefaults.GetProperty("reports").GetBoolean());

        // Empty body is rejected; caller without an account gets 404.
        Assert.Equal(HttpStatusCode.BadRequest, (await SendAsync(dev, HttpMethod.Put, "/api/v1/auth/email-settings", new { })).StatusCode);
        using (var devMode = root.CreateClient())
        {
            devMode.DefaultRequestHeaders.Add("X-Dev-Role", "Dev");
            Assert.Equal(HttpStatusCode.NotFound, (await devMode.GetAsync("/api/v1/auth/email-settings")).StatusCode);
        }

        // Auditor switches off only decisions; reviews and reports stay on, and Dev's settings stay untouched.
        Assert.Equal(HttpStatusCode.NoContent, (await SendAsync(auditor, HttpMethod.Put, "/api/v1/auth/email-settings", new { decisions = false })).StatusCode);
        var auditorSettings = await SettingsAsync(auditor);
        Assert.True(auditorSettings.GetProperty("reviews").GetBoolean());
        Assert.False(auditorSettings.GetProperty("decisions").GetBoolean());
        Assert.True(auditorSettings.GetProperty("reports").GetBoolean());
        Assert.True((await SettingsAsync(dev)).GetProperty("decisions").GetBoolean());

        // Trigger all 3 kinds for Auditor: a pending request (from Dev), a decided request (requested by Auditor, approved by Admin), and a failed report (for Auditor).
        var auditorReqId = await RequestSuppressionAsync(auditor, "CVE-2026-4001", "Auditor request");
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(admin, HttpMethod.Post, $"/api/v1/suppressions/{auditorReqId}/review",
            new { decision = "Approve", comment = "OK" })).StatusCode);
        _ = await RequestSuppressionAsync(dev, "CVE-2026-4002", "Waiting for auditor");
        await SeedAsync(new ReportArtifact
        {
            Id = Guid.NewGuid(),
            ReportType = "executive",
            Format = "pdf",
            Title = "Auditor Report",
            Status = ReportArtifactStatuses.Failed,
            RequestedByUserId = await UserIdAsync(Auditor),
            RequestedBy = Auditor,
            CreatedAtUtc = DateTimeOffset.UtcNow.AddMinutes(-1),
            CompletedAtUtc = DateTimeOffset.UtcNow,
            ExpiresAtUtc = DateTimeOffset.UtcNow.AddDays(30)
        });

        await RunAsync();
        var auditorMails = _server.Mails.Where(m => m.To == Auditor).Select(m => m.Text).ToList();
        Assert.Equal(2, auditorMails.Count);
        Assert.Contains(auditorMails, t => t.Contains("Subject: Tromba Portal: suppression requests to review\n"));
        Assert.Contains(auditorMails, t => t.Contains("Subject: Tromba Portal: your report failed\n"));
        Assert.DoesNotContain(auditorMails, t => t.Contains("Subject: Tromba Portal: your suppression requests were decided\n"));

        // Turning off reports after queuing cancels only the queued report mail, while decision mails still arrive.
        _server.Mails.Clear();
        var devReqId = await RequestSuppressionAsync(dev, "CVE-2026-4003", "Dev request");
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(auditor, HttpMethod.Post, $"/api/v1/suppressions/{devReqId}/review",
            new { decision = "Approve", comment = "Approved" })).StatusCode);
        await SeedAsync(new ReportArtifact
        {
            Id = Guid.NewGuid(),
            ReportType = "technical",
            Format = "pdf",
            Title = "Dev Report",
            Status = ReportArtifactStatuses.Failed,
            RequestedByUserId = await UserIdAsync(Dev),
            RequestedBy = Dev,
            CreatedAtUtc = DateTimeOffset.UtcNow.AddMinutes(-1),
            CompletedAtUtc = DateTimeOffset.UtcNow,
            ExpiresAtUtc = DateTimeOffset.UtcNow.AddDays(30)
        });

        await EnqueueAsync();
        Assert.Equal(HttpStatusCode.NoContent, (await SendAsync(dev, HttpMethod.Put, "/api/v1/auth/email-settings", new { reports = false })).StatusCode);
        await DispatchAsync();

        var devMails = _server.Mails.Where(m => m.To == Dev).Select(m => m.Text).ToList();
        var onlyDevMail = Assert.Single(devMails);
        Assert.Contains("Subject: Tromba Portal: your suppression requests were decided\n", onlyDevMail);

        // Audit log recorded both settings changes with before/after values.
        Assert.Equal(2L, await ScalarAsync("""SELECT count(*) FROM audit_logs WHERE "Action" = 'User.EmailSettingsChanged'"""));
    }

    private async Task StartAsync(bool autoMigrate = true, params (string Key, string Value)[] settings)
    {
        _app = root.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("ConnectionStrings:DefaultConnection", _connection);
            builder.UseSetting("Database:AutoMigrate", autoMigrate ? "true" : "false");
            builder.UseSetting("DataProtection:KeyDirectory", _keys.FullName);
            builder.UseSetting("AUTH_MODE", "Local");
            builder.UseSetting("AUTH_COOKIE_SECURE", "false");
            builder.UseSetting("AUTH_BOOTSTRAP_ADMIN_EMAIL", Admin);
            builder.UseSetting("AUTH_BOOTSTRAP_ADMIN_PASSWORD", Password);
            foreach (var job in new[] { "FeedSync", "ActiveScan", "OutboxDispatcher", "SlaAlerts", "CraDeadlines", "UserEmails", "ReportGenerator", "ReportCleanup", "PackageHealthSync", "LicenseEvaluation", "WatchlistSync", "AiReviewCleanup" })
                builder.UseSetting($"BackgroundJobs:{job}:Enabled", "false");
            builder.UseSetting("Email:Host", "127.0.0.1");
            builder.UseSetting("Email:Port", _server.Port.ToString());
            builder.UseSetting("Email:Security", "None");
            builder.UseSetting("Email:From", "portal@example.com");
            builder.UseSetting("Portal:PublicUrl", "https://portal.example.com");
            foreach (var (key, value) in settings) builder.UseSetting(key, value);
        });
        _ = _app.Services;
        if (!autoMigrate) return;
        if ((long)(await ScalarAsync("SELECT count(*) FROM users"))! > 1) return;
        await ExecuteAsync("""UPDATE users SET "MustChangePassword" = false""");
        await AddUserAsync(Auditor, "Auditor");
        await AddUserAsync(Dev, "Dev");
        await AddUserAsync(DevTwo, "Dev");
    }

    private Task AddUserAsync(string email, string role, bool isActive = true) => ExecuteAsync($"""
        INSERT INTO users ("Id","Email","DisplayName","AuthProvider","PasswordHash","Role","IsActive","SecurityStamp","CreatedAtUtc","UpdatedAtUtc")
        SELECT gen_random_uuid(), '{email}', 'Display Name', 'Local', "PasswordHash", '{role}', {isActive}, gen_random_uuid()::text, now(), now() FROM users WHERE "Email" = '{Admin}'
        """);

    private async Task<Guid> UserIdAsync(string email) =>
        (Guid)(await ScalarAsync($"""SELECT "Id" FROM users WHERE "Email" = '{email}'"""))!;

    private async Task<HttpClient> SignInAsync(string email)
    {
        var client = _app!.CreateClient();
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(client, HttpMethod.Post, "/api/v1/auth/login", new { email, password = Password })).StatusCode);
        return client;
    }

    private async Task<Guid> RequestSuppressionAsync(HttpClient client, string cve, string justification)
    {
        var response = await SendAsync(client, HttpMethod.Post, "/api/v1/suppressions/request", new
        {
            targetType = "Cve",
            targetValue = cve,
            reasonType = "FalsePositive",
            justification,
            expiresAt = DateTimeOffset.UtcNow.AddDays(30)
        });
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        var json = await response.Content.ReadFromJsonAsync<JsonElement>();
        return json.GetProperty("id").GetGuid();
    }

    private static async Task<HttpResponseMessage> SendAsync(HttpClient client, HttpMethod method, string url, object body)
    {
        using var request = new HttpRequestMessage(method, url) { Content = JsonContent.Create(body) };
        request.Headers.Add("Origin", "http://localhost");
        return await client.SendAsync(request);
    }

    private static Task<JsonElement> SettingsAsync(HttpClient client) => client.GetFromJsonAsync<JsonElement>("/api/v1/auth/email-settings");

    private async Task SeedAsync(object entity)
    {
        using var scope = _app!.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        db.Add(entity);
        await db.SaveChangesAsync();
    }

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
