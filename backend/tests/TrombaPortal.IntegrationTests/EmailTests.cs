using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using MailKit.Net.Smtp;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Npgsql;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Integrations.Contracts;
using TrombaPortal.Modules.Integrations.Services;
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>Rules: <c>plan/specs/email.md</c>.</summary>
public sealed class EmailTests(WebApplicationFactory<Program> root)
    : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private const string Contacts = "/api/v1/admin/email-contacts";
    private const string Status = "/api/v1/email/status";

    private readonly string _schema = "mail_" + Guid.NewGuid().ToString("N");
    private readonly DirectoryInfo _keys = Directory.CreateTempSubdirectory("trombudo-mail-");
    private readonly MailServer _server = new();
    private readonly Source _source = new();
    private readonly LogLines _log = new();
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
    public async Task EveryContactGetsOneMail_AlsoWhenTheEventIsQueuedTwice()
    {
        Start();
        await AddContactsAsync("a@example.com", "b@example.com", "c@example.com");
        await QueueAsync();
        await QueueAsync();
        await DispatchAsync();
        await DispatchAsync();

        Assert.Equal(["a@example.com", "b@example.com", "c@example.com"], _server.Mails.Select(m => m.To).Order());
        Assert.Equal(3L, await ScalarAsync("""SELECT count(*) FROM outbox_messages WHERE "Destination" = 'Email' AND "Status" = 'Sent'"""));
        Assert.Equal(0L, await ScalarAsync("""SELECT count(*) FROM outbox_messages WHERE "PayloadJson"::text LIKE '%@%'"""));
    }

    [Fact]
    public async Task TheMailSaysOnlyWhatIsAllowed()
    {
        Start(("Portal:PublicUrl", "https://portal.example.com/"));
        await AddContactsAsync("a@example.com");
        await QueueAsync();
        await DispatchAsync();

        var text = Assert.Single(_server.Mails).Text;
        var id = await ScalarAsync("""SELECT replace("Id"::text, '-', '') FROM outbox_messages""");
        Assert.Contains($"Message-Id: <{id}@example.com>", text, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Subject: Tromba Portal: deadline for case 42\n", text);
        Assert.Contains("Auto-Submitted: auto-generated", text);
        Assert.Equal("""
            A legal deadline is recorded in the Tromba Portal.

            Step: Early warning
            Case: 42
            Deadline: 2026-12-27 18:30 UTC

            Open the case: https://portal.example.com/compliance?case=42

            This e-mail leaves out the details on purpose. Sign in to the portal to see them.
            """.ReplaceLineEndings("\n"), text[(text.IndexOf("\n\n", StringComparison.Ordinal) + 2)..].TrimEnd('\n'));
    }

    [Fact]
    public async Task WithoutAPublicAddress_TheMailHasNoLink()
    {
        Start(("Portal:PublicUrl", ""));
        await AddContactsAsync("a@example.com");
        await QueueAsync();
        await DispatchAsync();
        var text = Assert.Single(_server.Mails).Text;
        Assert.DoesNotContain("http", text);
        Assert.Contains("Open the portal to see the case.", text);
    }

    [Fact]
    public async Task ARefusedRecipient_IsGivenUpAtOnce_AndTheOthersGetTheirMailOnce()
    {
        Start();
        _server.RefusedRecipient = "b@example.com";
        await AddContactsAsync("a@example.com", "b@example.com", "c@example.com");
        await QueueAsync();
        await DispatchAsync();
        await DispatchAsync();

        Assert.Equal(["a@example.com", "c@example.com"], _server.Mails.Select(m => m.To).Order());
        Assert.Equal("Recipient refused", await ScalarAsync("""SELECT "LastError" FROM outbox_messages WHERE "Status" = 'DeadLetter'"""));
        var status = await StatusAsync();
        Assert.Equal(1, status.GetProperty("failed").GetInt32());
        Assert.Equal("Recipient refused", status.GetProperty("lastError").GetString());
        await AssertNoSecretsAsync();
    }

    [Theory]
    [InlineData("recipient", "Recipient refused")]
    [InlineData("sender", "Sender refused")]
    [InlineData("password", "Sign-in refused")]
    public async Task WhatCanBeSolvedLater_IsTriedAgain(string problem, string reason)
    {
        if (problem == "password")
        {
            (_server.OffersStartTls, _server.Login) = (true, "user:right-password");
            Start(trustEveryone: true, ("Email:Security", "StartTls"), ("Email:UserName", "user"), ("Email:Password", "wrong-password"));
        }
        else
        {
            Start();
            _server.RefusesSender = problem == "sender";
            // 450 is for now, 550 would be for good.
            if (problem == "recipient") (_server.RefusedRecipient, _server.RecipientCode) = ("a@example.com", "450");
        }
        await AddContactsAsync("a@example.com");
        await QueueAsync();
        await DispatchAsync();

        Assert.Equal("Pending", await ScalarAsync("""SELECT "Status" FROM outbox_messages"""));
        Assert.Equal(reason, await ScalarAsync("""SELECT "LastError" FROM outbox_messages"""));
        Assert.Equal(1, (await StatusAsync()).GetProperty("retrying").GetInt32());
        await AssertNoSecretsAsync();

        (_server.RefusedRecipient, _server.RefusesSender, _server.Login) = (null, false, _server.Login is null ? null : "user:wrong-password");
        await DispatchAsync();
        Assert.Single(_server.Mails);
        Assert.Equal(0, (await StatusAsync()).GetProperty("retrying").GetInt32());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ADeadMailServer_IsAskedOncePerBatch_AndDoesNotStopOtherMessages(bool silent)
    {
        Start(("Email:TimeoutSeconds", "1"));
        (_server.Away, _server.Silent) = (!silent, silent);
        await AddContactsAsync("a@example.com", "b@example.com", "c@example.com");
        await QueueAsync();
        // Without a selected provider the ticket would be refused for a reason of its own.
        await ScalarAsync("""UPDATE integration_provider SET "Provider" = 'AzureDevOps' RETURNING 1""");
        await SeedAsync(new OutboxMessage
        {
            Id = Guid.NewGuid(), EventType = DomainEventTypes.EpssSpike, DeduplicationKey = "ticket",
            PayloadJson = JsonSerializer.Serialize(new { findingId = Guid.NewGuid() }), CreatedAt = DateTimeOffset.UtcNow.AddMinutes(1)
        });
        await DispatchAsync();

        Assert.Equal(1, _server.Connections);
        Assert.Equal("Sent:5", await ScalarAsync("""SELECT "Status" || ':' || "MaxAttempts" FROM outbox_messages WHERE "DeduplicationKey" = 'ticket'"""));
        Assert.Equal(3L, await ScalarAsync("""SELECT count(*) FROM outbox_messages WHERE "Destination" = 'Email' AND "Status" = 'Pending' AND "MaxAttempts" = 30 AND "AttemptCount" = 1"""));
        Assert.Equal(silent ? "Timed out" : "Mail server not reachable", (await StatusAsync()).GetProperty("lastError").GetString());
        using var client = Client(AuthRoles.Dev);
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/readyz")).StatusCode);

        (_server.Away, _server.Silent) = (false, false);
        await DispatchAsync();
        Assert.Equal(3, _server.Mails.Count);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task WithoutATrustedEncryptedConnection_TheServerGetsNothing(bool offersStartTls)
    {
        (_server.OffersStartTls, _server.Login) = (offersStartTls, "user:password");
        Start(("Email:Security", "StartTls"), ("Email:UserName", "user"), ("Email:Password", "password"));
        await AddContactsAsync("a@example.com");
        await QueueAsync();
        await DispatchAsync();

        Assert.Empty(_server.Mails);
        Assert.Equal(offersStartTls, _server.Commands.Contains("STARTTLS"));
        Assert.DoesNotContain(_server.Commands, c => c.StartsWith("AUTH") || c.StartsWith("MAIL"));
        Assert.Equal("Encryption failed", await ScalarAsync("""SELECT "LastError" FROM outbox_messages"""));
    }

    [Fact]
    public async Task WithATrustedCertificate_ItSignsInAndSends()
    {
        (_server.OffersStartTls, _server.Login) = (true, "user:password");
        Start(trustEveryone: true, ("Email:Security", "StartTls"), ("Email:UserName", "user"), ("Email:Password", "password"));
        await AddContactsAsync("a@example.com");
        await QueueAsync();
        await DispatchAsync();
        Assert.Single(_server.Mails);
    }

    [Fact]
    public async Task ARemovedContact_AndAReminderThatIsNoLongerNeeded_GetNothing()
    {
        Start();
        await AddContactsAsync("a@example.com", "b@example.com");
        await QueueAsync();
        using var admin = Client(AuthRoles.Admin);
        var first = (await admin.GetFromJsonAsync<JsonElement>(Contacts)).EnumerateArray().Single(c => c.GetProperty("address").GetString() == "a@example.com");
        Assert.Equal(HttpStatusCode.NoContent, (await admin.DeleteAsync($"{Contacts}/{first.GetProperty("id").GetGuid()}")).StatusCode);
        await DispatchAsync();
        Assert.Equal("b@example.com", Assert.Single(_server.Mails).To);

        _source.Reminder = null;
        await QueueAsync("second");
        await DispatchAsync();
        Assert.Single(_server.Mails);
        Assert.Equal(2L, await ScalarAsync("""SELECT count(*) FROM outbox_messages WHERE "Status" = 'Sent' AND "LastError" = 'No longer needed'"""));
        Assert.Equal(JsonValueKind.Null, (await StatusAsync()).GetProperty("lastError").ValueKind);
    }

    [Fact]
    public async Task WhenEmailIsOff_NothingIsQueued()
    {
        Start(("Email:Host", ""));
        await AddContactsAsync("a@example.com");
        await QueueAsync();
        Assert.Equal(0L, await ScalarAsync("SELECT count(*) FROM outbox_messages"));
        Assert.Equal("Off", (await StatusAsync()).GetProperty("state").GetString());
    }

    [Fact]
    public async Task Contacts_AreCheckedLimitedAndAudited_WithoutTheirAddress()
    {
        Start();
        using var admin = Client(AuthRoles.Admin);
        async Task<HttpStatusCode> Add(string? name, string address) => (await admin.PostAsJsonAsync(Contacts, new { name, address })).StatusCode;

        Assert.Equal(HttpStatusCode.BadRequest, await Add("Team", "a@example.com\r\nBcc: b@example.com"));
        Assert.Equal(HttpStatusCode.BadRequest, await Add(" ", "a@example.com"));
        Assert.Equal(HttpStatusCode.BadRequest, await Add("a\nb", "a@example.com"));
        Assert.Equal(HttpStatusCode.Created, await Add("Team", " A@Example.com"));
        Assert.Equal(HttpStatusCode.Conflict, await Add("Team", "a@example.com"));
        await AddContactsAsync([.. Enumerable.Range(1, 19).Select(i => $"c{i}@example.com")]);
        Assert.Equal(HttpStatusCode.BadRequest, await Add("One too many", "z@example.com"));
        Assert.Equal(HttpStatusCode.NotFound, (await admin.DeleteAsync($"{Contacts}/{Guid.NewGuid()}")).StatusCode);

        Assert.Equal(20L, await ScalarAsync("""SELECT count(*) FROM audit_logs WHERE "Action" = 'EmailContact.Created'"""));
        Assert.Equal(0L, await ScalarAsync("""SELECT count(*) FROM audit_logs WHERE "DetailsJson"::text LIKE '%example.com%'"""));
    }

    [Fact]
    public async Task OnlyAdminsSeeContacts_AndAuditorsSeeTheState()
    {
        Start();
        await AddContactsAsync("a@example.com");
        foreach (var role in new[] { AuthRoles.Dev, AuthRoles.Auditor })
        {
            using var client = Client(role);
            Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync(Contacts)).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync(Contacts, new { name = "x", address = "x@example.com" })).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await client.DeleteAsync($"{Contacts}/{Guid.NewGuid()}")).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsync($"{Contacts}/{Guid.NewGuid()}/test", null)).StatusCode);
            Assert.Equal(role == AuthRoles.Dev ? HttpStatusCode.Forbidden : HttpStatusCode.OK, (await client.GetAsync(Status)).StatusCode);
        }
        var status = await StatusAsync();
        Assert.Equal("Ready", status.GetProperty("state").GetString());
        Assert.Equal(1, status.GetProperty("contacts").GetInt32());
        Assert.DoesNotContain("example.com", status.GetRawText());
        Assert.DoesNotContain("127.0.0.1", status.GetRawText());
    }

    [Fact]
    public async Task ATestMail_IsSentAtOnce_OnceAMinute()
    {
        Start();
        await AddContactsAsync("a@example.com", "b@example.com");
        using var admin = Client(AuthRoles.Admin);
        var ids = (await admin.GetFromJsonAsync<JsonElement>(Contacts)).EnumerateArray().Select(c => c.GetProperty("id").GetGuid()).ToArray();
        Task<HttpResponseMessage> Test(Guid id) => admin.PostAsync($"{Contacts}/{id}/test", null);

        Assert.Equal(HttpStatusCode.OK, (await Test(ids[0])).StatusCode);
        Assert.Contains("test", Assert.Single(_server.Mails).Text);
        Assert.Equal(HttpStatusCode.TooManyRequests, (await Test(ids[0])).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await Test(Guid.NewGuid())).StatusCode);

        _server.Away = true;
        var failed = await Test(ids[1]);
        Assert.Equal(HttpStatusCode.BadGateway, failed.StatusCode);
        Assert.Contains("Mail server not reachable", await failed.Content.ReadAsStringAsync());
        Assert.Equal(2L, await ScalarAsync("""SELECT count(*) FROM audit_logs WHERE "Action" = 'EmailContact.TestSent'"""));
    }

    [Theory]
    [InlineData("Off", "")]
    [InlineData("Invalid", "smtp.example.com")]
    public async Task WithoutWorkingSettings_ThePortalStarts_AndATestMailIsRefused(string state, string host)
    {
        Start(("Email:Host", host), ("Email:From", ""));
        await AddContactsAsync("a@example.com");
        Assert.Equal(state, (await StatusAsync()).GetProperty("state").GetString());
        using var admin = Client(AuthRoles.Admin);
        var id = (await admin.GetFromJsonAsync<JsonElement>(Contacts))[0].GetProperty("id").GetGuid();
        Assert.Equal(HttpStatusCode.Conflict, (await admin.PostAsync($"{Contacts}/{id}/test", null)).StatusCode);
    }

    [Theory]
    [InlineData("'EpssSpike'")]
    [InlineData("'EpssSpike', 'KnownExploited'")]
    public async Task AnExistingDatabase_RoutesReminders(string knownEvents)
    {
        Start();
        await AddContactsAsync("a@example.com");
        await ExecuteAsync($"""
            ALTER TABLE outbox_messages DROP COLUMN "Destination";
            ALTER TABLE outbox_messages ADD COLUMN "Destination" text GENERATED ALWAYS AS (
                CASE WHEN "EventType" IN ({knownEvents}) THEN 'AzureDevOps' ELSE 'Unsupported' END) STORED;
            """);
        using (var scope = _app!.Services.CreateScope())
            await JobRunner.InitializeAsync(scope.ServiceProvider.GetRequiredService<TrombaDbContext>(), default);
        await QueueAsync();
        Assert.Equal("Email", await ScalarAsync("""SELECT "Destination" FROM outbox_messages"""));
    }

    private void Start(params (string Key, string Value)[] settings) => Start(false, settings);

    private void Start(bool trustEveryone, params (string Key, string Value)[] settings) => _app = root.WithWebHostBuilder(builder =>
    {
        builder.UseSetting("ConnectionStrings:DefaultConnection", _connection);
        builder.UseSetting("Database:AutoMigrate", "true");
        builder.UseSetting("DataProtection:KeyDirectory", _keys.FullName);
        foreach (var job in new[] { "FeedSync", "ActiveScan", "OutboxDispatcher", "SlaAlerts", "ReportGenerator", "ReportCleanup", "PackageHealthSync", "LicenseEvaluation" })
            builder.UseSetting($"BackgroundJobs:{job}:Enabled", "false");
        builder.UseSetting("Email:Host", "127.0.0.1");
        builder.UseSetting("Email:Port", _server.Port.ToString());
        builder.UseSetting("Email:Security", "None");
        builder.UseSetting("Email:From", "portal@example.com");
        foreach (var (key, value) in settings) builder.UseSetting(key, value);
        builder.ConfigureServices(services =>
        {
            services.AddSingleton<IEmailReminderSource>(_source);
            services.AddSingleton<ILoggerProvider>(_log);
            if (trustEveryone)
                services.Replace(ServiceDescriptor.Singleton<Func<SmtpClient>>(() => new SmtpClient { ServerCertificateValidationCallback = (_, _, _, _) => true }));
        });
    });

    private async Task AddContactsAsync(params string[] addresses)
    {
        using var admin = Client(AuthRoles.Admin);
        foreach (var address in addresses)
            Assert.Equal(HttpStatusCode.Created, (await admin.PostAsJsonAsync(Contacts, new { name = "Team", address })).StatusCode);
    }

    private async Task QueueAsync(string eventKey = "first")
    {
        using var scope = _app!.Services.CreateScope();
        await scope.ServiceProvider.GetRequiredService<EmailReminders>().QueueAsync("Test", "42", eventKey, default);
        await scope.ServiceProvider.GetRequiredService<TrombaDbContext>().SaveChangesAsync();
    }

    /// <summary>One run of the dispatcher, in which everything that waits is due.</summary>
    private async Task DispatchAsync()
    {
        await ExecuteAsync("""UPDATE outbox_messages SET "NextAttemptAt" = now() WHERE "Status" = 'Pending'""");
        using var scope = _app!.Services.CreateScope();
        await scope.ServiceProvider.GetRequiredService<OutboxDispatcherService>().DispatchBatchAsync(default);
    }

    private async Task<JsonElement> StatusAsync()
    {
        using var auditor = Client(AuthRoles.Auditor);
        return await auditor.GetFromJsonAsync<JsonElement>(Status);
    }

    private async Task AssertNoSecretsAsync()
    {
        Assert.Equal(0L, await ScalarAsync($"""SELECT count(*) FROM outbox_messages WHERE "LastError" LIKE '%{MailServer.SecretAnswer}%' OR "LastError" LIKE '%@%'"""));
        Assert.DoesNotContain(_log.Lines, l => l.Contains(MailServer.SecretAnswer) || l.Contains("wrong-password"));
        Assert.Contains(_log.Lines, l => l.Contains("refused"));
    }

    private HttpClient Client(string role)
    {
        var client = _app!.CreateClient();
        client.DefaultRequestHeaders.Add("X-Dev-Role", role);
        return client;
    }

    private async Task SeedAsync(object entity)
    {
        using var scope = _app!.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        db.Add(entity);
        await db.SaveChangesAsync();
    }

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

    private sealed class Source : IEmailReminderSource
    {
        public EmailReminder? Reminder { get; set; } = EmailReminder.ForDeadline("Early warning", "42", new(2026, 12, 27, 19, 30, 0, TimeSpan.FromHours(1)), "/compliance?case=42");
        public string Kind => "Test";
        public Task<EmailReminder?> FindAsync(string sourceId, CancellationToken ct) => Task.FromResult(sourceId == "42" ? Reminder : null);
    }

    private sealed class LogLines : ILoggerProvider, ILogger
    {
        public ConcurrentQueue<string> Lines { get; } = new();
        public ILogger CreateLogger(string categoryName) => this;
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            Lines.Enqueue(formatter(state, exception) + exception);
        public void Dispose() { }
    }
}
