using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Npgsql;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Modules.Integrations.Services;
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>Rules: <c>plan/specs/email-accounts-alerts.md</c>, sections 3.1 to 3.3.</summary>
public sealed class PasswordLinkTests(WebApplicationFactory<Program> root)
    : IClassFixture<WebApplicationFactory<Program>>, IAsyncLifetime
{
    private const string Admin = "admin@example.com";
    private const string User = "user@example.com";
    private const string OldPassword = "old-password-of-the-user";
    private const string NewPassword = "new-password-of-the-user";
    private const string Portal = "https://portal.example.com";

    private readonly string _schema = "links_" + Guid.NewGuid().ToString("N");
    private readonly DirectoryInfo _keys = Directory.CreateTempSubdirectory("trombudo-links-");
    private readonly MailServer _server = new();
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
    public async Task TheLinkSetsANewPassword_Once_AndEndsWhatWasThereBefore()
    {
        await StartAsync();
        using var session = await SignInAsync(User, OldPassword);
        await ExecuteAsync($"""UPDATE users SET "LockoutUntilUtc" = now() + interval '1 hour', "MustChangePassword" = true WHERE "Email" = '{User}'""");
        var token = await RequestLinkAsync(User);
        Assert.Equal(HttpStatusCode.OK, (await session.GetAsync("/api/v1/auth/me")).StatusCode);

        // A password that breaks the rules does not use up the link.
        Assert.Contains("newPassword", await (await SetAsync(token, "short")).Content.ReadAsStringAsync());
        Assert.Equal(HttpStatusCode.NoContent, (await SetAsync(token, NewPassword)).StatusCode);

        Assert.Equal(HttpStatusCode.Unauthorized, (await session.GetAsync("/api/v1/auth/me")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await LoginAsync(User, OldPassword)).StatusCode);
        var login = await LoginAsync(User, NewPassword);
        Assert.Equal(HttpStatusCode.OK, login.StatusCode);
        Assert.False((await login.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("mustChangePassword").GetBoolean());
        await AssertRefusedAsync(token);
        Assert.Equal(1L, await AuditsAsync("Auth.PasswordResetRequested"));
        Assert.Equal(1L, await AuditsAsync("Auth.PasswordSetByLink"));
    }

    [Fact]
    public async Task TheAnswerNeverTellsWhetherAnAccountExists()
    {
        await StartAsync();
        await AddUserAsync("disabled@example.com");
        await ExecuteAsync("""UPDATE users SET "IsActive" = false WHERE "Email" = 'disabled@example.com'""");
        using var client = NewClient();
        var answers = new List<(HttpStatusCode, string)>();
        foreach (var email in new[] { " User@Example.com", "nobody@example.com", "disabled@example.com", new string('x', 400) + "@example.com" })
        {
            var clock = Stopwatch.StartNew();
            var answer = await ForgotAsync(email);
            Assert.InRange(clock.ElapsedMilliseconds, 990, 5000);
            answers.Add((answer.StatusCode, await answer.Content.ReadAsStringAsync()));
        }
        Assert.Equal((HttpStatusCode.Accepted, ""), Assert.Single(answers.Distinct()));
        await DispatchAsync();
        Assert.Equal(User, Assert.Single(_server.Mails).To);
        // Nothing about the others is recorded, or anybody could fill the log.
        Assert.Equal(1L, await AuditsAsync("Auth.PasswordResetRequested"));
        Assert.Equal(HttpStatusCode.BadRequest, (await ForgotAsync(" ")).StatusCode);
    }

    [Fact]
    public async Task EveryLinkThatDoesNotWork_GetsTheSameAnswer()
    {
        await StartAsync();
        var first = await RequestLinkAsync(User);
        await PassTimeAsync("10 minutes");
        var second = await RequestLinkAsync(User);
        await AssertRefusedAsync(first);

        await ExecuteAsync("""UPDATE password_links SET "ExpiresAt" = now() - interval '1 second'""");
        await AssertRefusedAsync(second);

        await PassTimeAsync("10 minutes");
        var beforeChange = await RequestLinkAsync(User);
        using (var session = await SignInAsync(User, OldPassword))
            Assert.Equal(HttpStatusCode.NoContent, (await PostAsync(session, "/api/v1/auth/change-password",
                new { currentPassword = OldPassword, newPassword = NewPassword })).StatusCode);
        await AssertRefusedAsync(beforeChange);

        await PassTimeAsync("10 minutes");
        var beforeDisable = await RequestLinkAsync(User);
        using var admin = await SignInAsync(Admin, OldPassword);
        foreach (var isActive in new[] { false, true })
            Assert.Equal(HttpStatusCode.OK, (await SendAsync(admin, HttpMethod.Patch, $"/api/v1/admin/users/{await IdAsync(User)}", new { isActive })).StatusCode);
        await AssertRefusedAsync(beforeDisable);
        await AssertRefusedAsync("");
        await AssertRefusedAsync(new string('x', 5000));
    }

    [Fact]
    public async Task OfTwoUsesAtTheSameMoment_OneSucceeds()
    {
        await StartAsync();
        var token = await RequestLinkAsync(User);
        var answers = await Task.WhenAll(Enumerable.Range(0, 6).Select(i => SetAsync(token, $"{NewPassword}-{i}")));
        Assert.Single(answers, a => a.StatusCode == HttpStatusCode.NoContent);
        Assert.Equal(5, answers.Count(a => a.StatusCode == HttpStatusCode.BadRequest));
        Assert.Equal(1L, await AuditsAsync("Auth.PasswordSetByLink"));
    }

    [Fact]
    public async Task RequestsAreLimited_AndTheAnswerStaysTheSame()
    {
        await StartAsync();
        await Task.WhenAll(Enumerable.Range(0, 5).Select(_ => ForgotAsync(User)));
        Assert.Equal(1L, await QueuedAsync("Reset"));
        for (var i = 0; i < 5; i++)
        {
            await PassTimeAsync("6 minutes");
            Assert.Equal(HttpStatusCode.Accepted, (await ForgotAsync(User)).StatusCode);
        }
        Assert.Equal(5L, await QueuedAsync("Reset"));
        await PassTimeAsync("24 hours");
        await ForgotAsync(User);
        Assert.Equal(6L, await QueuedAsync("Reset"));
    }

    [Fact]
    public async Task TheLinkUsesTheConfiguredAddress_AndIsStoredNowhere()
    {
        await StartAsync();
        using (var client = NewClient())
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, "/api/v1/auth/forgot-password") { Content = JsonContent.Create(new { email = User }) };
            request.Headers.Host = "attacker.example.net";
            Assert.Equal(HttpStatusCode.Accepted, (await client.SendAsync(request)).StatusCode);
        }
        await DispatchAsync();
        var text = _server.Mails.Single().Text;
        var token = TokenOf(text);
        Assert.DoesNotContain("attacker", text);
        Assert.Contains($"{Portal}/set-password#{token}", Unfold(text));
        Assert.Contains("Subject: Tromba Portal: set a new password\n", text);
        // The display name is something a person typed.
        Assert.DoesNotContain("Display Name", text);

        Assert.DoesNotContain(_log.Lines, l => l.Contains(token));
        foreach (var table in new[] { "outbox_messages", "audit_logs", "password_links", "users" })
            Assert.Equal(0L, await ScalarAsync($"SELECT count(*) FROM {table} t WHERE t::text LIKE '%{token}%'"));
        Assert.Equal(0L, await ScalarAsync("""SELECT count(*) FROM outbox_messages WHERE "PayloadJson"::text LIKE '%@%'"""));
    }

    [Fact]
    public async Task ARequestLapses_WhenTheMailServerWasAwayTooLong()
    {
        await StartAsync();
        _server.Away = true;
        await ForgotAsync(User);
        await DispatchAsync();
        Assert.Equal("Pending", await ScalarAsync("""SELECT "Status" FROM outbox_messages"""));
        // A failed account mail is no warning about legal deadlines.
        using (var admin = await SignInAsync(Admin, OldPassword))
            Assert.Equal(0, (await admin.GetFromJsonAsync<JsonElement>("/api/v1/email/status")).GetProperty("retrying").GetInt32());
        await ExecuteAsync("""
            UPDATE outbox_messages SET "PayloadJson" = jsonb_set("PayloadJson"::jsonb, '{RequestedAt}', to_jsonb(now() - interval '61 minutes'))
            """);
        _server.Away = false;
        await DispatchAsync();
        Assert.Empty(_server.Mails);
        Assert.Equal("No longer needed", await ScalarAsync("""SELECT "LastError" FROM outbox_messages WHERE "Status" = 'Sent'"""));
    }

    [Fact]
    public async Task AnInvitation_LetsANewUserChooseAPassword_AndAStrangerCannotEndIt()
    {
        await StartAsync();
        using var admin = await SignInAsync(Admin, OldPassword);
        var created = await PostAsync(admin, "/api/v1/admin/users", new { email = "new@example.com", displayName = "Display Name", role = "Dev", sendLink = true });
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        var body = await created.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(JsonValueKind.Null, body.GetProperty("temporaryPassword").ValueKind);
        Assert.Equal(JsonValueKind.Null, body.GetProperty("emailError").ValueKind);
        var mail = Assert.Single(_server.Mails);
        Assert.Contains("Subject: Tromba Portal: your account\n", mail.Text);
        Assert.DoesNotContain("Display Name", mail.Text);
        Assert.DoesNotContain(TokenOf(mail.Text), body.GetRawText());
        Assert.Equal(true, await ScalarAsync("""SELECT "ExpiresAt" > now() + interval '167 hours' FROM password_links"""));

        await RequestLinkAsync("new@example.com");
        Assert.Equal(HttpStatusCode.NoContent, (await SetAsync(TokenOf(mail.Text), NewPassword)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await LoginAsync("new@example.com", NewPassword)).StatusCode);
        Assert.Equal(0L, await ScalarAsync("SELECT count(*) FROM password_links"));
        Assert.Equal(1L, await AuditsAsync("User.LinkSent"));
    }

    [Fact]
    public async Task WhenTheMailServerRefuses_TheAccountExists_AndTheAdminSeesWhy()
    {
        await StartAsync();
        using var admin = await SignInAsync(Admin, OldPassword);
        _server.RefusedRecipient = "new@example.com";
        var created = await PostAsync(admin, "/api/v1/admin/users", new { email = "new@example.com", displayName = "New", role = "Dev", sendLink = true });
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        Assert.Equal("Recipient refused", (await created.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("emailError").GetString());
        Assert.Equal(1L, await ScalarAsync("""SELECT count(*) FROM audit_logs WHERE "Action" = 'User.LinkSent' AND "DetailsJson"::text LIKE '%Recipient refused%'"""));

        // Sending again to somebody who never signed in is another invitation.
        _server.RefusedRecipient = null;
        var url = $"/api/v1/admin/users/{await IdAsync("new@example.com")}/reset-password";
        Assert.Equal(HttpStatusCode.OK, (await PostAsync(admin, url, new { sendLink = true })).StatusCode);
        Assert.Contains("Subject: Tromba Portal: your account\n", Assert.Single(_server.Mails).Text);
    }

    [Fact]
    public async Task AResetByAnAdmin_EndsTheOldPasswordAtOnce_AndSendsALink()
    {
        await StartAsync();
        using var session = await SignInAsync(User, OldPassword);
        using var admin = await SignInAsync(Admin, OldPassword);
        var url = $"/api/v1/admin/users/{await IdAsync(User)}/reset-password";
        Assert.Equal(HttpStatusCode.BadRequest, (await PostAsync(admin, url, new { sendLink = true, temporaryPassword = NewPassword })).StatusCode);
        var reset = await PostAsync(admin, url, new { sendLink = true });
        Assert.Equal(HttpStatusCode.OK, reset.StatusCode);
        Assert.Equal(JsonValueKind.Null, (await reset.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("temporaryPassword").ValueKind);
        Assert.Equal(HttpStatusCode.Unauthorized, (await session.GetAsync("/api/v1/auth/me")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await LoginAsync(User, OldPassword)).StatusCode);
        var text = Assert.Single(_server.Mails).Text;
        Assert.Contains("The old password no longer works.", Unfold(text));
        Assert.Equal(HttpStatusCode.NoContent, (await SetAsync(TokenOf(text), NewPassword)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await LoginAsync(User, NewPassword)).StatusCode);
    }

    [Fact]
    public async Task ADisabledAccount_GetsNoLinkFromAnAdmin_BecauseItCouldNotWork()
    {
        await StartAsync();
        await ExecuteAsync($"""UPDATE users SET "IsActive" = false WHERE "Email" = '{User}'""");
        using var admin = await SignInAsync(Admin, OldPassword);
        var url = $"/api/v1/admin/users/{await IdAsync(User)}/reset-password";
        Assert.Equal(HttpStatusCode.Conflict, (await PostAsync(admin, url, new { sendLink = true })).StatusCode);
        Assert.Empty(_server.Mails);
        Assert.Equal(0L, await ScalarAsync("SELECT count(*) FROM password_links"));
        Assert.Equal(0L, await AuditsAsync("User.PasswordReset"));
        Assert.Equal(HttpStatusCode.OK, (await PostAsync(admin, url, new { })).StatusCode);
    }

    [Fact]
    public async Task TheOwnerIsToldAboutEveryNewPassword()
    {
        await StartAsync();
        Assert.Equal(HttpStatusCode.NoContent, (await SetAsync(await RequestLinkAsync(User), NewPassword)).StatusCode);
        await DispatchAsync();
        Assert.Contains("Subject: Tromba Portal: your password was changed\n", Assert.Single(_server.Mails).Text);

        using var session = await SignInAsync(User, NewPassword);
        Assert.Equal(HttpStatusCode.NoContent, (await PostAsync(session, "/api/v1/auth/change-password",
            new { currentPassword = NewPassword, newPassword = OldPassword })).StatusCode);
        await DispatchAsync();
        Assert.Equal(2, _server.Mails.Count(m => m.To == User && m.Text.Contains("your password was changed")));
    }

    [Theory]
    [InlineData("Testing", "http://portal.example.com", "None", true)]
    [InlineData("Testing", "", "None", false)]
    [InlineData("Testing", Portal, "", false)]
    [InlineData("Production", "http://portal.example.com", "StartTls", false)]
    [InlineData("Production", Portal, "StartTls", true)]
    public async Task ALinkIsOfferedOnly_WhenItCanWorkAndIsSafe(string environment, string address, string security, bool offered)
    {
        await StartAsync(environment, ("Portal:PublicUrl", address), ("Email:Security", security), ("Email:Host", security == "" ? "" : "127.0.0.1"));
        using var client = NewClient();
        Assert.Equal(offered, (await client.GetFromJsonAsync<JsonElement>("/api/v1/auth/config")).GetProperty("passwordResetEnabled").GetBoolean());
        Assert.Equal(offered ? HttpStatusCode.Accepted : HttpStatusCode.NotFound, (await ForgotAsync("nobody@example.com")).StatusCode);
        if (offered) return;

        using var admin = await SignInAsync(Admin, OldPassword);
        Assert.Equal(HttpStatusCode.Conflict, (await PostAsync(admin, "/api/v1/admin/users",
            new { email = "new@example.com", displayName = "New", role = "Dev", sendLink = true })).StatusCode);
        var url = $"/api/v1/admin/users/{await IdAsync(User)}/reset-password";
        Assert.Equal(HttpStatusCode.Conflict, (await PostAsync(admin, url, new { sendLink = true })).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await LoginAsync(User, OldPassword)).StatusCode);
        var reset = await (await PostAsync(admin, url, new { })).Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(20, reset.GetProperty("temporaryPassword").GetString()!.Length);
    }

    [Fact]
    public async Task AForeignPage_CanNeitherRequestNorUseALink()
    {
        await StartAsync();
        using var client = NewClient();
        Assert.Equal(HttpStatusCode.Forbidden, (await PostAsync(client, "/api/v1/auth/forgot-password", new { email = User }, "https://evil.example.net")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await PostAsync(client, "/api/v1/auth/set-password", new { token = "x", newPassword = NewPassword }, "https://evil.example.net")).StatusCode);
    }

    [Fact]
    public async Task AnExistingDatabase_RoutesAccountMails()
    {
        await StartAsync();
        await ExecuteAsync("""
            ALTER TABLE outbox_messages DROP COLUMN "Destination";
            ALTER TABLE outbox_messages ADD COLUMN "Destination" text GENERATED ALWAYS AS (
                CASE WHEN "EventType" = 'EmailReminder' THEN 'Email' WHEN "EventType" IN ('SystemAdvisoryMatched', 'CraDeadline') THEN 'AzureDevOps' ELSE 'Unsupported' END) STORED;
            """);
        using (var scope = _app!.Services.CreateScope())
            await JobRunner.InitializeAsync(scope.ServiceProvider.GetRequiredService<TrombaDbContext>(), default);
        await ForgotAsync(User);
        Assert.Equal("Email", await ScalarAsync("""SELECT "Destination" FROM outbox_messages"""));
    }

    private async Task StartAsync(string environment = "Testing", params (string Key, string Value)[] settings)
    {
        _app = root.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("environment", environment);
            builder.UseSetting("ConnectionStrings:DefaultConnection", _connection);
            builder.UseSetting("Database:AutoMigrate", "true");
            builder.UseSetting("DataProtection:KeyDirectory", _keys.FullName);
            builder.UseSetting("AUTH_MODE", "Local");
            builder.UseSetting("AUTH_COOKIE_SECURE", "false");
            builder.UseSetting("AUTH_BOOTSTRAP_ADMIN_EMAIL", Admin);
            builder.UseSetting("AUTH_BOOTSTRAP_ADMIN_PASSWORD", OldPassword);
            foreach (var job in new[] { "FeedSync", "ActiveScan", "OutboxDispatcher", "SlaAlerts", "CraDeadlines", "ReportGenerator", "ReportCleanup", "PackageHealthSync", "LicenseEvaluation", "WatchlistSync" })
                builder.UseSetting($"BackgroundJobs:{job}:Enabled", "false");
            builder.UseSetting("Email:Host", "127.0.0.1");
            builder.UseSetting("Email:Port", _server.Port.ToString());
            builder.UseSetting("Email:Security", "None");
            builder.UseSetting("Email:From", "portal@example.com");
            builder.UseSetting("Portal:PublicUrl", Portal);
            foreach (var (key, value) in settings) builder.UseSetting(key, value);
            builder.ConfigureServices(services => services.AddSingleton<ILoggerProvider>(_log));
        });
        await AddUserAsync(User);
    }

    /// <summary>An account like that of the first Admin, but without the duty to change the password.</summary>
    private async Task AddUserAsync(string email)
    {
        _ = _app!.Services;
        await ExecuteAsync($"""
            UPDATE users SET "MustChangePassword" = false;
            INSERT INTO users ("Id","Email","DisplayName","AuthProvider","PasswordHash","Role","SecurityStamp","CreatedAtUtc","UpdatedAtUtc","LastLoginAtUtc")
            SELECT gen_random_uuid(), '{email}', 'Display Name', 'Local', "PasswordHash", 'Dev', gen_random_uuid()::text, now(), now(), now() FROM users WHERE "Email" = '{Admin}';
            """);
    }

    private HttpClient NewClient() => _app!.CreateClient();

    private static Task<HttpResponseMessage> PostAsync(HttpClient client, string url, object body, string origin = "http://localhost") =>
        SendAsync(client, HttpMethod.Post, url, body, origin);

    private static async Task<HttpResponseMessage> SendAsync(HttpClient client, HttpMethod method, string url, object body, string origin = "http://localhost")
    {
        using var request = new HttpRequestMessage(method, url) { Content = JsonContent.Create(body) };
        request.Headers.Add("Origin", origin);
        return await client.SendAsync(request);
    }

    private async Task<HttpResponseMessage> LoginAsync(string email, string password)
    {
        using var client = NewClient();
        return await PostAsync(client, "/api/v1/auth/login", new { email, password });
    }

    private async Task<HttpClient> SignInAsync(string email, string password)
    {
        var client = NewClient();
        Assert.Equal(HttpStatusCode.OK, (await PostAsync(client, "/api/v1/auth/login", new { email, password })).StatusCode);
        return client;
    }

    private async Task<HttpResponseMessage> ForgotAsync(string email)
    {
        using var client = NewClient();
        return await PostAsync(client, "/api/v1/auth/forgot-password", new { email });
    }

    private async Task<HttpResponseMessage> SetAsync(string token, string newPassword)
    {
        using var client = NewClient();
        return await PostAsync(client, "/api/v1/auth/set-password", new { token, newPassword });
    }

    private async Task AssertRefusedAsync(string token)
    {
        var answer = await SetAsync(token, NewPassword + "-refused");
        Assert.Equal(HttpStatusCode.BadRequest, answer.StatusCode);
        var errors = (await answer.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("errors");
        Assert.Equal("This link does not work any more. Ask for a new one.", errors.GetProperty("token")[0].GetString());
    }

    /// <summary>Requests a link, sends the mail and returns the secret value in it.</summary>
    private async Task<string> RequestLinkAsync(string email)
    {
        Assert.Equal(HttpStatusCode.Accepted, (await ForgotAsync(email)).StatusCode);
        _server.Mails.Clear();
        await DispatchAsync();
        var mail = _server.Mails.Single(m => m.Text.Contains("set-password"));
        _server.Mails.Clear();
        return TokenOf(mail.Text);
    }

    private static string TokenOf(string text) => Regex.Match(Unfold(text), @"/set-password#([A-Za-z0-9_-]{43})\s").Groups[1].Value is { Length: 43 } token
        ? token : throw new InvalidOperationException("No link in: " + text);

    /// <summary>Joins the lines that quoted-printable text breaks.</summary>
    private static string Unfold(string text) => text.Replace("=\n", "").Replace("=3D", "=");

    private Task PassTimeAsync(string time) => ExecuteAsync($"""UPDATE outbox_messages SET "CreatedAt" = "CreatedAt" - interval '{time}'""");

    private async Task<long> QueuedAsync(string kind) =>
        (long)(await ScalarAsync($"""SELECT count(*) FROM outbox_messages WHERE "EventType" = 'AccountEmail' AND "DeduplicationKey" LIKE '%:{kind}:%'"""))!;

    private async Task<long> AuditsAsync(string action) => (long)(await ScalarAsync($"""SELECT count(*) FROM audit_logs WHERE "Action" = '{action}'"""))!;

    private async Task<Guid> IdAsync(string email) => (Guid)(await ScalarAsync($"""SELECT "Id" FROM users WHERE "Email" = '{email}'"""))!;

    /// <summary>One run of the dispatcher, in which everything that waits is due.</summary>
    private async Task DispatchAsync()
    {
        await ExecuteAsync("""UPDATE outbox_messages SET "NextAttemptAt" = now() WHERE "Status" = 'Pending'""");
        using var scope = _app!.Services.CreateScope();
        await scope.ServiceProvider.GetRequiredService<OutboxDispatcherService>().DispatchBatchAsync(default);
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
