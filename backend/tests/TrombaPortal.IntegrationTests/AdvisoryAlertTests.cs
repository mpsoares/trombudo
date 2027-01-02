using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Integrations.Services;
using TrombaPortal.Modules.Scanning.Services;
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>Rules: <c>plan/specs/sbom-vex-generation.md</c>, section 3.6.</summary>
public sealed class AdvisoryAlertTests(WebApplicationFactory<Program> root) : PortalTestBase(root), IAsyncDisposable
{
    private const string Settings = "/api/v1/advisory-alerts/settings";
    private readonly MailServer _server = new();
    private readonly Feed _feed = new();
    private bool _mailIsSetUp = true;

    protected override void ConfigureServices(IServiceCollection services)
    {
        services.RemoveAll<IVulnerabilityFeedClient>();
        services.AddSingleton<IVulnerabilityFeedClient>(_feed);
        services.RemoveAll<EmailSettings>();
        services.AddSingleton(p => EmailSettings.Read(new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Email:Host"] = _mailIsSetUp ? "127.0.0.1" : "", ["Email:Port"] = _server.Port.ToString(), ["Email:Security"] = "None", ["Email:From"] = "portal@example.com"
        }).Build(), p.GetRequiredService<IHostEnvironment>()));
    }

    [Fact]
    public async Task A_new_advisory_for_a_stored_sbom_alerts_once_and_the_mail_names_nothing()
    {
        await SaveAsync("High");
        using var admin = Client(AuthRoles.Admin);
        Assert.Equal(HttpStatusCode.Created, (await admin.PostAsJsonAsync("/api/v1/admin/email-contacts", new { name = "Team", address = "team@example.com" })).StatusCode);
        var vendor = await SeedProjectAsync("vendor-app", "left-pad", p => (p.Origin, p.VendorName, p.OwnerEmail) = (ProjectOrigin.ThirdParty, "Acme", "Owner@example.com"));
        await SeedProjectAsync("own-app", "left-pad", p => p.OwnerEmail = "team@example.com"); // Also a contact, so one mail is enough.
        await ScanAsync();
        Assert.Empty(await AlertsAsync());

        _feed.Severity = FindingSeverity.High;
        await ScanAsync();
        await ScanAsync();
        await DispatchAsync();

        var alerts = await AlertsAsync();
        Assert.Equal(2, alerts.Count);
        Assert.All(alerts, a => Assert.Equal("Sent", a.Status));
        var payload = alerts.Single(a => a.ProjectId == vendor).Payload;
        Assert.Equal(("vendor-app", "ThirdParty", "Acme", Feed.Id, "High", "left-pad", "1.3.0", "npm", "1.3.1"),
            (Text("projectSlug"), Text("projectOrigin"), Text("vendorName"), Text("externalId"), Text("severity"), Text("packageName"), Text("packageVersion"), Text("ecosystem"), Text("fixedVersion")));

        Assert.Equal(["owner@example.com", "team@example.com"], _server.Mails.Select(m => m.To).Order());
        // The whole text, so that no detail can slip in.
        Assert.Equal("""
            New vulnerabilities affect components that are already on record. No new scan was needed to find them.

            Critical: 0
            High: 1
            Medium: 0
            Low: 0
            Severity not known: 0

            Known to be exploited: 0
            Affected projects: 1 (from vendors: 1)

            Open the portal to see the list.

            This e-mail leaves out the details on purpose. Sign in to the portal to see them.
            """.ReplaceLineEndings("\n"), Body(_server.Mails.Single(m => m.To == "owner@example.com").Text));
        Assert.Contains("Affected projects: 2 (from vendors: 1)", _server.Mails.Single(m => m.To == "team@example.com").Text);

        var items = await admin.GetFromJsonAsync<JsonElement>("/api/v1/notifications");
        var item = items.EnumerateArray().Single(i => i.GetProperty("projectName").GetString() == "vendor-app");
        Assert.Equal(("NewAdvisoryAlert", "ThirdParty", "Acme"),
            (item.GetProperty("kind").GetString(), item.GetProperty("projectOrigin").GetString(), item.GetProperty("vendorName").GetString()));

        string? Text(string name) => payload.GetProperty(name).GetString();
    }

    [Fact]
    public async Task A_severity_that_rises_to_the_limit_alerts_once_also_when_it_goes_down_between()
    {
        await SaveAsync("High", email: false);
        await SeedProjectAsync("app", "left-pad");
        foreach (var severity in new[] { FindingSeverity.Low, FindingSeverity.High, FindingSeverity.Low, FindingSeverity.High })
        {
            _feed.Severity = severity;
            await ScanAsync();
        }
        Assert.Equal("High", Assert.Single(await AlertsAsync()).Payload.GetProperty("severity").GetString());
        Assert.Equal(0, await WithDbAsync(db => db.AdvisoryAlertBatches.CountAsync()));
    }

    [Theory]
    [InlineData("KevOnly", FindingSeverity.Critical, false, 0)]
    [InlineData("KevOnly", FindingSeverity.Low, true, 1)]
    [InlineData("Critical", FindingSeverity.High, false, 0)]
    [InlineData("Critical", FindingSeverity.High, true, 1)]
    [InlineData("Medium", FindingSeverity.Medium, false, 1)]
    [InlineData("Low", FindingSeverity.Unknown, false, 0)]
    public async Task The_limit_decides(string limit, FindingSeverity severity, bool isKev, int expected)
    {
        await SaveAsync(limit, email: false);
        await SeedProjectAsync("app", "left-pad");
        (_feed.Severity, _feed.IsKev) = (severity, isKev);
        await ScanAsync();
        Assert.Equal(expected, (await AlertsAsync()).Count);
    }

    [Fact]
    public async Task A_suppressed_finding_and_a_vendor_that_is_left_out_do_not_alert()
    {
        await SaveAsync("Low", vendors: false);
        await SeedProjectAsync("vendor-app", "left-pad", p => p.Origin = ProjectOrigin.ThirdParty);
        await SeedProjectAsync("app", "semver");
        await SeedAsync(new Suppression
        {
            Id = Guid.NewGuid(), TargetType = SuppressionTargetType.Package, TargetValue = "semver", ReasonType = SuppressionReasonType.NotExploitable, Justification = "Accepted",
            Status = SuppressionStatus.Approved, ReviewedBy = "a", RequestedBy = "b", ReviewedAt = DateTimeOffset.UtcNow.AddDays(-1), ExpiresAt = DateTimeOffset.UtcNow.AddDays(90)
        });
        _feed.Severity = FindingSeverity.Critical;
        await ScanAsync();
        Assert.Equal(2, await WithDbAsync(db => db.Findings.CountAsync()));
        Assert.Empty(await AlertsAsync());
    }

    [Fact]
    public async Task A_critical_finding_is_one_notification_and_a_solved_one_is_not_mailed()
    {
        await SaveAsync("Critical");
        await SeedProjectAsync("app", "left-pad", p => p.OwnerEmail = "owner@example.com");
        _feed.Severity = FindingSeverity.Critical;
        await ScanAsync();
        Assert.Single(await AlertsAsync());
        using var dev = Client(AuthRoles.Dev);
        var items = await dev.GetFromJsonAsync<JsonElement>("/api/v1/notifications");
        Assert.Equal("NewCriticalFinding", Assert.Single(items.EnumerateArray()).GetProperty("kind").GetString());

        await WithDbAsync(db => db.Findings.ExecuteUpdateAsync(s => s.SetProperty(f => f.Status, FindingStatus.Resolved)));
        await DispatchAsync();
        Assert.Empty(_server.Mails);
    }

    [Fact]
    public async Task Only_an_admin_changes_the_settings_and_email_needs_a_mail_server()
    {
        _mailIsSetUp = false;
        using var dev = Client(AuthRoles.Dev);
        var defaults = await dev.GetFromJsonAsync<JsonElement>(Settings);
        Assert.Equal(("Critical", false, "Off"),
            (defaults.GetProperty("minAlertSeverity").GetString(), defaults.GetProperty("emailEnabled").GetBoolean(), defaults.GetProperty("emailState").GetString()));
        Assert.Equal(HttpStatusCode.Forbidden, (await PutAsync(dev, "High", false, true)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await PutAsync(Client(AuthRoles.Auditor), "High", false, true)).StatusCode);

        using var admin = Client(AuthRoles.Admin);
        var refused = await PutAsync(admin, "High", true, true);
        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Contains("emailEnabled", await refused.Content.ReadAsStringAsync());
        Assert.Equal(HttpStatusCode.OK, (await PutAsync(admin, "High", false, true)).StatusCode);
        var audit = await WithDbAsync(db => db.AuditLogs.SingleAsync(a => a.Action == "AdvisoryAlerts.SettingsUpdated"));
        Assert.Contains("\"Critical\"", audit.DetailsJson);
        Assert.Contains("\"High\"", audit.DetailsJson);
    }

    [Fact]
    public async Task An_existing_database_learns_the_route()
    {
        using var client = App.CreateClient();
        await WithDbAsync(async db =>
        {
            await db.Database.ExecuteSqlRawAsync("""
                ALTER TABLE outbox_messages DROP COLUMN "Destination";
                ALTER TABLE outbox_messages ADD COLUMN "Destination" text GENERATED ALWAYS AS (
                    CASE WHEN "EventType" IN ('UserEmail', 'GitHubIssue', 'GitHubPrComment') THEN 'Email' ELSE 'Unsupported' END) STORED;
                """);
            await JobRunner.InitializeAsync(db, default);
            return 0;
        });
        await SeedAsync(new OutboxMessage { Id = Guid.NewGuid(), EventType = DomainEventTypes.NewAdvisoryAlert, PayloadJson = "{}", CreatedAt = DateTimeOffset.UtcNow, NextAttemptAt = DateTimeOffset.UtcNow });
        Assert.Equal("Portal", await WithDbAsync(db => db.Database.SqlQuery<string>($"""SELECT "Destination" AS "Value" FROM outbox_messages""").SingleAsync()));
    }

    async ValueTask IAsyncDisposable.DisposeAsync() => await _server.DisposeAsync();

    private async Task SaveAsync(string limit, bool email = true, bool vendors = true)
    {
        using var admin = Client(AuthRoles.Admin);
        Assert.Equal(HttpStatusCode.OK, (await PutAsync(admin, limit, email, vendors)).StatusCode);
    }

    private static Task<HttpResponseMessage> PutAsync(HttpClient client, string limit, bool email, bool vendors) => client.PutAsJsonAsync(Settings,
        new { minAlertSeverity = limit, alertOnKev = true, emailEnabled = email, notifyProjectOwnerEmail = true, includeThirdPartyProjects = vendors });

    private async Task<Guid> SeedProjectAsync(string slug, string packageName, Action<Project>? change = null)
    {
        var (project, scan) = NewProject(slug);
        scan.Source = ScanSource.SbomImport;
        change?.Invoke(project);
        var package = await WithDbAsync(db => db.Packages.AsNoTracking().FirstOrDefaultAsync(p => p.Name == packageName));
        if (package is null) await SeedAsync(package = new Package { Id = Guid.NewGuid(), Ecosystem = "npm", Name = packageName, Version = "1.3.0" });
        await SeedAsync(project, scan, new ProjectDependency { ProjectId = project.Id, PackageId = package.Id, LastSeenScanId = scan.Id });
        return project.Id;
    }

    private async Task ScanAsync()
    {
        // Feed data counts as fresh for hours, and here it changes between two runs.
        ((MemoryCache)App.Services.GetRequiredService<IMemoryCache>()).Clear();
        using var scope = App.Services.CreateScope();
        Assert.True((await scope.ServiceProvider.GetRequiredService<ActiveScanCoordinator>().RunOnceAsync(default)).LockAcquired);
    }

    private async Task DispatchAsync()
    {
        using var scope = App.Services.CreateScope();
        await scope.ServiceProvider.GetRequiredService<OutboxDispatcherService>().DispatchBatchAsync(default);
    }

    private sealed record Alert(Guid? ProjectId, JsonElement Payload, string Status);

    private Task<List<Alert>> AlertsAsync() => WithDbAsync(async db =>
    {
        var rows = await db.OutboxMessages.AsNoTracking().Where(m => m.EventType == DomainEventTypes.NewAdvisoryAlert).ToListAsync();
        var status = await db.Database.SqlQuery<string>($"""SELECT "Status" AS "Value" FROM outbox_messages WHERE "EventType" = 'NewAdvisoryAlert' ORDER BY "Id" """).ToListAsync();
        return rows.OrderBy(r => r.Id).Select((r, i) => new Alert(r.ProjectId, JsonSerializer.Deserialize<JsonElement>(r.PayloadJson), status[i])).ToList();
    });

    /// <summary>The text without headers and without the line breaks that quoted-printable adds.</summary>
    private static string Body(string mail) => mail[(mail.IndexOf("\n\n", StringComparison.Ordinal) + 2)..].Replace("=\n", "").Replace("=3D", "=").TrimEnd('\n');

    private sealed class Feed : IVulnerabilityFeedClient
    {
        public const string Id = "CVE-2027-0001";
        // Without a CVE ID an unrated advisory is not looked up at NVD.
        /// <summary>Null while nobody knows the vulnerability.</summary>
        public FindingSeverity? Severity { get; set; }
        public bool IsKev { get; set; }

        public Task<Dictionary<Guid, IReadOnlyList<FeedAdvisory>>> QueryOsvAsync(IReadOnlyList<FeedPackageQuery> packages, CancellationToken ct) =>
            Task.FromResult(packages.ToDictionary(p => p.PackageId,
                IReadOnlyList<FeedAdvisory> (_) => Severity is { } severity ? [new FeedAdvisory(Id, severity, "1.3.1", severity == FindingSeverity.Unknown ? null : Id, null)] : []));

        public Task<HashSet<string>> FetchKevCvesAsync(CancellationToken ct) => Task.FromResult(IsKev ? new HashSet<string> { Id } : []);

        public Task<Dictionary<string, decimal>> FetchEpssScoresAsync(IReadOnlyList<string> cves, CancellationToken ct) =>
            Task.FromResult(new Dictionary<string, decimal>());
    }
}
