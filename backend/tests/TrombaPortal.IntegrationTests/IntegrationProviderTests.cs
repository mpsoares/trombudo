using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Npgsql;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Integrations.Contracts;
using TrombaPortal.Modules.Integrations.Services;
using Xunit;

namespace TrombaPortal.IntegrationTests;

public sealed class IntegrationProviderTests(WebApplicationFactory<Program> root) : GitHubFixture(root)
{
    private const string Url = "/api/v1/integrations/provider";

    private static ProjectAzureDevOpsIntegration Azure(Guid? project = null, bool enabled = true, bool autoCreate = false) => new()
    {
        Id = Guid.NewGuid(), ProjectId = project, Enabled = enabled, OrganizationUrl = "https://azure.test/org", AzureProject = "Board", WorkItemType = "Bug",
        AutoCreateEnabled = autoCreate, UpdatedBy = "test", UpdatedAt = DateTimeOffset.UtcNow
    };

    [Theory]
    [InlineData("global", "AzureDevOps")]
    [InlineData("project", "AzureDevOps")]
    [InlineData("disabled", "AzureDevOps")]
    [InlineData("empty", "None")]
    public async Task AnUpgrade_KeepsAzureDevOps_WhereItWasConfigured(string fixture, string expected)
    {
        // Back to the version before the provider selection, with data of that time.
        await DbAsync(async db =>
        {
            var migrations = db.Database.GetMigrations().ToList();
            await db.GetService<IMigrator>().MigrateAsync(migrations[migrations.FindIndex(m => m.EndsWith("_AddGitHubIntegration", StringComparison.Ordinal)) - 1]);
            return 0;
        });
        var (project, ticket, unknown) = (Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid());
        await SqlAsync($$"""
            INSERT INTO projects ("Id","Slug","Name","DefaultBranch","CriticalityTier","IsArchived","CreatedAt") VALUES ('{{project}}','old','Old','main','Tier3',false,now());
            INSERT INTO packages ("Id","Ecosystem","Name","Version") VALUES ('{{project}}','npm','lib','1.0.0');
            INSERT INTO findings ("Id","ProjectId","PackageId","Type","ExternalId","Severity","IsKev","Status","FirstSeenAt","LastSeenAt","IsUnconfirmed","WorkItemId")
                VALUES ('{{ticket}}','{{project}}','{{project}}','Vulnerability','CVE-1','High',false,'Open',now(),now(),false,'41'),
                       ('{{unknown}}','{{project}}','{{project}}','Vulnerability','CVE-2','High',false,'Open',now(),now(),false,'42');
            INSERT INTO audit_logs ("Id","Actor","Action","EntityType","EntityId","DetailsJson","Timestamp")
                VALUES (gen_random_uuid(),'x','WorkItem.Created','Finding','{{ticket}}','{"WorkItemId":"41","WorkItemUrl":"https://azure.test/old/41"}',now());
            """);
        if (fixture != "empty")
            await SqlAsync($$"""
                INSERT INTO project_azure_devops_integrations ("Id","ProjectId","Enabled","OrganizationUrl","AzureProject","WorkItemType","AutoCreateEnabled",
                    "AutoCreateMinSeverity","AutoCreateOnKev","AutoCreateEpssThreshold","UpdatedBy","UpdatedAt")
                VALUES (gen_random_uuid(),{{(fixture == "project" ? $"'{project}'" : "NULL")}},{{(fixture == "disabled" ? "false" : "true")}},
                    'https://azure.test/org','Board','Bug',false,'Critical',true,0.7,'x',now())
                """);

        await DbAsync(async db =>
        {
            await db.Database.MigrateAsync();
            return 0;
        });

        var provider = await Admin.GetFromJsonAsync<IntegrationProviderResponse>(Url, Json);
        Assert.Equal((expected, 1L, false), (provider!.Provider, provider.Revision, provider.GitHubConnected));
        Assert.Equal(fixture is "global" or "project", provider.AzureDevOpsConfigured);
        var findings = await DbAsync(db => db.Findings.AsNoTracking().ToDictionaryAsync(f => f.WorkItemId!));
        Assert.Equal(("AzureDevOps", "https://azure.test/old/41"), (findings["41"].WorkItemProvider, findings["41"].WorkItemUrl));
        Assert.Equal(("AzureDevOps", null), (findings["42"].WorkItemProvider, findings["42"].WorkItemUrl));
    }

    [Fact]
    public async Task OnlyAnAdmin_ChangesTheProvider_WithTheRevisionThatWasPreviewed()
    {
        foreach (var role in new[] { AuthRoles.Dev, AuthRoles.AppSecAuditor })
        {
            using var other = Client(role);
            Assert.Equal(HttpStatusCode.Forbidden, (await other.GetAsync(Url)).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await other.PutAsJsonAsync(Url, new { provider = "None", revision = 1, confirmed = true })).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await other.GetAsync("/api/v1/integrations/github")).StatusCode);
        }

        await ProjectAsync("payments");
        Assert.Contains("Complete the GitHub App connection", await RefusedAsync(HttpStatusCode.BadRequest, await SwitchAsync("GitHub")));
        await RefusedAsync(HttpStatusCode.BadRequest, await SwitchAsync("Jira"));
        await ConnectAsync();
        // Connecting and testing select nothing.
        await OkAsync(await Admin.PostAsync("/api/v1/integrations/github/test", null));
        Assert.Equal("None", (await Admin.GetFromJsonAsync<IntegrationProviderResponse>(Url, Json))!.Provider);

        var response = await Admin.PostAsJsonAsync(Url + "/preview", new ProviderSwitchPreviewRequest("GitHub"));
        var preview = await response.Content.ReadFromJsonAsync<ProviderSwitchPreview>(Json);
        Assert.Null(preview!.BlockedReason);
        Assert.Equal("No GitHub repository is bound to this project.", Assert.Single(preview.ProjectsWithoutDestination).Reason);
        await RefusedAsync(HttpStatusCode.BadRequest, await Admin.PutAsJsonAsync(Url, new UpdateIntegrationProviderRequest("GitHub", preview.Revision, false)));
        await RefusedAsync(HttpStatusCode.Conflict, await Admin.PutAsJsonAsync(Url, new UpdateIntegrationProviderRequest("GitHub", preview.Revision + 1, true)));
        await OkAsync(await Admin.PutAsJsonAsync(Url, new UpdateIntegrationProviderRequest("GitHub", preview.Revision, true)));
        await RefusedAsync(HttpStatusCode.Conflict, await Admin.PutAsJsonAsync(Url, new UpdateIntegrationProviderRequest("None", preview.Revision, true)));
        Assert.Empty(GitHub.Writes);
        Assert.Equal(1, await DbAsync(db => db.AuditLogs.CountAsync(a => a.Action == "Integration.ProviderChanged")));
    }

    [Fact]
    public async Task ADirectCall_CannotBypassTheSelection_AndAnExistingTicketWins()
    {
        var project = await ProjectAsync("payments");
        var (old, open) = (await FindingAsync(project, "CVE-2026-1"), await FindingAsync(project, "CVE-2026-2"));
        await SeedAsync(Azure());
        await RefusedAsync(HttpStatusCode.BadRequest, await CreateAsync(old));
        Assert.Empty(AzureCalls);

        await OkAsync(await SwitchAsync("AzureDevOps"));
        await OkAsync(await CreateAsync(old));
        var before = await ReadAsync(old);
        Assert.Equal(("777", "AzureDevOps"), (before.WorkItemId, before.WorkItemProvider));

        await UseGitHubAsync();
        await OkAsync(await BindAsync(project.Id, r => r with { RepositoryId = PaymentsRepo }));
        AzureCalls.Clear();
        var again = await (await CreateAsync(old)).Content.ReadFromJsonAsync<CreateWorkItemResponse>(Json);
        Assert.Equal(("777", before.WorkItemUrl, true, "AzureDevOps"), (again!.WorkItemId, again.WorkItemUrl, again.AlreadyExisted, again.WorkItemProvider));
        await OkAsync(await CreateAsync(open));
        Assert.Empty(AzureCalls);
        Assert.Single(GitHub.Issues);

        await OkAsync(await SwitchAsync("None"));
        await RefusedAsync(HttpStatusCode.BadRequest, await CreateAsync(await FindingAsync(project, "CVE-2026-3")));
        Assert.Single(GitHub.Issues);
    }

    [Fact]
    public async Task QueuedWork_NeverReachesAnotherProvider_AlsoAfterRetryAndSwitchingBack()
    {
        var project = await ProjectAsync("payments");
        var finding = await FindingAsync(project, "CVE-2026-1");
        await SeedAsync(Azure(autoCreate: true));
        await OkAsync(await SwitchAsync("AzureDevOps"));
        // Written by a version that knew no revisions, and by this one.
        var legacy = await QueueAsync(DomainEventTypes.IncidentTicket, project.Id, new { findingId = finding.Id });
        await QueueAsync(DomainEventTypes.NewCriticalFinding, project.Id, new { findingId = finding.Id, destination = "AzureDevOps", azureRoute = "x", routingRevision = 2 });

        await UseGitHubAsync();
        await OkAsync(await BindAsync(project.Id, r => r with { RepositoryId = PaymentsRepo, AutoCreateEnabled = true }));
        async Task ParkedAsync()
        {
            var dead = await DeadAsync();
            Assert.Equal(2, dead.Length);
            Assert.All(dead, d => Assert.Equal(("destination_changed", "AzureDevOps"), (d.LastError, d.Destination)));
        }
        await ParkedAsync();
        for (var pass = 0; pass < 2; pass++)
        {
            foreach (var dead in await DeadAsync()) await OkAsync(await Admin.PostAsync($"/api/v1/admin/outbox/{dead.Id}/retry", null));
            await DispatchAsync();
            await ParkedAsync();
            if (pass == 0) await OkAsync(await SwitchAsync("AzureDevOps"));
        }
        Assert.Empty(AzureCalls);
        Assert.Empty(GitHub.Issues);
        Assert.NotNull(legacy);
    }

    [Fact]
    public async Task ASwitch_IsRefused_WhileSomethingIsBeingSent_OrHasNoKnownResult()
    {
        await ConnectAsync();
        await using (var sending = new NpgsqlConnection(Connection))
        {
            await sending.OpenAsync();
            await new NpgsqlCommand($"SELECT pg_advisory_lock({AzureDevOpsConnector.AdvisoryLockKey})", sending).ExecuteNonQueryAsync();
            await RefusedAsync(HttpStatusCode.Conflict, await SwitchAsync("GitHub"));
        }
        await OkAsync(await SwitchAsync("GitHub"));

        await SeedAsync(new GitHubDelivery { DeliveryKey = "issue:lost", RepositoryId = PaymentsRepo, UpdatedAt = DateTimeOffset.UtcNow });
        Assert.Contains("unknown result", await RefusedAsync(HttpStatusCode.Conflict, await SwitchAsync("None")));
        Assert.Equal("issue:lost", Assert.Single((await SettingsAsync()).UnresolvedDeliveries).DeliveryKey);
        const string release = "/api/v1/integrations/github/deliveries/release";
        Assert.Equal(HttpStatusCode.Forbidden, (await Dev.PostAsJsonAsync(release, new { deliveryKey = "issue:lost" })).StatusCode);
        await OkAsync(await Admin.PostAsJsonAsync(release, new { deliveryKey = "issue:lost" }));
        await RefusedAsync(HttpStatusCode.NotFound, await Admin.PostAsJsonAsync(release, new { deliveryKey = "issue:lost" }));
        await OkAsync(await SwitchAsync("None"));
    }
}
