using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Security;
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>A number that names no value of an enum is refused. Stored, it switches off what depends on it without a word.</summary>
public sealed class UndefinedEnumTests(WebApplicationFactory<Program> root) : PortalTestBase(root)
{
    [Fact]
    public async Task IsRefused()
    {
        var (project, scan) = NewProject("shop");
        var rule = new Suppression
        {
            Id = Guid.NewGuid(), TargetType = SuppressionTargetType.Cve, TargetValue = "CVE-2026-1", ReasonType = SuppressionReasonType.Mitigated, Justification = "Blocked",
            Status = SuppressionStatus.Approved, ExpiresAt = DateTimeOffset.UtcNow.AddDays(9), RequestedBy = "test"
        };
        var advisory = new SystemAdvisory
        {
            Id = Guid.NewGuid(), ExternalId = "CVE-2026-9", Title = "Keycloak flaw", Severity = FindingSeverity.High, Sources = ["Nvd"], MatchedKeyword = "keycloak",
            Status = SystemAdvisoryStatus.New, FirstSeenAt = DateTimeOffset.UtcNow, LastSeenAt = DateTimeOffset.UtcNow
        };
        await SeedAsync(project, scan, rule, advisory);
        using var admin = Client(AuthRoles.Admin);
        var expires = DateTimeOffset.UtcNow.AddDays(30);
        var accepted = new List<string>();
        async Task Check(string what, HttpMethod method, string path, object body)
        {
            var response = await admin.SendAsync(new HttpRequestMessage(method, "/api/v1/" + path) { Content = JsonContent.Create(body) });
            if (response.StatusCode != HttpStatusCode.BadRequest) accepted.Add($"{what}: {(int)response.StatusCode}");
        }

        await Check("new project tier", HttpMethod.Post, "projects", new { slug = "p", name = "P", defaultBranch = "main", criticalityTier = 99 });
        await Check("project tier", HttpMethod.Put, $"projects/{project.Id}", new { name = "P", defaultBranch = "main", criticalityTier = 99 });
        await Check("digest day", HttpMethod.Put, "integrations/executive-digest", new { enabled = true, dayOfWeek = 9, hourUtc = 8, staleDaysThreshold = 30 });
        await Check("Teams severity", HttpMethod.Put, "integrations/teams", new { enabled = true, webhookUrl = "https://teams.test/hook", minimumSeverity = 99 });
        await Check("Azure DevOps severity", HttpMethod.Put, "integrations/azure-devops", new { enabled = false, organizationUrl = "https://dev.azure.com/org", azureProject = "P", workItemType = "Bug", personalAccessToken = "test-token", autoCreateMinSeverity = 99 });
        await Check("suppression target", HttpMethod.Post, "suppressions", new { targetType = 99, targetValue = "CVE-2026-2", reasonType = "Mitigated", justification = "Blocked", expiresAt = expires });
        await Check("suppression reason", HttpMethod.Post, "suppressions", new { targetType = "Cve", targetValue = "CVE-2026-3", reasonType = 99, justification = "Blocked", expiresAt = expires });
        await Check("requested target", HttpMethod.Post, "suppressions/request", new { targetType = 99, targetValue = "CVE-2026-4", reasonType = "Mitigated", justification = "Blocked", expiresAt = expires });
        await Check("requested reason", HttpMethod.Post, "suppressions/request", new { targetType = "Cve", targetValue = "CVE-2026-5", reasonType = 99, justification = "Blocked", expiresAt = expires });
        await Check("changed reason", HttpMethod.Put, $"suppressions/{rule.Id}", new { reasonType = 99, justification = "Blocked", expiresAt = expires });
        await Check("changed status", HttpMethod.Put, $"suppressions/{rule.Id}", new { reasonType = "Mitigated", justification = "Blocked", expiresAt = expires, status = 99 });
        await Check("advisory status", HttpMethod.Patch, $"system-advisories/{advisory.Id}", new { status = 99 });

        Assert.True(accepted.Count == 0, string.Join(", ", accepted));
    }
}
