using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Security;
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>The team and search filters look for the text as typed: <c>_</c> and <c>%</c> are characters of a name, not wildcards.</summary>
public sealed class SearchWildcardTests(WebApplicationFactory<Program> root) : PortalTestBase(root)
{
    [Theory]
    [InlineData("findings?search=web_core")]
    [InlineData("findings?team=pay_ments")]
    [InlineData("findings/export?search=web_core")]
    [InlineData("reports/findings/export?format=csv&team=pay_ments")]
    [InlineData("reports/executive?format=json&team=pay_ments")]
    [InlineData("dashboard/overview?team=pay_ments")]
    public async Task FindsTheTextAsTyped(string path)
    {
        await SeedAsync([.. Seed("wanted", "web_core", "pay_ments"), .. Seed("other", "web-core", "pay-ments")]);
        using var admin = Client(AuthRoles.Admin);

        var response = await admin.GetAsync("/api/v1/" + path);

        var body = await response.Content.ReadAsStringAsync();
        Assert.True(response.IsSuccessStatusCode, body);
        Assert.Contains("wanted-project", body);
        Assert.DoesNotContain("other-project", body);
    }

    private static object[] Seed(string name, string package, string team)
    {
        var now = DateTimeOffset.UtcNow;
        var (project, scan) = NewProject(name + "-project");
        project.OwnerTeam = team;
        var used = new Package { Id = Guid.NewGuid(), Ecosystem = "npm", Name = package, Version = "1.0.0" };
        return
        [
            project, scan, used,
            new ProjectDependency { ProjectId = project.Id, PackageId = used.Id, LastSeenScanId = scan.Id },
            new Finding
            {
                Id = Guid.NewGuid(), ProjectId = project.Id, PackageId = used.Id, Type = FindingType.Vulnerability, ExternalId = "CVE-2026-" + name,
                Severity = FindingSeverity.High, Status = FindingStatus.Open, FirstSeenAt = now, LastSeenAt = now
            }
        ];
    }
}
