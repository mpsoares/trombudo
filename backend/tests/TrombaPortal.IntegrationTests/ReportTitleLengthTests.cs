using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Security;
using Xunit;

namespace TrombaPortal.IntegrationTests;

public sealed class ReportTitleLengthTests(WebApplicationFactory<Program> root) : PortalTestBase(root)
{
    [Fact]
    public async Task AProjectWithTheLongestAllowedName_CanHaveAReport()
    {
        var (project, scan) = NewProject("long-name", new string('n', 200));
        await SeedAsync(project, scan);
        using var admin = Client(AuthRoles.Admin);

        var response = await admin.PostAsJsonAsync("/api/v1/reports/artifacts", new { reportType = "technical", format = "json", projectId = project.Id });

        Assert.True(response.IsSuccessStatusCode, $"{response.StatusCode}: {await response.Content.ReadAsStringAsync()}");
        Assert.StartsWith("Technical & Vulnerabilities · nnn", await WithDbAsync(db => db.ReportArtifacts.Select(a => a.Title).SingleAsync()));
    }
}
