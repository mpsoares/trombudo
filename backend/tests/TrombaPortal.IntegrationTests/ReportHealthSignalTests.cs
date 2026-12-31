using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Security;
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>Reports show the package health the rest of the portal shows. Switched off, it is hidden everywhere.</summary>
public sealed class ReportHealthSignalTests(WebApplicationFactory<Program> root) : PortalTestBase(root)
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task HealthSignals_FollowTheSetting(bool enabled)
    {
        var (project, scan) = NewProject("health");
        var package = new Package { Id = Guid.NewGuid(), Ecosystem = "npm", Name = "request", Version = "2.88.2" };
        await SeedAsync(project, scan, package, new ProjectDependency { ProjectId = project.Id, PackageId = package.Id, LastSeenScanId = scan.Id },
            new PackageHealth { PackageId = package.Id, RegistryStatus = PackageRegistryStatus.Ok, IsDeprecated = true, CheckedAt = DateTimeOffset.UtcNow },
            new PackageHealthSettings { Id = Guid.NewGuid(), Enabled = enabled });
        using var admin = Client(AuthRoles.Admin);

        var response = await admin.PostAsJsonAsync("/api/v1/reports/export", new { reportType = "technical", format = "interactive-html", projectId = project.Id });

        response.EnsureSuccessStatusCode();
        Assert.Equal(enabled, (await response.Content.ReadAsStringAsync()).Contains("\"Deprecated\"", StringComparison.Ordinal));
    }
}
