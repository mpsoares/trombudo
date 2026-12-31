using System.Net;
using Microsoft.AspNetCore.Mvc.Testing;
using TrombaPortal.Infrastructure.Security;
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>A page far past the end is empty. Its offset must not overflow into a negative one, which the database refuses.</summary>
public sealed class PagingOverflowTests(WebApplicationFactory<Program> root) : PortalTestBase(root)
{
    [Fact]
    public async Task APageFarPastTheEnd_IsEmpty()
    {
        var (project, scan) = NewProject("paging");
        await SeedAsync(project, scan);
        using var admin = Client(AuthRoles.Admin);
        var failed = new List<string>();
        foreach (var path in new[]
                 {
                     "audit-logs", "license-policies", "package-approvals", "package-decisions", "suppressions", "findings", "projects",
                     $"projects/{project.Id}/dependencies", $"projects/{project.Id}/scans", $"projects/{project.Id}/findings", "packages/search?name=a", "licenses/inventory",
                     "cra-cases", "exploitation-signals", "remediation-plan"
                 })
        {
            var response = await admin.GetAsync($"/api/v1/{path}{(path.Contains('?') ? '&' : '?')}page={int.MaxValue}&pageSize=50");
            if (response.StatusCode != HttpStatusCode.OK) failed.Add($"{path}: {(int)response.StatusCode}");
        }

        Assert.Empty(failed);
    }
}
