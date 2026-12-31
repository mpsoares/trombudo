using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Security;
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>A value longer than its column is the client's mistake: a 400 that names the field, not a server error.</summary>
public sealed class FieldLengthValidationTests(WebApplicationFactory<Program> root) : PortalTestBase(root)
{
    [Theory]
    [InlineData("RepositoryUrl", 500)]
    [InlineData("OwnerTeam", 150)]
    [InlineData("OwnerEmail", 200)]
    public async Task Project(string field, int max)
    {
        var (project, scan) = NewProject("existing");
        await SeedAsync(project, scan);
        using var admin = Client(AuthRoles.Admin);
        Dictionary<string, object> Body(int length) => new() { ["slug"] = "p" + length, ["name"] = "P", ["defaultBranch"] = "main", [field] = Value(field, length) };

        await AssertRejectedAsync(await admin.PostAsJsonAsync("/api/v1/projects", Body(max + 1)), field);
        await AssertRejectedAsync(await admin.PutAsJsonAsync($"/api/v1/projects/{project.Id}", Body(max + 1)), field);
        Assert.Equal(HttpStatusCode.Created, (await admin.PostAsJsonAsync("/api/v1/projects", Body(max))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await admin.PutAsJsonAsync($"/api/v1/projects/{project.Id}", Body(max))).StatusCode);
    }

    [Fact]
    public async Task ProjectGroupDescription()
    {
        var group = new ProjectGroup { Id = Guid.NewGuid(), Slug = "g", Name = "G", CreatedAt = DateTimeOffset.UtcNow };
        await SeedAsync(group);
        using var admin = Client(AuthRoles.Admin);

        await AssertRejectedAsync(await admin.PutAsJsonAsync($"/api/v1/project-groups/{group.Id}", new { name = "G", description = new string('d', 1001) }), "Description");
        Assert.Equal(HttpStatusCode.OK, (await admin.PutAsJsonAsync($"/api/v1/project-groups/{group.Id}", new { name = "G", description = new string('d', 1000) })).StatusCode);
    }

    [Theory]
    [InlineData("OrganizationUrl", 500)]
    [InlineData("AzureProject", 200)]
    [InlineData("WorkItemType", 100)]
    [InlineData("AreaPath", 300)]
    [InlineData("IterationPath", 300)]
    public async Task AzureDevOps(string field, int max)
    {
        using var admin = Client(AuthRoles.Admin);
        Dictionary<string, object> Body(int length) => new()
        {
            ["enabled"] = false, ["organizationUrl"] = "https://dev.azure.com/org", ["azureProject"] = "P", ["workItemType"] = "Bug",
            ["personalAccessToken"] = "test-token", [field[..1].ToLowerInvariant() + field[1..]] = Value(field, length)
        };

        await AssertRejectedAsync(await admin.PutAsJsonAsync("/api/v1/integrations/azure-devops", Body(max + 1)), field);
        var accepted = await admin.PutAsJsonAsync("/api/v1/integrations/azure-devops", Body(max));
        Assert.True(accepted.IsSuccessStatusCode, $"{accepted.StatusCode}: {await accepted.Content.ReadAsStringAsync()}");
    }

    private static string Value(string field, int length) =>
        (field switch { "RepositoryUrl" => "https://git.test/", "OrganizationUrl" => "https://dev.azure.com/", "OwnerEmail" => "a@b.", _ => "" }).PadRight(length, 'x');

    private static async Task AssertRejectedAsync(HttpResponseMessage response, string field)
    {
        var body = await response.Content.ReadAsStringAsync();
        Assert.True(response.StatusCode == HttpStatusCode.BadRequest, $"{field}: {response.StatusCode}");
        Assert.Contains($"\"{field}\"", body, StringComparison.OrdinalIgnoreCase);
    }
}
