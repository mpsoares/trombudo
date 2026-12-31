using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using Microsoft.AspNetCore.Mvc.Testing;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Security;
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>The database cannot store a NUL character. Text that has one is the client's mistake: a 400, not a server error.</summary>
public sealed class UnstorableTextTests(WebApplicationFactory<Program> root) : PortalTestBase(root)
{
    [Theory]
    [InlineData("NUL in a name", """ "packages":[{"ecosystem":"npm","name":"sem\u0000ver","version":"5.7.1"}] """)]
    [InlineData("NUL in a branch", """ "branch":"ma\u0000in" """)]
    public async Task Scan(string what, string part)
    {
        var key = ApiKeyHasher.Generate();
        await SeedAsync(new ApiKey { Id = Guid.NewGuid(), Name = "ci", KeyPrefix = key.Prefix, KeyHash = key.Hash, CreatedBy = "test", CreatedAt = DateTimeOffset.UtcNow });
        using var pipeline = App.CreateClient();
        pipeline.DefaultRequestHeaders.Add(AuthHeaders.ApiKey, key.RawKey);
        var branch = part.Contains("\"branch\"") ? "" : "\"branch\":\"main\",";
        var body = $$"""{"projectSlug":"shop",{{branch}}"commitSha":"abc123","createProject":true,{{part}}}""";

        var response = await pipeline.PostAsync("/api/v1/scans", new StringContent(body, Encoding.UTF8, "application/json"));

        Assert.True(response.StatusCode == HttpStatusCode.BadRequest, $"{what}: {(int)response.StatusCode} {await response.Content.ReadAsStringAsync()}");
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
    }

    [Theory]
    [InlineData("pkg:npm/sem%00ver@5.7.1", "semver")]
    [InlineData("pkg:npm/semver@5.7.1", "MIT\\u0000")]
    public async Task Sbom(string purl, string license)
    {
        var (project, scan) = NewProject("shop");
        await SeedAsync(project, scan);
        using var admin = Client(AuthRoles.Admin);
        var file = new ByteArrayContent(Encoding.UTF8.GetBytes(
            $$"""{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":"semver","version":"5.7.1","purl":"{{purl}}","licenses":[{"license":{"name":"{{license}}"} }]}]}"""));
        file.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        using var form = new MultipartFormDataContent { { file, "file", "bom.json" } };

        var response = await admin.PostAsync($"/api/v1/projects/{project.Id}/sbom-imports", form);

        Assert.True((int)response.StatusCode < 500, $"{(int)response.StatusCode} {await response.Content.ReadAsStringAsync()}");
    }

    [Theory]
    [InlineData("findings?search=a%00b")]
    [InlineData("projects?search=a%00b")]
    [InlineData("suppressions?search=a%00b")]
    public async Task Search(string path)
    {
        using var admin = Client(AuthRoles.Admin);
        Assert.Equal(HttpStatusCode.BadRequest, (await admin.GetAsync("/api/v1/" + path)).StatusCode);
    }

    [Fact]
    public async Task ProjectName()
    {
        using var admin = Client(AuthRoles.Admin);
        var response = await admin.PostAsJsonAsync("/api/v1/projects", new { slug = "shop", name = "a\0b", defaultBranch = "main" });
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }
}
