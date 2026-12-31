using System.Net;
using System.Text;
using Microsoft.AspNetCore.Mvc.Testing;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Security;
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>A scan body that cannot be read is the client's mistake: a 400 that says what is wrong, not a server error.</summary>
public sealed class MalformedScanTests(WebApplicationFactory<Program> root) : PortalTestBase(root)
{
    [Theory]
    [InlineData("null package", """ "packages":[null] """)]
    [InlineData("null finding", """ "findings":[null] """)]
    [InlineData("null suppression", """ "localSuppressions":[null] """)]
    [InlineData("null component", """ "components":[null] """)]
    [InlineData("null package component", """ "components":[],"packages":[{"ecosystem":"npm","name":"semver","version":"5.7.1","components":[null]}] """)]
    [InlineData("property twice", """ "source":"CI","source":"CI" """)]
    [InlineData("half a character", """ "findings":[{"severity":"\ud800"}] """)]
    public async Task IsRefused(string what, string part)
    {
        var key = ApiKeyHasher.Generate();
        await SeedAsync(new ApiKey { Id = Guid.NewGuid(), Name = "ci", KeyPrefix = key.Prefix, KeyHash = key.Hash, CreatedBy = "test", CreatedAt = DateTimeOffset.UtcNow });
        using var pipeline = App.CreateClient();
        pipeline.DefaultRequestHeaders.Add(AuthHeaders.ApiKey, key.RawKey);
        var body = $$"""{"projectSlug":"shop","branch":"main","commitSha":"abc123","createProject":true,{{part}}}""";

        var response = await pipeline.PostAsync("/api/v1/scans", new StringContent(body, Encoding.UTF8, "application/json"));

        Assert.True(response.StatusCode == HttpStatusCode.BadRequest, $"{what}: {(int)response.StatusCode} {await response.Content.ReadAsStringAsync()}");
    }
}
