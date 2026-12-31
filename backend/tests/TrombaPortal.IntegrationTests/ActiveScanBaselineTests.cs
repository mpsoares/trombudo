using System.Net.Http.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Security;
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>An Active Scan reads the inventory and never sets it, so it cannot make a scan from the pipeline out of date.</summary>
public sealed class ActiveScanBaselineTests(WebApplicationFactory<Program> root) : PortalTestBase(root)
{
    [Theory]
    [InlineData(ScanSource.ActiveScan, "2.0.0")]
    [InlineData(ScanSource.CI, "1.0.0")]
    public async Task AnUpload_IsOnlyLate_WhenANewerScanSetTheInventory(ScanSource newer, string expected)
    {
        var key = ApiKeyHasher.Generate();
        await SeedAsync(new ApiKey { Id = Guid.NewGuid(), Name = "ci", KeyPrefix = key.Prefix, KeyHash = key.Hash, CreatedBy = "test", CreatedAt = DateTimeOffset.UtcNow });
        using var pipeline = App.CreateClient();
        pipeline.DefaultRequestHeaders.Add(AuthHeaders.ApiKey, key.RawKey);
        var now = DateTimeOffset.UtcNow;
        await UploadAsync(pipeline, now.AddHours(-1), "1.0.0");
        var projectId = await WithDbAsync(db => db.Projects.Select(p => p.Id).SingleAsync());
        await SeedAsync(new Scan { Id = Guid.NewGuid(), ProjectId = projectId, Branch = "main", CommitSha = "active-scan", Source = newer, ScannedAt = now.AddMinutes(-1), SummaryJson = "{}" });

        await UploadAsync(pipeline, now.AddMinutes(-5), "2.0.0");

        Assert.Equal([expected], await WithDbAsync(db => db.ProjectDependencies.Select(d => d.Package.Version).ToArrayAsync()));
    }

    // A pipeline can send any source, so the name alone does not make its upload an Active Scan.
    [Theory]
    [InlineData("ActiveScan")]
    [InlineData(1)]
    public async Task AnUploadThatCallsItselfAnActiveScan_StillSetsTheInventory(object source)
    {
        var key = ApiKeyHasher.Generate();
        await SeedAsync(new ApiKey { Id = Guid.NewGuid(), Name = "ci", KeyPrefix = key.Prefix, KeyHash = key.Hash, CreatedBy = "test", CreatedAt = DateTimeOffset.UtcNow });
        using var pipeline = App.CreateClient();
        pipeline.DefaultRequestHeaders.Add(AuthHeaders.ApiKey, key.RawKey);
        var now = DateTimeOffset.UtcNow;
        await UploadAsync(pipeline, now.AddMinutes(-1), "2.0.0", source);

        await UploadAsync(pipeline, now.AddHours(-1), "1.0.0");

        Assert.Equal(["2.0.0"], await WithDbAsync(db => db.ProjectDependencies.Select(d => d.Package.Version).ToArrayAsync()));
    }

    private static async Task UploadAsync(HttpClient pipeline, DateTimeOffset scannedAt, string version, object? source = null)
    {
        var response = await pipeline.PostAsJsonAsync("/api/v1/scans", new
        {
            projectSlug = "shop", branch = "main", commitSha = "abc123", source = source ?? "CI", scannedAt, createProject = true,
            packages = new[] { new { ecosystem = "npm", name = "semver", version } }, findings = Array.Empty<object>()
        });
        Assert.True(response.IsSuccessStatusCode, $"{response.StatusCode}: {await response.Content.ReadAsStringAsync()}");
    }
}
