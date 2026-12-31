using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Security;
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>ISO 8601 allows any offset from UTC. A client that sends one gets the same moment stored, not a server error.</summary>
public sealed class TimestampOffsetTests(WebApplicationFactory<Program> root) : PortalTestBase(root)
{
    private static readonly DateTimeOffset Moment = new(DateTime.UtcNow.Year + 1, 1, 15, 12, 0, 0, TimeSpan.FromHours(2));

    [Fact]
    public async Task ApiKeyExpiry()
    {
        using var admin = Client(AuthRoles.Admin);
        var response = await admin.PostAsJsonAsync("/api/v1/api-keys", new { name = "ci", expiresAt = Moment });
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        Assert.Equal(Moment, await WithDbAsync(db => db.ApiKeys.Select(k => k.ExpiresAt).SingleAsync()));
    }

    [Fact]
    public async Task SuppressionExpiry()
    {
        using var admin = Client(AuthRoles.Admin);
        var expires = DateTimeOffset.UtcNow.AddDays(30).ToOffset(TimeSpan.FromHours(-5));
        var response = await admin.PostAsJsonAsync("/api/v1/suppressions",
            new { targetType = "Cve", targetValue = "CVE-2026-1", reasonType = "Mitigated", justification = "Blocked by the firewall rule", expiresAt = expires });
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        Assert.Equal(expires, await WithDbAsync(db => db.Suppressions.Select(s => s.ExpiresAt).SingleAsync()), TimeSpan.FromMilliseconds(1));
    }

    [Fact]
    public async Task ScanDateAndLocalSuppressionExpiry()
    {
        var key = ApiKeyHasher.Generate();
        await SeedAsync(new ApiKey { Id = Guid.NewGuid(), Name = "ci", KeyPrefix = key.Prefix, KeyHash = key.Hash, CreatedBy = "test", CreatedAt = DateTimeOffset.UtcNow });
        using var pipeline = App.CreateClient();
        pipeline.DefaultRequestHeaders.Add(AuthHeaders.ApiKey, key.RawKey);
        var scanned = DateTimeOffset.UtcNow.AddDays(-1).ToOffset(TimeSpan.FromHours(2));
        var response = await pipeline.PostAsJsonAsync("/api/v1/scans", new
        {
            projectSlug = "offsets", branch = "main", commitSha = "abc123", source = "CI", scannedAt = scanned, createProject = true,
            packages = new[] { new { ecosystem = "npm", name = "semver", version = "5.7.1" } },
            findings = Array.Empty<object>(),
            localSuppressions = new[] { new { targetType = "Cve", targetValue = "CVE-2026-1", reasonType = "Mitigated", justification = "Blocked", expiresAt = DateTimeOffset.UtcNow.AddDays(30).ToOffset(TimeSpan.FromHours(2)) } }
        });
        Assert.True(response.IsSuccessStatusCode, $"{response.StatusCode}: {await response.Content.ReadAsStringAsync()}");
        Assert.Equal(scanned, await WithDbAsync(db => db.Scans.Select(s => s.ScannedAt).SingleAsync()), TimeSpan.FromMilliseconds(1));
        Assert.Equal(1, await WithDbAsync(db => db.Suppressions.CountAsync()));
    }

    [Theory]
    [InlineData("from")]
    [InlineData("to")]
    public async Task AuditLogFilter(string parameter)
    {
        using var admin = Client(AuthRoles.Admin);
        var response = await admin.GetAsync($"/api/v1/audit-logs?{parameter}={Uri.EscapeDataString("2026-01-15T12:00:00+02:00")}");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(JsonValueKind.Object, (await response.Content.ReadFromJsonAsync<JsonElement>()).ValueKind);
    }
}
