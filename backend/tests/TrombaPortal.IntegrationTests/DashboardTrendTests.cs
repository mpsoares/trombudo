using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Ingestion.Contracts;
using Xunit;

namespace TrombaPortal.IntegrationTests;

public sealed class DashboardTrendTests(WebApplicationFactory<Program> factory)
    : IClassFixture<WebApplicationFactory<Program>>
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    [Fact]
    public async Task Trend_CountsTheSameFindingsAsTheCards()
    {
        var suffix = Guid.NewGuid().ToString("N")[..10];
        var group = new ProjectGroup { Id = Guid.NewGuid(), Slug = $"trend-{suffix}", Name = $"Trend {suffix}" };
        var standard = NewProject($"trend-standard-{suffix}", group.Id, countsNonProduction: false);
        var inclusive = NewProject($"trend-inclusive-{suffix}", group.Id, countsNonProduction: true);
        var package = new Package { Id = Guid.NewGuid(), Ecosystem = "NuGet", Name = $"Trend.{suffix}", Version = "1.0.0" };
        var now = DateTimeOffset.UtcNow;

        Finding NewFinding(Project project, FindingSeverity severity, bool nonProduction) => new()
        {
            Id = Guid.NewGuid(),
            ProjectId = project.Id,
            PackageId = package.Id,
            Type = FindingType.Vulnerability,
            ExternalId = $"CVE-{severity}-{suffix}",
            Severity = severity,
            Status = FindingStatus.Open,
            FirstSeenAt = now.AddDays(-10),
            LastSeenAt = now,
            IsNonProduction = nonProduction
        };

        try
        {
            using (var scope = factory.Services.CreateScope())
            {
                var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
                var fixedFinding = NewFinding(standard, FindingSeverity.Medium, nonProduction: false);
                var fixedThenReclassified = NewFinding(standard, FindingSeverity.Low, nonProduction: false);
                db.AddRange(group, standard, inclusive, package);
                db.Findings.AddRange(
                    NewFinding(standard, FindingSeverity.High, nonProduction: false),
                    NewFinding(standard, FindingSeverity.Critical, nonProduction: true),
                    NewFinding(inclusive, FindingSeverity.Low, nonProduction: true),
                    fixedFinding,
                    fixedThenReclassified);
                await SlaRecorder.SaveAsync(db, now.AddDays(-10), CancellationToken.None);

                fixedFinding.Status = FindingStatus.Resolved;
                fixedThenReclassified.Status = FindingStatus.Resolved;
                await SlaRecorder.SaveAsync(db, now.AddDays(-3), CancellationToken.None);

                fixedThenReclassified.IsNonProduction = true;
                await db.SaveChangesAsync();
            }

            using var client = factory.CreateClient();
            using var request = new HttpRequestMessage(
                HttpMethod.Get, $"/api/v1/dashboard/overview?days=30&groupId={group.Id}");
            request.Headers.Add("X-Dev-User", $"trend-{suffix}@company.test");
            request.Headers.Add("X-Dev-Role", AuthRoles.Dev);
            using var response = await client.SendAsync(request);
            response.EnsureSuccessStatusCode();
            var overview = (await response.Content.ReadFromJsonAsync<DashboardOverviewResponse>(JsonOptions))!;

            Assert.Equal(2, overview.OpenFindings.Total);
            var today = overview.Trend[^1];
            Assert.Equal(
                (overview.OpenFindings.Total, overview.OpenFindings.Critical, overview.OpenFindings.High,
                    overview.OpenFindings.Medium, overview.OpenFindings.Low),
                (today.OpenTotal, today.OpenCritical, today.OpenHigh, today.OpenMedium, today.OpenLow));

            // Before the fix: the two still open and the production one resolved three days ago.
            var beforeFix = Assert.Single(overview.Trend, p => p.Date == now.AddDays(-5).ToString("yyyy-MM-dd"));
            Assert.Equal(3, beforeFix.OpenTotal);
            Assert.Equal(3, overview.Trend.Sum(p => p.NewFindings));
            Assert.Equal(1, overview.Trend.Sum(p => p.ResolvedFindings));
        }
        finally
        {
            using var scope = factory.Services.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
            await db.Projects.Where(p => p.GroupId == group.Id).ExecuteDeleteAsync();
            await db.ProjectGroups.Where(g => g.Id == group.Id).ExecuteDeleteAsync();
            await db.Packages.Where(p => p.Id == package.Id).ExecuteDeleteAsync();
        }
    }

    private static Project NewProject(string slug, Guid groupId, bool countsNonProduction) => new()
    {
        Id = Guid.NewGuid(),
        Slug = slug,
        Name = slug,
        DefaultBranch = "main",
        GroupId = groupId,
        SlaIncludesNonProduction = countsNonProduction
    };
}
