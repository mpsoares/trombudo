using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Ingestion.Reporting;
using Xunit;

namespace TrombaPortal.IntegrationTests;

public sealed class ReportTitleLengthTests(WebApplicationFactory<Program> root) : PortalTestBase(root)
{
    [Theory]
    [InlineData("technical", "json", "Technical & Vulnerabilities · nnn")]
    [InlineData("license-compliance", "interactive-html", "License & Compliance · nnn")] // The longest file name.
    public async Task AProjectWithTheLongestAllowedNameAndSlug_CanHaveAReport(string type, string format, string title)
    {
        var (project, scan) = NewProject(new string('s', 150), new string('n', 200));
        await SeedAsync(project, scan);
        using var admin = Client(AuthRoles.Admin);

        var response = await admin.PostAsJsonAsync("/api/v1/reports/artifacts", new { reportType = type, format, projectId = project.Id });
        Assert.True(response.IsSuccessStatusCode, $"{response.StatusCode}: {await response.Content.ReadAsStringAsync()}");
        using (var scope = App.Services.CreateScope())
            await scope.ServiceProvider.GetRequiredService<ReportJobService>().GeneratePendingAsync(default);

        var report = await WithDbAsync(db => db.ReportArtifacts.AsNoTracking().SingleAsync());
        Assert.Equal(ReportArtifactStatuses.Completed, report.Status);
        Assert.StartsWith(title, report.Title);
        Assert.EndsWith(format == "json" ? ".json" : ".interactive.html", report.FileName);
    }
}
