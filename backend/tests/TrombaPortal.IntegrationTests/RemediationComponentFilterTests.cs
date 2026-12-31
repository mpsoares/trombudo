using System.Net.Http.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Ingestion.Endpoints;
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>Many projects have a component at the same path. The filter means the one component, not every one with that path.</summary>
public sealed class RemediationComponentFilterTests(WebApplicationFactory<Program> root) : PortalTestBase(root)
{
    [Fact]
    public async Task AComponentFilter_LeavesOutTheSamePathInOtherProjects()
    {
        var package = new Package { Id = Guid.NewGuid(), Ecosystem = "npm", Name = "vite", Version = "5.1.5" };
        await SeedAsync(package);
        var (first, component) = await SeedProjectAsync("first", package);
        var (second, _) = await SeedProjectAsync("second", package);
        using var auditor = Client(AuthRoles.Admin);

        var all = await auditor.GetFromJsonAsync<RemediationPlanResponse>($"/api/v1/remediation-plan?componentId={component}");
        var own = await auditor.GetFromJsonAsync<RemediationPlanResponse>($"/api/v1/projects/{first}/remediation-plan?componentId={component}");
        var other = await auditor.GetFromJsonAsync<RemediationPlanResponse>($"/api/v1/projects/{second}/remediation-plan?componentId={component}");

        Assert.Equal(["first"], Assert.Single(all!.Items).ProjectSlugs);
        Assert.Single(own!.Items);
        Assert.Empty(other!.Items);
    }

    private async Task<(Guid Project, Guid Component)> SeedProjectAsync(string slug, Package package)
    {
        var now = DateTimeOffset.UtcNow;
        var (project, scan) = NewProject(slug);
        var component = new ProjectComponent
        {
            Id = Guid.NewGuid(), ProjectId = project.Id, Path = "package.json", Kind = ComponentKind.NpmPackage, Ecosystem = "npm", Name = slug,
            SuggestedClassification = ComponentClassification.Production, EffectiveClassification = ComponentClassification.Production,
            Status = ComponentStatus.Active, FirstSeenAt = now, LastSeenAt = now
        };
        var finding = new Finding
        {
            Id = Guid.NewGuid(), ProjectId = project.Id, PackageId = package.Id, Type = FindingType.Vulnerability, ExternalId = "CVE-2026-1",
            Severity = FindingSeverity.High, Status = FindingStatus.Open, FixedVersion = "5.1.6", FirstSeenAt = now, LastSeenAt = now
        };
        await SeedAsync(project, scan, component, finding,
            new ProjectDependency { ProjectId = project.Id, PackageId = package.Id, LastSeenScanId = scan.Id },
            new ComponentDependency { ComponentId = component.Id, PackageId = package.Id, LastSeenScanId = scan.Id },
            new FindingComponent { FindingId = finding.Id, ComponentId = component.Id, IsDirect = true });
        return (project.Id, component.Id);
    }
}
