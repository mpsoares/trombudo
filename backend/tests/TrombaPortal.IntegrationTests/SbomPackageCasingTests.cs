using System.Net.Http.Headers;
using System.Text;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Security;
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>An SBOM that spells one NuGet package two ways lists one package, which keeps the path that brings it in.</summary>
public sealed class SbomPackageCasingTests(WebApplicationFactory<Program> root) : PortalTestBase(root)
{
    [Fact]
    public async Task ATransitivePackage_KeepsItsPath()
    {
        var (project, scan) = NewProject("shop");
        await SeedAsync(project, scan, new Package { Id = Guid.NewGuid(), Ecosystem = "nuget", Name = "Newtonsoft.Json", Version = "12.0.1" });
        using var admin = Client(AuthRoles.Admin);
        var file = new ByteArrayContent(Encoding.UTF8.GetBytes("""
            {"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"component":{"bom-ref":"app","type":"application","name":"app"}},
             "components":[
               {"bom-ref":"top","type":"library","name":"Top","version":"1.0.0","purl":"pkg:nuget/Top@1.0.0"},
               {"bom-ref":"a","type":"library","name":"Newtonsoft.Json","version":"13.0.1","purl":"pkg:nuget/Newtonsoft.Json@13.0.1"},
               {"bom-ref":"b","type":"library","name":"newtonsoft.json","version":"13.0.1","purl":"pkg:nuget/newtonsoft.json@13.0.1"}],
             "dependencies":[{"ref":"app","dependsOn":["top"]},{"ref":"top","dependsOn":["a","b"]}]}
            """));
        file.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        using var form = new MultipartFormDataContent { { file, "file", "bom.json" } };

        var response = await admin.PostAsync($"/api/v1/projects/{project.Id}/sbom-imports", form);
        Assert.True(response.IsSuccessStatusCode, await response.Content.ReadAsStringAsync());

        var dependency = await WithDbAsync(db => db.ProjectDependencies.AsNoTracking().SingleAsync(d => d.Package.Name == "Newtonsoft.Json"));
        Assert.True(dependency.IsTransitive);
        Assert.NotNull(dependency.DependencyPath);
        Assert.Equal(["Top@1.0.0", "Newtonsoft.Json@13.0.1"], dependency.DependencyPath[^2..], StringComparer.OrdinalIgnoreCase);
    }
}
