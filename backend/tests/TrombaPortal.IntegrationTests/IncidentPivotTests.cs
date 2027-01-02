using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Integrations.Services;
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>Rules: <c>plan/specs/sbom-vex-generation.md</c>, section 3.7.</summary>
public sealed class IncidentPivotTests(WebApplicationFactory<Program> root) : PortalTestBase(root)
{
    private const string Cve = "CVE-2021-44228";
    private const string Log4j = "org.apache.logging.log4j:log4j-core";
    private const string Preview = "/api/v1/incidents/preview";
    private const string Export = "/api/v1/incidents/export";

    protected override void ConfigureServices(IServiceCollection services) =>
        services.AddHttpClient(AdvisoryService.ClientName).ConfigurePrimaryHttpMessageHandler(() => new NoAdvisories());

    private sealed class NoAdvisories : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
    }

    [Fact]
    public async Task Package_search_finds_by_purl_origin_and_vendor()
    {
        await SeedPivotAsync();
        using var dev = Client(AuthRoles.Dev);

        var exact = await SearchAsync("purl=" + Uri.EscapeDataString("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"));
        Assert.Equal([("own-app", "FirstParty", null), ("vendor-app", "ThirdParty", "Acme Corp")], Projects(Assert.Single(exact)));
        Assert.Equal(2, (await SearchAsync("purl=" + Uri.EscapeDataString("pkg:maven/org.apache.logging.log4j/log4j-core"))).Length);
        Assert.Equal([("vendor-app", "ThirdParty", "Acme Corp")], Projects(Assert.Single(await SearchAsync("origin=third-party&vendor=acme"))));
        Assert.Empty(await SearchAsync("origin=first-party&vendor=acme"));
        foreach (var bad in new[] { "purl=log4j", "purl=pkg%3Adeb%2Fcurl%401", "origin=elsewhere" })
            Assert.Equal(HttpStatusCode.BadRequest, (await dev.GetAsync("/api/v1/packages/search?" + bad)).StatusCode);

        var findings = await dev.GetFromJsonAsync<JsonElement>("/api/v1/findings?origin=third-party&vendor=ACME");
        Assert.Equal("vendor-app", Assert.Single(findings.GetProperty("items").EnumerateArray()).GetProperty("projectSlug").GetString());
        Assert.Equal(HttpStatusCode.BadRequest, (await dev.GetAsync("/api/v1/findings?origin=elsewhere")).StatusCode);

        async Task<JsonElement[]> SearchAsync(string query) =>
            [.. (await dev.GetFromJsonAsync<JsonElement>("/api/v1/packages/search?" + query)).GetProperty("items").EnumerateArray()];
        static (string?, string?, string?)[] Projects(JsonElement package) => [.. package.GetProperty("projects").EnumerateArray()
            .Select(p => (Text(p, "projectSlug"), Text(p, "origin"), Text(p, "vendorName")))];
    }

    [Fact]
    public async Task Preview_shows_vendors_and_what_vex_says_about_each_finding()
    {
        await SeedPivotAsync();
        using var dev = Client(AuthRoles.Dev);

        var projects = (await PostAsync(dev, Preview, new { query = Cve })).GetProperty("projects").EnumerateArray().ToDictionary(p => Text(p, "projectSlug")!);
        Assert.Equal(["own-app", "vendor-app"], projects.Keys.Order());
        var vendor = projects["vendor-app"];
        Assert.Equal(("ThirdParty", "Acme Corp", "security@acme.example", "7.1"),
            (Text(vendor, "origin"), Text(vendor, "vendorName"), Text(vendor, "vendorContactEmail"), Text(vendor, "vendorProductVersion")));
        Assert.Equal(("Reachable", "affected", null), Vex(projects["own-app"]));
        // Nobody compared it with KEV yet, so "not reachable" is not enough to call it "not affected".
        Assert.Equal(("Unreachable", "under_investigation", null), Vex(vendor));

        var own = await PostAsync(dev, Preview, new { query = Cve, origin = "FirstParty" });
        Assert.Equal("own-app", Text(Assert.Single(own.GetProperty("projects").EnumerateArray()), "projectSlug"));
        var byVendor = await PostAsync(dev, Preview, new { query = "pkg:maven/org.apache.logging.log4j/log4j-core", vendor = "acme" });
        Assert.Equal("vendor-app", Text(Assert.Single(byVendor.GetProperty("projects").EnumerateArray()), "projectSlug"));

        static (string?, string?, string?) Vex(JsonElement project)
        {
            var finding = Assert.Single(Assert.Single(project.GetProperty("packages").EnumerateArray()).GetProperty("findings").EnumerateArray());
            return (Text(finding, "reachability"), Text(finding, "vexStatus"), Text(finding, "vexJustification"));
        }
    }

    [Theory]
    [InlineData(Cve)]
    [InlineData("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1")]
    public async Task Releases_are_only_for_those_who_may_see_compliance_records(string query)
    {
        await SeedPivotAsync();
        foreach (var role in new[] { AuthRoles.Dev, AuthRoles.LicenseAuditor })
        {
            using var client = Client(role);
            Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync(Preview, new { query, includeReleases = true })).StatusCode);
            Assert.Equal(JsonValueKind.Null, (await PostAsync(client, Preview, new { query })).GetProperty("affectedReleases").ValueKind);
        }

        using var auditor = Client(AuthRoles.AppSecAuditor);
        var release = Assert.Single((await PostAsync(auditor, Preview, new { query, includeReleases = true })).GetProperty("affectedReleases").EnumerateArray());
        Assert.Equal(("Shop", "1.0", "own-app", Log4j, "2.14.1"),
            (Text(release, "productName"), Text(release, "releaseVersion"), Text(release, "projectSlug"), Text(release, "packageName"), Text(release, "packageVersion")));
        Assert.False(release.GetProperty("isDevOnly").GetBoolean());
        Assert.Equal(0, await WithDbAsync(db => db.OutboxMessages.CountAsync()));
    }

    [Fact]
    public async Task Export_writes_every_format_and_an_audit_record()
    {
        await SeedPivotAsync();
        using var dev = Client(AuthRoles.Dev);

        var vex = await PostAsync(dev, Export, new { query = Cve, format = "openvex" });
        Assert.Equal("https://openvex.dev/ns/v0.2.0", Text(vex, "@context"));
        var statements = vex.GetProperty("statements").EnumerateArray().ToDictionary(s => Text(Assert.Single(s.GetProperty("products").EnumerateArray()), "@id")!);
        Assert.Equal(["pkg:generic/own-app@abc123", "pkg:generic/vendor-app@abc123"], statements.Keys.Order());
        Assert.Equal("affected", Text(statements["pkg:generic/own-app@abc123"], "status"));
        Assert.Equal("Upgrade to 2.17.1", Text(statements["pkg:generic/own-app@abc123"], "action_statement"));

        var csv = await ReadAsync(new { query = Cve, format = "csv", origin = "ThirdParty" });
        var rows = csv.TrimEnd().Split('\n');
        Assert.Equal(2, rows.Length);
        Assert.Contains("vendor-app,ThirdParty,Acme Corp,security@acme.example,7.1,", rows[1]);
        // No project matches, but the file still says that the advisory data is partial.
        var empty = (await ReadAsync(new { query = "CVE-2000-0001", format = "csv" })).TrimEnd().Split('\n');
        Assert.Equal(2, empty.Length);
        Assert.StartsWith("CVE-2000-0001,", empty[1]);
        Assert.Contains("No usable provider package ranges", empty[1]);
        var json = await PostAsync(dev, Export, new { query = Cve, format = "json" });
        Assert.Equal(2, json.GetProperty("projects").GetArrayLength());

        Assert.Equal(HttpStatusCode.BadRequest, (await dev.PostAsJsonAsync(Export, new { query = Cve, format = "pdf" })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await dev.PostAsJsonAsync(Export, new { query = "CVE-2000-0001", format = "openvex" })).StatusCode);
        Assert.Equal(4, await WithDbAsync(db => db.AuditLogs.CountAsync(a => a.Action == "Report.Exported" && a.EntityType == "Incident")));

        async Task<string> ReadAsync(object body) => await (await dev.PostAsJsonAsync(Export, body)).EnsureSuccessStatusCode().Content.ReadAsStringAsync();
    }

    private static string? Text(JsonElement element, string name) => element.GetProperty(name).GetString();

    private static async Task<JsonElement> PostAsync(HttpClient client, string path, object body)
    {
        var response = await client.PostAsJsonAsync(path, body);
        Assert.True(response.IsSuccessStatusCode, await response.Content.ReadAsStringAsync());
        return await response.Content.ReadFromJsonAsync<JsonElement>();
    }

    /// <summary>Log4j 2.14.1 in an own project, in a vendor's, and in a release. Another own project has a fixed version.</summary>
    private async Task SeedPivotAsync()
    {
        var now = DateTimeOffset.UtcNow;
        var bad = new Package { Id = Guid.NewGuid(), Ecosystem = "maven", Name = Log4j, Version = "2.14.1" };
        var good = new Package { Id = Guid.NewGuid(), Ecosystem = "maven", Name = Log4j, Version = "2.17.1" };
        await SeedAsync(bad, good);
        foreach (var (slug, package, reachability) in new[]
                 { ("own-app", bad, ReachabilityStatus.Reachable), ("vendor-app", bad, ReachabilityStatus.Unreachable), ("fixed-app", good, (ReachabilityStatus?)null) })
        {
            var (project, scan) = NewProject(slug);
            if (slug == "vendor-app")
                (project.Origin, project.VendorName, project.VendorContactEmail, project.VendorProductVersion) = (ProjectOrigin.ThirdParty, "Acme Corp", "security@acme.example", "7.1");
            await SeedAsync(project, scan, new ProjectDependency { ProjectId = project.Id, PackageId = package.Id, LastSeenScanId = scan.Id });
            if (reachability is null) continue;
            await SeedAsync(new Finding
            {
                Id = Guid.NewGuid(), ProjectId = project.Id, PackageId = package.Id, Type = FindingType.Vulnerability, ExternalId = Cve, Severity = FindingSeverity.Critical,
                FixedVersion = "2.17.1", Reachability = reachability, FirstSeenAt = now, LastSeenAt = now
            });
            if (slug != "own-app") continue;
            var product = new Product { Id = Guid.NewGuid(), Name = "Shop", Manufacturer = "Example", CreatedAt = now };
            var release = new Release
            {
                Id = Guid.NewGuid(), ProductId = product.Id, Version = "1.0", ReleasedOn = new(2026, 1, 1), SupportEndsOn = new(2031, 1, 1), CreatedBy = "test", CreatedAt = now,
                Projects = [new() { ProjectId = project.Id, SbomJson = "{}", SbomSha256 = new string('0', 64) }]
            };
            await SeedAsync(product, release);
            await SeedAsync(new ReleasePackage { ReleaseId = release.Id, ProjectId = project.Id, PackageId = bad.Id, IsDev = false },
                new ReleaseFinding { ReleaseId = release.Id, PackageId = bad.Id, AdvisoryId = "GHSA-jfh8-c2jp-5v3q", Ids = ["GHSA-jfh8-c2jp-5v3q", Cve], FirstSeenAt = now, LastSeenAt = now });
            await WithDbAsync(db => db.Releases.ExecuteUpdateAsync(s => s.SetProperty(r => r.CheckedAt, now)));
        }
    }
}
