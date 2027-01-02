using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Security;
using Xunit;

namespace TrombaPortal.IntegrationTests;

/// <summary>Rules: <c>plan/specs/sbom-vex-generation.md</c>, section 3.3. The formats themselves are checked against their schemas in the unit tests.</summary>
public sealed class VexExportTests(WebApplicationFactory<Program> root) : PortalTestBase(root)
{
    private const string Revision = "abc123";
    private static readonly DateTimeOffset Now = DateTimeOffset.UtcNow;

    private static Finding Vulnerability(Project project, Package package, string id, FindingStatus status = FindingStatus.Open,
        ReachabilityStatus? reachability = null, FindingType type = FindingType.Vulnerability) => new()
    {
        Id = Guid.NewGuid(), ProjectId = project.Id, PackageId = package.Id, ExternalId = id, Type = type, Severity = FindingSeverity.High, Status = status,
        Reachability = reachability, ReachabilitySourceRevision = reachability is null ? null : Revision, FirstSeenAt = Now.AddDays(-1), LastSeenAt = Now
    };

    private static Suppression Suppress(Project project, string id, SuppressionStatus status, int days, SuppressionReasonType reason = SuppressionReasonType.FalsePositive) => new()
    {
        Id = Guid.NewGuid(), ProjectId = project.Id, TargetType = SuppressionTargetType.Cve, TargetValue = id, ReasonType = reason, Status = status,
        ExpiresAt = Now.AddDays(days), Justification = "Not used here", RequestedBy = "jane", ReviewedBy = "john", ReviewComment = "secret remark"
    };

    private static Package NewPackage(string name) => new() { Id = Guid.NewGuid(), Ecosystem = "npm", Name = name, Version = "1.0.0" };

    private static Scan ActiveScan(Project project) => new()
    {
        Id = Guid.NewGuid(), ProjectId = project.Id, Branch = "main", CommitSha = "active-scan", Source = ScanSource.ActiveScan, ScannedAt = Now, SummaryJson = "{}"
    };

    /// <summary>Without it, the scan is one that was cut off before it compared everything with the KEV catalog.</summary>
    private Task FinishActiveScanAsync() => WithDbAsync(db => db.Database.ExecuteSqlAsync($"""
        INSERT INTO job_runs ("Id", "JobName", "Trigger", "StartedAt", "FinishedAt", "DurationMs", "Status")
        VALUES ({Guid.NewGuid()}, 'ActiveScan', 'Manual', {Now.AddMinutes(-1)}, {Now.AddMinutes(1)}, 1, 'Succeeded')
        """));

    private static async Task<JsonElement> ReadAsync(HttpResponseMessage response)
    {
        Assert.True(response.StatusCode == HttpStatusCode.OK, await response.Content.ReadAsStringAsync());
        return await response.Content.ReadFromJsonAsync<JsonElement>();
    }

    private static Dictionary<string, string> States(JsonElement document) => document.GetProperty("vulnerabilities").EnumerateArray()
        .ToDictionary(v => v.GetProperty("id").GetString()!, v => v.GetProperty("analysis").GetProperty("state").GetString()!);

    private async Task<(Project Project, Package Package)> SeedAllCasesAsync(string slug)
    {
        var (project, scan) = NewProject(slug);
        project.OwnerEmail = "owner@example.com";
        var package = NewPackage("lib-" + slug);
        await SeedAsync(project, scan, ActiveScan(project), package, new ProjectDependency { ProjectId = project.Id, PackageId = package.Id, LastSeenScanId = scan.Id });
        await SeedAsync(
            Vulnerability(project, package, "CVE-1-open"), Vulnerability(project, package, "CVE-2-unreachable", reachability: ReachabilityStatus.Unreachable),
            Vulnerability(project, package, "CVE-3-reachable", reachability: ReachabilityStatus.Reachable),
            Vulnerability(project, package, "CVE-4-approved", FindingStatus.Suppressed), Suppress(project, "CVE-4-approved", SuppressionStatus.Approved, 30),
            Vulnerability(project, package, "CVE-5-pending"), Suppress(project, "CVE-5-pending", SuppressionStatus.Pending, 30),
            Vulnerability(project, package, "CVE-6-expired", FindingStatus.Suppressed), Suppress(project, "CVE-6-expired", SuppressionStatus.Approved, -1),
            Vulnerability(project, package, "CVE-7-resolved", FindingStatus.Resolved),
            Vulnerability(project, package, "GPL-3.0", type: FindingType.License));
        await FinishActiveScanAsync();
        return (project, package);
    }

    [Fact]
    public async Task AProject_IsExported_WithTheApprovalsInForce()
    {
        var (project, _) = await SeedAllCasesAsync("shop");
        using var dev = Client(AuthRoles.Dev);
        var address = $"/api/v1/reports/vex/{project.Id}";

        var expected = new Dictionary<string, string>
        {
            ["CVE-1-open"] = "in_triage", ["CVE-2-unreachable"] = "not_affected", ["CVE-3-reachable"] = "exploitable", ["CVE-4-approved"] = "false_positive",
            ["CVE-5-pending"] = "in_triage", ["CVE-6-expired"] = "in_triage"
        };
        Assert.Equal(expected, States(await ReadAsync(await dev.GetAsync(address))));
        expected["CVE-7-resolved"] = "resolved";
        Assert.Equal(expected, States(await ReadAsync(await dev.GetAsync(address + "?format=cdx-vex&includeResolved=true"))));

        var openVex = await dev.GetStringAsync(address + "?format=openvex&sbomSerialNumber=urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79");
        Assert.Contains("urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/1#project:shop", openVex, StringComparison.Ordinal);
        Assert.Equal(6, JsonDocument.Parse(openVex).RootElement.GetProperty("statements").GetArrayLength());
        foreach (var secret in new[] { "owner@example.com", "jane", "john", "secret remark" }) Assert.DoesNotContain(secret, openVex, StringComparison.Ordinal);

        Assert.Equal(HttpStatusCode.BadRequest, (await dev.GetAsync(address + "?format=csv")).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await dev.GetAsync(address + "?sbomSerialNumber=nonsense")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await dev.GetAsync($"/api/v1/reports/vex/{Guid.NewGuid()}")).StatusCode);
        var audits = await WithDbAsync(db => db.AuditLogs.Where(a => a.Action == "Report.Exported").Select(a => a.DetailsJson).ToListAsync());
        Assert.Equal(3, audits.Count);
        Assert.Contains(audits, a => a.Contains("openvex", StringComparison.Ordinal));
    }

    [Fact]
    public async Task WithoutAnActiveScan_NothingUnreachableIsCalledSafe()
    {
        var (project, scan) = NewProject("fresh");
        project.BaselineAssessmentStatus = AssessmentStatus.Partial;
        var package = NewPackage("lib");
        await SeedAsync(project, scan, package);
        await SeedAsync(Vulnerability(project, package, "CVE-1", reachability: ReachabilityStatus.Unreachable));
        using var dev = Client(AuthRoles.Dev);

        var document = await ReadAsync(await dev.GetAsync($"/api/v1/reports/vex/{project.Id}"));
        Assert.Equal("in_triage", States(document)["CVE-1"]);
        Assert.Equal("the last scan did not cover everything", document.GetProperty("metadata").GetProperty("properties")[0].GetProperty("value").GetString());

        await SeedAsync(ActiveScan(project));
        Assert.Equal("in_triage", States(await ReadAsync(await dev.GetAsync($"/api/v1/reports/vex/{project.Id}")))["CVE-1"]);
        await FinishActiveScanAsync();
        Assert.Equal("not_affected", States(await ReadAsync(await dev.GetAsync($"/api/v1/reports/vex/{project.Id}")))["CVE-1"]);
    }

    [Fact]
    public async Task AnExploitedFinding_IsNotCalledSafe_WhenOnlyItsSignalSaysSo()
    {
        var (project, scan) = NewProject("exploited");
        var package = NewPackage("lib");
        await SeedAsync(project, scan, ActiveScan(project), package);
        await FinishActiveScanAsync();
        var finding = Vulnerability(project, package, "GHSA-1", reachability: ReachabilityStatus.Unreachable);
        finding.Aliases = ["CVE-2026-1"];
        await SeedAsync(finding, new ExploitationSignal
        {
            Id = Guid.NewGuid(), ProjectId = project.Id, AdvisoryId = "CVE-2026-1", Ids = ["CVE-2026-1"], Source = ExploitationSignal.CisaKev, RaisedAt = Now
        });
        using var dev = Client(AuthRoles.Dev);
        Assert.Equal("in_triage", States(await ReadAsync(await dev.GetAsync($"/api/v1/reports/vex/{project.Id}")))["GHSA-1"]);
    }

    [Fact]
    public async Task APipeline_ExportsItsOwnProjectOnly()
    {
        var (project, _) = await SeedAllCasesAsync("mine");
        var (other, otherScan) = NewProject("other");
        var (archived, archivedScan) = NewProject("archived");
        archived.IsArchived = true;
        await SeedAsync(other, otherScan, archived, archivedScan);
        using var scoped = await PipelineAsync(project.Id);
        using var full = await PipelineAsync(null);

        var sbom = await ReadAsync(await scoped.GetAsync("/api/v1/projects/mine/exports/sbom"));
        Assert.Equal("CycloneDX", sbom.GetProperty("bomFormat").GetString());
        Assert.Equal("SPDX-2.3", (await ReadAsync(await scoped.GetAsync("/api/v1/projects/mine/exports/sbom?format=spdx"))).GetProperty("spdxVersion").GetString());
        Assert.True((await ReadAsync(await scoped.GetAsync("/api/v1/projects/mine/exports/sbom?format=spdx3"))).TryGetProperty("@graph", out _));
        var vex = await ReadAsync(await scoped.GetAsync($"/api/v1/projects/mine/exports/vex?sbomSerialNumber={sbom.GetProperty("serialNumber").GetString()}"));
        // Every statement is about a component that the SBOM has.
        var components = sbom.GetProperty("components").EnumerateArray().Select(c => c.GetProperty("bom-ref").GetString()!).ToHashSet();
        Assert.All(vex.GetProperty("vulnerabilities").EnumerateArray(), v =>
            Assert.Contains(v.GetProperty("affects")[0].GetProperty("ref").GetString()!.Split('#', 2)[1], components));
        Assert.Equal(6, (await ReadAsync(await scoped.GetAsync("/api/v1/projects/mine/exports/vex?format=openvex"))).GetProperty("statements").GetArrayLength());
        Assert.Equal(HttpStatusCode.BadRequest, (await scoped.GetAsync("/api/v1/projects/mine/exports/sbom?format=csv")).StatusCode);

        foreach (var kind in new[] { "sbom", "vex" })
        {
            // The same answer, whether the other project exists or not.
            foreach (var slug in new[] { "other", "archived", "missing" })
                Assert.Equal(HttpStatusCode.Forbidden, (await scoped.GetAsync($"/api/v1/projects/{slug}/exports/{kind}")).StatusCode);
            Assert.Equal(HttpStatusCode.OK, (await full.GetAsync($"/api/v1/projects/other/exports/{kind}")).StatusCode);
            Assert.Equal(HttpStatusCode.NotFound, (await full.GetAsync($"/api/v1/projects/archived/exports/{kind}")).StatusCode);
            Assert.Equal(HttpStatusCode.NotFound, (await full.GetAsync($"/api/v1/projects/missing/exports/{kind}")).StatusCode);
            using var dev = Client(AuthRoles.Dev);
            Assert.False((await dev.GetAsync($"/api/v1/projects/mine/exports/{kind}")).IsSuccessStatusCode);
        }

        var audits = await WithDbAsync(db => db.AuditLogs.Where(a => a.Action == "Report.Exported" && a.EntityId == project.Id.ToString()).ToListAsync());
        Assert.Equal(5, audits.Count);
        Assert.All(audits, a => Assert.NotEqual(JsonValueKind.Null, JsonDocument.Parse(a.DetailsJson).RootElement.GetProperty("apiKeyId").ValueKind));
    }

    [Fact]
    public async Task ARelease_IsExported_ForItsFrozenPackages()
    {
        var (project, package) = await SeedAllCasesAsync("sold");
        var (product, release) = (Guid.NewGuid(), Guid.NewGuid());
        var old = NewPackage("old");
        const string sbom = """{"serialNumber":"urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79","metadata":{"component":{"bom-ref":"project:sold"}}}""";
        await SeedAsync(old, new Product { Id = product, Name = "Shop Server", Manufacturer = "Example GmbH", CreatedAt = Now });
        await SeedAsync(new Release
        {
            Id = release, ProductId = product, Version = "1.0", ReleasedOn = new(2026, 1, 1), SupportEndsOn = new(2031, 1, 1), CreatedBy = "test", CreatedAt = Now, CheckedAt = Now,
            Projects = [new() { ProjectId = project.Id, CommitSha = Revision, SbomJson = sbom, SbomSha256 = new string('0', 64), IsPartial = true }]
        });
        ReleaseFinding Found(Package p, string id, DateTimeOffset seen) =>
            new() { ReleaseId = release, PackageId = p.Id, AdvisoryId = id, Ids = [id], Severity = FindingSeverity.High, FirstSeenAt = Now.AddDays(-9), LastSeenAt = seen };
        await SeedAsync(new ReleasePackage { ReleaseId = release, ProjectId = project.Id, PackageId = package.Id },
            new ReleasePackage { ReleaseId = release, ProjectId = project.Id, PackageId = old.Id },
            Found(package, "CVE-2-unreachable", Now.AddSeconds(1)), Found(package, "CVE-4-approved", Now.AddSeconds(1)), Found(old, "CVE-9", Now.AddSeconds(1)), Found(old, "CVE-8-withdrawn", Now.AddDays(-5)));
        var address = $"/api/v1/releases/{release}/vex";

        using var auditor = Client(AuthRoles.AppSecAuditor);
        var document = await ReadAsync(await auditor.GetAsync(address));
        Assert.Equal(new Dictionary<string, string> { ["CVE-2-unreachable"] = "not_affected", ["CVE-4-approved"] = "false_positive", ["CVE-9"] = "in_triage" }, States(document));
        Assert.All(document.GetProperty("vulnerabilities").EnumerateArray(), v =>
            Assert.StartsWith("urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/1#pkg:npm/", v.GetProperty("affects")[0].GetProperty("ref").GetString(), StringComparison.Ordinal));
        Assert.Equal("the package list of the release has known gaps", document.GetProperty("metadata").GetProperty("properties")[0].GetProperty("value").GetString());

        // A verdict about other code than what was sold does not count.
        await WithDbAsync(db => db.Findings.ExecuteUpdateAsync(f => f.SetProperty(x => x.ReachabilitySourceRevision, "newer")));
        Assert.Equal("in_triage", States(await ReadAsync(await auditor.GetAsync(address)))["CVE-2-unreachable"]);

        await WithDbAsync(db => db.Findings.ExecuteUpdateAsync(f => f.SetProperty(x => x.ReachabilitySourceRevision, Revision)));
        await WithDbAsync(db => db.Database.ExecuteSqlAsync($"""UPDATE job_runs SET "Status" = 'Failed'"""));
        Assert.Equal("in_triage", States(await ReadAsync(await auditor.GetAsync(address)))["CVE-2-unreachable"]);

        Assert.Equal(3, (await ReadAsync(await auditor.GetAsync(address + "?format=openvex"))).GetProperty("statements").GetArrayLength());
        Assert.Equal(HttpStatusCode.BadRequest, (await auditor.GetAsync(address + "?format=spdx")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await auditor.GetAsync($"/api/v1/releases/{Guid.NewGuid()}/vex")).StatusCode);
        using var dev = Client(AuthRoles.Dev);
        Assert.Equal(HttpStatusCode.Forbidden, (await dev.GetAsync(address)).StatusCode);
    }

    [Theory]
    [InlineData("cdx-vex", "vulnerabilities")]
    [InlineData("openvex", "statements")]
    public async Task TheReportWorkspace_WritesVexForOneProject(string format, string list)
    {
        var (project, _) = await SeedAllCasesAsync("report-" + format);
        using var auditor = Client(AuthRoles.Auditor);
        var file = await ReadAsync(await auditor.PostAsJsonAsync("/api/v1/reports/export", new { reportType = "sbom", format, projectId = project.Id }));
        Assert.Equal(6, file.GetProperty(list).GetArrayLength());
        Assert.Equal(HttpStatusCode.BadRequest, (await auditor.PostAsJsonAsync("/api/v1/reports/export", new { reportType = "sbom", format })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await auditor.PostAsJsonAsync("/api/v1/reports/export", new { reportType = "technical", format, projectId = project.Id })).StatusCode);
    }

    private async Task<HttpClient> PipelineAsync(Guid? projectId)
    {
        using var admin = Client(AuthRoles.Admin);
        var created = await admin.PostAsJsonAsync("/api/v1/api-keys", new { name = "ci-" + Guid.NewGuid().ToString("N")[..8], projectId });
        var client = App.CreateClient();
        client.DefaultRequestHeaders.Add(AuthHeaders.ApiKey, (await created.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("rawKey").GetString());
        return client;
    }
}
