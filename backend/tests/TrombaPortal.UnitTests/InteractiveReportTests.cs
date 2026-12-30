using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Modules.Ingestion.Reporting;
using TrombaPortal.Modules.Ingestion.Sbom;
using TrombaPortal.Modules.Scanning.Services;
using Xunit;

namespace TrombaPortal.UnitTests;

public sealed class InteractiveReportTests
{
    [Fact]
    public void ReferenceLinks_BuildsCanonicalUrls_AndRejectsUnsafeInputs()
    {
        var cveLinks = ReferenceLinks.ForAdvisory("CVE-2026-140097", ["GHSA-p4f5-76q4-ffq7", "javascript:alert(1)"]);
        Assert.Contains(cveLinks, l => l.Source == "NVD" && l.Url == "https://nvd.nist.gov/vuln/detail/CVE-2026-140097");
        Assert.Contains(cveLinks, l => l.Source == "GitHub" && l.Url == "https://github.com/advisories/GHSA-p4f5-76q4-ffq7");
        Assert.Contains(cveLinks, l => l.Source == "OSV" && l.Url == "https://osv.dev/vulnerability/CVE-2026-140097");
        Assert.DoesNotContain(cveLinks, l => l.Url.Contains("javascript:", StringComparison.OrdinalIgnoreCase));

        var spdxLinks = ReferenceLinks.ForLicense("MIT OR Apache-2.0");
        Assert.Contains(spdxLinks, l => l.Url == "https://spdx.org/licenses/MIT.html");
        Assert.Contains(spdxLinks, l => l.Url == "https://spdx.org/licenses/Apache-2.0.html");

        Assert.Empty(ReferenceLinks.ForLicense("LicenseRef-Custom"));
        Assert.Empty(ReferenceLinks.ForLicense("NOASSERTION"));
    }

    [Theory]
    [InlineData("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8)]
    [InlineData("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5)]
    [InlineData("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0)]
    [InlineData("CVSS:3.0/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", 5.4)]
    public void CvssV3Calculator_ComputesExpectedBaseScore(string vector, decimal expected)
    {
        var score = HttpVulnerabilityFeedClient.TryComputeCvssV3BaseScore(vector);
        Assert.Equal(expected, score);
    }

    [Fact]
    public void SbomParser_CycloneDx_ExtractsBfsDependencyPaths_AndHandlesCycles()
    {
        var json = """
        {
          "bomFormat": "CycloneDX",
          "specVersion": "1.6",
          "metadata": {
            "component": { "bom-ref": "app-root", "name": "my-app", "version": "1.0.0" }
          },
          "components": [
            { "bom-ref": "direct-a", "name": "parent-pkg", "version": "2.0.0", "purl": "pkg:npm/parent-pkg@2.0.0" },
            { "bom-ref": "trans-b", "name": "vite", "version": "5.1.5", "purl": "pkg:npm/vite@5.1.5" },
            { "bom-ref": "orphan-c", "name": "orphan", "version": "1.0.0", "purl": "pkg:npm/orphan@1.0.0" }
          ],
          "dependencies": [
            { "ref": "app-root", "dependsOn": ["direct-a"] },
            { "ref": "direct-a", "dependsOn": ["trans-b"] },
            { "ref": "trans-b", "dependsOn": ["direct-a"] }
          ]
        }
        """;

        var parsed = SbomParser.Parse(Encoding.UTF8.GetBytes(json));
        Assert.Null(parsed.Error);
        var sbom = parsed.Sbom!;

        var direct = sbom.Packages.Single(p => p.Name == "parent-pkg");
        Assert.False(direct.IsTransitive);
        Assert.Null(direct.DependencyPath);

        var trans = sbom.Packages.Single(p => p.Name == "vite");
        Assert.True(trans.IsTransitive);
        Assert.Equal(["my-app@1.0.0", "parent-pkg@2.0.0", "vite@5.1.5"], trans.DependencyPath);

        var orphan = sbom.Packages.Single(p => p.Name == "orphan");
        Assert.True(orphan.IsTransitive);
        Assert.Null(orphan.DependencyPath);
    }

    [Fact]
    public void SbomParser_Spdx_ExtractsBfsDependencyPaths_FromDependsOnAndDependencyOf()
    {
        var json = """
        {
          "spdxVersion": "SPDX-2.3",
          "SPDXID": "SPDXRef-DOCUMENT",
          "documentDescribes": ["SPDXRef-Root"],
          "packages": [
            { "SPDXID": "SPDXRef-Root", "name": "service-root", "versionInfo": "1.0.0" },
            {
              "SPDXID": "SPDXRef-Direct",
              "name": "express",
              "versionInfo": "4.18.2",
              "externalRefs": [{ "referenceType": "purl", "referenceLocator": "pkg:npm/express@4.18.2" }]
            },
            {
              "SPDXID": "SPDXRef-Trans",
              "name": "qs",
              "versionInfo": "6.5.2",
              "externalRefs": [{ "referenceType": "purl", "referenceLocator": "pkg:npm/qs@6.5.2" }]
            }
          ],
          "relationships": [
            { "spdxElementId": "SPDXRef-Root", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-Direct" },
            { "spdxElementId": "SPDXRef-Trans", "relationshipType": "DEPENDENCY_OF", "relatedSpdxElement": "SPDXRef-Direct" }
          ]
        }
        """;

        var parsed = SbomParser.Parse(Encoding.UTF8.GetBytes(json));
        Assert.Null(parsed.Error);
        var sbom = parsed.Sbom!;

        var trans = sbom.Packages.Single(p => p.Name == "qs");
        Assert.True(trans.IsTransitive);
        Assert.Equal(["service-root@1.0.0", "express@4.18.2", "qs@6.5.2"], trans.DependencyPath);
    }

    [Fact]
    public void RemediationPlanBuilder_GroupsRanksAndClassifiesUpgrades()
    {
        var now = DateTimeOffset.UtcNow;
        var projectId = Guid.NewGuid();
        var findings = new List<ReportTechnicalFinding>
        {
            new(Guid.NewGuid(), projectId, "payments", "Payments", "npm", "vite", "5.1.5", "MIT",
                "Vulnerability", "CVE-2026-140097", "Critical", "Open", "6.4.6", 0.76m, true,
                "reachable", "Symbol", false, false, false, "Production", null, null, null,
                "Breached", now.AddDays(-2), "WI-42", now.AddDays(-10),
                ["web/package.json"], WorkItemProvider: null, WorkItemUrl: null, Aliases: ["GHSA-p4f5-76q4-ffq7"], Summary: "Vite dev server RCE", CvssScore: 9.1m, SeveritySource: "Advisory",
                ComponentDetails: [new ReportFindingComponentInfo("web/package.json", "web", "Production", false, ["web/package.json", "build-tool@1.0.0", "vite@5.1.5"])],
                PackageDependencyPath: ["web/package.json", "build-tool@1.0.0", "vite@5.1.5"], HealthSignals: ["Deprecated"]),
            new(Guid.NewGuid(), projectId, "payments", "Payments", "nuget", "Newtonsoft.Json", "13.0.1", "MIT",
                "Vulnerability", "GHSA-5crp-9r3c-p9vr", "High", "Open", "13.0.3", 0.12m, false,
                "unknown", null, false, false, false, "Production", null, null, null,
                "OnTrack", now.AddDays(10), null, now.AddDays(-1),
                ["src/Api/Api.csproj"], WorkItemProvider: null, WorkItemUrl: null, Aliases: null, Summary: "Improper handling of exceptional conditions", CvssScore: 7.5m, SeveritySource: "Nvd",
                ComponentDetails: [new ReportFindingComponentInfo("src/Api/Api.csproj", "Api", "Production", true)])
        };

        var plan = RemediationPlanBuilder.Build(findings);
        Assert.Equal(2, plan.Items.Count);
        Assert.True(plan.HasNvdRatings);
        Assert.Equal("vite", plan.Items[0].PackageName);
        Assert.Equal("P0", plan.Items[0].Priority);
        Assert.Equal("MajorUpgrade", plan.Items[0].UpgradeType);
        Assert.Equal("pin", plan.Items[0].FixKind);
        Assert.Single(plan.Items[0].DependencyPaths);
        Assert.Equal("Newtonsoft.Json", plan.Items[1].PackageName);
        Assert.Equal("P1", plan.Items[1].Priority);
        Assert.Equal("QuickWin", plan.Items[1].UpgradeType);
        Assert.Equal("upgrade", plan.Items[1].FixKind);
        Assert.Contains("dotnet add \"src/Api/Api.csproj\" package Newtonsoft.Json --version 13.0.3", plan.Items[1].FixCommands);
    }

    [Fact]
    public void InteractiveReportRenderer_RendersAllThreeTypes_EscapesXss_AndKeepsStaticHtmlScriptFree()
    {
        var now = DateTimeOffset.UtcNow;
        var projectId = Guid.NewGuid();
        var xssText = "</script><script>alert('xss')</script><!--comment-->";

        var techModel = new ReportModel(
            Metadata: new ReportMetadata(ReportTypes.Technical, "Technical · Demo", "Project: Demo", now, "alice", projectId, "demo", "Demo", "main", "abc1234", "a-1", "Complete", new Dictionary<string, string>()),
            Summary: new ReportSummaryMetrics(72, "C", 1, 10, 5, 5, 1, 1, 0, 0, 0, 1, 1, 0, 1, 0, 1, 0, 0, null),
            Executive: null,
            TechnicalFindings:
            [
                new ReportTechnicalFinding(Guid.NewGuid(), projectId, "demo", "Demo", "npm", "vite", "5.1.5", "MIT",
                    "Vulnerability", "CVE-2026-140097", "Critical", "Open", "6.4.6", 0.76m, true,
                    "reachable", null, false, false, false, "Production", null, null, null,
                    "Breached", now.AddDays(-1), null, now,
                    ["web/package.json"], WorkItemProvider: null, WorkItemUrl: null, Aliases: ["GHSA-p4f5-76q4-ffq7"], Summary: xssText, CvssScore: 9.1m, SeveritySource: "Nvd",
                    ComponentDetails: [new ReportFindingComponentInfo("web/package.json", "web", "Production", false, ["web/package.json", "parent@1.0.0", "vite@5.1.5"])])
            ],
            LicenseInventory:
            [
                new ReportLicenseItem("demo", "npm", "vite", "5.1.5", "GPL-3.0-only", "lockfile", "Denied", ["disclose-source"], null, null, null, true, "Production", null, null, ["web/package.json"])
            ],
            Suppressions: [],
            SbomComponents: []);

        var renderedInteractive = ReportRenderers.Render(techModel, ReportFormats.InteractiveHtml);
        Assert.Equal("text/html; charset=utf-8", renderedInteractive.ContentType);
        Assert.EndsWith(".interactive.html", renderedInteractive.FileName);
        var html = Encoding.UTF8.GetString(renderedInteractive.Bytes);

        // No raw script-breakout inside JSON island (System.Text.Json encodes '<' as \u003C plus EscapeJsonForScript).
        Assert.DoesNotContain("</script><script>alert('xss')</script>", html, StringComparison.Ordinal);
        Assert.Contains("\\u003C/script\\u003E", html, StringComparison.Ordinal);
        // Zero external stylesheet/script dependencies.
        Assert.DoesNotContain("<script src=", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("<link rel=\"stylesheet\" href=\"http", html, StringComparison.OrdinalIgnoreCase);
        // Canonical links & NVD notice present inside JSON data island.
        var jsonMatch = Regex.Match(html, @"<script id=""tromba-report-data"" type=""application/json"">(.*?)</script>", RegexOptions.Singleline);
        Assert.True(jsonMatch.Success);
        using var parsed = JsonDocument.Parse(jsonMatch.Groups[1].Value.Replace("<\\/", "</").Replace("<\\!--", "<!--"));
        var jsonText = parsed.RootElement.GetRawText();
        Assert.Contains("https://nvd.nist.gov/vuln/detail/CVE-2026-140097", jsonText);
        Assert.Contains("https://github.com/advisories/GHSA-p4f5-76q4-ffq7", jsonText);
        Assert.Contains("https://osv.dev/vulnerability/CVE-2026-140097", jsonText);
        Assert.Contains("web/package.json", jsonText);
        Assert.Contains("parent@1.0.0", jsonText);
        Assert.Contains(ReferenceLinks.NvdNotice, jsonText);

        // Existing static HTML remains completely script-free.
        var staticHtml = Encoding.UTF8.GetString(ReportRenderers.Render(techModel, ReportFormats.Html).Bytes);
        Assert.DoesNotContain("<script", staticHtml, StringComparison.OrdinalIgnoreCase);

        // Executive & License interactive reports also render valid JSON islands.
        var execModel = techModel with
        {
            Metadata = techModel.Metadata with { ReportType = ReportTypes.Executive, Title = "Executive · Org" },
            Executive = new ReportExecutiveSection(30, 1, [new ReportTrendPoint("2026-12-30", 5, 1, 0)],
                [new ReportQuickWin("npm", "vite", "6.4.6", 1, 1, 1, 1)],
                [new ReportHotspot("CVE-2026-140097", "Critical", true, 0.76m, 1, 1, ["vite"], ["GHSA-p4f5-76q4-ffq7"], "Vite RCE", 9.1m, ["demo"])],
                [new ReportGroupBreakdown("Core", 1, 72, "C", 1, 0, 1)],
                [new ReportStaleProject("demo", "Demo", "Tier1", "Platform", now.AddDays(-20), 20)])
        };
        var execHtml = InteractiveReportRenderer.Render(execModel);
        Assert.Contains("\"executive\":", execHtml);
        Assert.Contains("https://nvd.nist.gov/vuln/detail/CVE-2026-140097", execHtml);

        var licModel = techModel with
        {
            Metadata = techModel.Metadata with { ReportType = ReportTypes.LicenseCompliance, Title = "License · Org" }
        };
        var licHtml = InteractiveReportRenderer.Render(licModel);
        Assert.Contains("\"license\":", licHtml);
        Assert.Contains("https://spdx.org/licenses/GPL-3.0-only.html", licHtml);
    }
}
