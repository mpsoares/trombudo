using System.Globalization;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Options;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Modules.Ingestion.Reporting;
using TrombaPortal.Modules.Ingestion.Services;
using Xunit;

namespace TrombaPortal.UnitTests;

public sealed class ReportRenderersTests
{
    internal static ReportModel SampleModel(string reportType)
    {
        var now = new DateTimeOffset(2026, 12, 19, 12, 0, 0, TimeSpan.Zero);
        var metadata = new ReportMetadata(
            ReportType: reportType,
            Title: $"Sample {reportType} Report",
            ScopeLabel: "Project: Billing API (billing-api)",
            GeneratedAtUtc: now,
            GeneratedBy: "auditor@test.example",
            ProjectId: Guid.Parse("11111111-1111-1111-1111-111111111111"),
            ProjectSlug: "billing-api",
            ProjectName: "Billing API",
            Branch: "main",
            SourceRevision: "abc123def456",
            AssessmentId: "assess-001",
            AssessmentStatus: "Complete",
            AppliedFilters: new Dictionary<string, string> { ["project"] = "billing-api" });

        var summary = new ReportSummaryMetrics(
            HealthScore: 76,
            HealthGrade: "C",
            ActiveProjects: 1,
            TotalPackages: 2,
            DirectPackages: 1,
            TransitivePackages: 1,
            OpenFindings: 1,
            CriticalCount: 1,
            HighCount: 0,
            MediumCount: 0,
            LowCount: 0,
            KevCount: 1,
            ReachableCount: 1,
            UnreachableCount: 0,
            OverdueSlaCount: 1,
            ResolvedInWindowCount: 2,
            DeniedLicensesCount: 1,
            ReviewLicensesCount: 0,
            ActiveSuppressionsCount: 1,
            OverallMttrHours: 12.5);

        var executive = reportType == ReportTypes.Executive
            ? new ReportExecutiveSection(
                WindowDays: 30,
                FixableOpenCount: 1,
                Trend: [new ReportTrendPoint("2026-12-19", 1, 1, 0)],
                QuickWins: [new ReportQuickWin("nuget", "Newtonsoft.Json", "13.0.3", 1, 1, 1, 1)],
                TopRisks: [new ReportHotspot("CVE-2026-9999", "Critical", true, 0.92m, 1, 1, ["Newtonsoft.Json"])],
                ByGroup: [new ReportGroupBreakdown("Payments", 1, 76, "C", 1, 0, 1)],
                StaleProjects: [])
            : null;

        var findings = new List<ReportTechnicalFinding>
        {
            new(
                Id: Guid.Parse("22222222-2222-2222-2222-222222222222"),
                ProjectId: metadata.ProjectId!.Value,
                ProjectSlug: "billing-api",
                ProjectName: "Billing API",
                Ecosystem: "nuget",
                PackageName: "=EvilPkg",
                PackageVersion: "1.0.0",
                PackageLicense: "MIT",
                Type: "Vulnerability",
                ExternalId: "CVE-2026-9999",
                Severity: "Critical",
                Status: "Open",
                FixedVersion: "1.2.0",
                EpssScore: 0.92m,
                IsKev: true,
                Reachability: "reachable",
                ReachabilityLevel: "CallGraph",
                IsDev: false,
                IsTestProject: false,
                IsExcluded: false,
                DependencyScope: "Production",
                VexKind: "in_triage",
                VexJustification: "Investigating exploitability",
                VexExpiresAt: now.AddDays(30),
                SlaStatus: "Breached",
                SlaDueAt: now.AddDays(-1),
                WorkItemId: "742",
                FirstSeenAt: now.AddDays(-10))
        };

        var licenses = new List<ReportLicenseItem>
        {
            new("billing-api", "nuget", "GPLLib", "2.0.0", "GPL-3.0-only", "nuspec", "Denied",
                ["disclose-source", "attribution"], "Curated", new DateOnly(2027, 1, 1), new DateOnly(2027, 6, 1),
                false, "Production", "GNU GENERAL PUBLIC LICENSE", "Copyright 2026 Example")
        };

        var suppressions = new List<ReportSuppressionItem>
        {
            new(Guid.Parse("33333333-3333-3333-3333-333333333333"), "billing-api", "Cve", "CVE-2026-9999",
                "in_triage", "Investigating exploitability", "Approved", "dev@test", "auditor@test", now.AddDays(30))
        };

        var sbom = new List<ReportSbomItem>
        {
            new("billing-api", "nuget", "Newtonsoft.Json", "13.0.1", "MIT", false, false, false, false, "Production", ["SHA-512:abcd"])
        };

        return new ReportModel(metadata, summary, executive, findings, licenses, suppressions, sbom);
    }

    [Theory]
    [InlineData(ReportTypes.Executive)]
    [InlineData(ReportTypes.Technical)]
    [InlineData(ReportTypes.LicenseCompliance)]
    [InlineData(ReportTypes.Sbom)]
    public void SingleReportModel_RendersConsistentHtmlPdfJsonAndCsv(string reportType)
    {
        var model = SampleModel(reportType);

        var html = ReportRenderers.Render(model, ReportFormats.Html);
        var htmlText = Encoding.UTF8.GetString(html.Bytes);
        Assert.Contains("<!DOCTYPE html>", htmlText);
        Assert.Contains("billing-api", htmlText);
        Assert.Contains("abc123def456", htmlText);

        var pdf = ReportRenderers.Render(model, ReportFormats.Pdf);
        var pdfAscii = Encoding.Latin1.GetString(pdf.Bytes);
        var pdfText = PdfText.Read(pdf.Bytes);
        Assert.Equal("application/pdf", pdf.ContentType);
        Assert.StartsWith("%PDF-1.4", pdfAscii);
        Assert.Contains("xref", pdfAscii);
        Assert.Contains("%%EOF", pdfAscii);
        Assert.Contains("Page 1 of", pdfText);

        var json = ReportRenderers.Render(model, ReportFormats.Json);
        using var doc = JsonDocument.Parse(json.Bytes);
        Assert.Equal(reportType, doc.RootElement.GetProperty("metadata").GetProperty("reportType").GetString());
        Assert.Equal("C", doc.RootElement.GetProperty("summary").GetProperty("healthGrade").GetString());

        var csv = ReportRenderers.Render(model, ReportFormats.Csv);
        var csvText = Encoding.UTF8.GetString(csv.Bytes);
        Assert.True(csvText.Split('\n', StringSplitOptions.RemoveEmptyEntries).Length >= 2);
    }

    [Fact]
    public void TechnicalCsvAndSarif_IncludeCliParityFieldsAndNeutralizeFormulas()
    {
        var model = SampleModel(ReportTypes.Technical);

        var csv = Encoding.UTF8.GetString(ReportRenderers.Render(model, ReportFormats.Csv).Bytes);
        Assert.Contains("reachability", csv);
        Assert.Contains("is_dev,is_test_project,is_excluded", csv);
        Assert.Contains("vex_kind", csv);
        Assert.Contains("'=EvilPkg", csv); // Formula neutralized
        Assert.Contains("reachable", csv);
        Assert.Contains("in_triage", csv);

        var sarif = Encoding.UTF8.GetString(ReportRenderers.Render(model, ReportFormats.Sarif).Bytes);
        using var doc = JsonDocument.Parse(sarif);
        Assert.Equal("2.1.0", doc.RootElement.GetProperty("version").GetString());
        var result = doc.RootElement.GetProperty("runs")[0].GetProperty("results")[0];
        Assert.Equal("CVE-2026-9999", result.GetProperty("ruleId").GetString());
        Assert.Equal("reachable", result.GetProperty("properties").GetProperty("reachability").GetString());
    }

    [Theory]
    [InlineData("0.457", "45.7")]
    [InlineData("0.92", "92.0")]
    [InlineData("0.0123", "1.2")]
    public void TechnicalHtml_ShowsEpssAsPercentage(string score, string percentage)
    {
        var sample = SampleModel(ReportTypes.Technical);
        var model = sample with
        {
            TechnicalFindings =
            [
                sample.TechnicalFindings[0] with
                {
                    EpssScore = decimal.Parse(score, CultureInfo.InvariantCulture)
                }
            ]
        };

        var html = Encoding.UTF8.GetString(ReportRenderers.Render(model, ReportFormats.Html).Bytes);

        // The renderer formats with the current culture, so the decimal separator may differ.
        var expected = percentage.Replace(".", CultureInfo.CurrentCulture.NumberFormat.NumberDecimalSeparator);
        Assert.Contains($"<td>{expected}% ", html);
    }

    [Fact]
    public void LicenseNoticeAndSbomInterop_RenderCleanly()
    {
        var licModel = SampleModel(ReportTypes.LicenseCompliance);
        var notice = Encoding.UTF8.GetString(ReportRenderers.Render(licModel, ReportFormats.Notice).Bytes);
        Assert.Contains("THIRD-PARTY SOFTWARE NOTICES", notice);
        Assert.Contains("GPL-3.0-only", notice);
        Assert.Contains("Copyright 2026 Example", notice);

        var sbomModel = SampleModel(ReportTypes.Sbom);
        var cdx = Encoding.UTF8.GetString(ReportRenderers.Render(
            sbomModel with { Sbom = new SbomSource(new Project { Slug = "billing-api", Name = "Billing API" }, null, null, [], false) }, ReportFormats.CycloneDx).Bytes);
        Assert.Contains("\"bomFormat\": \"CycloneDX\"", cdx);
        var spdx = Encoding.UTF8.GetString(ReportRenderers.Render(sbomModel, ReportFormats.Spdx).Bytes);
        Assert.Contains("\"spdxVersion\": \"SPDX-2.3\"", spdx);
    }

    [Fact]
    public async Task ReportArtifactStorage_BlocksPathTraversal_AndDeletesIdempotently()
    {
        var dir = Directory.CreateTempSubdirectory("tromba-report-storage-test-");
        try
        {
            var storage = new ReportArtifactStorage(Options.Create(new ReportOptions { StorageDirectory = dir.FullName }));
            var id = Guid.NewGuid();
            var rel = await storage.WriteAsync(id, "pdf", Encoding.ASCII.GetBytes("%PDF-1.4\n"), CancellationToken.None);
            Assert.Equal($"{id:N}.pdf", rel);

            using (var s = storage.OpenRead(rel))
            {
                Assert.NotNull(s);
            }

            Assert.True(storage.DeleteIdempotent(rel));
            Assert.False(storage.DeleteIdempotent(rel)); // Idempotent second delete
            Assert.Null(storage.OpenRead(rel));

            Assert.Throws<InvalidOperationException>(() => storage.OpenRead("../escape.pdf"));
            Assert.Throws<InvalidOperationException>(() => storage.DeleteIdempotent("sub/escape.pdf"));
        }
        finally
        {
            dir.Delete(true);
        }
    }
}
