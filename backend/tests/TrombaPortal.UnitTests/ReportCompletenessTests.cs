using System.Text;
using System.Text.RegularExpressions;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Modules.Ingestion.Reporting;
using TrombaPortal.Modules.Ingestion.Services;
using Xunit;

namespace TrombaPortal.UnitTests;

/// <summary>REP-05: a report file holds every row its model holds, in full, and carries the Tromba logo.</summary>
public sealed class ReportCompletenessTests
{
    [Theory]
    [InlineData("pt-PT", "Gerado:")]
    [InlineData("en-GB", "Generated:")]
    public void RegionalReportsPreserveMachineOutput(string language, string label)
    {
        var locale = new TrombaPortal.Infrastructure.RegionalDefaults(language, "Europe/Lisbon", "GBP");
        var model = Many(ReportTypes.Executive);
        foreach (var format in new[] { ReportFormats.Html, ReportFormats.InteractiveHtml })
        {
            var html = Encoding.UTF8.GetString(ReportRenderers.Render(model, format, locale).Bytes);
            Assert.Contains(label, html);
            Assert.Contains("Europe/Lisbon", html);
        }
        Assert.Equal(ReportRenderers.Render(model, ReportFormats.Json).Bytes,
            ReportRenderers.Render(model, ReportFormats.Json, locale).Bytes);
    }

    private const int Rows = 1200;

    private static ReportModel Many(string type)
    {
        var sample = ReportRenderersTests.SampleModel(type);
        return sample with
        {
            Executive = sample.Executive is null ? null : sample.Executive with
            {
                TopRisks = Numbered(i => sample.Executive.TopRisks[0] with { ExternalId = Id(i), PackageNames = ["p1", "p2", "p3", "p4", "p5-" + Id(i)] }),
                QuickWins = Numbered(i => sample.Executive.QuickWins[0] with { PackageName = "win-" + Id(i) }),
                StaleProjects = [new ReportStaleProject("stale-one", "Stale One", "Tier1", null, null, null)]
            },
            TechnicalFindings = Numbered(i => sample.TechnicalFindings[0] with { ExternalId = Id(i) }),
            LicenseInventory = Numbered(i => sample.LicenseInventory[0] with { PackageName = "lic-" + Id(i) }),
            Suppressions = Numbered(i => sample.Suppressions[0] with { TargetValue = "sup-" + Id(i) }),
            SbomComponents = Numbered(i => sample.SbomComponents[0] with { Name = "com-" + Id(i) })
        };
    }

    private static string Id(int i) => $"R{i:00000}";
    private static List<T> Numbered<T>(Func<int, T> make) => Enumerable.Range(0, Rows).Select(make).ToList();

    [Theory]
    [InlineData(ReportTypes.Executive, "", "p5-", "win-")]
    [InlineData(ReportTypes.Technical, "")]
    [InlineData(ReportTypes.LicenseCompliance, "lic-", "sup-")]
    [InlineData(ReportTypes.Sbom, "com-")]
    public void PdfAndHtml_ListEveryRow(string type, params string[] prefixes)
    {
        var model = Many(type);
        var pdf = PdfText.Read(ReportRenderers.Render(model, ReportFormats.Pdf).Bytes);
        var html = Encoding.UTF8.GetString(ReportRenderers.Render(model, ReportFormats.Html).Bytes);
        foreach (var text in new[] { pdf, html })
            foreach (var prefix in prefixes)
            {
                var found = Regex.Matches(text, $@"(?<![\w-]){prefix}(R\d{{5}})").Select(m => m.Groups[1].Value).ToHashSet();
                Assert.Equal(Rows, found.Count);
            }
        Assert.DoesNotContain("Showing", pdf);
    }

    [Theory]
    [InlineData(ReportFormats.Pdf)]
    [InlineData(ReportFormats.Html)]
    [InlineData(ReportFormats.Csv)]
    public void ExecutiveReport_ListsGroupsAndProjectsWithoutARecentScan(string format)
    {
        var bytes = ReportRenderers.Render(Many(ReportTypes.Executive), format).Bytes;
        var text = format == ReportFormats.Pdf ? PdfText.Read(bytes) : Encoding.UTF8.GetString(bytes);
        Assert.Contains("Payments", text);
        Assert.Contains("stale-one", text);
    }

    [Fact]
    public void Pdf_WrapsLongTextInsteadOfCuttingIt_EvenARowTallerThanAPage()
    {
        var sample = ReportRenderersTests.SampleModel(ReportTypes.LicenseCompliance);
        var words = Enumerable.Range(0, 3000).Select(i => $"w{i}").ToList();
        var name = "Company." + string.Join('.', Enumerable.Range(0, 20).Select(i => $"Part{i}"));
        var pdf = ReportRenderers.Render(sample with
        {
            Metadata = sample.Metadata with { ScopeLabel = string.Join(' ', Enumerable.Range(0, 60).Select(i => $"scope{i}")) },
            LicenseInventory = [sample.LicenseInventory[0] with { PackageName = name }],
            Suppressions = [sample.Suppressions[0] with { Justification = "first line\n" + string.Join(' ', words) }]
        }, ReportFormats.Pdf).Bytes;

        var drawn = PdfText.Pages(pdf).SelectMany(p => p).ToList();
        var seen = drawn.SelectMany(d => d.Split(' ')).ToHashSet();
        Assert.Empty(words.Except(seen));
        Assert.Contains("scope59", seen);
        Assert.Contains($"{name}@2.0.0", string.Concat(drawn));
        Assert.Contains("first line", drawn);
        // The table continues on the next page under its header.
        Assert.True(drawn.Count(d => d == "Justification") >= 2);
    }

    [Fact]
    public void Pdf_ShowsPunctuationAndAccents()
    {
        var sample = ReportRenderersTests.SampleModel(ReportTypes.Technical);
        var pdf = PdfText.Read(ReportRenderers.Render(sample with
        {
            Metadata = sample.Metadata with { Title = "Technical · Gestão “Füße” – (a\\b)", GeneratedBy = "Łódź ń" }
        }, ReportFormats.Pdf).Bytes);
        Assert.Contains("Technical · Gestão “Füße” – (a\\b)", pdf);
        Assert.Contains("Tromba Portal — ", pdf);
        Assert.Contains("ódz n", pdf); // outside the font's character set: the plain letter where there is one
    }

    [Fact]
    public void Pdf_RendersTextWithInvalidUnicode()
    {
        var sample = ReportRenderersTests.SampleModel(ReportTypes.Technical);
        const string bad = "a\uFFFEb\uFFFFc\uFDD0d\uD800e\uDC00f😀g";
        var every = new string(Enumerable.Range(0, 0x10000).Select(c => (char)c).ToArray());
        var pdf = PdfText.Read(ReportRenderers.Render(sample with
        {
            Metadata = sample.Metadata with { Title = bad, ScopeLabel = every },
            TechnicalFindings = [sample.TechnicalFindings[0] with { PackageName = "p-" + bad }]
        }, ReportFormats.Pdf).Bytes);
        Assert.Contains("p-a?b?c?d?e?f?g", pdf.Replace(" ", ""));
    }

    [Fact]
    public void ReportHeaders_CarryTheLogo()
    {
        var model = ReportRenderersTests.SampleModel(ReportTypes.Technical);
        var html = Encoding.UTF8.GetString(ReportRenderers.Render(model, ReportFormats.Html).Bytes);
        var header = html[html.IndexOf("<div class=\"header\">", StringComparison.Ordinal)..html.IndexOf("<h1>", StringComparison.Ordinal)];
        Assert.Contains("aria-label=\"Tromba\"", header);

        var pdf = ReportRenderers.Render(model, ReportFormats.Pdf).Bytes;
        Assert.Contains("/Logo Do", PdfText.Streams(pdf).First(s => s.Contains("Tj", StringComparison.Ordinal)));
        Assert.Contains("/XObject << /Logo", Encoding.Latin1.GetString(pdf));

        var project = new Project { Slug = "p", Name = "P", DefaultBranch = "main" };
        var now = DateTimeOffset.UtcNow;
        string[] pages =
        [
            ComplianceReportBuilder.BuildThirdPartyNoticesHtml(project, [], new Dictionary<string, LicenseDecision>(), now),
            ComplianceReportBuilder.BuildSuppressionsRegisterHtml([], now)
        ];
        // Outside the toolbar, which is not printed.
        foreach (var page in pages)
            Assert.Matches("(?s)class=\"toolbar\">.*?</div>.*aria-label=\"Tromba\".*<h1>", page);
    }

    [Theory]
    [InlineData("tromba-logo.svg")]
    [InlineData("tromba-logo-dark.svg")]
    public void TheEmbeddedLogo_IsThePortalLogo(string file)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !Directory.Exists(Path.Combine(dir.FullName, "frontend", "public", "brand"))) dir = dir.Parent;
        Assert.NotNull(dir);
        using var stream = typeof(ReportRenderers).Assembly.GetManifestResourceStream(file);
        Assert.NotNull(stream);
        Assert.Equal(File.ReadAllText(Path.Combine(dir.FullName, "frontend", "public", "brand", file)).Trim(),
            new StreamReader(stream).ReadToEnd().Trim());
    }

    [Fact]
    public void Notices_NameEveryPackageThatUsesALicenseText()
    {
        var hash = new string('a', 64);
        var deps = Enumerable.Range(0, 60)
            .Select(i => new SbomExportRow("npm", $"pkg{i:00}", "1.0.0", "MIT", false, LicenseTextSha256: hash)).ToList();
        var project = new Project { Slug = "p", Name = "P", DefaultBranch = "main" };
        var text = ComplianceReportBuilder.BuildThirdPartyNoticesMarkdown(project, deps,
            new Dictionary<string, LicenseDecision>(), DateTimeOffset.UtcNow, new Dictionary<string, string> { [hash] = "MIT text" });
        Assert.DoesNotContain(" more", text);
        Assert.Matches("(?s)License Text Appendix.*pkg00@1\\.0\\.0, .*pkg59@1\\.0\\.0", text);
    }
}
