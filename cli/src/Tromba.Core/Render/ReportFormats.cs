using Tromba.IO;
using Tromba.Model;

namespace Tromba.Render;

/// <summary>Presentation settings shared by every renderer (ignored where a format has no such concept).</summary>
public sealed record RenderSettings
{
    public bool HtmlInteractive { get; init; }
    public bool UseColor { get; init; }
    public string View { get; init; } = "compact";
    public int Limit { get; init; }
    public string ShowCoverage { get; init; } = "summary";
    public int MaxWidth { get; init; } = 140;
    public string FailOn { get; init; } = "high";
    public string GroupBy { get; init; } = "finding";
    public string Sort { get; init; } = "cvss";
    /// <summary>Reads manifests under the scan target for line-accurate SARIF locations and owner-aware fix commands.</summary>
    public IManifestLocator? Manifests { get; init; }
    /// <summary>--sbom-clean: leave vulnerabilities out of the CycloneDX SBOM.</summary>
    public bool SbomClean { get; init; }
    /// <summary>--vex-author: who makes the statements in an OpenVEX document.</summary>
    public string? VexAuthor { get; init; }
    /// <summary>serialNumber of the CycloneDX SBOM that VEX documents refer to.</summary>
    public string? VexSbomSerial { get; init; }
}

/// <summary>Single dispatch point from a <c>--format</c> value to report bytes (UTF-8, no BOM).</summary>
public static class ReportFormats
{
    public const string Table = "table";
    public const string Json = "json";
    public const string Markdown = "markdown";
    public const string ActionMarkdown = "action-md";
    public const string SuppressionsHtml = "suppressions-html";
    public const string Html = "html";
    public const string Sarif = "sarif";
    public const string FeedsCsv = "feeds-csv";
    public const string Csv = "csv";
    public const string CycloneDx = "cyclonedx-json";
    public const string Spdx = "spdx-json";
    public const string Spdx3 = "spdx3-json";
    public const string CycloneDxVex = "cdx-vex";
    public const string OpenVex = "openvex";
    public const string PrComment = "pr-comment";

    public static readonly string[] All = [Table, Json, Markdown, ActionMarkdown, PrComment, Html, SuppressionsHtml, Sarif, Csv, FeedsCsv, CycloneDx, Spdx, Spdx3, CycloneDxVex, OpenVex];

    /// <summary>Accepted spellings, including aliases (<c>md</c>, <c>cyclonedx</c>).</summary>
    public static readonly string[] Accepted = [Table, Json, Markdown, "md", ActionMarkdown, PrComment, Html, SuppressionsHtml, Sarif, Csv, FeedsCsv, CycloneDx, "cyclonedx", Spdx, "spdx", Spdx3, "spdx3", CycloneDxVex, OpenVex];

    /// <summary>Statements about every active and suppressed finding, so display filters never apply.</summary>
    public static bool IsVex(string format) => format is CycloneDxVex or OpenVex;

    /// <summary>Formats that describe the whole target and cannot be split.</summary>
    public static bool IsSbomOrVex(string format) => format is CycloneDx or Spdx or Spdx3 || IsVex(format);

    public static string? Normalize(string value) => value.ToLowerInvariant() switch
    {
        "md" => Markdown,
        "cyclonedx" => CycloneDx,
        "spdx" => Spdx,
        "spdx3" => Spdx3,
        var v when Array.IndexOf(All, v) >= 0 => v,
        _ => null,
    };

    public static string FileExtension(string format) => format switch
    {
        Json => ".json",
        Html or SuppressionsHtml => ".html",
        Sarif => ".sarif",
        Csv or FeedsCsv => ".csv",
        Table => ".txt",
        CycloneDx => ".cdx.json",
        Spdx => ".spdx.json",
        Spdx3 => ".spdx3.json",
        CycloneDxVex => ".vex.cdx.json",
        OpenVex => ".openvex.json",
        _ => ".md",
    };

    public static byte[] Render(AssessmentReport report, string format, RenderSettings s, IReadOnlyList<PackageOccurrence>? occurrences = null) => format switch
    {
        Json => JsonReport.Serialize(report),
        Markdown => Utf8(MarkdownRenderer.Render(report, new MarkdownOptions { GroupBy = s.GroupBy, View = s.View, Sort = s.Sort, Limit = s.Limit })),
        ActionMarkdown => Utf8(MarkdownRenderer.RenderAction(report, s.Manifests)),
        PrComment => Utf8(MarkdownRenderer.RenderPrComment(report, s.Manifests)),
        Html => Utf8(HtmlRenderer.Render(report, s.Manifests, s.HtmlInteractive)),
        SuppressionsHtml => Utf8(SuppressionHtmlRenderer.Render(report, s.HtmlInteractive)),
        Sarif => Utf8(SarifRenderer.Render(report, s.Manifests)),
        FeedsCsv => Utf8(FeedRenderer.Csv(report.Feeds)),
        Csv => Utf8(CsvRenderer.Render(report)),
        CycloneDx => Utf8(CycloneDxRenderer.Render(report, occurrences ?? [], s.SbomClean)),
        Spdx => Utf8(SpdxRenderer.Render(report, occurrences ?? [])),
        Spdx3 => Utf8(Spdx3Renderer.Render(report, occurrences ?? [])),
        CycloneDxVex => Utf8(CycloneDxVexRenderer.Render(report, occurrences ?? [], s.VexSbomSerial)),
        OpenVex => Utf8(OpenVexRenderer.Render(report, occurrences ?? [], s.VexAuthor, s.VexSbomSerial)),
        _ => Utf8(TableRenderer.Render(report, new TableOptions
        {
            UseColor = s.UseColor,
            View = s.View,
            Limit = s.Limit,
            ShowCoverage = s.ShowCoverage,
            MaxWidth = s.MaxWidth,
            FailOn = s.FailOn,
            GroupBy = s.GroupBy,
            Sort = s.Sort,
        })),
    };

    private static byte[] Utf8(string s) => FileUtil.Utf8NoBom.GetBytes(s);
}
