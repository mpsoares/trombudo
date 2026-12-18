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
    public const string PrComment = "pr-comment";

    public static readonly string[] All = [Table, Json, Markdown, ActionMarkdown, PrComment, Html, SuppressionsHtml, Sarif, Csv, FeedsCsv, CycloneDx];

    /// <summary>Accepted spellings, including aliases (<c>md</c>, <c>cyclonedx</c>).</summary>
    public static readonly string[] Accepted = [Table, Json, Markdown, "md", ActionMarkdown, PrComment, Html, SuppressionsHtml, Sarif, Csv, FeedsCsv, CycloneDx, "cyclonedx"];

    public static string? Normalize(string value) => value.ToLowerInvariant() switch
    {
        "md" => Markdown,
        "cyclonedx" => CycloneDx,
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
        CycloneDx => Utf8(CycloneDxRenderer.Render(report, occurrences ?? [])),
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
