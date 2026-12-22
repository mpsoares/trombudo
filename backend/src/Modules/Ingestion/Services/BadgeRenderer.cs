using System.Globalization;
using System.Security;
using System.Text;

namespace TrombaPortal.Modules.Ingestion.Services;

public enum BadgeKind
{
    Health = 0,
    Findings = 1,
    Licenses = 2
}

/// <summary>The text and color of a badge before it is drawn.</summary>
public sealed record BadgeContent(string Label, string Message, string Color);

/// <summary>Builds the badge text from a project's current state and draws flat two-part SVG badges.</summary>
public static class BadgeRenderer
{
    public const string Green = "#4c1";
    public const string YellowGreen = "#97ca00";
    public const string Yellow = "#dfb317";
    public const string Orange = "#fe7d37";
    public const string Red = "#e05d44";
    public const string Grey = "#9f9f9f";

    private const int Height = 20;
    private const double Padding = 6;

    /// <summary>Accepts the badge names used in README URLs. A missing name means the health badge.</summary>
    public static bool TryParseKind(string? value, out BadgeKind kind)
    {
        BadgeKind? parsed = value?.Trim().ToLowerInvariant() switch
        {
            null or "" or "health" or "grade" => BadgeKind.Health,
            "findings" => BadgeKind.Findings,
            "licenses" or "license" => BadgeKind.Licenses,
            _ => null
        };
        kind = parsed ?? BadgeKind.Health;
        return parsed.HasValue;
    }

    /// <summary>
    /// A project that was never scanned, or whose scans left no package and no finding, has no honest grade, and one that has
    /// not been scanned for a while is flagged so a broken pipeline never shows a green badge. Packages with an unknown license
    /// violate no policy, but nobody can call them compliant either.
    /// </summary>
    public static BadgeContent Describe(BadgeKind kind, PostureCalculator.ProjectHealthSnapshot health, DateTimeOffset? lastScanAt,
        DateTimeOffset now, int staleDays, bool hasData = true, int unknownLicenses = 0)
    {
        var label = kind switch
        {
            BadgeKind.Findings => "critical / high",
            BadgeKind.Licenses => "licenses",
            _ => "security health"
        };
        if (lastScanAt is null) return new BadgeContent(label, "not scanned", Grey);
        if (!hasData) return new BadgeContent(label, "no data", Grey);

        var (message, color) = kind switch
        {
            BadgeKind.Findings => ($"{health.Critical} / {health.High}",
                health.Critical > 0 ? Red : health.High > 0 ? Orange : Green),
            BadgeKind.Licenses => health.LicenseViolations == 0
                ? unknownLicenses == 0 ? ("compliant", Green) : ($"{unknownLicenses} unknown", Yellow)
                : ($"{health.LicenseViolations} violation{(health.LicenseViolations == 1 ? "" : "s")}", Red),
            _ => ($"{health.Grade} · {health.Score}", GradeColor(health.Grade))
        };
        return now - lastScanAt.Value > TimeSpan.FromDays(staleDays)
            ? new BadgeContent(label, message + " · stale", Grey)
            : new BadgeContent(label, message, color);
    }

    public static string GradeColor(string grade) => grade switch
    {
        "A" => Green,
        "B" => YellowGreen,
        "C" => Yellow,
        "D" => Orange,
        _ => Red
    };

    public static string Unavailable() => Render(new BadgeContent("security health", "unavailable", Grey));

    public static string Render(BadgeContent badge)
    {
        var label = SecurityElement.Escape(badge.Label);
        var message = SecurityElement.Escape(badge.Message);
        var labelWidth = Math.Round(TextWidth(badge.Label) + Padding * 2);
        var messageWidth = Math.Round(TextWidth(badge.Message) + Padding * 2);
        var width = labelWidth + messageWidth;
        string N(double value) => value.ToString("0.##", CultureInfo.InvariantCulture);
        var labelCenter = N(labelWidth / 2);
        var messageCenter = N(labelWidth + messageWidth / 2);
        var summary = $"{label}: {message}";

        return new StringBuilder()
            .Append($"<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{N(width)}\" height=\"{Height}\" role=\"img\" aria-label=\"{summary}\">")
            .Append($"<title>{summary}</title>")
            .Append("<linearGradient id=\"s\" x2=\"0\" y2=\"100%\"><stop offset=\"0\" stop-color=\"#bbb\" stop-opacity=\".1\"/><stop offset=\"1\" stop-opacity=\".1\"/></linearGradient>")
            .Append($"<clipPath id=\"r\"><rect width=\"{N(width)}\" height=\"{Height}\" rx=\"3\" fill=\"#fff\"/></clipPath>")
            .Append($"<g clip-path=\"url(#r)\"><rect width=\"{N(labelWidth)}\" height=\"{Height}\" fill=\"#555\"/>")
            .Append($"<rect x=\"{N(labelWidth)}\" width=\"{N(messageWidth)}\" height=\"{Height}\" fill=\"{badge.Color}\"/>")
            .Append($"<rect width=\"{N(width)}\" height=\"{Height}\" fill=\"url(#s)\"/></g>")
            .Append("<g fill=\"#fff\" text-anchor=\"middle\" font-family=\"Verdana,Geneva,DejaVu Sans,sans-serif\" font-size=\"11\" text-rendering=\"geometricPrecision\">")
            .Append($"<text x=\"{labelCenter}\" y=\"15\" fill=\"#010101\" fill-opacity=\".3\">{label}</text><text x=\"{labelCenter}\" y=\"14\">{label}</text>")
            .Append($"<text x=\"{messageCenter}\" y=\"15\" fill=\"#010101\" fill-opacity=\".3\">{message}</text><text x=\"{messageCenter}\" y=\"14\">{message}</text>")
            .Append("</g></svg>")
            .ToString();
    }

    // Approximate Verdana 11px advance widths. Exactness is not needed, the text only has to fit its box.
    private static double TextWidth(string text) => text.Sum(c => c switch
    {
        ' ' => 3.8,
        'i' or 'l' or 'j' or '.' or ',' or ':' or ';' or '|' or '!' or '\'' or '·' => 3.9,
        'f' or 't' or 'r' or 'I' or '/' or '(' or ')' or '-' => 4.8,
        'm' or 'w' => 9.6,
        'M' or 'W' => 10.6,
        >= '0' and <= '9' => 6.9,
        >= 'A' and <= 'Z' => 7.4,
        _ => 6.4
    });
}
