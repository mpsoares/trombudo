using System.Text;

namespace Tromba.Render;

/// <summary>Tromba brand mark for HTML reports: inline SVG, so reports stay single self-contained files.</summary>
public static class Brand
{
    /// <summary>Verbatim copy of assets/brand/tromba-icon.svg (a test keeps the two in sync).</summary>
    public const string IconSvg = @"<svg xmlns=""http://www.w3.org/2000/svg"" viewBox=""0 0 64 64""><rect width=""64"" height=""64"" rx=""14"" fill=""#0f172a""/><path d=""M32 6 54 13v17c0 14-10 23-22 28C20 53 10 44 10 30V13z"" fill=""#14b8a6""/><g fill=""#0f172a""><ellipse cx=""20.5"" cy=""27"" rx=""7.5"" ry=""9""/><ellipse cx=""43.5"" cy=""27"" rx=""7.5"" ry=""9""/></g><circle cx=""32"" cy=""25"" r=""9.5"" fill=""#0f172a"" stroke=""#14b8a6"" stroke-width=""2.2""/><path d=""M32 30v11c0 6 6.5 6 6.5 1"" fill=""none"" stroke=""#0f172a"" stroke-width=""6"" stroke-linecap=""round""/><g fill=""#14b8a6""><circle cx=""28.6"" cy=""23.5"" r=""1.6""/><circle cx=""35.4"" cy=""23.5"" r=""1.6""/></g></svg>";

    /// <summary>The icon sized for a report header; decorative (the heading text names the tool), so hidden from screen readers.</summary>
    public static string HeaderIcon(int px) =>
        IconSvg.Replace("<svg ", $"<svg width=\"{px}\" height=\"{px}\" aria-hidden=\"true\" focusable=\"false\" style=\"vertical-align:middle;margin-right:10px;flex:none;\" ", StringComparison.Ordinal);

    /// <summary>&lt;link rel="icon"&gt; with the icon as a data: URI, for the browser tab.</summary>
    public static string FaviconLink { get; } =
        "<link rel=\"icon\" type=\"image/svg+xml\" href=\"data:image/svg+xml;base64," + Convert.ToBase64String(Encoding.UTF8.GetBytes(IconSvg)) + "\">\n";
}
