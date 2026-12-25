namespace TrombaPortal.Modules.Ingestion.Reporting;

/// <summary>
/// The Tromba logo for report headers. The SVG files are copies of <c>frontend/public/brand</c> (a test compares them). The PDF one is
/// <c>tromba-logo-dark.svg</c> as PDF drawing commands; after a logo change, recreate it with PyMuPDF:
/// <c>pymupdf.open("pdf", pymupdf.open(svg).convert_to_pdf())[0].read_contents()</c>.
/// </summary>
internal static class ReportBrand
{
    public const double Width = 236;
    public const double Height = 64;

    /// <summary>Inline SVG for a white page.</summary>
    public static string Logo { get; } = Read("tromba-logo.svg");

    /// <summary>Inline SVG for a dark header.</summary>
    public static string LogoOnDark { get; } = Read("tromba-logo-dark.svg");

    /// <summary>PDF drawing commands for a dark header, in a box of <see cref="Width"/> by <see cref="Height"/>.</summary>
    public static string PdfLogoOnDark { get; } = Read("tromba-logo-dark.pdfstream");

    private static string Read(string name)
    {
        using var reader = new StreamReader(typeof(ReportBrand).Assembly.GetManifestResourceStream(name)
            ?? throw new InvalidOperationException($"Missing embedded resource '{name}'."));
        return reader.ReadToEnd().Trim();
    }
}
