using TrombaPortal.Modules.Ingestion.Reporting;

namespace TrombaPortal.Modules.Ingestion.Services;

/// <summary>Writes the SBOM of one project, for the instant download and for pipelines.</summary>
internal static class SbomExport
{
    /// <param name="format">One of <see cref="ReportFormats"/>.</param>
    public static string Write(SbomSource source, string format, DateTimeOffset now) => format switch
    {
        ReportFormats.CycloneDx => CycloneDxBuilder.Build(source, now),
        ReportFormats.Spdx3 => Spdx3Builder.Build(source, now),
        ReportFormats.Spdx => ComplianceReportBuilder.BuildSpdxJson(source.Project, Rows(source), now),
        ReportFormats.Csv => ComplianceReportBuilder.BuildSbomCsv(Rows(source)),
        _ => throw new InvalidOperationException($"Unsupported SBOM format '{format}'.")
    };

    private static List<SbomExportRow> Rows(SbomSource source) => [.. source.Packages.Select(p => new SbomExportRow(
        p.Ecosystem, p.Name, p.Version, p.Concluded, p.IsTransitive, IsDev: p.IsDev, IsTestProject: p.IsTestProject, IsExcluded: p.IsExcluded, Hashes: p.Hashes))];
}
