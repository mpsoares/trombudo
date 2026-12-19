namespace TrombaPortal.Modules.Ingestion.Reporting;

public sealed class ReportOptions
{
    public const string SectionName = "Reports";

    /// <summary>Directory on disk where generated ReportArtifact files are written.</summary>
    public string StorageDirectory { get; set; } = Path.Combine(Path.GetTempPath(), "tromba-reports");

    /// <summary>Default retention TTL in days when no ReportSettings row exists.</summary>
    public int DefaultRetentionDays { get; set; } = 30;
}
