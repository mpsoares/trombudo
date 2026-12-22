namespace TrombaPortal.Modules.Ingestion.Sbom;

public sealed class SbomImportOptions
{
    public const string SectionName = "SbomImport";

    /// <summary>Maximum uploaded SBOM payload size in bytes (default 25 MiB).</summary>
    public long MaxFileBytes { get; set; } = 26_214_400;

    /// <summary>Maximum number of components after flattening and before filtering (default 50,000).</summary>
    public int MaxComponents { get; set; } = 50_000;
}
