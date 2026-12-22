namespace TrombaPortal.Modules.Ingestion.Sbom;

/// <summary>
/// Optional hook so SBOM import can enqueue an immediate <c>ActiveScan</c> run (trigger <c>SbomImport</c>)
/// after a baseline-moving import commits.
/// </summary>
public interface IActiveScanNotifier
{
    /// <summary>Returns <c>true</c> when a run was queued; <c>false</c> when ActiveScan is disabled or the queue is full.</summary>
    bool Requested();
}
