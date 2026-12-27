namespace TrombaPortal.Modules.Ingestion.Sbom;

/// <summary>
/// Optional hook to enqueue an immediate <c>ActiveScan</c> run after a baseline-moving SBOM import or a new release commits.
/// </summary>
public interface IActiveScanNotifier
{
    /// <summary>Returns <c>true</c> when a run was queued; <c>false</c> when ActiveScan is disabled or the queue is full.</summary>
    /// <param name="trigger">What the job history shows as the reason.</param>
    bool Requested(string trigger);
}
