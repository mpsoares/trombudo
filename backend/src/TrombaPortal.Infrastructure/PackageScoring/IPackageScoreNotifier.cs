namespace TrombaPortal.Infrastructure.PackageScoring;

/// <summary>Lets an upload with new packages start a <c>PackageScoreSync</c> run, without a reference to the module that runs it.</summary>
public interface IPackageScoreNotifier
{
    /// <param name="trigger"><c>ScanUploaded</c> or <c>SbomImport</c>. The job history shows it.</param>
    /// <returns>False when the job is off or the queue is full.</returns>
    bool Requested(string trigger);
}
