namespace TrombaPortal.Infrastructure.Governance;

/// <summary>
/// Optional hook so SBOM imports and license policy/suppression mutations can queue an immediate
/// <c>LicenseEvaluation</c> run without creating a circular module dependency.
/// </summary>
public interface ILicenseEvaluationNotifier
{
    /// <summary>Queues a <c>LicenseEvaluation</c> run with the given bounded trigger (<c>SbomImport</c> or <c>PolicyChange</c>).</summary>
    bool Requested(string trigger);
}
