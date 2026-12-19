using Tromba.Model;

namespace Tromba.Managed;

/// <summary>Validated request for one managed-scanner invocation (one filesystem category or one container image).</summary>
public sealed record ManagedScanRequest(
    string Engine,
    string Category,
    string Target,
    string WorkingDirectory,
    IReadOnlyList<string> ExcludePaths,
    string? ExecutablePath = null,
    bool IsImageArchive = false);

/// <summary>Typed evidence returned by a managed scanner adapter.</summary>
public sealed record ManagedScanResult(
    ManagedRun Run,
    IReadOnlyList<ManagedFinding> Findings,
    IReadOnlyList<OperationalError>? Errors = null);

/// <summary>
/// Internal invocation boundary for managed scanners (injected via <see cref="Scanning.ScanDependencies"/>).
/// A second compiled-in engine (e.g., Grype) can implement this same contract without touching policy, suppressions, or renderers.
/// </summary>
public interface IManagedScanner
{
    Task<ManagedScanResult> ExecuteAsync(ManagedScanRequest request, CancellationToken ct);
}
