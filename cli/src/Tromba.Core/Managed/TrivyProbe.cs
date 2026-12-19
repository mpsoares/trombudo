using System.Text.Json;
using Tromba.Cache;
using Tromba.Inventory;
using Tromba.Model;
using Tromba.Versioning;

namespace Tromba.Managed;

/// <summary>Result of resolving and probing a trusted Trivy executable.</summary>
public sealed record TrivyProbeResult(
    bool Ok,
    string? ExecutablePath,
    string? Version,
    ManagedEngineMetadata? Metadata,
    string? ProblemCode,
    string? ProblemMessage);

/// <summary>
/// Resolves a trusted Trivy binary strictly outside the scanned target directory and probes its version once per run.
/// Compatibility requires Trivy &gt;= 0.58.0 (tested fixture: 0.77.0) and JSON SchemaVersion 2.
/// </summary>
public static class TrivyProbe
{
    public const string MinimumSupportedVersion = "0.58.0";
    public const int SupportedSchemaVersion = 2;

    public sealed record Resolution(bool Ok, string? ExecutablePath, string? ProblemCode, string? ProblemMessage);

    /// <summary>
    /// Resolves the Trivy executable either from an explicit absolute <paramref name="explicitPath"/> or from trusted
    /// <c>PATH</c> directories outside <paramref name="targetRoot"/>. Never resolves target-local binaries or relative paths.
    /// </summary>
    public static Resolution ResolveExecutable(
        string? explicitPath,
        string? targetRoot,
        Func<string, string?>? getEnv = null,
        Func<string, bool>? fileExists = null,
        bool? isWindows = null)
    {
        getEnv ??= Environment.GetEnvironmentVariable;
        fileExists ??= File.Exists;
        var win = isWindows ?? OperatingSystem.IsWindows();
        string? fullTarget = null;
        if (!string.IsNullOrWhiteSpace(targetRoot))
        {
            try
            {
                fullTarget = Path.GetFullPath(targetRoot);
            }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
            {
                fullTarget = null;
            }
        }

        if (!string.IsNullOrWhiteSpace(explicitPath))
        {
            var raw = explicitPath.Trim();
            if (!Path.IsPathFullyQualified(raw))
            {
                return new Resolution(false, null, "TRIVY_PATH_INVALID", "--trivy-path must be an absolute path to a trivy executable");
            }

            string full;
            try
            {
                full = Path.GetFullPath(raw);
            }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
            {
                return new Resolution(false, null, "TRIVY_PATH_INVALID", "invalid --trivy-path");
            }

            if (fullTarget is not null && DiskCache.IsWithin(full, fullTarget))
            {
                return new Resolution(false, null, "TRIVY_PATH_UNTRUSTED", "--trivy-path must not point inside the scanned target directory");
            }

            if (!fileExists(full))
            {
                return new Resolution(false, null, "TRIVY_NOT_FOUND", $"trivy executable not found at \"{full}\"");
            }

            return new Resolution(true, full, null, null);
        }

        var pathEnv = getEnv("PATH") ?? "";
        var names = win ? new[] { "trivy.exe", "trivy.cmd", "trivy.bat", "trivy" } : new[] { "trivy" };
        var sep = win ? ';' : ':';
        foreach (var rawDir in pathEnv.Split(sep, StringSplitOptions.RemoveEmptyEntries))
        {
            var dir = rawDir.Trim().Trim('"');
            if (dir.Length == 0 || dir == "." || !Path.IsPathFullyQualified(dir))
            {
                continue;
            }

            string fullDir;
            try
            {
                fullDir = Path.GetFullPath(dir);
            }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
            {
                continue;
            }

            if (fullTarget is not null && DiskCache.IsWithin(fullDir, fullTarget))
            {
                continue;
            }

            foreach (var name in names)
            {
                var candidate = Path.Combine(fullDir, name);
                if (fullTarget is not null && DiskCache.IsWithin(candidate, fullTarget))
                {
                    continue;
                }

                if (fileExists(candidate))
                {
                    return new Resolution(true, candidate, null, null);
                }
            }
        }

        return new Resolution(false, null, "TRIVY_NOT_FOUND", "trivy executable not found on trusted PATH; install Trivy separately or pass --trivy-path");
    }

    /// <summary>Probes the resolved Trivy binary with <c>--version --format json</c> and validates minimum supported version.</summary>
    public static async Task<TrivyProbeResult> ProbeAsync(
        IManagedProcessRunner runner,
        string executablePath,
        string workingDirectory,
        IReadOnlyDictionary<string, string?> env,
        CancellationToken ct)
    {
        var spec = new ManagedProcessSpec(
            ExecutablePath: executablePath,
            Arguments: ["--version", "--format", "json"],
            WorkingDirectory: workingDirectory,
            Environment: env,
            Timeout: ManagedProcessDefaults.ProbeTimeout,
            MaxStdoutBytes: 64 * 1024,
            MaxStderrBytes: 16 * 1024);

        var run = await runner.RunAsync(spec, ct).ConfigureAwait(false);
        if (run.Cancelled)
        {
            ct.ThrowIfCancellationRequested();
            return new TrivyProbeResult(false, executablePath, null, null, "TRIVY_CANCELLED", "trivy version probe was cancelled");
        }

        if (run.NotFound)
        {
            return new TrivyProbeResult(false, executablePath, null, null, "TRIVY_NOT_FOUND", $"trivy executable not found at \"{executablePath}\"");
        }

        if (run.Denied)
        {
            return new TrivyProbeResult(false, executablePath, null, null, "TRIVY_ACCESS_DENIED", $"permission denied executing \"{executablePath}\"");
        }

        if (run.TimedOut)
        {
            return new TrivyProbeResult(false, executablePath, null, null, "TRIVY_TIMEOUT", "trivy version probe timed out");
        }

        if (run.StdoutOverflow)
        {
            return new TrivyProbeResult(false, executablePath, null, null, "TRIVY_OUTPUT_OVERFLOW", "trivy version probe output exceeded size limit");
        }

        if (run.ExitCode != 0)
        {
            return new TrivyProbeResult(false, executablePath, null, null, "TRIVY_PROBE_FAILED", $"trivy --version exited with code {run.ExitCode}");
        }

        return ParseVersionJson(executablePath, run.Stdout);
    }

    internal static TrivyProbeResult ParseVersionJson(string executablePath, byte[] stdout)
    {
        try
        {
            using var doc = JsonDocument.Parse(stdout, JsonUtil.DocOptions);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return new TrivyProbeResult(false, executablePath, null, null, "TRIVY_PROBE_MALFORMED", "trivy --version returned unexpected JSON");
            }

            var version = JsonUtil.Str(root, "Version").Trim();
            if (version.Length == 0)
            {
                return new TrivyProbeResult(false, executablePath, null, null, "TRIVY_PROBE_MALFORMED", "trivy --version JSON is missing Version");
            }

            if (!IsVersionSupported(version))
            {
                return new TrivyProbeResult(false, executablePath, version, null, "TRIVY_UNSUPPORTED_VERSION",
                    $"trivy version {version} is older than the minimum supported version {MinimumSupportedVersion}");
            }

            string? dbUpdated = null;
            string? javaDbUpdated = null;
            string? checkDigest = null;
            if (JsonUtil.TryObject(root, "VulnerabilityDB", out var vdb))
            {
                dbUpdated = NullIfEmpty(JsonUtil.Str(vdb, "UpdatedAt"));
            }

            if (JsonUtil.TryObject(root, "JavaDB", out var jdb))
            {
                javaDbUpdated = NullIfEmpty(JsonUtil.Str(jdb, "UpdatedAt"));
            }

            if (JsonUtil.TryObject(root, "CheckBundle", out var cb))
            {
                checkDigest = NullIfEmpty(JsonUtil.Str(cb, "Digest"));
            }

            var meta = new ManagedEngineMetadata(
                SchemaVersion: SupportedSchemaVersion,
                DbUpdatedAt: dbUpdated,
                JavaDbUpdatedAt: javaDbUpdated,
                CheckBundleDigest: checkDigest);

            return new TrivyProbeResult(true, executablePath, version, meta, null, null);
        }
        catch (JsonException)
        {
            return new TrivyProbeResult(false, executablePath, null, null, "TRIVY_PROBE_MALFORMED", "trivy --version returned malformed JSON");
        }
    }

    public static bool IsVersionSupported(string version)
    {
        var clean = version.Trim();
        if (clean.StartsWith('v') || clean.StartsWith('V'))
        {
            clean = clean[1..];
        }

        var parsed = SemVer.Parse(clean);
        var min = SemVer.Parse(MinimumSupportedVersion);
        return parsed.Valid && min.Valid && SemVer.Compare(parsed, min) >= 0;
    }

    private static string? NullIfEmpty(string s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim();
}
