using System.Globalization;
using Tromba.Model;

namespace Tromba.Managed;

/// <summary>
/// Managed Trivy adapter: resolves a trusted Trivy executable outside the scanned target, probes its version once,
/// invokes Trivy with fixed non-shell arguments and scrubbed environment, and decodes bounded stdout into safe findings.
/// </summary>
public sealed class TrivyScanner : IManagedScanner
{
    private readonly IManagedProcessRunner _runner;
    private readonly Func<string, string?> _getEnv;
    private readonly Func<string, bool> _fileExists;
    private readonly Func<Dictionary<string, string?>> _envBuilder;
    private readonly Action<string>? _verbose;
    private readonly TimeSpan _timeout;
    private readonly int _maxStdoutBytes;
    private readonly string _controlledWorkingDir;
    private readonly bool? _isWindows;

    private sealed record ProbeCache(string Key, TrivyProbeResult Result);

    private volatile ProbeCache? _cachedProbe;
    private int _containerSequence;

    public TrivyScanner(
        IManagedProcessRunner? runner = null,
        Func<string, string?>? getEnv = null,
        Func<string, bool>? fileExists = null,
        Func<Dictionary<string, string?>>? envBuilder = null,
        Action<string>? verbose = null,
        TimeSpan? timeout = null,
        int? maxStdoutBytes = null,
        string? controlledWorkingDir = null,
        bool? isWindows = null)
    {
        _runner = runner ?? new SystemManagedProcessRunner();
        _getEnv = getEnv ?? Environment.GetEnvironmentVariable;
        _fileExists = fileExists ?? File.Exists;
        _envBuilder = envBuilder ?? ManagedProcessDefaults.CurrentScrubbedEnvironment;
        _verbose = verbose;
        _timeout = timeout is { } t && t > TimeSpan.Zero ? t : ManagedProcessDefaults.InvocationTimeout;
        _maxStdoutBytes = maxStdoutBytes is > 0 ? maxStdoutBytes.Value : ManagedProcessDefaults.MaxStdoutBytes;
        _controlledWorkingDir = !string.IsNullOrWhiteSpace(controlledWorkingDir) ? controlledWorkingDir : Path.GetTempPath();
        _isWindows = isWindows;
    }

    /// <summary>Resolves and probes Trivy once for diagnostics (<c>doctor</c>) or before managed runs.</summary>
    public async Task<TrivyProbeResult> EnsureProbedAsync(string? explicitPath, string? targetRoot, CancellationToken ct)
    {
        var key = (explicitPath ?? "") + "\0" + (targetRoot ?? "");
        if (_cachedProbe is { } cached && string.Equals(cached.Key, key, StringComparison.Ordinal))
        {
            return cached.Result;
        }

        var resolved = TrivyProbe.ResolveExecutable(explicitPath, targetRoot, _getEnv, _fileExists, _isWindows);
        if (!resolved.Ok)
        {
            var failed = new TrivyProbeResult(false, null, null, null, resolved.ProblemCode, resolved.ProblemMessage);
            _cachedProbe = new ProbeCache(key, failed);
            return failed;
        }

        var env = _envBuilder();
        var probe = await TrivyProbe.ProbeAsync(_runner, resolved.ExecutablePath!, _controlledWorkingDir, env, ct).ConfigureAwait(false);
        _cachedProbe = new ProbeCache(key, probe);
        return probe;
    }

    public async Task<ManagedScanResult> ExecuteAsync(ManagedScanRequest request, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        var runId = request.Category == ManagedCategories.Containers
            ? $"trivy:containers:{Interlocked.Increment(ref _containerSequence).ToString(CultureInfo.InvariantCulture)}"
            : $"trivy:{request.Category}";

        var displayTarget = ManagedCategories.IsFilesystem(request.Category) ? "." : request.Target;
        var targetRoot = ManagedCategories.IsFilesystem(request.Category) ? request.Target : request.WorkingDirectory;

        var probe = await EnsureProbedAsync(request.ExecutablePath, targetRoot, ct).ConfigureAwait(false);
        if (!probe.Ok)
        {
            return FailedResult(runId, request.Category, displayTarget, probe.Version, probe.Metadata, TimeSpan.Zero,
                probe.ProblemCode ?? "TRIVY_PROBE_FAILED", probe.ProblemMessage ?? "trivy probe failed");
        }

        IReadOnlyList<string> args;
        try
        {
            args = BuildArguments(request);
        }
        catch (ArgumentException ex)
        {
            return FailedResult(runId, request.Category, displayTarget, probe.Version, probe.Metadata, TimeSpan.Zero,
                "TRIVY_INVALID_TARGET", ex.Message);
        }

        _verbose?.Invoke($"managed trivy ({probe.Version}) category={request.Category} target=\"{displayTarget}\"");
        var spec = new ManagedProcessSpec(
            ExecutablePath: probe.ExecutablePath!,
            Arguments: args,
            WorkingDirectory: _controlledWorkingDir,
            Environment: _envBuilder(),
            Timeout: _timeout,
            MaxStdoutBytes: _maxStdoutBytes,
            MaxStderrBytes: ManagedProcessDefaults.MaxStderrBytes);

        var proc = await _runner.RunAsync(spec, ct).ConfigureAwait(false);
        if (proc.Cancelled)
        {
            ct.ThrowIfCancellationRequested();
            return FailedResult(runId, request.Category, displayTarget, probe.Version, probe.Metadata, proc.Duration,
                "TRIVY_CANCELLED", $"trivy {request.Category} scan was cancelled");
        }

        if (proc.NotFound)
        {
            return FailedResult(runId, request.Category, displayTarget, probe.Version, probe.Metadata, proc.Duration,
                "TRIVY_NOT_FOUND", $"trivy executable not found at \"{probe.ExecutablePath}\"");
        }

        if (proc.Denied)
        {
            return FailedResult(runId, request.Category, displayTarget, probe.Version, probe.Metadata, proc.Duration,
                "TRIVY_ACCESS_DENIED", $"permission denied executing \"{probe.ExecutablePath}\"");
        }

        if (proc.TimedOut)
        {
            return FailedResult(runId, request.Category, displayTarget, probe.Version, probe.Metadata, proc.Duration,
                "TRIVY_TIMEOUT", $"trivy {request.Category} scan timed out after {((int)_timeout.TotalSeconds).ToString(CultureInfo.InvariantCulture)}s");
        }

        if (proc.StdoutOverflow)
        {
            return FailedResult(runId, request.Category, displayTarget, probe.Version, probe.Metadata, proc.Duration,
                "TRIVY_OUTPUT_OVERFLOW", $"trivy {request.Category} JSON output exceeded {_maxStdoutBytes.ToString(CultureInfo.InvariantCulture)} byte limit");
        }

        if (proc.ExitCode != 0)
        {
            // Never copy raw stderr into reports/errors because stderr may echo sensitive context or credentials.
            return FailedResult(runId, request.Category, displayTarget, probe.Version, probe.Metadata, proc.Duration,
                "TRIVY_EXECUTION_FAILED", $"trivy {request.Category} exited with code {proc.ExitCode.ToString(CultureInfo.InvariantCulture)}");
        }

        var decoded = request.Category switch
        {
            ManagedCategories.Secrets => TrivyDecoder.DecodeSecrets(proc.Stdout, runId),
            ManagedCategories.Iac => TrivyDecoder.DecodeIac(proc.Stdout, runId, HasIacCandidates(request.Target, request.ExcludePaths)),
            ManagedCategories.Containers => TrivyDecoder.DecodeImage(proc.Stdout, runId, displayTarget),
            _ => new TrivyDecodeResult(false, [], null, ProblemCode: "TRIVY_UNSUPPORTED_CATEGORY", ProblemMessage: $"managed category \"{request.Category}\" is not supported"),
        };

        if (!decoded.Ok)
        {
            return FailedResult(runId, request.Category, displayTarget, probe.Version, probe.Metadata, proc.Duration,
                decoded.ProblemCode ?? "TRIVY_OUTPUT_MALFORMED", decoded.ProblemMessage ?? "trivy output could not be decoded");
        }

        var status = request.Category == ManagedCategories.Iac && decoded.EvaluatedChecks == 0 && decoded.Findings.Count == 0
            ? ManagedRunStatuses.Inapplicable
            : ManagedRunStatuses.Complete;

        var run = new ManagedRun
        {
            Id = runId,
            Engine = ManagedEngines.Trivy,
            EngineVersion = probe.Version,
            Category = request.Category,
            Target = displayTarget,
            ResolvedTarget = decoded.ResolvedTarget,
            Platform = decoded.Platform,
            Os = decoded.Os,
            Status = status,
            DurationSeconds = Math.Round(proc.Duration.TotalSeconds, 3),
            FindingCount = decoded.Findings.Count,
            CoverageNote = decoded.CoverageNote,
            EvaluatedChecks = decoded.EvaluatedChecks,
            EvaluatedPackages = decoded.EvaluatedPackages,
            EngineMetadata = probe.Metadata,
        };
        return new ManagedScanResult(run, decoded.Findings);
    }

    internal static IReadOnlyList<string> BuildArguments(ManagedScanRequest request)
    {
        switch (request.Category)
        {
            case ManagedCategories.Secrets:
            {
                var absTarget = Path.GetFullPath(request.Target);
                var args = new List<string>
                {
                    "fs",
                    "--scanners", "secret",
                    "--format", "json",
                    "--exit-code", "0",
                    "--no-progress",
                    "--disable-telemetry",
                    "--skip-version-check",
                    "--config=",
                    "--ignorefile=",
                    "--secret-config=",
                };
                AppendSafeSkipArgs(args, request.ExcludePaths);
                args.Add(absTarget);
                return args;
            }

            case ManagedCategories.Iac:
            {
                var absTarget = Path.GetFullPath(request.Target);
                var args = new List<string>
                {
                    "fs",
                    "--scanners", "misconfig",
                    "--misconfig-scanners", "dockerfile,kubernetes,helm",
                    "--include-non-failures",
                    "--format", "json",
                    "--exit-code", "0",
                    "--no-progress",
                    "--disable-telemetry",
                    "--skip-version-check",
                    "--config=",
                    "--ignorefile=",
                };
                AppendSafeSkipArgs(args, request.ExcludePaths);
                args.Add(absTarget);
                return args;
            }

            case ManagedCategories.Containers:
            {
                if (request.IsImageArchive)
                {
                    var absTar = Path.GetFullPath(request.Target);
                    if (!File.Exists(absTar))
                    {
                        throw new ArgumentException($"image archive not found: \"{request.Target}\"");
                    }

                    return
                    [
                        "image",
                        "--input", absTar,
                        "--scanners", "vuln",
                        "--pkg-types", "os,library",
                        "--list-all-pkgs",
                        "--format", "json",
                        "--exit-code", "0",
                        "--no-progress",
                        "--disable-telemetry",
                        "--skip-version-check",
                        "--config=",
                        "--ignorefile=",
                    ];
                }

                var imageRef = ValidateImageReference(request.Target);
                return
                [
                    "image",
                    "--image-src", "remote",
                    "--scanners", "vuln",
                    "--pkg-types", "os,library",
                    "--list-all-pkgs",
                    "--format", "json",
                    "--exit-code", "0",
                    "--no-progress",
                    "--disable-telemetry",
                    "--skip-version-check",
                    "--config=",
                    "--ignorefile=",
                    imageRef,
                ];
            }

            default:
                throw new ArgumentException($"unsupported managed category \"{request.Category}\"");
        }
    }

    /// <summary>Validates a remote OCI image reference as safe data (rejects flags, whitespace, control chars, and credential-bearing URLs).</summary>
    public static string ValidateImageReference(string? raw)
    {
        var r = (raw ?? "").Trim();
        if (r.Length == 0)
        {
            throw new ArgumentException("image reference must not be empty");
        }

        if (r.StartsWith('-'))
        {
            throw new ArgumentException($"invalid image reference \"{r}\": must not start with '-'");
        }

        if (r.Any(ch => char.IsWhiteSpace(ch) || char.IsControl(ch)))
        {
            throw new ArgumentException("invalid image reference: must not contain whitespace or control characters");
        }

        if (r.Contains("://", StringComparison.Ordinal))
        {
            throw new ArgumentException("invalid image reference: do not include URL schemes or embedded credentials");
        }

        var atIdx = r.IndexOf('@', StringComparison.Ordinal);
        if (atIdx >= 0 && !r[(atIdx + 1)..].StartsWith("sha256:", StringComparison.OrdinalIgnoreCase)
            && !r[(atIdx + 1)..].StartsWith("sha512:", StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("invalid image reference: '@' is only allowed for content digests (e.g. @sha256:...), never credentials");
        }

        return r;
    }

    /// <summary>Quick, safe local scan for candidate Dockerfile, Kubernetes, or Helm files so omitted Trivy IaC output is never misclassified.</summary>
    internal static bool HasIacCandidates(string directory, IReadOnlyList<string> excludePaths)
    {
        if (!Directory.Exists(directory))
        {
            return false;
        }

        var skipRoots = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { ".git", "node_modules", "bin", "obj", ".vs", ".idea" };
        try
        {
            var stack = new Stack<string>();
            stack.Push(Path.GetFullPath(directory));
            var rootFull = Path.GetFullPath(directory);
            var visited = 0;
            while (stack.Count > 0 && visited < 4000)
            {
                var dir = stack.Pop();
                foreach (var sub in Directory.EnumerateDirectories(dir))
                {
                    var name = Path.GetFileName(sub);
                    if (skipRoots.Contains(name))
                    {
                        continue;
                    }

                    var rel = Path.GetRelativePath(rootFull, sub).Replace('\\', '/');
                    if (excludePaths.Any(p => Text.Glob.MatchPath(p, rel + "/x")))
                    {
                        continue;
                    }

                    stack.Push(sub);
                }

                foreach (var file in Directory.EnumerateFiles(dir))
                {
                    visited++;
                    var name = Path.GetFileName(file);
                    var rel = Path.GetRelativePath(rootFull, file).Replace('\\', '/');
                    if (excludePaths.Any(p => Text.Glob.MatchPath(p, rel)))
                    {
                        continue;
                    }

                    if (name.Equals("Dockerfile", StringComparison.OrdinalIgnoreCase)
                        || name.StartsWith("Dockerfile.", StringComparison.OrdinalIgnoreCase)
                        || name.EndsWith(".dockerfile", StringComparison.OrdinalIgnoreCase)
                        || name.Equals("Chart.yaml", StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }

                    if (name.EndsWith(".yaml", StringComparison.OrdinalIgnoreCase) || name.EndsWith(".yml", StringComparison.OrdinalIgnoreCase))
                    {
                        if (LooksLikeKubernetesYaml(file))
                        {
                            return true;
                        }
                    }
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }

        return false;
    }

    private static bool LooksLikeKubernetesYaml(string path)
    {
        try
        {
            using var reader = new StreamReader(path);
            bool hasApi = false, hasKind = false;
            for (var i = 0; i < 40; i++)
            {
                var line = reader.ReadLine();
                if (line is null) break;
                var trimmed = line.TrimStart();
                if (trimmed.StartsWith("apiVersion:", StringComparison.Ordinal)) hasApi = true;
                else if (trimmed.StartsWith("kind:", StringComparison.Ordinal)) hasKind = true;
                if (hasApi && hasKind) return true;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Ignore unreadable files in quick candidate check.
        }

        return false;
    }

    /// <summary>
    /// Maps safe relative <c>--exclude-path</c> entries to Trivy <c>--skip-dirs</c> / <c>--skip-files</c> flags.
    /// Rejects or skips unsafe leading-dash values so user globs can never inject CLI flags.
    /// </summary>
    internal static void AppendSafeSkipArgs(List<string> args, IReadOnlyList<string> excludePaths)
    {
        var skipDirs = new List<string>();
        var skipFiles = new List<string>();
        foreach (var raw in excludePaths)
        {
            var p = (raw ?? "").Trim().Replace('\\', '/');
            if (p.Length == 0 || p.StartsWith('-'))
            {
                continue;
            }

            if (p.EndsWith("/**", StringComparison.Ordinal))
            {
                var dir = p[..^3].Trim('/');
                if (dir.Length > 0 && !dir.StartsWith('-'))
                {
                    skipDirs.Add(dir);
                }
            }
            else if (p.EndsWith('/'))
            {
                var dir = p.Trim('/');
                if (dir.Length > 0 && !dir.StartsWith('-'))
                {
                    skipDirs.Add(dir);
                }
            }
            else if (!p.Contains('*', StringComparison.Ordinal))
            {
                skipDirs.Add(p);
                skipFiles.Add(p);
            }
            else
            {
                skipFiles.Add(p);
            }
        }

        foreach (var d in skipDirs.Distinct(StringComparer.Ordinal))
        {
            args.Add("--skip-dirs");
            args.Add(d);
        }

        foreach (var f in skipFiles.Distinct(StringComparer.Ordinal))
        {
            args.Add("--skip-files");
            args.Add(f);
        }
    }

    private static ManagedScanResult FailedResult(
        string runId,
        string category,
        string displayTarget,
        string? version,
        ManagedEngineMetadata? meta,
        TimeSpan duration,
        string code,
        string message)
    {
        var run = new ManagedRun
        {
            Id = runId,
            Engine = ManagedEngines.Trivy,
            EngineVersion = version,
            Category = category,
            Target = displayTarget,
            Status = ManagedRunStatuses.Failed,
            DurationSeconds = Math.Round(duration.TotalSeconds, 3),
            FindingCount = 0,
            ProblemCode = code,
            ProblemMessage = message,
            EngineMetadata = meta,
        };
        var err = new OperationalError { Code = code, Scope = $"trivy:{category}:{displayTarget}", Message = message };
        return new ManagedScanResult(run, [], [err]);
    }
}
