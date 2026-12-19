using System.ComponentModel;
using System.Diagnostics;
using System.Text;

namespace Tromba.Managed;

/// <summary>Bounded, non-shell subprocess specification for a managed scanner invocation.</summary>
public sealed record ManagedProcessSpec(
    string ExecutablePath,
    IReadOnlyList<string> Arguments,
    string WorkingDirectory,
    IReadOnlyDictionary<string, string?> Environment,
    TimeSpan Timeout,
    int MaxStdoutBytes = ManagedProcessDefaults.MaxStdoutBytes,
    int MaxStderrBytes = ManagedProcessDefaults.MaxStderrBytes);

/// <summary>Outcome of one managed subprocess execution. Never retains unbounded output.</summary>
public sealed record ManagedProcessResult(
    bool NotFound,
    bool Denied,
    bool TimedOut,
    bool StdoutOverflow,
    bool Cancelled,
    int ExitCode,
    byte[] Stdout,
    string Stderr,
    TimeSpan Duration);

public static class ManagedProcessDefaults
{
    /// <summary>Default per-invocation timeout (300s) for managed scans.</summary>
    public static readonly TimeSpan InvocationTimeout = TimeSpan.FromSeconds(300);

    /// <summary>Short timeout (10s) for version probes.</summary>
    public static readonly TimeSpan ProbeTimeout = TimeSpan.FromSeconds(10);

    /// <summary>Bounded stdout cap (64 MiB) — large enough for real --list-all-pkgs image outputs while protecting memory.</summary>
    public const int MaxStdoutBytes = 64 * 1024 * 1024;

    /// <summary>Bounded stderr cap (64 KiB) for internal diagnostics.</summary>
    public const int MaxStderrBytes = 64 * 1024;

    /// <summary>Exact Trivy environment variables allowed through scrubbing (cache and explicit registry auth only).</summary>
    private static readonly HashSet<string> AllowedTrivyEnvVars = new(StringComparer.OrdinalIgnoreCase)
    {
        "TRIVY_CACHE_DIR",
        "TRIVY_USERNAME",
        "TRIVY_PASSWORD",
        "TRIVY_REGISTRY_TOKEN",
        "TRIVY_AUTH_URL",
    };

    /// <summary>
    /// Builds a scrubbed child environment: preserves necessary OS, proxy, TLS, cache, and registry-auth channels,
    /// while stripping uncontrolled <c>TRIVY_*</c> variables that could hijack scanner flags, config, ignore files, or modules.
    /// </summary>
    public static Dictionary<string, string?> ScrubEnvironment(IEnumerable<KeyValuePair<string, string?>> source)
    {
        var env = new Dictionary<string, string?>(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
        foreach (var (key, val) in source)
        {
            if (string.IsNullOrEmpty(key) || val is null)
            {
                continue;
            }

            if (key.StartsWith("TRIVY_", StringComparison.OrdinalIgnoreCase) && !AllowedTrivyEnvVars.Contains(key))
            {
                continue;
            }

            env[key] = val;
        }

        return env;
    }

    public static Dictionary<string, string?> CurrentScrubbedEnvironment()
    {
        var pairs = new List<KeyValuePair<string, string?>>();
        foreach (System.Collections.DictionaryEntry entry in Environment.GetEnvironmentVariables())
        {
            if (entry.Key is string k && entry.Value is string v)
            {
                pairs.Add(new KeyValuePair<string, string?>(k, v));
            }
        }

        return ScrubEnvironment(pairs);
    }
}

/// <summary>Injectable subprocess runner seam for managed scanners (tests supply a fake; ordinary tests never spawn processes).</summary>
public interface IManagedProcessRunner
{
    Task<ManagedProcessResult> RunAsync(ManagedProcessSpec spec, CancellationToken ct);
}

/// <summary>
/// Executes a resolved binary with <see cref="ProcessStartInfo.ArgumentList"/> (no shell), closed stdin,
/// scrubbed environment, concurrent bounded stdout/stderr drains, and full process-tree kill on timeout, overflow, or cancellation.
/// </summary>
public sealed class SystemManagedProcessRunner : IManagedProcessRunner
{
    public async Task<ManagedProcessResult> RunAsync(ManagedProcessSpec spec, CancellationToken ct)
    {
        if (ct.IsCancellationRequested)
        {
            return new ManagedProcessResult(false, false, false, false, true, -1, [], "", TimeSpan.Zero);
        }

        var psi = new ProcessStartInfo(spec.ExecutablePath)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = true,
            CreateNoWindow = true,
            WorkingDirectory = spec.WorkingDirectory,
        };
        foreach (var arg in spec.Arguments)
        {
            psi.ArgumentList.Add(arg);
        }

        psi.Environment.Clear();
        foreach (var (k, v) in spec.Environment)
        {
            if (v is not null)
            {
                psi.Environment[k] = v;
            }
        }

        var sw = Stopwatch.StartNew();
        Process proc;
        try
        {
            proc = Process.Start(psi) ?? throw new Win32Exception(2, "failed to start process");
        }
        catch (Win32Exception ex)
        {
            var denied = ex.NativeErrorCode is 5 or 13; // ERROR_ACCESS_DENIED / EACCES
            return new ManagedProcessResult(!denied, denied, false, false, false, -1, [], "", sw.Elapsed);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return new ManagedProcessResult(true, false, false, false, false, -1, [], "", sw.Elapsed);
        }
        catch (UnauthorizedAccessException)
        {
            return new ManagedProcessResult(false, true, false, false, false, -1, [], "", sw.Elapsed);
        }

        using (proc)
        {
            try
            {
                // Close stdin immediately so a managed engine can never block waiting for interactive input.
                proc.StandardInput.Close();
            }
            catch (IOException)
            {
                // Child already exited.
            }

            var overflowFlag = 0;
            var timedOut = false;
            var cancelled = false;

            using var killCts = new CancellationTokenSource();
            var stdoutTask = ReadBoundedBytesAsync(proc.StandardOutput.BaseStream, spec.MaxStdoutBytes, () =>
            {
                Interlocked.Exchange(ref overflowFlag, 1);
                KillTree(proc);
            }, killCts.Token);
            var stderrTask = ReadBoundedTextAsync(proc.StandardError.BaseStream, spec.MaxStderrBytes, killCts.Token);

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            if (spec.Timeout > TimeSpan.Zero && spec.Timeout != Timeout.InfiniteTimeSpan)
            {
                timeoutCts.CancelAfter(spec.Timeout);
            }

            try
            {
                await proc.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                if (ct.IsCancellationRequested)
                {
                    cancelled = true;
                }
                else
                {
                    timedOut = true;
                }

                KillTree(proc);
            }

            // Give the pipes a short window to finish draining after exit/kill, then force-cancel reads.
            try
            {
                await Task.WhenAll(stdoutTask, stderrTask).WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is TimeoutException or OperationCanceledException or IOException)
            {
                await killCts.CancelAsync().ConfigureAwait(false);
            }

            var overflow = Volatile.Read(ref overflowFlag) != 0;
            var stdoutBytes = stdoutTask.IsCompletedSuccessfully ? await stdoutTask.ConfigureAwait(false) : [];
            var stderrText = stderrTask.IsCompletedSuccessfully ? await stderrTask.ConfigureAwait(false) : "";
            var exitCode = !timedOut && !cancelled && !overflow && proc.HasExited ? proc.ExitCode : -1;

            return new ManagedProcessResult(
                NotFound: false,
                Denied: false,
                TimedOut: timedOut,
                StdoutOverflow: overflow,
                Cancelled: cancelled,
                ExitCode: exitCode,
                Stdout: overflow ? [] : stdoutBytes,
                Stderr: stderrText,
                Duration: sw.Elapsed);
        }
    }

    private static async Task<byte[]> ReadBoundedBytesAsync(Stream stream, int maxBytes, Action onOverflow, CancellationToken ct)
    {
        using var ms = new MemoryStream();
        var buffer = new byte[16384];
        long total = 0;
        while (true)
        {
            int n;
            try
            {
                n = await stream.ReadAsync(buffer, ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is IOException or OperationCanceledException)
            {
                break;
            }

            if (n == 0)
            {
                break;
            }

            total += n;
            if (total > maxBytes)
            {
                onOverflow();
                break;
            }

            ms.Write(buffer, 0, n);
        }

        return ms.ToArray();
    }

    private static async Task<string> ReadBoundedTextAsync(Stream stream, int maxBytes, CancellationToken ct)
    {
        using var ms = new MemoryStream();
        var buffer = new byte[8192];
        var kept = 0;
        while (true)
        {
            int n;
            try
            {
                n = await stream.ReadAsync(buffer, ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is IOException or OperationCanceledException)
            {
                break;
            }

            if (n == 0)
            {
                break;
            }

            // Always drain the pipe so the child cannot deadlock under stderr pressure, but store only up to maxBytes.
            if (kept < maxBytes)
            {
                var take = Math.Min(n, maxBytes - kept);
                ms.Write(buffer, 0, take);
                kept += take;
            }
        }

        return Encoding.UTF8.GetString(ms.GetBuffer(), 0, (int)ms.Length);
    }

    private static void KillTree(Process proc)
    {
        try
        {
            if (!proc.HasExited)
            {
                proc.Kill(entireProcessTree: true);
            }
        }
        catch (Exception ex) when (ex is InvalidOperationException or Win32Exception)
        {
            // Process already exited.
        }
    }
}
