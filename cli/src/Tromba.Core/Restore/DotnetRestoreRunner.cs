using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using Tromba.Advisory;

namespace Tromba.Restore;

/// <summary>Subprocess telemetry for <c>--verbose</c>: tool version, sanitized arguments, working directory, duration, exit code.</summary>
public sealed record RestoreTelemetry(string DotnetVersion, IReadOnlyList<string> Args, string WorkingDirectory, TimeSpan Duration, int ExitCode)
{
    public string Format() =>
        $"subprocess dotnet (version={DotnetVersion}) args=[{string.Join(", ", Args.Select(a => "\"" + a + "\""))}] cwd=\"{WorkingDirectory}\" duration={((long)Duration.TotalMilliseconds).ToString(CultureInfo.InvariantCulture)}ms exitCode={ExitCode.ToString(CultureInfo.InvariantCulture)}";
}

/// <summary>An isolated restore failure (missing dotnet, timeout, non-zero exit): becomes <c>DOTNET_RESTORE_FAILED</c> for one project.</summary>
public sealed class RestoreException(string message) : Exception(message);

/// <summary>Opt-in NuGet restore (<c>--allow-restore</c>). Implementations must never run a shell or touch npm/node.</summary>
public interface IRestoreRunner
{
    /// <summary>Restores one project; throws <see cref="RestoreException"/> on failure.</summary>
    Task<RestoreTelemetry> RestoreAsync(string csprojPath, CancellationToken ct);
}

/// <summary>
/// Runs <c>dotnet restore &lt;abs csproj&gt;</c> with <see cref="ProcessStartInfo.ArgumentList"/> (no shell, no interpolation),
/// drains stdout/stderr concurrently, enforces the timeout and kills the whole process tree on timeout or cancellation.
/// </summary>
public sealed class DotnetRestoreRunner(TimeSpan timeout, Action<string>? verbose = null) : IRestoreRunner
{
    private const int MaxDetail = 400;

    /// <summary>Executable to start (tests point this at a fake). Resolved via PATH like any other command.</summary>
    public string Binary { get; init; } = "dotnet";

    public TimeSpan Timeout { get; } = timeout > TimeSpan.Zero ? timeout : TimeSpan.FromSeconds(30);

    public async Task<RestoreTelemetry> RestoreAsync(string csprojPath, CancellationToken ct)
    {
        var absProj = Path.GetFullPath(csprojPath);
        var workDir = Path.GetDirectoryName(absProj)!;
        string[] args = ["restore", absProj];

        var versionRun = await RunAsync(["--version"], workDir, Min(Timeout, TimeSpan.FromSeconds(10)), ct).ConfigureAwait(false);
        if (versionRun.NotFound)
        {
            throw new RestoreException($"dotnet executable \"{Binary}\" not found on PATH");
        }

        var version = versionRun is { TimedOut: false, ExitCode: 0 } && versionRun.Stdout.Trim() is { Length: > 0 } v ? FirstLine(v) : "unknown";

        var run = await RunAsync(args, workDir, Timeout, ct).ConfigureAwait(false);
        var tel = new RestoreTelemetry(version, args, workDir, run.Duration, run.TimedOut || run.NotFound ? -1 : run.ExitCode);
        verbose?.Invoke(tel.Format());

        if (run.NotFound)
        {
            throw new RestoreException($"dotnet executable \"{Binary}\" not found on PATH");
        }

        if (run.TimedOut)
        {
            ct.ThrowIfCancellationRequested();
            throw new RestoreException($"dotnet restore timed out after {Config.GoDuration.FormatGo(Timeout)}");
        }

        if (run.ExitCode != 0)
        {
            var detail = Sanitize(run.Stderr.Trim());
            if (detail.Length == 0)
            {
                detail = Sanitize(run.Stdout.Trim());
            }

            if (detail.Length > MaxDetail)
            {
                detail = detail[..MaxDetail] + "...";
            }

            throw new RestoreException(detail.Length > 0
                ? $"dotnet restore exited with code {run.ExitCode.ToString(CultureInfo.InvariantCulture)}: {detail}"
                : $"dotnet restore exited with code {run.ExitCode.ToString(CultureInfo.InvariantCulture)}");
        }

        return tel;
    }

    /// <summary>Removes userinfo and query strings from every URL in subprocess output (feed credentials, SAS tokens), collapsing whitespace.</summary>
    public static string Sanitize(string text)
    {
        var fields = text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        for (var i = 0; i < fields.Length; i++)
        {
            var trimmed = fields[i].Trim('"', '\'', '(', ')', ',', ';', '.', '[', ']');
            if (trimmed.Contains("://", StringComparison.Ordinal) && Uri.TryCreate(trimmed, UriKind.Absolute, out var u)
                && (u.UserInfo.Length > 0 || u.Query.Length > 0))
            {
                fields[i] = fields[i].Replace(trimmed, UrlRedaction.SanitizeUrl(trimmed), StringComparison.Ordinal);
            }
        }

        return string.Join(' ', fields);
    }

    private static TimeSpan Min(TimeSpan a, TimeSpan b) => a < b ? a : b;

    private static string FirstLine(string s) => s.Split('\n')[0].Trim();

    private sealed record ProcResult(bool NotFound, bool TimedOut, int ExitCode, string Stdout, string Stderr, TimeSpan Duration);

    private async Task<ProcResult> RunAsync(string[] args, string workDir, TimeSpan limit, CancellationToken ct)
    {
        var psi = new ProcessStartInfo(Binary)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = false,
            CreateNoWindow = true,
            WorkingDirectory = workDir,
        };
        foreach (var a in args)
        {
            psi.ArgumentList.Add(a);
        }

        // Keep restore non-interactive and quiet; never inherit a terminal prompt for credentials.
        Feeds.FeedClient.StripSecrets(psi);
        psi.Environment["DOTNET_CLI_TELEMETRY_OPTOUT"] = "1";
        psi.Environment["DOTNET_NOLOGO"] = "1";
        psi.Environment["NUGET_CREDENTIALPROVIDERS_NONINTERACTIVE"] = "true";

        var sw = Stopwatch.StartNew();
        using var proc = new Process { StartInfo = psi };
        try
        {
            if (!proc.Start())
            {
                return new ProcResult(true, false, -1, "", "", sw.Elapsed);
            }
        }
        catch (Win32Exception)
        {
            return new ProcResult(true, false, -1, "", "", sw.Elapsed);
        }

        // Drain both pipes before waiting so a chatty restore can never deadlock on a full buffer.
        var stdoutTask = proc.StandardOutput.ReadToEndAsync(CancellationToken.None);
        var stderrTask = proc.StandardError.ReadToEndAsync(CancellationToken.None);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(limit);
        var timedOut = false;
        try
        {
            await proc.WaitForExitAsync(cts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            timedOut = true;
            try
            {
                proc.Kill(entireProcessTree: true);
            }
            catch (Exception ex) when (ex is InvalidOperationException or Win32Exception or NotSupportedException)
            {
                // already exited
            }

            await proc.WaitForExitAsync(CancellationToken.None).ConfigureAwait(false);
        }

        var stdout = await stdoutTask.ConfigureAwait(false);
        var stderr = await stderrTask.ConfigureAwait(false);
        return new ProcResult(false, timedOut, timedOut ? -1 : proc.ExitCode, stdout, stderr, sw.Elapsed);
    }
}
