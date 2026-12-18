using System.ComponentModel;
using System.Diagnostics;

namespace Tromba.Fix;

/// <summary>Outcome of one verification subprocess.</summary>
public sealed record ToolResult(int ExitCode, bool TimedOut, bool NotFound, string Output, TimeSpan Duration)
{
    public bool Success => !TimedOut && !NotFound && ExitCode == 0;
}

/// <summary>Runs the package-manager / build commands that verify a fix. Tests inject a fake; the suite never starts real tools.</summary>
public interface IToolRunner
{
    Task<ToolResult> RunAsync(string tool, IReadOnlyList<string> args, string workingDirectory, TimeSpan timeout, CancellationToken ct);
}

/// <summary>
/// No shell: <see cref="ProcessStartInfo.ArgumentList"/> with fixed arguments, both pipes drained concurrently, process tree
/// killed on timeout or cancellation. On Windows a bare tool name resolves to its <c>.cmd</c> shim (npm, pnpm, yarn) when
/// no <c>.exe</c> exists on PATH.
/// </summary>
public sealed class ProcessToolRunner : IToolRunner
{
    private const int MaxOutput = 64 * 1024;

    public async Task<ToolResult> RunAsync(string tool, IReadOnlyList<string> args, string workingDirectory, TimeSpan timeout, CancellationToken ct)
    {
        var exe = Resolve(tool);
        var psi = new ProcessStartInfo(exe)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = false,
            CreateNoWindow = true,
            WorkingDirectory = workingDirectory,
        };
        foreach (var a in args)
        {
            psi.ArgumentList.Add(a);
        }

        Feeds.FeedClient.StripSecrets(psi);
        psi.Environment["DOTNET_CLI_TELEMETRY_OPTOUT"] = "1";
        psi.Environment["DOTNET_NOLOGO"] = "1";
        psi.Environment["NUGET_CREDENTIALPROVIDERS_NONINTERACTIVE"] = "true";
        psi.Environment["CI"] = "true";
        psi.Environment["npm_config_yes"] = "false";

        var sw = Stopwatch.StartNew();
        using var proc = new Process { StartInfo = psi };
        try
        {
            if (!proc.Start())
            {
                return new ToolResult(-1, false, true, "", sw.Elapsed);
            }
        }
        catch (Win32Exception)
        {
            return new ToolResult(-1, false, true, "", sw.Elapsed);
        }

        var stdout = proc.StandardOutput.ReadToEndAsync(CancellationToken.None);
        var stderr = proc.StandardError.ReadToEndAsync(CancellationToken.None);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout);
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

        var output = (await stdout.ConfigureAwait(false)) + (await stderr.ConfigureAwait(false));
        if (output.Length > MaxOutput)
        {
            output = output[^MaxOutput..];
        }

        ct.ThrowIfCancellationRequested();
        return new ToolResult(timedOut ? -1 : proc.ExitCode, timedOut, false, output, sw.Elapsed);
    }

    private static string Resolve(string tool)
    {
        if (!OperatingSystem.IsWindows() || Path.HasExtension(tool) || tool.Contains(Path.DirectorySeparatorChar, StringComparison.Ordinal))
        {
            return tool;
        }

        foreach (var dir in (Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
        {
            foreach (var ext in new[] { ".exe", ".cmd" })
            {
                var candidate = Path.Combine(dir.Trim('"'), tool + ext);
                if (File.Exists(candidate))
                {
                    return candidate;
                }
            }
        }

        return tool;
    }
}
