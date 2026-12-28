using System.Net.Http.Headers;
using System.Runtime.InteropServices;
using System.Text.Json;
using Tromba.Model;
using Tromba.Scanning;
using Tromba.Versioning;

namespace Tromba.Cli;

/// <summary>
/// <c>tromba update</c>: compares the running version with the latest GitHub release and prints the upgrade command for
/// the channel tromba was installed from. Never modifies the installation. Runs only when invoked (and from
/// <c>doctor --network</c>): scans never check for updates.
/// </summary>
internal static class UpdateCommand
{
    internal const string RepoSlug = "mpsoares/trombudo";
    internal const string TagPrefix = "cli-v";
    internal const string ReleasesApiUrl = $"https://api.github.com/repos/{RepoSlug}/releases?per_page=100";
    internal const string ReleasesPage = $"https://github.com/{RepoSlug}/releases";

    private const string Usage = """
        Usage
          tromba update [--timeout <seconds>]

        Checks https://api.github.com for the latest tromba release and prints the command that upgrades this
        installation (dotnet tool, Scoop, winget, Homebrew, container image or single-file binary). Nothing is
        downloaded or replaced. GITHUB_TOKEN, when set, is sent to the GitHub API only (higher rate limit).
        Exit codes: 0 up to date, 1 update available, 2 check failed.
        """;

    internal static async Task<int> RunAsync(List<string> args, TextWriter stdout, TextWriter stderr, ScanDependencies deps, CancellationToken ct,
        string? currentVersion = null, string? processPath = null, string? baseDirectory = null)
    {
        if (args.Contains("--help") || args.Contains("-h"))
        {
            await stdout.WriteLineAsync(Usage);
            return ExitCodes.Ok;
        }

        var timeout = TimeSpan.FromSeconds(30);
        if (args.Count == 2 && args[0] == "--timeout" && int.TryParse(args[1], out var s) && s > 0) timeout = TimeSpan.FromSeconds(s);
        else if (args.Count != 0)
        {
            await stderr.WriteLineAsync(Usage);
            return ExitCodes.OperationalError;
        }

        var current = currentVersion ?? ToolInfo.Version;
        string latest;
        try
        {
            latest = await FetchLatestAsync(deps, timeout, ct);
        }
        catch (Exception ex) when (ex is HttpRequestException or JsonException or InvalidOperationException or KeyNotFoundException
            || (ex is OperationCanceledException && !ct.IsCancellationRequested))
        {
            await stderr.WriteLineAsync($"error: could not check for updates: {(ex is OperationCanceledException ? "timed out" : ex.Message)}");
            await stderr.WriteLineAsync($"Releases: {ReleasesPage}");
            return ExitCodes.OperationalError;
        }

        var cmp = SemVer.Compare(current, latest);
        if (cmp >= 0)
        {
            await stdout.WriteLineAsync(cmp == 0
                ? $"{ToolInfo.Name} {current} is the latest release."
                : $"{ToolInfo.Name} {current} is newer than the latest release ({latest}).");
            return ExitCodes.Ok;
        }

        var (channel, command) = UpgradeCommand(
            processPath ?? Environment.ProcessPath ?? "", baseDirectory ?? AppContext.BaseDirectory, latest, deps.GetEnvironmentVariable);
        await stdout.WriteLineAsync($"{ToolInfo.Name} {latest} is available (installed: {current}, {channel}).");
        await stdout.WriteLineAsync($"Upgrade:  {command}");
        await stdout.WriteLineAsync($"Release:  {ReleasesPage}/tag/{TagPrefix}{latest}");
        return ExitCodes.PolicyFailure;
    }

    internal static async Task<string> FetchLatestAsync(ScanDependencies deps, TimeSpan timeout, CancellationToken ct)
    {
        using var http = deps.HttpHandler is { } h ? new HttpClient(h, disposeHandler: false) : new HttpClient();
        http.Timeout = timeout;

        string? best = null;
        string? nextUrl = ReleasesApiUrl;
        for (var page = 0; page < 5 && nextUrl is not null; page++)
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, nextUrl);
            req.Headers.TryAddWithoutValidation("User-Agent", Advisory.AdvisoryHttp.UserAgent);
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
            if (deps.GetEnvironmentVariable("GITHUB_TOKEN") is { Length: > 0 } token)
                req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);

            using var resp = await http.SendAsync(req, ct);
            if (!resp.IsSuccessStatusCode) throw new HttpRequestException($"GitHub API returned HTTP {(int)resp.StatusCode}");
            await using var body = await resp.Content.ReadAsStreamAsync(ct);
            using var doc = await JsonDocument.ParseAsync(body, cancellationToken: ct);
            if (doc.RootElement.ValueKind != JsonValueKind.Array)
                throw new InvalidOperationException("unexpected GitHub releases payload");

            foreach (var item in doc.RootElement.EnumerateArray())
            {
                if (IsTrue(item, "draft") || IsTrue(item, "prerelease")) continue;
                if (!item.TryGetProperty("tag_name", out var tagEl) || tagEl.ValueKind != JsonValueKind.String) continue;
                var tag = tagEl.GetString()!;
                if (!tag.StartsWith(TagPrefix, StringComparison.Ordinal)) continue;
                var version = tag[TagPrefix.Length..];
                if (!SemVer.Parse(version).Valid || version.Contains('-', StringComparison.Ordinal)) continue;
                if (best is null || SemVer.Compare(version, best) > 0) best = version;
            }

            if (best is not null) break;
            nextUrl = NextPageUrl(resp);
        }

        return best ?? throw new InvalidOperationException($"no stable CLI release found (expected a {TagPrefix}* tag)");
    }

    private static bool IsTrue(JsonElement item, string property) =>
        item.TryGetProperty(property, out var value) && value.ValueKind == JsonValueKind.True;

    private static string? NextPageUrl(HttpResponseMessage resp)
    {
        if (!resp.Headers.TryGetValues("Link", out var values)) return null;
        foreach (var header in values)
        {
            foreach (var part in header.Split(','))
            {
                if (!part.Contains("rel=\"next\"", StringComparison.Ordinal)) continue;
                var start = part.IndexOf('<');
                var end = part.IndexOf('>', start + 1);
                if (start >= 0 && end > start + 1)
                {
                    var candidate = part[(start + 1)..end].Trim();
                    if (Uri.TryCreate(candidate, UriKind.Absolute, out var uri)
                        && uri.Scheme == Uri.UriSchemeHttps
                        && string.Equals(uri.Host, "api.github.com", StringComparison.OrdinalIgnoreCase))
                        return candidate;
                }
            }
        }
        return null;
    }

    /// <summary>Install channel and its upgrade command, from where the running executable and assembly live.</summary>
    internal static (string Channel, string Command) UpgradeCommand(string processPath, string baseDirectory, string latest, Func<string, string?> env)
    {
        var exe = processPath.Replace('\\', '/');
        var dir = baseDirectory.Replace('\\', '/');
        const StringComparison ic = StringComparison.OrdinalIgnoreCase;
        var tag = $"{TagPrefix}{latest}";
        var nupkg = $"gh release download {tag} -R {RepoSlug} -p \"Tromba.*.nupkg\" -D tromba-pkg --clobber && dotnet tool update ";

        if (env("TROMBA_CONTAINER") == "1")
            return ("container image", $"docker pull ghcr.io/mpsoares/tromba:{latest}");
        if (exe.Contains("/scoop/apps/tromba/", ic))
            return ("Scoop", "scoop update tromba");
        if (exe.Contains("/WinGet/Packages/mpsoares.Tromba", ic) || exe.Contains("/WinGet/Links/", ic))
            return ("winget", "winget upgrade mpsoares.Tromba");
        if (exe.Contains("/Cellar/tromba/", ic))
            return ("Homebrew", "brew upgrade tromba");
        if (dir.IndexOf("/.store/tromba/", ic) is var store and >= 0)
        {
            var toolPath = baseDirectory[..store];
            var home = env(OperatingSystem.IsWindows() ? "USERPROFILE" : "HOME");
            var global = home is not null && string.Equals(toolPath.Replace('\\', '/').TrimEnd('/'), home.Replace('\\', '/').TrimEnd('/') + "/.dotnet/tools", ic);
            return global
                ? (".NET global tool", nupkg + "-g Tromba --add-source tromba-pkg")
                : (".NET tool (--tool-path)", nupkg + $"Tromba --tool-path \"{toolPath}\" --add-source tromba-pkg");
        }
        if (dir.Contains("/tromba/", ic) && dir.Contains("/tools/net", ic))
            return (".NET local tool", nupkg + "Tromba --add-source tromba-pkg");

        if (Path.GetFileNameWithoutExtension(exe).Equals("dotnet", ic))
            return ("run with dotnet", $"download the {latest} release from {ReleasesPage}/tag/{tag}");

        var arch = RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? "arm64" : "x64";
        if (OperatingSystem.IsWindows())
            return ("single-file binary", $"gh release download {tag} -R {RepoSlug} -p \"tromba-*-win-{arch}.zip\" -O tromba.zip --clobber && tar -xf tromba.zip -C \"{Path.GetDirectoryName(processPath)}\"");
        if (OperatingSystem.IsLinux())
            return ("single-file binary", $"gh release download {tag} -R {RepoSlug} -p \"tromba-*-linux-{arch}.tar.gz\" -O - | tar -xz -C \"{Path.GetDirectoryName(processPath)}\"");
        return ("single-file binary", $"download the {latest} archive from {ReleasesPage}/tag/{tag}");
    }
}
