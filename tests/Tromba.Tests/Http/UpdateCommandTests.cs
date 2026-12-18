using System.Net;
using System.Runtime.InteropServices;
using Tromba.Cli;
using Tromba.Model;
using Tromba.Scanning;

namespace Tromba.Tests;

public sealed class UpdateCommandTests
{
    private static async Task<(int Code, string Out, string Err, MockHttpHandler Http)> Run(string current, Func<MockHttpHandler.Request, HttpResponseMessage> route,
        string processPath = "/opt/tromba/tromba", string? token = null, params string[] args)
    {
        var http = new MockHttpHandler(route);
        var deps = new ScanDependencies { HttpHandler = http, GetEnvironmentVariable = k => k == "GITHUB_TOKEN" ? token : null };
        var stdout = new StringWriter { NewLine = "\n" };
        var stderr = new StringWriter { NewLine = "\n" };
        var code = await UpdateCommand.RunAsync([.. args], stdout, stderr, deps, TestContext.Current.CancellationToken, current, processPath, "/opt/tromba/");
        return (code, stdout.ToString(), stderr.ToString(), http);
    }

    private static HttpResponseMessage Release(string tag) => MockHttpHandler.Json($$"""{"tag_name":"{{tag}}","prerelease":false}""");

    [Fact]
    public async Task Up_to_date_exits_0_and_queries_only_latest_release()
    {
        var r = await Run("1.2.3", _ => Release("v1.2.3"));
        Assert.Equal(ExitCodes.Ok, r.Code);
        Assert.Contains("1.2.3 is the latest release", r.Out);
        var req = Assert.Single(r.Http.Requests);
        Assert.Equal(UpdateCommand.LatestReleaseUrl, req.Uri.AbsoluteUri);
        Assert.False(req.Headers.ContainsKey("Authorization"));
    }

    [Fact]
    public async Task Newer_release_exits_1_with_upgrade_command_and_sends_token()
    {
        var r = await Run("1.2.3", _ => Release("v1.10.0"), "/home/u/scoop/apps/tromba/current/tromba", token: "synthetic");
        Assert.Equal(ExitCodes.PolicyFailure, r.Code);
        Assert.Contains("1.10.0 is available (installed: 1.2.3, Scoop)", r.Out);
        Assert.Contains("Upgrade:  scoop update tromba", r.Out);
        Assert.Equal("Bearer synthetic", Assert.Single(r.Http.Requests).Headers["Authorization"]);
    }

    [Fact]
    public async Task Local_build_newer_than_release_exits_0()
    {
        var r = await Run("2.0.0", _ => Release("v1.0.0"));
        Assert.Equal(ExitCodes.Ok, r.Code);
        Assert.Contains("newer than the latest release (1.0.0)", r.Out);
    }

    [Theory]
    [InlineData(HttpStatusCode.Forbidden, "HTTP 403")]
    [InlineData(HttpStatusCode.OK, "unexpected release tag")]
    public async Task Failed_check_exits_2(HttpStatusCode status, string message)
    {
        var r = await Run("1.0.0", _ => status == HttpStatusCode.OK ? Release("nightly") : MockHttpHandler.Status(status));
        Assert.Equal(ExitCodes.OperationalError, r.Code);
        Assert.Contains(message, r.Err);
    }

    [Fact]
    public async Task Unknown_argument_is_usage_error_without_network()
    {
        var r = await Run("1.0.0", _ => Release("v1.0.0"), args: "--bogus");
        Assert.Equal(ExitCodes.OperationalError, r.Code);
        Assert.Empty(r.Http.Requests);
    }

    [Theory]
    [InlineData(@"C:\Users\u\scoop\apps\tromba\current\tromba.exe", @"C:\Users\u\scoop\apps\tromba\current\", "Scoop", "scoop update tromba")]
    [InlineData(@"C:\Users\u\AppData\Local\Microsoft\WinGet\Packages\mpsoares.Tromba_Microsoft.Winget.Source_8wekyb3d8bbwe\tromba.exe", @"C:\x\", "winget", "winget upgrade mpsoares.Tromba")]
    [InlineData("/home/linuxbrew/.linuxbrew/Cellar/tromba/1.0.0/bin/tromba", "/home/linuxbrew/.linuxbrew/Cellar/tromba/1.0.0/bin/", "Homebrew", "brew upgrade tromba")]
    [InlineData("/home/u/.dotnet/tools/tromba", "/home/u/.dotnet/tools/.store/tromba/1.0.0/tromba/1.0.0/tools/net10.0/any/", ".NET global tool", "dotnet tool update -g Tromba --add-source tromba-pkg")]
    [InlineData("/ci/tools/tromba", "/ci/tools/.store/tromba/1.0.0/tromba/1.0.0/tools/net10.0/any/", ".NET tool (--tool-path)", "dotnet tool update Tromba --tool-path \"/ci/tools\" --add-source tromba-pkg")]
    [InlineData("/usr/bin/dotnet", "/home/u/.nuget/packages/tromba/1.0.0/tools/net10.0/any/", ".NET local tool", "dotnet tool update Tromba --add-source tromba-pkg")]
    public void Detects_install_channel(string processPath, string baseDirectory, string channel, string command)
    {
        var (c, cmd) = UpdateCommand.UpgradeCommand(processPath, baseDirectory, "2.0.0", k => k == "HOME" || k == "USERPROFILE" ? "/home/u" : null);
        Assert.Equal(channel, c);
        Assert.EndsWith(command, cmd);
    }

    [Fact]
    public void Container_and_raw_binary_channels()
    {
        Assert.Equal("run with dotnet", UpdateCommand.UpgradeCommand("/usr/lib/dotnet/dotnet", "/src/out/", "2.0.0", _ => null).Channel);
        Assert.Equal(("container image", "docker pull ghcr.io/mpsoares/tromba:2.0.0"),
            UpdateCommand.UpgradeCommand("/usr/local/bin/tromba", "/usr/local/bin/", "2.0.0", k => k == "TROMBA_CONTAINER" ? "1" : null));
        var (channel, cmd) = UpdateCommand.UpgradeCommand("/opt/tromba/tromba", "/opt/tromba/", "2.0.0", _ => null);
        Assert.Equal("single-file binary", channel);
        var arch = RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? "arm64" : "x64";
        Assert.Contains($"gh release download v2.0.0 -R mpsoares/tromba -p \"tromba-*-{(OperatingSystem.IsWindows() ? "win" : "linux")}-{arch}.", cmd);
    }
}
