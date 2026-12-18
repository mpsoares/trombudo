using System.Text.Json;
using Tromba.Restore;
using Tromba.Scanning;

namespace Tromba.Tests;

/// <summary>Opt-in restore: fake runners for the pipeline, a fake "dotnet" executable for the subprocess runner. Never a real restore.</summary>
public sealed class RestoreTests
{
    private static string Src => "local:" + TestSupport.Advisories;

    private static string CleanRepo()
    {
        var dir = TestSupport.CopyToTemp(TestSupport.Mixed);
        Directory.Delete(Path.Combine(dir, "broken"), recursive: true);
        return dir;
    }

    private static async Task<(int Code, string Stdout, string Stderr, TestSupport.FakeRestoreRunner Runner)> Run(Action<string> onRestore, params string[] args)
    {
        var runner = new TestSupport.FakeRestoreRunner(onRestore);
        var deps = new ScanDependencies { Clock = () => TestSupport.FixedNow, HttpHandler = TestSupport.Deps.HttpHandler, Delay = (_, _) => Task.CompletedTask, RestoreRunnerFactory = (_, _) => runner };
        var stdout = new StringWriter { NewLine = "\n" };
        var stderr = new StringWriter { NewLine = "\n" };
        var code = await Tromba.Cli.CliApp.RunAsync(args, stdout, stderr, stdoutIsTerminal: false, deps, TestContext.Current.CancellationToken);
        return (code, stdout.ToString(), stderr.ToString(), runner);
    }

    private static JsonElement Coverage(string json, string project) =>
        JsonDocument.Parse(json).RootElement.GetProperty("coverage").GetProperty("items").EnumerateArray().Single(i => i.GetProperty("projectPath").GetString() == project);

    [Fact]
    public async Task Restore_runs_only_when_allowed_and_only_for_projects_without_assets_or_lock()
    {
        var repo = CleanRepo();
        var off = await Run(_ => throw new InvalidOperationException("must not restore"), "scan", repo, "--source", Src, "--enrich", "none", "--format", "json", "--fail-on", "none");
        Assert.Empty(off.Runner.Calls);
        Assert.Equal("unassessed", Coverage(off.Stdout, "src/NoRestore/NoRestore.csproj").GetProperty("status").GetString());
        Assert.Contains("--allow-restore", Coverage(off.Stdout, "src/NoRestore/NoRestore.csproj").GetProperty("instructions").GetString(), StringComparison.Ordinal);

        // The fake "restore" produces the inventory the real one would.
        var assetsSource = Path.Combine(repo, "src", "Shared", "obj", "project.assets.json");
        var on = await Run(csproj =>
        {
            var obj = Path.Combine(Path.GetDirectoryName(csproj)!, "obj");
            Directory.CreateDirectory(obj);
            File.Copy(assetsSource, Path.Combine(obj, "project.assets.json"));
        }, "scan", repo, "--source", Src, "--enrich", "none", "--format", "json", "--fail-on", "none", "--allow-restore");

        Assert.Equal(0, on.Code);
        Assert.Equal([Path.Combine(repo, "src", "NoRestore", "NoRestore.csproj")], on.Runner.Calls);
        Assert.Equal("assessed", Coverage(on.Stdout, "src/NoRestore/NoRestore.csproj").GetProperty("status").GetString());
        Assert.True(JsonDocument.Parse(on.Stdout).RootElement.GetProperty("metadata").GetProperty("effectiveOptions").GetProperty("allowRestore").GetBoolean());
    }

    [Fact]
    public async Task Restore_failure_is_isolated_to_one_project_and_marks_the_scan_partial()
    {
        var r = await Run(_ => throw new RestoreException("dotnet restore exited with code 1: NU1101 unable to find package"),
            "scan", CleanRepo(), "--source", Src, "--enrich", "none", "--format", "json", "--fail-on", "none", "--allow-restore");
        Assert.Equal(2, r.Code);
        var root = JsonDocument.Parse(r.Stdout).RootElement;
        Assert.Equal("partial", root.GetProperty("assessmentStatus").GetString());
        var item = Coverage(r.Stdout, "src/NoRestore/NoRestore.csproj");
        Assert.Equal("failed", item.GetProperty("status").GetString());
        Assert.StartsWith("dotnet restore failed: dotnet restore exited with code 1", item.GetProperty("reason").GetString(), StringComparison.Ordinal);
        var err = Assert.Single(root.GetProperty("operationalErrors").EnumerateArray(), e => e.GetProperty("code").GetString() == "DOTNET_RESTORE_FAILED");
        Assert.Equal("src/NoRestore/NoRestore.csproj", err.GetProperty("scope").GetString());
        Assert.Equal(7, root.GetProperty("coverage").GetProperty("assessed").GetInt32()); // siblings unaffected
        Assert.Equal(8, root.GetProperty("findings").GetArrayLength());
    }

    [Fact]
    public async Task Config_allow_restore_enables_restore()
    {
        var repo = CleanRepo();
        File.WriteAllText(TestSupport.ProjectFile(repo), "allow_restore: true\n");
        var r = await Run(_ => throw new RestoreException("boom"), "scan", repo, "--source", Src, "--enrich", "none", "--format", "json", "--fail-on", "none");
        Assert.Single(r.Runner.Calls);
        Assert.DoesNotContain("not implemented", r.Stderr, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Missing_dotnet_executable_is_a_clean_failure()
    {
        var proj = Path.Combine(TestSupport.NewTempDir(), "App.csproj");
        var runner = new DotnetRestoreRunner(TimeSpan.FromSeconds(5)) { Binary = "definitely-not-a-real-dotnet-binary-xyz" };
        var ex = await Assert.ThrowsAsync<RestoreException>(() => runner.RestoreAsync(proj, TestContext.Current.CancellationToken));
        Assert.Contains("not found", ex.Message, StringComparison.Ordinal);
    }

    /// <summary>A fake "dotnet": prints a version, then fails restore with a credential-bearing feed URL, or hangs.</summary>
    private static string FakeDotnet(bool hang)
    {
        var dir = TestSupport.NewTempDir();
        if (OperatingSystem.IsWindows())
        {
            var path = Path.Combine(dir, "fake-dotnet.cmd");
            File.WriteAllText(path, hang
                ? "@echo off\r\nif \"%1\"==\"--version\" (echo 10.0.100& exit /b 0)\r\nping -n 30 127.0.0.1 >nul\r\nexit /b 0\r\n"
                : "@echo off\r\nif \"%1\"==\"--version\" (echo 10.0.100& exit /b 0)\r\necho error NU1301: Unable to load https://user:secret_pat@pkgs.example.com/feed/index.json?sig=abc123 1>&2\r\nexit /b 3\r\n");
            return path;
        }

        var sh = Path.Combine(dir, "fake-dotnet");
        File.WriteAllText(sh, hang
            ? "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 10.0.100; exit 0; fi\nsleep 30\n"
            : "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 10.0.100; exit 0; fi\necho \"error NU1301: Unable to load https://user:secret_pat@pkgs.example.com/feed/index.json?sig=abc123\" >&2\nexit 3\n");
        File.SetUnixFileMode(sh, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        return sh;
    }

    [Fact]
    public async Task Nonzero_exit_is_reported_with_redacted_output_and_verbose_telemetry()
    {
        var proj = Path.Combine(TestSupport.NewTempDir(), "App.csproj");
        File.WriteAllText(proj, "<Project Sdk=\"Microsoft.NET.Sdk\" />");
        var log = new List<string>();
        var runner = new DotnetRestoreRunner(TimeSpan.FromSeconds(20), log.Add) { Binary = FakeDotnet(hang: false) };
        var ex = await Assert.ThrowsAsync<RestoreException>(() => runner.RestoreAsync(proj, TestContext.Current.CancellationToken));
        Assert.StartsWith("dotnet restore exited with code 3: error NU1301", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("secret_pat", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("sig=", ex.Message, StringComparison.Ordinal);
        Assert.Contains("https://pkgs.example.com/feed/index.json", ex.Message, StringComparison.Ordinal);

        var tel = Assert.Single(log);
        Assert.Contains("version=10.0.100", tel, StringComparison.Ordinal);
        Assert.Contains($"args=[\"restore\", \"{proj}\"]", tel, StringComparison.Ordinal);
        Assert.Contains($"cwd=\"{Path.GetDirectoryName(proj)}\"", tel, StringComparison.Ordinal);
        Assert.Contains("exitCode=3", tel, StringComparison.Ordinal);
        Assert.Matches(@"duration=\d+ms", tel);
    }

    [Fact]
    public async Task Timeout_kills_the_process_tree_and_fails_cleanly()
    {
        var proj = Path.Combine(TestSupport.NewTempDir(), "App.csproj");
        var runner = new DotnetRestoreRunner(TimeSpan.FromSeconds(1)) { Binary = FakeDotnet(hang: true) };
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var ex = await Assert.ThrowsAsync<RestoreException>(() => runner.RestoreAsync(proj, TestContext.Current.CancellationToken));
        Assert.Contains("timed out after 1s", ex.Message, StringComparison.Ordinal);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(20), $"took {sw.Elapsed}");
    }

    [Theory]
    [InlineData("see https://u:p@feed.example/v3/index.json now", "see https://feed.example/v3/index.json now")]
    [InlineData("GET https://feed.example/x?sv=2020&sig=SECRET failed", "GET https://feed.example/x failed")]
    [InlineData("(https://user@host.example/path).", "(https://host.example/path).")]
    [InlineData("no urls here", "no urls here")]
    public void Subprocess_output_is_redacted(string input, string expected) => Assert.Equal(expected, DotnetRestoreRunner.Sanitize(input));
}
