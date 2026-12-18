using System.Net;
using System.Text.Json;
using System.Web;
using Tromba.Cache;
using Tromba.Scanning;

namespace Tromba.Tests;

/// <summary>Disk cache end to end: the second scan of the same inventory is served offline; nothing unsafe is cached.</summary>
public sealed class CacheCliTests
{
    private static string Src => "local:" + TestSupport.Advisories;

    private static string CleanRepo()
    {
        var dir = TestSupport.CopyToTemp(TestSupport.Mixed);
        Directory.Delete(Path.Combine(dir, "broken"), recursive: true);
        return dir;
    }

    private static Task<TestSupport.CliResult> Run(MockHttpHandler h, Dictionary<string, string?>? env, params string[] args) => RunWithDefault(h, env, null, args);

    private static async Task<TestSupport.CliResult> RunWithDefault(MockHttpHandler h, Dictionary<string, string?>? env, string? defaultCache, params string[] args)
    {
        var deps = new ScanDependencies
        {
            DefaultCacheDir = defaultCache is null ? null : () => defaultCache,
            Clock = () => TestSupport.FixedNow,
            HttpHandler = h,
            Delay = (_, _) => Task.CompletedTask,
            GetEnvironmentVariable = k => env?.GetValueOrDefault(k),
        };
        var stdout = new StringWriter { NewLine = "\n" };
        var stderr = new StringWriter { NewLine = "\n" };
        var code = await Tromba.Cli.CliApp.RunAsync(args, stdout, stderr, stdoutIsTerminal: false, deps, TestContext.Current.CancellationToken);
        return new TestSupport.CliResult(code, stdout.ToString(), stderr.ToString());
    }

    private static int EntryCount(string dir) =>
        Directory.Exists(dir) ? Directory.EnumerateFiles(dir, "*.json", SearchOption.AllDirectories).Count(f => DiskCache.IsEntryFile(Path.GetFileName(f))) : 0;

    private static string Strip(string json)
    {
        // Compare findings only: metadata carries the (identical) clock but options differ between runs.
        using var doc = JsonDocument.Parse(json);
        return doc.RootElement.GetProperty("findings").GetRawText();
    }

    [Fact]
    public async Task Second_osv_scan_is_served_from_cache_with_identical_findings()
    {
        var repo = CleanRepo();
        var cacheDir = Path.Combine(TestSupport.NewTempDir(), "c");
        var first = NetworkSourceCliTests.FakeOsv();
        var r1 = await Run(first, null, "scan", repo, "--source", "osv", "--format", "json", "--fail-on", "none", "--cache-dir", cacheDir, "--verbose");
        Assert.Equal(0, r1.ExitCode);
        Assert.NotEmpty(first.Requests);
        Assert.True(EntryCount(cacheDir) > 0);
        var eff = JsonDocument.Parse(r1.Stdout).RootElement.GetProperty("metadata").GetProperty("effectiveOptions");
        Assert.Equal(Path.GetFullPath(cacheDir), eff.GetProperty("cacheDir").GetString());
        Assert.Equal("6h0m0s", eff.GetProperty("cacheTtl").GetString());

        var second = new MockHttpHandler((Func<MockHttpHandler.Request, HttpResponseMessage>)(_ => throw new InvalidOperationException("network access with warm cache")));
        var r2 = await Run(second, null, "scan", repo, "--source", "osv", "--format", "json", "--fail-on", "none", "--cache-dir", cacheDir, "--verbose");
        Assert.Equal(0, r2.ExitCode);
        Assert.Empty(second.Requests);
        Assert.Equal(Strip(r1.Stdout), Strip(r2.Stdout));
        var cold = JsonDocument.Parse(r1.Stdout).RootElement.GetProperty("metadata").GetProperty("providers")[0];
        var warm = JsonDocument.Parse(r2.Stdout).RootElement.GetProperty("metadata").GetProperty("providers")[0];
        Assert.Equal(0, cold.GetProperty("cacheHits").GetInt32());
        Assert.True(warm.GetProperty("cacheHits").GetInt32() > 0);
        Assert.Equal(cold.GetProperty("checkedAt").GetString(), warm.GetProperty("oldestCachedAt").GetString());
        Assert.Contains("misses", r2.Stderr, StringComparison.Ordinal);
        Assert.Contains(" 0 misses", r2.Stderr, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Cache_is_off_by_default_env_enables_it_and_no_cache_wins()
    {
        var repo = CleanRepo();
        var cacheDir = Path.Combine(TestSupport.NewTempDir(), "env-cache");
        var env = new Dictionary<string, string?>(StringComparer.Ordinal) { ["TROMBA_CACHE_DIR"] = cacheDir };

        var noEnv = await Run(NetworkSourceCliTests.FakeOsv(), null, "scan", repo, "--source", "osv", "--format", "json", "--fail-on", "none");
        Assert.False(JsonDocument.Parse(noEnv.Stdout).RootElement.GetProperty("metadata").GetProperty("effectiveOptions").TryGetProperty("cacheDir", out _));

        await Run(NetworkSourceCliTests.FakeOsv(), env, "scan", repo, "--source", "osv", "--fail-on", "none");
        Assert.True(EntryCount(cacheDir) > 0);

        var h = NetworkSourceCliTests.FakeOsv();
        await Run(h, env, "scan", repo, "--source", "osv", "--fail-on", "none", "--no-cache");
        Assert.NotEmpty(h.Requests);

        env["TROMBA_NO_CACHE"] = "true";
        var h2 = NetworkSourceCliTests.FakeOsv();
        await Run(h2, env, "scan", repo, "--source", "osv", "--fail-on", "none");
        Assert.NotEmpty(h2.Requests);

        // An explicit --cache-dir beats TROMBA_NO_CACHE.
        var h3 = NetworkSourceCliTests.FakeOsv();
        await Run(h3, env, "scan", repo, "--source", "osv", "--fail-on", "none", "--cache-dir", cacheDir);
        Assert.Empty(h3.Requests);
    }

    [Fact]
    public async Task Default_cache_is_shared_across_repositories()
    {
        var cacheDir = Path.Combine(TestSupport.NewTempDir(), "user-cache");
        var r1 = await RunWithDefault(NetworkSourceCliTests.FakeOsv(), null, cacheDir, "scan", CleanRepo(), "--source", "osv", "--format", "json", "--fail-on", "none");
        Assert.Equal(0, r1.ExitCode);
        Assert.True(EntryCount(cacheDir) > 0);

        var offline = new MockHttpHandler((Func<MockHttpHandler.Request, HttpResponseMessage>)(_ => throw new InvalidOperationException("network access with warm cache")));
        var r2 = await RunWithDefault(offline, null, cacheDir, "scan", CleanRepo(), "--source", "osv", "--format", "json", "--fail-on", "none");
        Assert.Equal(0, r2.ExitCode);
        Assert.Empty(offline.Requests);
        Assert.Equal(Strip(r1.Stdout), Strip(r2.Stdout));

        var h = NetworkSourceCliTests.FakeOsv();
        await RunWithDefault(h, new() { ["TROMBA_NO_CACHE"] = "1" }, cacheDir, "scan", CleanRepo(), "--source", "osv", "--fail-on", "none");
        Assert.NotEmpty(h.Requests);
    }

    [Fact]
    public async Task Default_cache_inside_target_is_skipped()
    {
        var repo = CleanRepo();
        var cacheDir = Path.Combine(repo, "user-cache");
        var r = await RunWithDefault(NetworkSourceCliTests.FakeOsv(), null, cacheDir, "scan", repo, "--source", "osv", "--fail-on", "none", "--verbose");
        Assert.Equal(0, r.ExitCode);
        Assert.False(Directory.Exists(cacheDir));
        Assert.Contains("caching disabled", r.Stderr, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Local_sources_are_never_cached()
    {
        var cacheDir = Path.Combine(TestSupport.NewTempDir(), "c");
        var r = await Run(NetworkSourceCliTests.FakeOsv(), null, "scan", CleanRepo(), "--source", Src, "--fail-on", "none", "--cache-dir", cacheDir);
        Assert.Equal(0, r.ExitCode);
        Assert.Equal(0, EntryCount(cacheDir));
    }

    [Fact]
    public async Task Failed_upstream_responses_are_not_cached_and_providers_do_not_share_entries()
    {
        var repo = CleanRepo();
        var cacheDir = Path.Combine(TestSupport.NewTempDir(), "c");
        var down = new MockHttpHandler(_ => MockHttpHandler.Status(HttpStatusCode.ServiceUnavailable));
        var r = await Run(down, null, "scan", repo, "--source", "osv", "--fail-on", "none", "--cache-dir", cacheDir);
        Assert.Equal(2, r.ExitCode);
        Assert.Equal(0, EntryCount(cacheDir));

        await Run(NetworkSourceCliTests.FakeOsv(), null, "scan", repo, "--source", "osv", "--fail-on", "none", "--cache-dir", cacheDir);
        var ghsa = new MockHttpHandler(_ => MockHttpHandler.Json("[]"));
        await Run(ghsa, null, "scan", repo, "--source", "ghsa", "--fail-on", "none", "--cache-dir", cacheDir);
        Assert.NotEmpty(ghsa.Requests);
        Assert.All(ghsa.Requests, q => Assert.Equal("api.github.com", q.Uri.Host));
        Assert.All(ghsa.Requests, q => Assert.False(q.Headers.ContainsKey("Authorization")));
    }

    [Fact]
    public async Task Kev_catalog_and_epss_scores_are_cached()
    {
        var repo = CleanRepo();
        var cacheDir = Path.Combine(TestSupport.NewTempDir(), "c");
        MockHttpHandler Intel() => new(r => r.Uri.Host switch
        {
            "www.cisa.gov" => MockHttpHandler.Json(EnricherTests.KevFeed),
            "api.first.org" => MockHttpHandler.Json(EnricherTests.Epss(HttpUtility.ParseQueryString(r.Uri.Query)["cve"]!.Split(',').Select(c => (c, (object)"0.5", (object)"0.9")).ToArray())),
            _ => throw new InvalidOperationException("unexpected host " + r.Uri.Host),
        });

        var h1 = Intel();
        var r1 = await Run(h1, null, "scan", repo, "--source", Src, "--format", "json", "--enrich", "all", "--fail-on", "none", "--cache-dir", cacheDir);
        Assert.Contains(h1.Requests, q => q.Uri.Host == "www.cisa.gov");
        Assert.Contains(h1.Requests, q => q.Uri.Host == "api.first.org");

        var h2 = new MockHttpHandler((Func<MockHttpHandler.Request, HttpResponseMessage>)(_ => throw new InvalidOperationException("network access with warm cache")));
        var r2 = await Run(h2, null, "scan", repo, "--source", Src, "--format", "json", "--enrich", "all", "--fail-on", "none", "--cache-dir", cacheDir);
        Assert.Empty(h2.Requests);
        Assert.Equal(0, r2.ExitCode);
        Assert.Equal(Strip(r1.Stdout), Strip(r2.Stdout));
        Assert.Contains("\"knownExploited\": true", Strip(r2.Stdout), StringComparison.Ordinal);
        Assert.Contains("\"epssScore\": 0.5", Strip(r2.Stdout), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Epss_failures_are_not_cached()
    {
        var repo = CleanRepo();
        var cacheDir = Path.Combine(TestSupport.NewTempDir(), "c");
        var down = new MockHttpHandler(_ => MockHttpHandler.Status(HttpStatusCode.ServiceUnavailable));
        Assert.Equal(2, (await Run(down, null, "scan", repo, "--source", Src, "--enrich", "epss", "--fail-on", "none", "--cache-dir", cacheDir)).ExitCode);
        Assert.Equal(0, EntryCount(cacheDir));
    }

    [Fact]
    public async Task Config_cache_dir_resolves_against_config_and_ttl_is_validated()
    {
        var repo = CleanRepo();
        File.WriteAllText(TestSupport.ProjectFile(repo), "cache_dir: ../tromba-cache\ncache_ttl: 30m\n");
        var r = await Run(NetworkSourceCliTests.FakeOsv(), null, "scan", repo, "--source", "osv", "--format", "json", "--fail-on", "none");
        Assert.Equal(0, r.ExitCode);
        Assert.DoesNotContain("not implemented", r.Stderr, StringComparison.Ordinal);
        var eff = JsonDocument.Parse(r.Stdout).RootElement.GetProperty("metadata").GetProperty("effectiveOptions");
        var expected = Path.GetFullPath(Path.Combine(repo, "tromba-cache"));
        Assert.Equal(expected, eff.GetProperty("cacheDir").GetString());
        Assert.Equal("30m0s", eff.GetProperty("cacheTtl").GetString());
        Assert.True(EntryCount(expected) > 0);

        var bad = await Run(NetworkSourceCliTests.FakeOsv(), null, "scan", repo, "--cache-ttl", "0s");
        Assert.Equal(2, bad.ExitCode);
        Assert.Contains("--cache-ttl", bad.Stderr, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Cache_info_and_clean_commands()
    {
        var cacheDir = Path.Combine(TestSupport.NewTempDir(), "c");
        await Run(NetworkSourceCliTests.FakeOsv(), null, "scan", CleanRepo(), "--source", "osv", "--fail-on", "none", "--cache-dir", cacheDir);
        var foreign = Path.Combine(cacheDir, "README.txt");
        File.WriteAllText(foreign, "not ours");
        var entries = EntryCount(cacheDir);
        Assert.True(entries > 0);

        var info = await Run(NetworkSourceCliTests.FakeOsv(), null, "cache", "info", "--cache-dir", cacheDir, "--format", "json");
        Assert.Equal(0, info.ExitCode);
        var root = JsonDocument.Parse(info.Stdout).RootElement;
        Assert.Equal("--cache-dir", root.GetProperty("source").GetString());
        Assert.Equal(entries, root.GetProperty("info").GetProperty("validEntries").GetInt32());
        Assert.True(root.GetProperty("info").GetProperty("exists").GetBoolean());

        var table = await Run(NetworkSourceCliTests.FakeOsv(), new() { ["TROMBA_CACHE_DIR"] = cacheDir }, "cache", "info");
        Assert.Contains($"({entries} valid, 0 expired, 0 corrupt)", table.Stdout, StringComparison.Ordinal);
        Assert.Contains("(TROMBA_CACHE_DIR)", table.Stdout, StringComparison.Ordinal);

        var expiredOnly = await Run(NetworkSourceCliTests.FakeOsv(), null, "cache", "clean", "--expired-only", "--cache-dir", cacheDir, "--format", "json");
        Assert.Equal(0, JsonDocument.Parse(expiredOnly.Stdout).RootElement.GetProperty("result").GetProperty("removedEntries").GetInt32());

        var clean = await Run(NetworkSourceCliTests.FakeOsv(), null, "cache", "clean", "--cache-dir", cacheDir);
        Assert.Equal(0, clean.ExitCode);
        Assert.Contains($"removed {entries} entries", clean.Stdout, StringComparison.Ordinal);
        Assert.Equal(0, EntryCount(cacheDir));
        Assert.True(File.Exists(foreign));

        Assert.Equal(2, (await Run(NetworkSourceCliTests.FakeOsv(), null, "cache", "purge")).ExitCode);
        Assert.Equal(2, (await Run(NetworkSourceCliTests.FakeOsv(), null, "cache", "info", "--expired-only")).ExitCode);
        Assert.Equal(2, (await Run(NetworkSourceCliTests.FakeOsv(), null, "cache", "info", "--format", "xml")).ExitCode);
        Assert.Contains("tromba cache", (await Run(NetworkSourceCliTests.FakeOsv(), null, "cache")).Stdout, StringComparison.Ordinal);
    }
}
