using Tromba.Cache;
using Tromba.Config;

namespace Tromba.Tests.Unit;

public sealed class DiskCacheTests
{
    private sealed class Clock(DateTimeOffset start)
    {
        public DateTimeOffset Now { get; set; } = start;
    }

    private static (DiskCache Cache, Clock Clock) New(TimeSpan? ttl = null, int maxFiles = DiskCache.DefaultMaxFiles, long maxBytes = DiskCache.DefaultMaxBytes)
    {
        var clock = new Clock(TestSupport.FixedNow);
        var cache = new DiskCache(Path.Combine(TestSupport.NewTempDir(), "cache"), ttl ?? TimeSpan.FromHours(1), () => clock.Now) { MaxFiles = maxFiles, MaxBytes = maxBytes };
        return (cache, clock);
    }

    private static CachedCoordEntry Entry(params string[] ids) => new() { AdvisoryIds = [.. ids] };

    private static bool Get(DiskCache c, string ns, string key, out CachedCoordEntry e) => c.TryGet(ns, key, CacheJsonContext.Default.CachedCoordEntry, out e);

    [Fact]
    public void Round_trips_expires_and_isolates_namespaces()
    {
        var (c, clock) = New();
        Assert.False(Get(c, "ns", "k", out _));
        Assert.Null(c.Set("ns", "k", Entry("GHSA-1", "GHSA-2"), CacheJsonContext.Default.CachedCoordEntry));

        Assert.True(Get(c, "ns", "k", out var e));
        Assert.Equal(["GHSA-1", "GHSA-2"], e.AdvisoryIds);
        Assert.False(Get(c, "other-ns", "k", out _));
        Assert.False(Get(c, "ns", "k2", out _));

        var path = c.EntryPath("ns", "k");
        Assert.Matches("^[0-9a-f]{2}$", Path.GetFileName(Path.GetDirectoryName(path))!);
        Assert.True(DiskCache.IsEntryFile(Path.GetFileName(path)));
        var text = File.ReadAllText(path);
        Assert.StartsWith("{\"version\":1,\"expiresAt\":\"2026-01-02T04:04:05", text, StringComparison.Ordinal);
        Assert.DoesNotContain(Directory.GetFiles(Path.GetDirectoryName(path)!), f => DiskCache.IsTempFile(Path.GetFileName(f)));

        clock.Now += TimeSpan.FromMinutes(61);
        Assert.False(Get(c, "ns", "k", out _));
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("{\"version\":2,\"expiresAt\":\"2099-01-01T00:00:00Z\",\"payload\":{\"advisoryIds\":[]}}")]
    [InlineData("{\"version\":1,\"payload\":{\"advisoryIds\":[]}}")]
    [InlineData("{\"version\":1,\"expiresAt\":\"2099-01-01T00:00:00Z\"}")]
    [InlineData("{\"version\":1,\"expiresAt\":\"2099-01-01T00:00:00Z\",\"payload\":\"wrong shape\"}")]
    public void Corrupt_or_mismatched_entries_are_misses(string content)
    {
        var (c, _) = New();
        var path = c.EntryPath("ns", "k");
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, content);
        Assert.False(Get(c, "ns", "k", out _));
    }

    [Fact]
    public void Missing_or_empty_dir_never_throws()
    {
        var c = new DiskCache("", TimeSpan.FromHours(1));
        Assert.False(Get(c, "ns", "k", out _));
        Assert.Null(c.Set("ns", "k", Entry(), CacheJsonContext.Default.CachedCoordEntry));
        Assert.False(new DiskCache(Path.Combine(TestSupport.NewTempDir(), "nope"), TimeSpan.FromHours(1)).Stats().Exists);
    }

    [Fact]
    public void Stats_and_clean_touch_only_owned_files()
    {
        var (c, clock) = New();
        c.Set("ns", "valid", Entry(), CacheJsonContext.Default.CachedCoordEntry);
        clock.Now -= TimeSpan.FromHours(2);
        c.Set("ns", "expired", Entry(), CacheJsonContext.Default.CachedCoordEntry);
        clock.Now += TimeSpan.FromHours(2);
        var corrupt = c.EntryPath("ns", "corrupt");
        Directory.CreateDirectory(Path.GetDirectoryName(corrupt)!);
        File.WriteAllText(corrupt, "{");
        var shard = Path.GetDirectoryName(c.EntryPath("ns", "valid"))!;
        var freshTmp = Path.Combine(shard, DiskCache.TempPrefix + "fresh.tmp");
        var staleTmp = Path.Combine(shard, DiskCache.TempPrefix + "stale.tmp");
        File.WriteAllText(freshTmp, "x");
        File.WriteAllText(staleTmp, "x");
        File.SetLastWriteTimeUtc(freshTmp, clock.Now.UtcDateTime);
        File.SetLastWriteTimeUtc(staleTmp, clock.Now.UtcDateTime.AddHours(-1));
        var foreignRoot = Path.Combine(c.Dir, "notes.txt");
        var foreignShard = Path.Combine(shard, "keep.json");
        var foreignSub = Path.Combine(c.Dir, "project", new string('a', 64) + ".json");
        File.WriteAllText(foreignRoot, "mine");
        File.WriteAllText(foreignShard, "mine");
        Directory.CreateDirectory(Path.GetDirectoryName(foreignSub)!);
        File.WriteAllText(foreignSub, "mine");

        var info = c.Stats();
        Assert.True(info.Exists);
        Assert.Equal((3, 1, 1, 1, 2), (info.TotalEntries, info.ValidEntries, info.ExpiredEntries, info.CorruptEntries, info.TempFiles));
        Assert.NotNull(info.OldestEntry);

        var expired = c.Clean(expiredOnly: true);
        Assert.Equal((2, 1), (expired.RemovedEntries, expired.RemovedTemp));
        Assert.True(Get(c, "ns", "valid", out _));
        Assert.True(File.Exists(freshTmp));

        var all = c.Clean(expiredOnly: false);
        Assert.Equal((1, 1), (all.RemovedEntries, all.RemovedTemp));
        Assert.True(all.FreedBytes > 0);
        Assert.True(File.Exists(foreignRoot));
        Assert.True(File.Exists(foreignShard));
        Assert.True(File.Exists(foreignSub));
        Assert.Equal(0, c.Stats().TotalEntries);
    }

    [Fact]
    public void Clean_removes_empty_shards_and_refuses_a_file_path()
    {
        var (c, _) = New();
        c.Set("ns", "k", Entry(), CacheJsonContext.Default.CachedCoordEntry);
        var shard = Path.GetDirectoryName(c.EntryPath("ns", "k"))!;
        c.Clean(false);
        Assert.False(Directory.Exists(shard));
        Assert.True(Directory.Exists(c.Dir));

        var file = Path.Combine(TestSupport.NewTempDir(), "f");
        File.WriteAllText(file, "x");
        Assert.Throws<IOException>(() => new DiskCache(file, TimeSpan.FromHours(1)).Clean(false));
    }

    [Fact]
    public void Gc_runs_at_most_once_per_period_and_evicts_oldest_to_80_percent()
    {
        var (c, clock) = New(maxFiles: 10);
        for (var i = 0; i < 12; i++)
        {
            c.Set("ns", "k" + i, Entry(), CacheJsonContext.Default.CachedCoordEntry);
            File.SetLastWriteTimeUtc(c.EntryPath("ns", "k" + i), clock.Now.UtcDateTime.AddMinutes(i - 20));
        }

        var r = c.MaybeGc();
        Assert.Equal(4, r.RemovedEntries);
        Assert.Equal(8, c.Stats().TotalEntries);
        for (var i = 0; i < 4; i++)
        {
            Assert.False(Get(c, "ns", "k" + i, out _));
        }

        Assert.True(Get(c, "ns", "k11", out _));
        Assert.True(File.Exists(Path.Combine(c.Dir, DiskCache.GcSentinelName)));

        for (var i = 20; i < 25; i++)
        {
            c.Set("ns", "k" + i, Entry(), CacheJsonContext.Default.CachedCoordEntry);
        }

        Assert.Equal(0, c.MaybeGc().RemovedEntries);
        clock.Now += TimeSpan.FromHours(25);
        Assert.True(c.MaybeGc().RemovedEntries > 0);
    }

    [Fact]
    public void Default_dir_respects_xdg_and_refuses_paths_inside_target()
    {
        var tmp = TestSupport.NewTempDir();
        if (!OperatingSystem.IsWindows())
        {
            var env = new Dictionary<string, string?>(StringComparer.Ordinal) { ["XDG_CACHE_HOME"] = tmp, ["HOME"] = "/home/nobody" };
            Assert.Equal(Path.Combine(tmp, "tromba", "cache"), DiskCache.DefaultUserDir(k => env.GetValueOrDefault(k)));
            Assert.Throws<CacheInsideTargetException>(() => DiskCache.ResolveDefaultDir(tmp, k => env.GetValueOrDefault(k)));
            Assert.Equal(Path.Combine(tmp, "tromba", "cache"), DiskCache.ResolveDefaultDir(TestSupport.NewTempDir(), k => env.GetValueOrDefault(k)));

            env["XDG_CACHE_HOME"] = "relative/dir";
            Assert.Equal(Path.Combine("/home/nobody", ".cache", "tromba", "cache"), DiskCache.DefaultUserDir(k => env.GetValueOrDefault(k)));
        }

        Assert.True(DiskCache.IsWithin(Path.Combine(tmp, "a", "b"), tmp));
        Assert.True(DiskCache.IsWithin(tmp, tmp));
        Assert.False(DiskCache.IsWithin(tmp + "-sibling", tmp));
        Assert.False(DiskCache.IsWithin(Path.GetDirectoryName(tmp)!, tmp));
    }

    [Theory]
    [InlineData(6 * 3600, "6h0m0s")]
    [InlineData(1800, "30m0s")]
    [InlineData(90, "1m30s")]
    [InlineData(45, "45s")]
    [InlineData(5430, "1h30m30s")]
    public void FormatGo_matches_go_duration_strings(int seconds, string expected) =>
        Assert.Equal(expected, GoDuration.FormatGo(TimeSpan.FromSeconds(seconds)));
}
