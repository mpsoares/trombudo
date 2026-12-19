using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using Tromba.IO;
using Tromba.Model;

namespace Tromba.Cache;

/// <summary>Per-provider cache evidence. Older envelopes have no write timestamp.</summary>
internal sealed class CacheReads
{
    private readonly object _sync = new();
    public int Hits { get; private set; }
    public string? Oldest { get; private set; }

    public void Hit(string? storedAt)
    {
        lock (_sync)
        {
            if (Hits++ == 0 || string.CompareOrdinal(storedAt, Oldest) < 0) Oldest = storedAt;
        }
    }
}

/// <summary>An auto-resolved cache directory would lie inside the scanned target (zero-mutation guarantee).</summary>
public sealed class CacheInsideTargetException(string message) : Exception(message);

/// <summary>Contents summary for <c>tromba cache info</c>.</summary>
public sealed class CacheInfo
{
    public string Dir { get; set; } = "";
    public bool Exists { get; set; }
    public int TotalEntries { get; set; }
    public int ValidEntries { get; set; }
    public int ExpiredEntries { get; set; }
    public int CorruptEntries { get; set; }
    public int TempFiles { get; set; }
    public long TotalBytes { get; set; }
    public string? OldestEntry { get; set; }
    public string? NewestEntry { get; set; }
}

/// <summary>What <see cref="DiskCache.Clean"/> or <see cref="DiskCache.MaybeGc"/> removed.</summary>
public sealed class CacheCleanResult
{
    public int RemovedEntries { get; set; }
    public int RemovedTemp { get; set; }
    public long FreedBytes { get; set; }
}

/// <summary>
/// Sharded file cache for non-sensitive advisory and threat-intel payloads (never credentials or headers).
/// Entry = <c>&lt;dir&gt;/&lt;hh&gt;/&lt;sha256(namespace NUL key)&gt;.json</c> holding <c>{"version","expiresAt","payload"}</c>.
/// Writes are atomic (same-directory temp + replace); reads are lock-free and share-tolerant; anything missing,
/// expired, version-mismatched or corrupt is a miss, never an error.
/// </summary>
public sealed class DiskCache
{
    public static readonly TimeSpan DefaultTtl = TimeSpan.FromHours(6);
    public const int SchemaVersion = 1;
    public const long DefaultMaxBytes = 100L * 1024 * 1024;
    public const int DefaultMaxFiles = 10_000;
    public static readonly TimeSpan DefaultGcPeriod = TimeSpan.FromHours(24);
    public static readonly TimeSpan StaleTempAge = TimeSpan.FromMinutes(15);
    public const string TempPrefix = ".tromba-cache-";
    public const string GcSentinelName = ".tromba-gc-last";

    public DiskCache(string dir, TimeSpan ttl, Func<DateTimeOffset>? clock = null)
    {
        Dir = dir.Trim();
        Ttl = ttl > TimeSpan.Zero ? ttl : DefaultTtl;
        Clock = clock ?? (() => DateTimeOffset.UtcNow);
    }

    public string Dir { get; }
    public TimeSpan Ttl { get; }
    public long MaxBytes { get; init; } = DefaultMaxBytes;
    public int MaxFiles { get; init; } = DefaultMaxFiles;
    public TimeSpan GcPeriod { get; init; } = DefaultGcPeriod;
    public Func<DateTimeOffset> Clock { get; }

    private DateTimeOffset Now => Clock().ToUniversalTime();

    /// <summary>Per-user default: <c>%LOCALAPPDATA%\tromba\cache</c>, <c>$XDG_CACHE_HOME/tromba/cache</c>, <c>~/Library/Caches/tromba/cache</c> or <c>~/.cache/tromba/cache</c>.</summary>
    public static string? DefaultUserDir(Func<string, string?>? env = null)
    {
        env ??= Environment.GetEnvironmentVariable;
        string? baseDir;
        if (OperatingSystem.IsWindows())
        {
            baseDir = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        }
        else if (env("XDG_CACHE_HOME") is { } xdg && xdg.Trim().Length > 0 && Path.IsPathRooted(xdg.Trim()))
        {
            baseDir = xdg.Trim();
        }
        else
        {
            var home = env("HOME");
            if (string.IsNullOrWhiteSpace(home))
            {
                home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            }

            baseDir = string.IsNullOrWhiteSpace(home) ? null
                : OperatingSystem.IsMacOS() ? Path.Combine(home, "Library", "Caches")
                : Path.Combine(home, ".cache");
        }

        return string.IsNullOrWhiteSpace(baseDir) ? null : Path.Combine(baseDir, ToolInfo.Name, "cache");
    }

    /// <summary>Default directory, refused when it would lie inside <paramref name="target"/>.</summary>
    public static string ResolveDefaultDir(string? target, Func<string, string?>? env = null)
    {
        var dir = DefaultUserDir(env) ?? throw new IOException("could not resolve the per-user cache directory");
        if (InsideTarget(dir, target))
        {
            throw new CacheInsideTargetException($"auto-resolved cache directory \"{dir}\" resides inside scanned target");
        }

        return dir;
    }

    /// <summary>True when <paramref name="dir"/> lies inside <paramref name="target"/> (a file target counts as its directory).</summary>
    public static bool InsideTarget(string dir, string? target)
    {
        if (string.IsNullOrWhiteSpace(target))
        {
            return false;
        }

        var t = Path.GetFullPath(target);
        if (File.Exists(t))
        {
            t = Path.GetDirectoryName(t) ?? t;
        }

        return IsWithin(Path.GetFullPath(dir), t);
    }

    public static bool IsWithin(string child, string parent)
    {
        var rel = Path.GetRelativePath(parent, child);
        return rel == "." || (!Path.IsPathRooted(rel) && rel != ".." && !rel.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal)
                              && !rel.StartsWith("../", StringComparison.Ordinal));
    }

    internal string EntryPath(string ns, string key)
    {
        var hex = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(ns + "\0" + key)));
        return Path.Combine(Dir, hex[..2], hex + ".json");
    }

    public bool TryGet<T>(string ns, string key, JsonTypeInfo<T> type, out T value) => TryGet(ns, key, type, out value, null);

    internal bool TryGet<T>(string ns, string key, JsonTypeInfo<T> type, out T value, CacheReads? reads)
    {
        value = default!;
        if (Dir.Length == 0)
        {
            return false;
        }

        try
        {
            var raw = ReadShared(EntryPath(ns, key));
            if (raw is null || !TryReadEnvelope(raw, out var expires, out var payload, out var storedAt) || Now > expires)
            {
                return false;
            }

            var v = payload.Deserialize(type);
            if (v is null)
            {
                return false;
            }

            value = v;
            reads?.Hit(storedAt);
            return true;
        }
        catch (Exception ex) when (ex is JsonException or NotSupportedException or IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            return false;
        }
    }

    /// <summary>Atomic write with the configured TTL. Failures are returned (for verbose logs), never thrown.</summary>
    public string? Set<T>(string ns, string key, T value, JsonTypeInfo<T> type)
    {
        if (Dir.Length == 0)
        {
            return null;
        }

        try
        {
            var dest = EntryPath(ns, key);
            Directory.CreateDirectory(Path.GetDirectoryName(dest)!);
            var buffer = new System.Buffers.ArrayBufferWriter<byte>();
            using (var w = new Utf8JsonWriter(buffer))
            {
                w.WriteStartObject();
                w.WriteNumber("version", SchemaVersion);
                var now = Now;
                w.WriteString("expiresAt", (now + Ttl).UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'", CultureInfo.InvariantCulture));
                w.WriteString("storedAt", Scanning.ScanPipeline.FormatTimestamp(now));
                w.WritePropertyName("payload");
                JsonSerializer.Serialize(w, value, type);
                w.WriteEndObject();
            }

            AtomicFile.Write(dest, buffer.WrittenSpan, TempPrefix, durable: false);
            return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException or JsonException)
        {
            return ex.Message;
        }
    }

    private static byte[]? ReadShared(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var ms = new MemoryStream();
            fs.CopyTo(ms);
            return ms.ToArray();
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return null;
        }
    }

    private static bool TryReadEnvelope(byte[] raw, out DateTimeOffset expires, out JsonElement payload, out string? storedAt)
    {
        storedAt = null;
        expires = default;
        payload = default;
        try
        {
            using var doc = JsonDocument.Parse(raw);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object
                || !root.TryGetProperty("version", out var v) || v.ValueKind != JsonValueKind.Number || !v.TryGetInt32(out var ver) || ver != SchemaVersion
                || !root.TryGetProperty("expiresAt", out var e) || e.ValueKind != JsonValueKind.String
                || !DateTimeOffset.TryParse(e.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out expires)
                || !root.TryGetProperty("payload", out var p) || p.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined)
            {
                return false;
            }

            if (root.TryGetProperty("storedAt", out var ts) && ts.ValueKind == JsonValueKind.String && ts.TryGetDateTimeOffset(out var time))
                storedAt = Scanning.ScanPipeline.FormatTimestamp(time);
            payload = p.Clone();
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    /// <summary>State of one owned entry file: null = corrupt, else expired flag.</summary>
    private bool? EntryExpired(string path)
    {
        try
        {
            var raw = ReadShared(path);
            return raw is not null && TryReadEnvelope(raw, out var exp, out _, out _) ? Now > exp : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    public CacheInfo Stats()
    {
        var info = new CacheInfo { Dir = Dir };
        if (Dir.Length == 0 || !Directory.Exists(Dir))
        {
            if (File.Exists(Dir))
            {
                throw new IOException($"cache path \"{Dir}\" is not a directory");
            }

            return info;
        }

        info.Exists = true;
        DateTime? oldest = null, newest = null;
        foreach (var f in OwnedFiles())
        {
            if (IsTempFile(f.Name))
            {
                info.TempFiles++;
                info.TotalBytes += f.Length;
                continue;
            }

            if (!IsEntryFile(f.Name))
            {
                continue;
            }

            info.TotalEntries++;
            info.TotalBytes += f.Length;
            var mt = f.LastWriteTimeUtc;
            oldest = oldest is null || mt < oldest ? mt : oldest;
            newest = newest is null || mt > newest ? mt : newest;
            switch (EntryExpired(f.FullName))
            {
                case null: info.CorruptEntries++; break;
                case true: info.ExpiredEntries++; break;
                default: info.ValidEntries++; break;
            }
        }

        info.OldestEntry = oldest is { } o ? Stamp(o) : null;
        info.NewestEntry = newest is { } n ? Stamp(n) : null;
        return info;
    }

    /// <summary>
    /// Removes only tool-owned files: 64-hex <c>.json</c> entries in 2-hex shard folders, <c>.tromba-cache-*.tmp</c> files and the GC sentinel.
    /// <paramref name="expiredOnly"/> keeps valid entries and temp files younger than 15 minutes. Never deletes the root or foreign files.
    /// </summary>
    public CacheCleanResult Clean(bool expiredOnly)
    {
        var res = new CacheCleanResult();
        if (Dir.Length == 0 || !Directory.Exists(Dir))
        {
            if (File.Exists(Dir))
            {
                throw new IOException($"cache path \"{Dir}\" is not a directory");
            }

            return res;
        }

        var now = Now.UtcDateTime;
        foreach (var f in OwnedFiles())
        {
            bool delete;
            var isEntry = false;
            if (IsTempFile(f.Name))
            {
                delete = !expiredOnly || now - f.LastWriteTimeUtc >= StaleTempAge;
            }
            else if (f.Name == GcSentinelName && f.DirectoryName == Path.GetFullPath(Dir).TrimEnd(Path.DirectorySeparatorChar))
            {
                if (!expiredOnly)
                {
                    TryDelete(f.FullName);
                }

                continue;
            }
            else if (IsEntryFile(f.Name))
            {
                isEntry = true;
                delete = !expiredOnly || EntryExpired(f.FullName) is null or true;
            }
            else
            {
                continue;
            }

            if (delete && TryDelete(f.FullName))
            {
                if (isEntry) res.RemovedEntries++; else res.RemovedTemp++;
                res.FreedBytes += f.Length;
            }
        }

        foreach (var shard in Directory.EnumerateDirectories(Dir).Where(d => IsShardDir(Path.GetFileName(d))))
        {
            try
            {
                if (!Directory.EnumerateFileSystemEntries(shard).Any())
                {
                    Directory.Delete(shard);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
            }
        }

        return res;
    }

    /// <summary>
    /// At most once per <see cref="GcPeriod"/> (sentinel mtime): clean expired/corrupt entries and stale temp files, then,
    /// when over <see cref="MaxBytes"/> or <see cref="MaxFiles"/>, evict oldest entries down to 80% of both budgets.
    /// </summary>
    public CacheCleanResult MaybeGc()
    {
        if (Dir.Length == 0)
        {
            return new CacheCleanResult();
        }

        var sentinel = Path.Combine(Dir, GcSentinelName);
        var now = Now;
        try
        {
            if (File.Exists(sentinel) && now.UtcDateTime - File.GetLastWriteTimeUtc(sentinel) < GcPeriod)
            {
                return new CacheCleanResult();
            }

            Directory.CreateDirectory(Dir);
            File.WriteAllText(sentinel, ScanStamp(now) + "\n", FileUtil.Utf8NoBom);
            File.SetLastWriteTimeUtc(sentinel, now.UtcDateTime);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new CacheCleanResult();
        }

        var res = Clean(expiredOnly: true);
        var live = OwnedFiles().Where(f => IsEntryFile(f.Name)).ToList();
        var total = live.Sum(f => f.Length);
        var maxBytes = MaxBytes > 0 ? MaxBytes : DefaultMaxBytes;
        var maxFiles = MaxFiles > 0 ? MaxFiles : DefaultMaxFiles;
        if (total <= maxBytes && live.Count <= maxFiles)
        {
            return res;
        }

        var targetBytes = maxBytes * 8 / 10;
        var targetFiles = maxFiles * 8 / 10;
        var remaining = live.Count;
        foreach (var f in live.OrderBy(f => f.LastWriteTimeUtc).ThenBy(f => f.FullName, StringComparer.Ordinal))
        {
            if (total <= targetBytes && remaining <= targetFiles)
            {
                break;
            }

            if (TryDelete(f.FullName))
            {
                total -= f.Length;
                remaining--;
                res.RemovedEntries++;
                res.FreedBytes += f.Length;
            }
        }

        return res;
    }

    /// <summary>Files in the root and in 2-hex shard folders only (never recursing into foreign subtrees).</summary>
    private IEnumerable<FileInfo> OwnedFiles()
    {
        var root = new DirectoryInfo(Dir);
        IEnumerable<FileInfo> Files(DirectoryInfo d)
        {
            try
            {
                return d.EnumerateFiles().ToList();
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return [];
            }
        }

        foreach (var f in Files(root))
        {
            yield return f;
        }

        List<DirectoryInfo> shards;
        try
        {
            shards = root.EnumerateDirectories().Where(d => IsShardDir(d.Name) && (d.Attributes & FileAttributes.ReparsePoint) == 0).OrderBy(d => d.Name, StringComparer.Ordinal).ToList();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            yield break;
        }

        foreach (var s in shards)
        {
            foreach (var f in Files(s))
            {
                yield return f;
            }
        }
    }

    private static bool TryDelete(string path)
    {
        try
        {
            File.Delete(path);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    public static bool IsEntryFile(string name) =>
        name.Length == 69 && name.EndsWith(".json", StringComparison.Ordinal) && name.AsSpan(0, 64).ContainsAnyExcept("0123456789abcdef") is false;

    public static bool IsTempFile(string name) => name.StartsWith(TempPrefix, StringComparison.Ordinal) && name.EndsWith(".tmp", StringComparison.Ordinal);

    private static bool IsShardDir(string name) => name.Length == 2 && !name.AsSpan().ContainsAnyExcept("0123456789abcdef");

    private static string Stamp(DateTime utc) => utc.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);

    private static string ScanStamp(DateTimeOffset t) => Stamp(t.UtcDateTime);
}
