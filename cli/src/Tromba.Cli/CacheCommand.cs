using System.Globalization;
using System.Text;
using System.Text.Json;
using Tromba.Cache;
using Tromba.Model;

namespace Tromba.Cli;

/// <summary><c>tromba cache info|clean [--expired-only] [--cache-dir path] [--format table|json]</c>.</summary>
internal static class CacheCommand
{
    public const string Help = """
        tromba cache - inspect or clean the local advisory and threat-intelligence disk cache

        USAGE
          tromba cache info  [--cache-dir <path>] [--format table|json]
          tromba cache clean [--expired-only] [--cache-dir <path>] [--format table|json]

        NOTES
          Directory: --cache-dir, else TROMBA_CACHE_DIR, else the per-user cache directory
          (%LOCALAPPDATA%\tromba\cache, $XDG_CACHE_HOME/tromba/cache or ~/.cache/tromba/cache).
          clean removes only tromba-owned files (64-hex .json entries in 2-hex shard folders, .tromba-cache-*.tmp,
          the GC sentinel); unrelated files in the directory are never touched.

        """;

    public static async Task<int> RunAsync(IReadOnlyList<string> args, TextWriter stdout, TextWriter stderr, Func<string, string?> env, Func<DateTimeOffset> clock)
    {
        if (args.Count == 0 || args[0] is "-h" or "--help")
        {
            await stdout.WriteAsync(Help).ConfigureAwait(false);
            return ExitCodes.Ok;
        }

        var action = args[0].Trim().ToLowerInvariant();
        if (action is not ("info" or "clean"))
        {
            return await Fail(stderr, $"unknown cache subcommand \"{args[0]}\" (expected 'info' or 'clean')").ConfigureAwait(false);
        }

        var dir = env("TROMBA_CACHE_DIR")?.Trim();
        var source = string.IsNullOrEmpty(dir) ? "default" : "TROMBA_CACHE_DIR";
        var format = "table";
        var expiredOnly = false;
        for (var i = 1; i < args.Count; i++)
        {
            var a = args[i];
            var eq = a.StartsWith("--", StringComparison.Ordinal) ? a.IndexOf('=', StringComparison.Ordinal) : -1;
            var name = eq > 0 ? a[..eq] : a;
            string? Value() => eq > 0 ? a[(eq + 1)..] : i + 1 < args.Count ? args[++i] : null;
            switch (name)
            {
                case "-h" or "--help":
                    await stdout.WriteAsync(Help).ConfigureAwait(false);
                    return ExitCodes.Ok;
                case "--cache-dir":
                {
                    var v = Value();
                    if (string.IsNullOrWhiteSpace(v))
                    {
                        return await Fail(stderr, "--cache-dir requires a value").ConfigureAwait(false);
                    }

                    dir = v.Trim();
                    source = "--cache-dir";
                    break;
                }

                case "--format":
                {
                    var v = Value()?.Trim().ToLowerInvariant();
                    if (v is not ("table" or "json"))
                    {
                        return await Fail(stderr, $"invalid --format \"{v}\" for cache command (expected table or json)").ConfigureAwait(false);
                    }

                    format = v;
                    break;
                }

                case "--expired-only" when action == "clean":
                    if (eq > 0)
                    {
                        return await Fail(stderr, "--expired-only does not take a value").ConfigureAwait(false);
                    }

                    expiredOnly = true;
                    break;
                default:
                    return await Fail(stderr, $"unknown option \"{name}\" for '{ToolInfo.Name} cache {action}'").ConfigureAwait(false);
            }
        }

        if (string.IsNullOrEmpty(dir))
        {
            dir = DiskCache.DefaultUserDir(env);
            if (dir is null)
            {
                return await Fail(stderr, "could not resolve the default cache directory (pass --cache-dir)").ConfigureAwait(false);
            }
        }

        var cache = new DiskCache(Path.GetFullPath(dir), DiskCache.DefaultTtl, clock);
        try
        {
            if (action == "info")
            {
                var info = cache.Stats();
                await stdout.WriteAsync(format == "json" ? InfoJson(info, source) : InfoTable(info, source)).ConfigureAwait(false);
            }
            else
            {
                var res = cache.Clean(expiredOnly);
                await stdout.WriteAsync(format == "json" ? CleanJson(cache.Dir, expiredOnly, res)
                    : $"Cleaned {(expiredOnly ? "expired/corrupt entries" : "all tromba entries")} in {cache.Dir}: removed {res.RemovedEntries} entries, {res.RemovedTemp} temp file(s), freed {Size(res.FreedBytes)}\n").ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return await Fail(stderr, $"{(action == "info" ? "inspect" : "clean")} cache \"{cache.Dir}\": {ex.Message}").ConfigureAwait(false);
        }

        return ExitCodes.Ok;
    }

    private static string InfoTable(CacheInfo i, string source)
    {
        var b = new StringBuilder();
        b.Append(CultureInfo.InvariantCulture, $"{ToolInfo.Name} local cache info\n");
        b.Append(CultureInfo.InvariantCulture, $"  Directory:     {i.Dir} ({source})\n");
        b.Append(CultureInfo.InvariantCulture, $"  Exists:        {(i.Exists ? "true" : "false")}\n");
        b.Append(CultureInfo.InvariantCulture, $"  Entries:       {i.TotalEntries} total ({i.ValidEntries} valid, {i.ExpiredEntries} expired, {i.CorruptEntries} corrupt)\n");
        b.Append(CultureInfo.InvariantCulture, $"  Temp files:    {i.TempFiles}\n");
        b.Append(CultureInfo.InvariantCulture, $"  Disk size:     {Size(i.TotalBytes)} ({i.TotalBytes} bytes)\n");
        if (i.OldestEntry is not null)
        {
            b.Append(CultureInfo.InvariantCulture, $"  Oldest entry:  {i.OldestEntry}\n");
            b.Append(CultureInfo.InvariantCulture, $"  Newest entry:  {i.NewestEntry}\n");
        }

        return b.ToString();
    }

    private static string InfoJson(CacheInfo i, string source) => Json(w =>
    {
        w.WriteString("source", source);
        w.WriteStartObject("info");
        w.WriteString("dir", i.Dir);
        w.WriteBoolean("exists", i.Exists);
        w.WriteNumber("totalEntries", i.TotalEntries);
        w.WriteNumber("validEntries", i.ValidEntries);
        w.WriteNumber("expiredEntries", i.ExpiredEntries);
        w.WriteNumber("corruptEntries", i.CorruptEntries);
        w.WriteNumber("tempFiles", i.TempFiles);
        w.WriteNumber("totalBytes", i.TotalBytes);
        if (i.OldestEntry is not null)
        {
            w.WriteString("oldestEntry", i.OldestEntry);
            w.WriteString("newestEntry", i.NewestEntry);
        }

        w.WriteEndObject();
    });

    private static string CleanJson(string dir, bool expiredOnly, CacheCleanResult r) => Json(w =>
    {
        w.WriteString("dir", dir);
        w.WriteBoolean("expiredOnly", expiredOnly);
        w.WriteStartObject("result");
        w.WriteNumber("removedEntries", r.RemovedEntries);
        w.WriteNumber("removedTemp", r.RemovedTemp);
        w.WriteNumber("freedBytes", r.FreedBytes);
        w.WriteEndObject();
    });

    private static string Json(Action<Utf8JsonWriter> body)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms, new JsonWriterOptions { Indented = true, NewLine = "\n", Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping }))
        {
            w.WriteStartObject();
            body(w);
            w.WriteEndObject();
        }

        return Encoding.UTF8.GetString(ms.ToArray()) + "\n";
    }

    private static string Size(long b) => b switch
    {
        >= 1024 * 1024 => (b / (1024.0 * 1024)).ToString("0.00", CultureInfo.InvariantCulture) + " MiB",
        >= 1024 => (b / 1024.0).ToString("0.0", CultureInfo.InvariantCulture) + " KiB",
        _ => b.ToString(CultureInfo.InvariantCulture) + " B",
    };

    private static async Task<int> Fail(TextWriter stderr, string message)
    {
        await stderr.WriteLineAsync("error: " + message).ConfigureAwait(false);
        return ExitCodes.OperationalError;
    }
}
