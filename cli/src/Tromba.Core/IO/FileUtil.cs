using System.Security.Cryptography;
using System.Text;

namespace Tromba.IO;

public static class FileUtil
{
    /// <summary>UTF-8 without BOM: the only encoding Tromba writes.</summary>
    public static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    /// <summary>Reads a file, returning its bytes with any UTF-8 BOM removed and the lowercase SHA-256 of the raw bytes.</summary>
    public static (ReadOnlyMemory<byte> Content, string Sha256) ReadWithHash(string path)
    {
        var raw = File.ReadAllBytes(path);
        var hash = Convert.ToHexStringLower(SHA256.HashData(raw));
        return (StripBom(raw), hash);
    }

    public static ReadOnlyMemory<byte> ReadStripped(string path) => StripBom(File.ReadAllBytes(path));

    public static ReadOnlyMemory<byte> StripBom(byte[] raw) =>
        raw.Length >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF ? raw.AsMemory(3) : raw.AsMemory();

    public static bool FileExists(string path) => File.Exists(path);

    /// <summary>Forward-slash path relative to <paramref name="rootDir"/> when contained; absolute forward-slash path otherwise.</summary>
    public static string DisplayPath(string rootDir, string absPath)
    {
        if (!string.IsNullOrEmpty(rootDir))
        {
            var rel = Path.GetRelativePath(rootDir, absPath);
            if (!rel.StartsWith("..", StringComparison.Ordinal) && !Path.IsPathRooted(rel))
            {
                return ToSlash(rel);
            }
        }

        return ToSlash(absPath);
    }

    public static string ToSlash(string p) => p.Replace('\\', '/');

    /// <summary>Last path segment of a forward- or back-slash path (used as the dependency-chain root label).</summary>
    public static string BaseName(string p)
    {
        var n = ToSlash(p).TrimEnd('/');
        var idx = n.LastIndexOf('/');
        var b = idx >= 0 ? n[(idx + 1)..] : n;
        return b.Length == 0 || b == "." ? p : b;
    }
}

public static class AtomicFile
{
    private static readonly int[] ReplaceBackoffMs = [5, 15, 30, 60];

    /// <summary>
    /// Writes to a unique temp file in the destination directory, flushes to disk, then replaces the destination via
    /// <see cref="File.Move(string,string,bool)"/>. The destination is never deleted first, so readers never observe
    /// a missing or truncated file. Transient Windows sharing violations on replace are retried with short backoff.
    /// </summary>
    public static void Write(string destinationPath, ReadOnlySpan<byte> data) => Write(destinationPath, data, $".{Model.ToolInfo.Name}-", durable: true);

    /// <param name="tempPrefix">Temp file name prefix (callers that later clean their own temp files use a distinct one).</param>
    /// <param name="durable">Flush through to disk before the replace (reports, configs); caches skip it.</param>
    public static void Write(string destinationPath, ReadOnlySpan<byte> data, string tempPrefix, bool durable)
    {
        var full = Path.GetFullPath(destinationPath);
        var dir = Path.GetDirectoryName(full) ?? throw new IOException($"output path \"{destinationPath}\" has no parent directory");
        if (!Directory.Exists(dir))
        {
            throw new DirectoryNotFoundException($"output directory \"{dir}\" is not accessible");
        }

        var tmp = Path.Combine(dir, $"{tempPrefix}{Guid.NewGuid():N}.tmp");
        try
        {
            using (var fs = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, durable ? FileOptions.WriteThrough : FileOptions.None))
            {
                fs.Write(data);
                fs.Flush(flushToDisk: durable);
            }

            for (var attempt = 0; ; attempt++)
            {
                try
                {
                    File.Move(tmp, full, overwrite: true);
                    return;
                }
                catch (Exception ex) when ((ex is IOException or UnauthorizedAccessException) && attempt < ReplaceBackoffMs.Length && OperatingSystem.IsWindows())
                {
                    Thread.Sleep(ReplaceBackoffMs[attempt]);
                }
            }
        }
        finally
        {
            if (File.Exists(tmp))
            {
                try { File.Delete(tmp); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            }
        }
    }

    public static void WriteText(string destinationPath, string text) => Write(destinationPath, FileUtil.Utf8NoBom.GetBytes(text));
}
