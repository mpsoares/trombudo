using Microsoft.Extensions.Options;

namespace TrombaPortal.Modules.Ingestion.Reporting;

public sealed class ReportArtifactStorage(IOptions<ReportOptions> options)
{
    private string RootDirectory => Path.GetFullPath(
        string.IsNullOrWhiteSpace(options.Value.StorageDirectory)
            ? Path.Combine(Path.GetTempPath(), "tromba-reports")
            : options.Value.StorageDirectory);

    public async Task<string> WriteAsync(Guid artifactId, string extension, byte[] bytes, CancellationToken ct)
    {
        var safeExt = SanitizeExtension(extension);
        var relativeName = $"{artifactId:N}.{safeExt}";
        var fullPath = ResolveSafePath(relativeName);
        Directory.CreateDirectory(RootDirectory);

        var tempPath = fullPath + ".tmp";
        try
        {
            await File.WriteAllBytesAsync(tempPath, bytes, ct);
            File.Move(tempPath, fullPath, overwrite: true);
        }
        catch
        {
            TryDeleteRaw(tempPath);
            throw;
        }

        return relativeName;
    }

    public Stream? OpenRead(string? relativePath)
    {
        if (string.IsNullOrWhiteSpace(relativePath)) return null;
        var fullPath = ResolveSafePath(relativePath);
        return File.Exists(fullPath)
            ? new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.Read)
            : null;
    }

    /// <summary>Deletes the stored file if it exists, idempotently ignoring missing files or directories.</summary>
    public bool DeleteIdempotent(string? relativePath)
    {
        if (string.IsNullOrWhiteSpace(relativePath)) return false;
        var fullPath = ResolveSafePath(relativePath);
        return TryDeleteRaw(fullPath);
    }

    private string ResolveSafePath(string relativeName)
    {
        var trimmed = relativeName.Trim();
        if (Path.IsPathRooted(trimmed)
            || trimmed.Contains("..", StringComparison.Ordinal)
            || trimmed.IndexOfAny([Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar]) >= 0)
        {
            throw new InvalidOperationException("Invalid report storage path.");
        }

        var root = RootDirectory;
        var fullPath = Path.GetFullPath(Path.Combine(root, trimmed));
        var rootWithSep = root.EndsWith(Path.DirectorySeparatorChar)
            ? root
            : root + Path.DirectorySeparatorChar;
        if (!fullPath.StartsWith(rootWithSep, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("Resolved report path escapes storage directory.");
        }

        return fullPath;
    }

    private static string SanitizeExtension(string extension)
    {
        var clean = new string(extension.Trim().TrimStart('.').Where(c => char.IsLetterOrDigit(c) || c == '.').ToArray());
        return string.IsNullOrWhiteSpace(clean) ? "bin" : clean.ToLowerInvariant();
    }

    private static bool TryDeleteRaw(string path)
    {
        try
        {
            if (!File.Exists(path)) return false;
            File.Delete(path);
            return true;
        }
        catch (FileNotFoundException)
        {
            return false;
        }
        catch (DirectoryNotFoundException)
        {
            return false;
        }
    }
}
