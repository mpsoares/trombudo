using System.Text.RegularExpressions;
using Tromba.IO;
using Tromba.Model;

namespace Tromba.Render;

/// <summary>A line in a committed manifest (1-based), path relative to the scan target with '/' separators.</summary>
public sealed record ManifestHit(string Path, int Line);

/// <summary>
/// Finds where a package is declared in the files a developer edits (csproj, Directory.Packages.props, package.json,
/// committed lock files), so reports can point at the line to change instead of generated restore output.
/// </summary>
public interface IManifestLocator
{
    /// <summary>The project's own declaration: csproj <c>PackageReference</c> or a package.json dependency entry.</summary>
    ManifestHit? Declaration(string projectPath, string ecosystem, string name);

    /// <summary>True when the declaration carries its own version (csproj <c>Version</c>/<c>VersionOverride</c>).</summary>
    bool DeclaresVersion(string projectPath, string name);

    /// <summary>Nearest ancestor <c>Directory.Packages.props</c> when Central Package Management applies to the project.</summary>
    string? CentralPackagesFile(string projectPath);

    /// <summary>The <c>PackageVersion</c> line for <paramref name="name"/> in the project's central packages file.</summary>
    ManifestHit? CentralVersion(string projectPath, string name);

    /// <summary>The package's entry in a committed lock file (packages.lock.json / package-lock.json).</summary>
    ManifestHit? LockEntry(string inventoryPath, string ecosystem, string name);
}

/// <summary>
/// Text-based locator rooted at the scan target. Reads only regular files under the root (no traversal outside it), caps
/// file size, caches per file, and never throws: an unreadable file simply yields no hit.
/// </summary>
public sealed class FileManifestLocator : IManifestLocator
{
    private const long MaxFileBytes = 16 * 1024 * 1024;
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromSeconds(1);
    private readonly string _root;
    private readonly Dictionary<string, string?> _text = new(StringComparer.Ordinal);
    private readonly Dictionary<string, string?> _cpm = new(StringComparer.Ordinal);

    private FileManifestLocator(string root) => _root = root;

    /// <summary>Locator for a report's target folder (or a single target file's folder); null when it is not a local path.</summary>
    public static FileManifestLocator? ForTarget(string? targetPath)
    {
        if (string.IsNullOrWhiteSpace(targetPath))
        {
            return null;
        }

        try
        {
            var full = Path.GetFullPath(targetPath);
            if (File.Exists(full))
            {
                full = Path.GetDirectoryName(full) ?? full;
            }

            return Directory.Exists(full) ? new FileManifestLocator(Path.TrimEndingDirectorySeparator(full)) : null;
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    public ManifestHit? Declaration(string projectPath, string ecosystem, string name)
    {
        try
        {
            return DeclarationCore(projectPath, ecosystem, name);
        }
        catch (RegexMatchTimeoutException)
        {
            return null;
        }
    }

    private ManifestHit? DeclarationCore(string projectPath, string ecosystem, string name)
    {
        if (Read(projectPath) is not { } text)
        {
            return null;
        }

        var m = ecosystem == Ecosystems.NuGet ? PackageReferenceTag(text, name) : NpmDependency(text, name);
        return m is null ? null : new ManifestHit(Normalize(projectPath), LineOf(text, m.Index));
    }

    public bool DeclaresVersion(string projectPath, string name)
    {
        try
        {
            return DeclaresVersionCore(projectPath, name);
        }
        catch (RegexMatchTimeoutException)
        {
            return false;
        }
    }

    private bool DeclaresVersionCore(string projectPath, string name)
    {
        if (Read(projectPath) is not { } text || PackageReferenceTag(text, name) is not { } m)
        {
            return false;
        }

        var tag = m.Value;
        if (Regex.IsMatch(tag, @"\bVersion(Override)?\s*=", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeout))
        {
            return true;
        }

        // <PackageReference Include="X"><Version>1.0</Version></PackageReference>
        if (tag.EndsWith("/>", StringComparison.Ordinal))
        {
            return false;
        }

        var close = text.IndexOf("</PackageReference>", m.Index, StringComparison.OrdinalIgnoreCase);
        return close > 0 && Regex.IsMatch(text[m.Index..close], @"<Version(Override)?\s*>", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeout);
    }

    public string? CentralPackagesFile(string projectPath)
    {
        try
        {
            return CentralPackagesFileCore(projectPath);
        }
        catch (RegexMatchTimeoutException)
        {
            return null;
        }
    }

    private string? CentralPackagesFileCore(string projectPath)
    {
        var dir = Dir(Normalize(projectPath));
        if (_cpm.TryGetValue(dir, out var cached))
        {
            return cached;
        }

        string? found = null;
        for (var d = dir; ; d = Dir(d))
        {
            var candidate = d.Length == 0 ? "Directory.Packages.props" : d + "/Directory.Packages.props";
            if (Read(candidate) is { } props)
            {
                // CPM applies when enabled in the props file or when it declares central versions (same rule as discovery).
                if (Regex.IsMatch(props, @"<ManagePackageVersionsCentrally>\s*true\s*</", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeout)
                    || Regex.IsMatch(props, @"<PackageVersion\s", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeout))
                {
                    found = candidate;
                }

                break;
            }

            if (d.Length == 0)
            {
                break;
            }
        }

        _cpm[dir] = found;
        return found;
    }

    public ManifestHit? CentralVersion(string projectPath, string name)
    {
        try
        {
            return CentralVersionCore(projectPath, name);
        }
        catch (RegexMatchTimeoutException)
        {
            return null;
        }
    }

    private ManifestHit? CentralVersionCore(string projectPath, string name)
    {
        if (CentralPackagesFileCore(projectPath) is not { } props || Read(props) is not { } text)
        {
            return null;
        }

        var m = Regex.Match(text, $@"<PackageVersion\s[^>]*?\b(Include|Update)\s*=\s*""{Regex.Escape(name)}""", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeout);
        return m.Success ? new ManifestHit(props, LineOf(text, m.Index)) : null;
    }

    public ManifestHit? LockEntry(string inventoryPath, string ecosystem, string name)
    {
        try
        {
            return LockEntryCore(inventoryPath, ecosystem, name);
        }
        catch (RegexMatchTimeoutException)
        {
            return null;
        }
    }

    private ManifestHit? LockEntryCore(string inventoryPath, string ecosystem, string name)
    {
        var path = Normalize(inventoryPath);
        var file = path[(path.LastIndexOf('/') + 1)..];
        if (file is not ("packages.lock.json" or "package-lock.json") || Read(path) is not { } text)
        {
            return null;
        }

        var pattern = ecosystem == Ecosystems.NuGet
            ? $@"""{Regex.Escape(name)}""\s*:\s*\{{"                       // "Name": {   (packages.lock.json dependency entry)
            : $@"""(?:[^""]*/)?node_modules/{Regex.Escape(name)}""\s*:\s*\{{"; // "node_modules/name": {   (lockfile v2/v3)
        var m = Regex.Match(text, pattern, ecosystem == Ecosystems.NuGet ? RegexOptions.IgnoreCase | RegexOptions.CultureInvariant : RegexOptions.CultureInvariant, RegexTimeout);
        return m.Success ? new ManifestHit(path, LineOf(text, m.Index)) : null;
    }

    private static Match? PackageReferenceTag(string text, string name)
    {
        var m = Regex.Match(text, $@"<PackageReference\s[^>]*?\b(Include|Update)\s*=\s*""{Regex.Escape(name)}""[^>]*>", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeout);
        return m.Success ? m : null;
    }

    private static Match? NpmDependency(string text, string name)
    {
        // First "name": "<spec>" at or after the first dependencies-style block, so the manifest's own "name" field (which
        // precedes the blocks by convention) is not mistaken for a dependency.
        var block = Regex.Match(text, @"""(dependencies|devDependencies|optionalDependencies|peerDependencies)""\s*:\s*\{", RegexOptions.CultureInvariant, RegexTimeout);
        if (!block.Success)
        {
            return null;
        }

        var m = new Regex($@"""{Regex.Escape(name)}""\s*:\s*""", RegexOptions.CultureInvariant, RegexTimeout).Match(text, block.Index);
        return m.Success ? m : null;
    }

    private string? Read(string relative)
    {
        var rel = Normalize(relative);
        if (_text.TryGetValue(rel, out var cached))
        {
            return cached;
        }

        string? text = null;
        try
        {
            var full = Path.GetFullPath(Path.Combine(_root, rel));
            var rootWithSep = _root + Path.DirectorySeparatorChar;
            var inside = full.StartsWith(rootWithSep, OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);
            if (inside && File.Exists(full) && new FileInfo(full).Length <= MaxFileBytes)
            {
                text = FileUtil.Utf8NoBom.GetString(FileUtil.ReadStripped(full).Span);
            }
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or IOException or UnauthorizedAccessException)
        {
            text = null;
        }

        _text[rel] = text;
        return text;
    }

    private static string Normalize(string path)
    {
        var p = path.Replace('\\', '/');
        while (p.StartsWith("./", StringComparison.Ordinal))
        {
            p = p[2..];
        }

        return p.TrimStart('/');
    }

    private static string Dir(string path)
    {
        var i = path.LastIndexOf('/');
        return i <= 0 ? "" : path[..i];
    }

    private static int LineOf(string text, int index)
    {
        var line = 1;
        for (var i = 0; i < index && i < text.Length; i++)
        {
            if (text[i] == '\n')
            {
                line++;
            }
        }

        return line;
    }
}
