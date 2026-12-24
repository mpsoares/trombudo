using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;
using Tromba.Engine;
using Tromba.Inventory;
using Tromba.IO;
using Tromba.Model;

namespace Tromba.Discovery;

public sealed record DiscoveredComponent(
    string Path,
    string Kind,
    string Ecosystem,
    string Name,
    IReadOnlyList<string> Solutions,
    string? WorkspaceRoot,
    string Classification,
    string ClassificationReason);

public sealed record ComponentDiscoveryResult(
    string ScanRoot,
    IReadOnlyList<DiscoveredComponent> Components,
    IReadOnlyDictionary<(string ProjectPath, string Context), string> OccurrenceToComponentPath)
{
    public bool TryGetComponentPath(PackageOccurrence occurrence, out string componentPath)
    {
        var proj = occurrence.ProjectPath?.Trim();
        if (string.IsNullOrWhiteSpace(proj))
        {
            componentPath = string.Empty;
            return false;
        }

        var ctx = occurrence.Context?.Trim() ?? string.Empty;
        return OccurrenceToComponentPath.TryGetValue((proj, ctx), out componentPath!);
    }
}

/// <summary>
/// Discovers repository-relative components, solution (.sln/.slnx) membership, npm workspace roots,
/// and suggested component classifications for portal upload (plan/specs/monorepo-components.md §3.6).
/// </summary>
public static partial class ComponentDiscovery
{
    private const string SolutionFolderTypeGuid = "{2150E333-8FDC-42A3-9474-1A3956D46DE8}";

    private static readonly HashSet<string> SkipDirectories = new(StringComparer.OrdinalIgnoreCase)
    {
        ".git", "node_modules", "bin", "obj", ".vs", "dist", "coverage",
    };

    private static readonly HashSet<string> DevOnlySegments = new(StringComparer.OrdinalIgnoreCase)
    {
        "benchmarks", "benchmark", "samples", "sample", "examples", "example", "tools", "eng",
    };

    private static readonly string[] DevOnlyCsprojSuffixes = [".benchmarks", ".samples", ".tools"];

    private static readonly HashSet<string> TestFrameworkPackages = new(StringComparer.OrdinalIgnoreCase)
    {
        "Microsoft.NET.Test.Sdk", "xunit", "xunit.v3", "NUnit", "MSTest.TestFramework", "MSTest.Sdk",
    };

    [GeneratedRegex(
        @"^\s*Project\s*\(\s*""(?<type>[^""]+)""\s*\)\s*=\s*""[^""]*""\s*,\s*""(?<path>[^""]+)""\s*,",
        RegexOptions.CultureInvariant)]
    private static partial Regex SlnProjectRegex();

    public static string ComputeScanRoot(string? repoRoot, string? targetDirectory)
    {
        if (string.IsNullOrWhiteSpace(repoRoot) || string.IsNullOrWhiteSpace(targetDirectory))
        {
            return string.Empty;
        }

        var fullRoot = Path.GetFullPath(repoRoot).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var fullTarget = Path.GetFullPath(targetDirectory).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        if (string.Equals(fullRoot, fullTarget, StringComparison.OrdinalIgnoreCase))
        {
            return string.Empty;
        }

        var rel = Path.GetRelativePath(fullRoot, fullTarget).Replace('\\', '/').Trim('/');
        if (rel == "." || rel.StartsWith("..", StringComparison.Ordinal) || Path.IsPathRooted(rel))
        {
            return string.Empty;
        }

        return rel;
    }

    /// <summary>Repository-relative form of project paths that are relative to the scan target, as component paths are.</summary>
    internal static List<string> RepositoryPaths(string? repoRoot, string? targetDirectory, IEnumerable<string> projectPaths)
    {
        var target = string.IsNullOrWhiteSpace(targetDirectory) ? null : Path.GetFullPath(targetDirectory);
        var root = string.IsNullOrWhiteSpace(repoRoot) ? target : Path.GetFullPath(repoRoot);
        return projectPaths
            .Select(p => TryResolveRepoRelativePath(root, target, p, out var rel, out _) ? rel : null)
            .OfType<string>()
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Order(StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public static ComponentDiscoveryResult Build(
        string? repoRoot,
        string? targetDirectory,
        IReadOnlyList<PackageOccurrence> occurrences,
        Action<string>? verbose = null)
    {
        var effectiveTarget = !string.IsNullOrWhiteSpace(targetDirectory)
            ? Path.GetFullPath(targetDirectory)
            : null;
        var effectiveRoot = !string.IsNullOrWhiteSpace(repoRoot)
            ? Path.GetFullPath(repoRoot)
            : effectiveTarget;

        var scanRoot = ComputeScanRoot(effectiveRoot, effectiveTarget);
        var solutionsByProject = effectiveRoot is not null && effectiveTarget is not null
            ? DiscoverSolutions(effectiveRoot, effectiveTarget, verbose)
            : new Dictionary<string, SortedSet<string>>(StringComparer.OrdinalIgnoreCase);

        var occurrenceMap = new Dictionary<(string ProjectPath, string Context), string>();
        var componentsByPath = new Dictionary<string, DiscoveredComponent>(StringComparer.OrdinalIgnoreCase);

        foreach (var occ in occurrences)
        {
            var rawProjectPath = occ.ProjectPath?.Trim();
            if (string.IsNullOrWhiteSpace(rawProjectPath))
            {
                continue;
            }

            var rawContext = occ.Context?.Trim() ?? string.Empty;
            var eco = occ.Ecosystem.Trim().ToLowerInvariant();

            if (!TryResolveOccurrenceManifest(
                effectiveRoot,
                effectiveTarget,
                eco,
                rawProjectPath,
                rawContext,
                out var repoRelPath,
                out var fullManifestPath,
                out var explicitWorkspaceRoot))
            {
                continue;
            }

            occurrenceMap[(rawProjectPath, rawContext)] = repoRelPath;
            if (componentsByPath.ContainsKey(repoRelPath))
            {
                continue;
            }

            var kind = DetectKind(repoRelPath);
            var name = ResolveComponentName(repoRelPath, kind, fullManifestPath);
            var solutions = kind == "dotnet-project" && solutionsByProject.TryGetValue(repoRelPath, out var solSet)
                ? (IReadOnlyList<string>)solSet.ToList()
                : [];
            var workspaceRoot = kind == "npm-package"
                ? explicitWorkspaceRoot ?? (effectiveRoot is not null && fullManifestPath is not null
                    ? FindNpmWorkspaceRoot(effectiveRoot, fullManifestPath)
                    : null)
                : null;
            var (classification, reason) = Classify(repoRelPath, kind, fullManifestPath, occ.IsTestProject);

            componentsByPath[repoRelPath] = new DiscoveredComponent(
                Path: repoRelPath,
                Kind: kind,
                Ecosystem: eco,
                Name: name,
                Solutions: solutions,
                WorkspaceRoot: workspaceRoot,
                Classification: classification,
                ClassificationReason: reason);
        }

        var ordered = componentsByPath.Values
            .OrderBy(c => c.Path, StringComparer.OrdinalIgnoreCase)
            .ToList();

        return new ComponentDiscoveryResult(scanRoot, ordered, occurrenceMap);
    }

    internal static Dictionary<string, SortedSet<string>> DiscoverSolutions(
        string repoRoot,
        string targetDir,
        Action<string>? verbose = null)
    {
        var map = new Dictionary<string, SortedSet<string>>(StringComparer.OrdinalIgnoreCase);
        var solutionFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        // 1. Scan target tree recursively for *.sln and *.slnx.
        if (Directory.Exists(targetDir))
        {
            CollectSolutionFilesRecursive(targetDir, solutionFiles);
        }

        // 2. Walk ancestor directories up to repoRoot (each ancestor directory itself only, not its subtrees).
        var fullRoot = Path.GetFullPath(repoRoot).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var cur = Path.GetDirectoryName(Path.GetFullPath(targetDir).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
        while (cur is not null && IsUnderOrEqual(cur, fullRoot))
        {
            if (Directory.Exists(cur))
            {
                CollectSolutionFilesInDirectory(cur, solutionFiles);
            }

            if (string.Equals(cur, fullRoot, StringComparison.OrdinalIgnoreCase))
            {
                break;
            }

            cur = Path.GetDirectoryName(cur);
        }

        foreach (var slnFile in solutionFiles.OrderBy(f => f, StringComparer.OrdinalIgnoreCase))
        {
            if (!TryMakeRepoRelative(fullRoot, slnFile, out var slnRelPath))
            {
                continue;
            }

            var slnDir = Path.GetDirectoryName(slnFile);
            if (slnDir is null) continue;

            try
            {
                var projectPaths = slnFile.EndsWith(".slnx", StringComparison.OrdinalIgnoreCase)
                    ? ReadSlnxProjects(slnFile)
                    : ReadSlnProjects(slnFile);

                foreach (var projRel in projectPaths)
                {
                    var normalizedRel = projRel.Replace('\\', Path.DirectorySeparatorChar).Replace('/', Path.DirectorySeparatorChar);
                    var fullProj = Path.GetFullPath(Path.Combine(slnDir, normalizedRel));
                    if (!TryMakeRepoRelative(fullRoot, fullProj, out var projRepoRel))
                    {
                        continue;
                    }

                    if (!map.TryGetValue(projRepoRel, out var set))
                    {
                        set = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
                        map[projRepoRel] = set;
                    }
                    set.Add(slnRelPath);
                }
            }
            catch (Exception ex)
            {
                verbose?.Invoke($"skipped malformed solution file {slnRelPath}: {ex.Message}");
            }
        }

        return map;
    }

    private static void CollectSolutionFilesRecursive(string dir, HashSet<string> result)
    {
        CollectSolutionFilesInDirectory(dir, result);
        try
        {
            foreach (var sub in Directory.EnumerateDirectories(dir))
            {
                var name = Path.GetFileName(sub);
                if (SkipDirectories.Contains(name))
                {
                    continue;
                }
                CollectSolutionFilesRecursive(sub, result);
            }
        }
        catch
        {
            // Best-effort directory traversal.
        }
    }

    private static void CollectSolutionFilesInDirectory(string dir, HashSet<string> result)
    {
        try
        {
            foreach (var file in Directory.EnumerateFiles(dir))
            {
                if (file.EndsWith(".sln", StringComparison.OrdinalIgnoreCase)
                    || file.EndsWith(".slnx", StringComparison.OrdinalIgnoreCase))
                {
                    result.Add(Path.GetFullPath(file));
                }
            }
        }
        catch
        {
            // Best-effort file listing.
        }
    }

    internal static List<string> ReadSlnProjects(string slnPath)
    {
        var projects = new List<string>();
        foreach (var line in File.ReadLines(slnPath))
        {
            var match = SlnProjectRegex().Match(line);
            if (!match.Success) continue;

            var typeGuid = match.Groups["type"].Value.Trim();
            if (string.Equals(typeGuid, SolutionFolderTypeGuid, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var projPath = match.Groups["path"].Value.Trim();
            if (projPath.EndsWith(".csproj", StringComparison.OrdinalIgnoreCase))
            {
                projects.Add(projPath);
            }
        }

        return projects;
    }

    internal static List<string> ReadSlnxProjects(string slnxPath)
    {
        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            IgnoreComments = true,
        };
        var bytes = FileUtil.ReadStripped(slnxPath);
        using var ms = new MemoryStream(bytes.ToArray(), writable: false);
        using var reader = XmlReader.Create(ms, settings);
        var doc = XDocument.Load(reader, LoadOptions.None);
        var root = doc.Root;
        if (root is null || !string.Equals(root.Name.LocalName, "Solution", StringComparison.OrdinalIgnoreCase))
        {
            throw new XmlException("Expected <Solution> root element in .slnx file.");
        }

        var projects = new List<string>();
        foreach (var el in root.Descendants())
        {
            if (!string.Equals(el.Name.LocalName, "Project", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var pathAttr = el.Attributes()
                .FirstOrDefault(a => string.Equals(a.Name.LocalName, "Path", StringComparison.OrdinalIgnoreCase))
                ?.Value.Trim();
            if (!string.IsNullOrEmpty(pathAttr) && pathAttr.EndsWith(".csproj", StringComparison.OrdinalIgnoreCase))
            {
                projects.Add(pathAttr);
            }
        }

        return projects;
    }

    private static (string Classification, string Reason) Classify(
        string repoRelPath,
        string kind,
        string? fullManifestPath,
        bool occurrenceIsTestProject)
    {
        // Rule 1: .csproj IsTestProject or test framework reference.
        if (kind == "dotnet-project")
        {
            if (fullManifestPath is not null && File.Exists(fullManifestPath))
            {
                var (explicitTest, hasTestFramework) = InspectCsprojTestMetadata(fullManifestPath);
                if (explicitTest == true)
                {
                    return ("test", "msbuild IsTestProject");
                }
                if (explicitTest != false && hasTestFramework)
                {
                    return ("test", "test framework reference");
                }
            }
            else if (occurrenceIsTestProject)
            {
                return ("test", "msbuild IsTestProject");
            }
        }

        // Rule 2: TestProjectDetector path heuristics (including -e2e, .e2e, _e2e).
        if (TestProjectDetector.IsTestPath(repoRelPath))
        {
            return ("test", "test path pattern");
        }

        // Rule 3: Dev-only path segments or .csproj suffix.
        if (IsDevOnlyPath(repoRelPath, kind))
        {
            return ("dev-only", "dev-only path pattern");
        }

        // Rule 4: package.json with no dependencies and at least one devDependencies entry.
        if (kind == "npm-package" && fullManifestPath is not null && File.Exists(fullManifestPath)
            && IsDevDependenciesOnlyPackageJson(fullManifestPath))
        {
            return ("dev-only", "devDependencies only");
        }

        // Rule 5: Default production.
        return ("production", "default");
    }

    private static (bool? ExplicitIsTestProject, bool HasTestFrameworkReference) InspectCsprojTestMetadata(string csprojPath)
    {
        try
        {
            var root = NuGetProjectInspector.LoadMsBuildXml(csprojPath);
            bool? explicitFlag = null;
            foreach (var pg in root.Elements().Where(e => e.Name.LocalName == "PropertyGroup"))
            {
                var val = pg.Elements().FirstOrDefault(e => e.Name.LocalName == "IsTestProject")?.Value.Trim();
                if (string.Equals(val, "true", StringComparison.OrdinalIgnoreCase))
                {
                    explicitFlag = true;
                }
                else if (string.Equals(val, "false", StringComparison.OrdinalIgnoreCase))
                {
                    explicitFlag = false;
                }
            }

            var hasTestFramework = false;
            foreach (var ig in root.Elements().Where(e => e.Name.LocalName == "ItemGroup"))
            {
                foreach (var pr in ig.Elements().Where(e => e.Name.LocalName == "PackageReference"))
                {
                    var pkg = pr.Attributes().FirstOrDefault(a => a.Name.LocalName is "Include" or "Update")?.Value.Trim();
                    if (!string.IsNullOrEmpty(pkg) && TestFrameworkPackages.Contains(pkg))
                    {
                        hasTestFramework = true;
                        break;
                    }
                }
                if (hasTestFramework) break;
            }

            return (explicitFlag, hasTestFramework);
        }
        catch
        {
            return (null, false);
        }
    }

    private static bool IsDevOnlyPath(string repoRelPath, string kind)
    {
        var segments = repoRelPath.Split('/');
        foreach (var seg in segments)
        {
            if (DevOnlySegments.Contains(seg))
            {
                return true;
            }
        }

        if (kind == "dotnet-project")
        {
            var fileName = segments[^1];
            var baseName = fileName.EndsWith(".csproj", StringComparison.OrdinalIgnoreCase)
                ? fileName[..^7]
                : fileName;
            foreach (var suffix in DevOnlyCsprojSuffixes)
            {
                if (baseName.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static bool IsDevDependenciesOnlyPackageJson(string packageJsonPath)
    {
        try
        {
            using var doc = JsonDocument.Parse(FileUtil.ReadStripped(packageJsonPath));
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return false;
            }

            var hasDeps = root.TryGetProperty("dependencies", out var deps)
                && deps.ValueKind == JsonValueKind.Object
                && deps.EnumerateObject().Any();
            if (hasDeps)
            {
                return false;
            }

            return root.TryGetProperty("devDependencies", out var devDeps)
                && devDeps.ValueKind == JsonValueKind.Object
                && devDeps.EnumerateObject().Any();
        }
        catch
        {
            return false;
        }
    }

    private static string? FindNpmWorkspaceRoot(string repoRoot, string packageJsonPath)
    {
        var fullRoot = Path.GetFullPath(repoRoot).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var pkgDir = Path.GetDirectoryName(Path.GetFullPath(packageJsonPath));
        if (pkgDir is null) return null;

        var cur = Path.GetDirectoryName(pkgDir);
        while (cur is not null && IsUnderOrEqual(cur, fullRoot))
        {
            var candidate = Path.Combine(cur, "package.json");
            if (File.Exists(candidate) && HasNpmWorkspacesField(candidate)
                && TryMakeRepoRelative(fullRoot, candidate, out var rel))
            {
                return rel;
            }

            if (string.Equals(cur, fullRoot, StringComparison.OrdinalIgnoreCase))
            {
                break;
            }

            cur = Path.GetDirectoryName(cur);
        }

        return null;
    }

    private static bool HasNpmWorkspacesField(string packageJsonPath)
    {
        try
        {
            using var doc = JsonDocument.Parse(FileUtil.ReadStripped(packageJsonPath));
            return doc.RootElement.ValueKind == JsonValueKind.Object
                && doc.RootElement.TryGetProperty("workspaces", out var ws)
                && ws.ValueKind is JsonValueKind.Array or JsonValueKind.Object;
        }
        catch
        {
            return false;
        }
    }

    private static string DetectKind(string repoRelPath)
    {
        var file = repoRelPath.Split('/')[^1];
        if (file.EndsWith(".csproj", StringComparison.OrdinalIgnoreCase)) return "dotnet-project";
        if (file.Equals("package.json", StringComparison.OrdinalIgnoreCase)) return "npm-package";
        if (file.Equals("packages.config", StringComparison.OrdinalIgnoreCase)) return "nuget-packages-config";
        return "other";
    }

    private static string ResolveComponentName(string repoRelPath, string kind, string? fullManifestPath)
    {
        var segments = repoRelPath.Split('/');
        var file = segments[^1];

        if (kind == "dotnet-project" && file.EndsWith(".csproj", StringComparison.OrdinalIgnoreCase) && file.Length > 7)
        {
            return file[..^7];
        }

        if (kind == "npm-package")
        {
            if (fullManifestPath is not null && File.Exists(fullManifestPath))
            {
                try
                {
                    using var doc = JsonDocument.Parse(FileUtil.ReadStripped(fullManifestPath));
                    if (doc.RootElement.ValueKind == JsonValueKind.Object
                        && doc.RootElement.TryGetProperty("name", out var nameEl)
                        && nameEl.ValueKind == JsonValueKind.String
                        && !string.IsNullOrWhiteSpace(nameEl.GetString()))
                    {
                        return nameEl.GetString()!.Trim();
                    }
                }
                catch
                {
                    // Fall back to directory name.
                }
            }

            if (segments.Length >= 2)
            {
                return segments[^2];
            }
        }

        return file;
    }

    private static bool TryResolveOccurrenceManifest(
        string? repoRoot,
        string? targetDir,
        string ecosystem,
        string rawProjectPath,
        string rawContext,
        out string repoRelPath,
        out string? fullManifestPath,
        out string? explicitWorkspaceRoot)
    {
        explicitWorkspaceRoot = null;
        if (!TryResolveRepoRelativePath(repoRoot, targetDir, rawProjectPath, out repoRelPath, out fullManifestPath))
        {
            return false;
        }

        // For npm/pnpm/yarn workspaces, parsers emit the root manifest in ProjectPath and the workspace
        // member's relative directory in Context (e.g. "apps/portal"). Map each workspace member to its
        // own <member>/package.json component and record the root manifest as workspaceRoot.
        if (ecosystem == "npm" && !string.IsNullOrWhiteSpace(rawContext) && rawContext != ".")
        {
            var normCtx = rawContext.Replace('\\', '/').Trim().Trim('/');
            if (normCtx.Length > 0 && !normCtx.StartsWith("..", StringComparison.Ordinal) && !Path.IsPathRooted(normCtx))
            {
                var rootManifestRel = repoRelPath;
                if (repoRoot is not null && fullManifestPath is not null)
                {
                    var rootDir = Path.GetDirectoryName(fullManifestPath);
                    if (rootDir is not null)
                    {
                        var memberManifestFull = Path.GetFullPath(Path.Combine(
                            rootDir,
                            normCtx.Replace('/', Path.DirectorySeparatorChar),
                            "package.json"));
                        if (TryMakeRepoRelative(repoRoot, memberManifestFull, out var memberRel))
                        {
                            repoRelPath = memberRel;
                            fullManifestPath = memberManifestFull;
                            explicitWorkspaceRoot = rootManifestRel.EndsWith("package.json", StringComparison.OrdinalIgnoreCase)
                                ? rootManifestRel
                                : null;
                            return true;
                        }
                    }
                }

                var slash = rootManifestRel.LastIndexOf('/');
                var prefix = slash >= 0 ? rootManifestRel[..(slash + 1)] : string.Empty;
                repoRelPath = $"{prefix}{normCtx}/package.json";
                fullManifestPath = null;
                explicitWorkspaceRoot = rootManifestRel.EndsWith("package.json", StringComparison.OrdinalIgnoreCase)
                    ? rootManifestRel
                    : null;
            }
        }

        return true;
    }

    private static bool TryResolveRepoRelativePath(
        string? repoRoot,
        string? targetDir,
        string rawProjectPath,
        out string repoRelPath,
        out string? fullManifestPath)
    {
        repoRelPath = string.Empty;
        fullManifestPath = null;

        var normalized = rawProjectPath.Replace('\\', '/').Trim();
        while (normalized.StartsWith("./", StringComparison.Ordinal))
        {
            normalized = normalized[2..];
        }

        if (repoRoot is not null && targetDir is not null)
        {
            var candidateFull = Path.IsPathRooted(rawProjectPath)
                ? Path.GetFullPath(rawProjectPath)
                : Path.GetFullPath(Path.Combine(targetDir, normalized.Replace('/', Path.DirectorySeparatorChar)));

            // If target was a manifest or lockfile directory, resolve package-lock.json / packages.lock.json to sibling package.json if present.
            if (TryMakeRepoRelative(repoRoot, candidateFull, out var rel))
            {
                repoRelPath = rel;
                fullManifestPath = candidateFull;
                return true;
            }
        }

        if (normalized.Length == 0 || normalized.StartsWith('/') || normalized.Contains("..", StringComparison.Ordinal))
        {
            return false;
        }

        repoRelPath = normalized;
        return true;
    }

    private static bool TryMakeRepoRelative(string repoRoot, string fullPath, out string repoRelPath)
    {
        repoRelPath = string.Empty;
        var root = Path.GetFullPath(repoRoot).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var full = Path.GetFullPath(fullPath);
        var rel = Path.GetRelativePath(root, full).Replace('\\', '/').Trim('/');
        if (rel.Length == 0 || rel == "." || rel.StartsWith("..", StringComparison.Ordinal) || Path.IsPathRooted(rel))
        {
            return false;
        }

        repoRelPath = rel;
        return true;
    }

    private static bool IsUnderOrEqual(string dir, string root)
    {
        var fullDir = Path.GetFullPath(dir).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var fullRoot = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        if (string.Equals(fullDir, fullRoot, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return fullDir.StartsWith(fullRoot + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
    }
}
