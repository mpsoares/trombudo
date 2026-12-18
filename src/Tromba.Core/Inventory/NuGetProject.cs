using System.Xml;
using System.Xml.Linq;
using Tromba.IO;

namespace Tromba.Inventory;

/// <summary>Metadata from a .csproj plus nearest ancestor Directory.Build.props / Directory.Packages.props.</summary>
public sealed class NuGetProjectInfo
{
    public required string ProjectPath { get; init; }
    public required string ProjectDir { get; init; }
    public required string ProjectName { get; init; }
    public bool IsSdkStyle { get; set; }
    public bool HasPackageReferences { get; set; }
    public bool IsTestProject { get; set; }
    public bool ManagePackageVersionsCentrally { get; set; }
    public string? BaseIntermediateOutputPath { get; set; }
    public string? PropsBaseDir { get; set; }
    public string? DirectoryBuildPropsPath { get; set; }
    public string? DirectoryPackagesPropsPath { get; set; }
    public List<string> TargetFrameworks { get; } = [];
}

public static class NuGetProjectInspector
{
    private static readonly HashSet<string> TestFrameworkPackages = new(StringComparer.OrdinalIgnoreCase)
    {
        "Microsoft.NET.Test.Sdk", "xunit", "xunit.v3", "NUnit", "MSTest.TestFramework", "MSTest.Sdk",
    };

    /// <summary>Loads MSBuild XML with DTDs prohibited and no resolver (XXE-safe). Root must be &lt;Project&gt; (any namespace).</summary>
    public static XElement LoadMsBuildXml(string path)
    {
        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            IgnoreComments = true,
        };
        var bytes = FileUtil.ReadStripped(path);
        using var ms = new MemoryStream(bytes.ToArray(), writable: false);
        using var reader = XmlReader.Create(ms, settings);
        var doc = XDocument.Load(reader, LoadOptions.None);
        var root = doc.Root ?? throw new XmlException("document has no root element");
        if (root.Name.LocalName != "Project")
        {
            throw new XmlException($"expected <Project> root element, found <{root.Name.LocalName}>");
        }

        return root;
    }

    private static IEnumerable<XElement> Children(XElement e, string localName) => e.Elements().Where(x => x.Name.LocalName == localName);

    private static string? ChildValue(XElement e, string localName)
    {
        var v = Children(e, localName).FirstOrDefault()?.Value.Trim();
        return string.IsNullOrEmpty(v) ? null : v;
    }

    private static string? Attr(XElement e, string name)
    {
        var v = e.Attributes().FirstOrDefault(a => a.Name.LocalName == name)?.Value.Trim();
        return string.IsNullOrEmpty(v) ? null : v;
    }

    public static NuGetProjectInfo Inspect(string csprojPath, string rootDir)
    {
        var projectDir = Path.GetDirectoryName(Path.GetFullPath(csprojPath))!;
        var info = new NuGetProjectInfo
        {
            ProjectPath = csprojPath,
            ProjectDir = projectDir,
            ProjectName = Path.GetFileNameWithoutExtension(csprojPath),
        };

        XElement proj;
        try
        {
            proj = LoadMsBuildXml(csprojPath);
        }
        catch (XmlException ex)
        {
            throw new InvalidDataException($"parse XML {FileUtil.ToSlash(csprojPath)}: {ex.Message}", ex);
        }

        if (Attr(proj, "Sdk") is not null || Children(proj, "Sdk").Any())
        {
            info.IsSdkStyle = true;
        }

        string? explicitTestFlag = null;
        foreach (var pg in Children(proj, "PropertyGroup"))
        {
            if (ChildValue(pg, "BaseIntermediateOutputPath") is { } bio)
            {
                info.BaseIntermediateOutputPath = bio;
                info.PropsBaseDir = projectDir;
            }

            if (string.Equals(ChildValue(pg, "ManagePackageVersionsCentrally"), "true", StringComparison.OrdinalIgnoreCase))
            {
                info.ManagePackageVersionsCentrally = true;
            }

            if (ChildValue(pg, "IsTestProject") is { } itp)
            {
                explicitTestFlag = itp.ToLowerInvariant();
            }

            if (ChildValue(pg, "TargetFramework") is { } tf)
            {
                info.TargetFrameworks.Add(tf);
            }

            if (ChildValue(pg, "TargetFrameworks") is { } tfs)
            {
                info.TargetFrameworks.AddRange(tfs.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
            }
        }

        var hasTestFrameworkRef = false;
        foreach (var ig in Children(proj, "ItemGroup"))
        {
            foreach (var pr in Children(ig, "PackageReference"))
            {
                info.HasPackageReferences = true;
                if (Attr(pr, "Include") is { } inc && TestFrameworkPackages.Contains(inc))
                {
                    hasTestFrameworkRef = true;
                }
            }
        }

        info.IsTestProject = explicitTestFlag == "true" || (explicitTestFlag != "false" && hasTestFrameworkRef);

        var boundary = string.IsNullOrEmpty(rootDir) ? projectDir : rootDir;
        var buildProps = FindNearestAncestorFile(projectDir, boundary, "Directory.Build.props");
        if (buildProps is not null)
        {
            info.DirectoryBuildPropsPath = buildProps;
            if (TryLoad(buildProps) is { } bp)
            {
                foreach (var pg in Children(bp, "PropertyGroup"))
                {
                    if (info.BaseIntermediateOutputPath is null && ChildValue(pg, "BaseIntermediateOutputPath") is { } bio)
                    {
                        info.BaseIntermediateOutputPath = bio;
                        info.PropsBaseDir = Path.GetDirectoryName(buildProps);
                    }

                    if (string.Equals(ChildValue(pg, "ManagePackageVersionsCentrally"), "true", StringComparison.OrdinalIgnoreCase))
                    {
                        info.ManagePackageVersionsCentrally = true;
                    }
                }
            }
        }

        var pkgProps = FindNearestAncestorFile(projectDir, boundary, "Directory.Packages.props");
        if (pkgProps is not null)
        {
            info.DirectoryPackagesPropsPath = pkgProps;
            if (TryLoad(pkgProps) is { } pp)
            {
                if (Children(pp, "PropertyGroup").Any(pg => string.Equals(ChildValue(pg, "ManagePackageVersionsCentrally"), "true", StringComparison.OrdinalIgnoreCase))
                    || Children(pp, "ItemGroup").Any(ig => Children(ig, "PackageVersion").Any()))
                {
                    info.ManagePackageVersionsCentrally = true;
                }
            }
        }

        if (info.ManagePackageVersionsCentrally)
        {
            info.IsSdkStyle = true;
        }

        return info;
    }

    private static XElement? TryLoad(string path)
    {
        try
        {
            return LoadMsBuildXml(path);
        }
        catch (Exception ex) when (ex is XmlException or IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>Expected project.assets.json path honoring BaseIntermediateOutputPath and MSBuild path variables.</summary>
    public static string ResolveProjectAssetsPath(NuGetProjectInfo info)
    {
        if (string.IsNullOrEmpty(info.BaseIntermediateOutputPath))
        {
            return Path.Combine(info.ProjectDir, "obj", "project.assets.json");
        }

        var baseDir = info.PropsBaseDir ?? info.ProjectDir;
        var sep = Path.DirectorySeparatorChar;
        var expanded = info.BaseIntermediateOutputPath
            .Replace("$(MSBuildProjectName)", info.ProjectName, StringComparison.OrdinalIgnoreCase)
            .Replace("$(MSBuildProjectDirectory)", info.ProjectDir, StringComparison.OrdinalIgnoreCase)
            .Replace("$(MSBuildThisFileDirectory)", baseDir + sep, StringComparison.OrdinalIgnoreCase)
            .Replace('\\', sep)
            .Replace('/', sep)
            .Trim();

        return Path.IsPathRooted(expanded)
            ? Path.Combine(expanded, "project.assets.json")
            : Path.GetFullPath(Path.Combine(info.ProjectDir, expanded, "project.assets.json"));
    }

    /// <summary>packages.lock.json or packages.&lt;ProjectName&gt;.lock.json beside the project, or null.</summary>
    public static string? ResolvePackagesLockPath(NuGetProjectInfo info)
    {
        string[] candidates =
        [
            Path.Combine(info.ProjectDir, "packages.lock.json"),
            Path.Combine(info.ProjectDir, $"packages.{info.ProjectName.ToLowerInvariant()}.lock.json"),
            Path.Combine(info.ProjectDir, $"packages.{info.ProjectName}.lock.json"),
        ];
        return candidates.FirstOrDefault(File.Exists);
    }

    private static string? FindNearestAncestorFile(string startDir, string boundaryDir, string fileName)
    {
        var cur = Path.GetFullPath(startDir);
        var bound = Path.GetFullPath(boundaryDir);
        for (var depth = 0; depth < 16; depth++)
        {
            var candidate = Path.Combine(cur, fileName);
            if (File.Exists(candidate))
            {
                return candidate;
            }

            if (string.Equals(cur.TrimEnd(Path.DirectorySeparatorChar), bound.TrimEnd(Path.DirectorySeparatorChar), StringComparison.OrdinalIgnoreCase))
            {
                break;
            }

            var parent = Path.GetDirectoryName(cur);
            if (parent is null || parent == cur)
            {
                break;
            }

            cur = parent;
        }

        return null;
    }
}
