using System.Xml;
using System.Xml.Linq;
using Tromba.IO;
using Tromba.Model;
using Tromba.Versioning;

namespace Tromba.Inventory;

/// <summary>
/// Legacy NuGet <c>packages.config</c>: a flat list of every installed package (direct and transitive alike, NuGet 2 has no
/// graph), so each entry is reported as a direct dependency of the owning project. Context is the entry's
/// <c>targetFramework</c> (or "."); <c>developmentDependency="true"</c> marks dev. Licenses are read from the solution-level
/// <c>packages/&lt;Id&gt;.&lt;Version&gt;/&lt;Id&gt;.nuspec</c> folders of any ancestor up to the scan root.
/// </summary>
public static class PackagesConfigParser
{
    public static InventoryParseResult Parse(string configPath, string scanRoot, string projectDisplayPath, string inventoryDisplayPath, bool isTestProject)
    {
        var (content, hash) = FileUtil.ReadWithHash(configPath);
        XElement root;
        try
        {
            var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, IgnoreComments = true };
            var bytes = content.Span.Length >= 3 && content.Span[0] == 0xEF && content.Span[1] == 0xBB && content.Span[2] == 0xBF ? content[3..] : content;
            using var ms = new MemoryStream(bytes.ToArray(), writable: false);
            using var reader = XmlReader.Create(ms, settings);
            root = XDocument.Load(reader, LoadOptions.None).Root ?? throw new XmlException("document has no root element");
        }
        catch (XmlException ex)
        {
            throw new InvalidDataException($"malformed packages.config ({inventoryDisplayPath}): {ex.Message}", ex);
        }

        if (root.Name.LocalName != "packages")
        {
            throw new InvalidDataException($"malformed packages.config ({inventoryDisplayPath}): expected <packages> root element, found <{root.Name.LocalName}>");
        }

        var res = new InventoryParseResult
        {
            InventoryFile = new InventoryFile { Path = inventoryDisplayPath, Sha256 = hash, Kind = "packages.config", Ecosystem = Ecosystems.NuGet },
        };

        var packageDirs = PackagesFolders(Path.GetDirectoryName(Path.GetFullPath(configPath))!, Path.GetFullPath(scanRoot));
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var e in root.Elements().Where(x => x.Name.LocalName == "package"))
        {
            var id = e.Attribute("id")?.Value.Trim() ?? "";
            var rawVersion = e.Attribute("version")?.Value.Trim() ?? "";
            if (id.Length == 0)
            {
                continue;
            }

            if (rawVersion.Length == 0 || rawVersion.IndexOfAny(['[', '(', ',', '*']) >= 0)
            {
                res.Unresolved.Add(new UnresolvedItem
                {
                    ProjectPath = projectDisplayPath, InventoryPath = inventoryDisplayPath, Ecosystem = Ecosystems.NuGet,
                    Name = id, RawSpec = rawVersion.Length == 0 ? null : rawVersion, Reason = "missing or non-exact version in packages.config",
                });
                continue;
            }

            var version = NuGetVersion.Normalize(rawVersion);
            var tfm = e.Attribute("targetFramework")?.Value.Trim();
            if (!seen.Add(id + "|" + (tfm ?? "")))
            {
                continue;
            }

            var dev = string.Equals(e.Attribute("developmentDependency")?.Value.Trim(), "true", StringComparison.OrdinalIgnoreCase);
            res.Occurrences.Add(new PackageOccurrence
            {
                Ecosystem = Ecosystems.NuGet, Name = id, ResolvedVersion = version,
                ProjectPath = projectDisplayPath, Context = string.IsNullOrEmpty(tfm) ? "." : tfm.ToLowerInvariant(), InventoryPath = inventoryDisplayPath,
                DependencyContext = DependencyRelationships.Direct,
                IsDev = dev ? true : null,
                IsTestProject = isTestProject,
                NuspecCandidates = packageDirs.Count == 0 ? null
                    : packageDirs.SelectMany(d => new[] { Path.Combine(d, $"{id}.{rawVersion}", $"{id}.nuspec"), Path.Combine(d, $"{id}.{version}", $"{id}.nuspec") })
                        .Distinct(StringComparer.Ordinal).ToList(),
            });
        }

        var rootLabel = FileUtil.BaseName(projectDisplayPath);
        foreach (var grp in res.Occurrences.GroupBy(o => o.Context, StringComparer.Ordinal).OrderBy(g => g.Key, StringComparer.Ordinal))
        {
            var graph = new ContextGraph
            {
                Ecosystem = Ecosystems.NuGet,
                ProjectPath = projectDisplayPath,
                Context = grp.Key,
                InventoryPath = inventoryDisplayPath,
                RootLabel = rootLabel,
                IsTestProject = isTestProject,
            };
            foreach (var o in grp.OrderBy(x => x.Name, StringComparer.OrdinalIgnoreCase))
            {
                var key = o.Name.ToLowerInvariant();
                if (!graph.Nodes.ContainsKey(key))
                {
                    graph.Nodes[key] = new GraphNode(key, o.Name, o.ResolvedVersion, null, false, o.IsDev, o.IsOptional, []);
                    graph.Roots.Add(key);
                }
            }

            graph.Roots.Sort(StringComparer.Ordinal);
            res.Graphs.Add(graph);
        }

        return res;
    }

    /// <summary>Existing <c>packages</c> directories from the config's directory up to (and including) the scan root.</summary>
    private static List<string> PackagesFolders(string dir, string scanRoot)
    {
        var list = new List<string>();
        var cur = dir;
        for (var i = 0; i < 16 && cur is not null; i++)
        {
            var p = Path.Combine(cur, "packages");
            if (Directory.Exists(p))
            {
                list.Add(p);
            }

            if (string.Equals(cur.TrimEnd(Path.DirectorySeparatorChar), scanRoot.TrimEnd(Path.DirectorySeparatorChar), StringComparison.Ordinal))
            {
                break;
            }

            cur = Path.GetDirectoryName(cur);
        }

        return list;
    }
}
