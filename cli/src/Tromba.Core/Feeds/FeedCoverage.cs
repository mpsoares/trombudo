using System.Text.Json;
using System.Xml.Linq;
using Tromba.Discovery;
using Tromba.Fix;
using Tromba.Inventory;
using Tromba.Model;
using Tromba.Versioning;

namespace Tromba.Feeds;

internal static class FeedCoverage
{
    internal static void Inspect(DiscoveryResult disc, FeedReport report)
    {
        foreach (var error in disc.OperationalErrors) report.Issues.Add(new(error.Scope ?? ".", error.Code));
        foreach (var u in disc.Coverage.UnresolvedItems) report.Issues.Add(new(u.ProjectPath, "unresolved-dependency"));
        var byProject = disc.Occurrences.ToLookup(o => o.ProjectPath);
        foreach (var item in disc.Coverage.Items)
        {
            var project = item.ProjectPath;
            if (item.Status != CoverageStatuses.Assessed)
            {
                var list = item.Status == CoverageStatuses.Excluded ? report.Skipped : report.Issues;
                list.Add(new(project, item.Status));
                continue;
            }

            var path = Path.Combine(disc.RootDir, project);
            try
            {
                if (project.EndsWith(".csproj", StringComparison.OrdinalIgnoreCase))
                    CheckNuGet(path, disc.RootDir, project, byProject[project], report);
                else if (Path.GetFileName(project) == "package.json")
                {
                    var members = disc.WorkspaceManifests.Where(m => disc.Graphs.Any(g => g.ProjectPath == project
                        && g.Context != "." && Path.GetFullPath(Path.Combine(Path.GetDirectoryName(path)!, g.Context, "package.json"))
                            == Path.GetFullPath(Path.Combine(disc.RootDir, m)))).ToList();
                    var names = new HashSet<string>(StringComparer.Ordinal);
                    foreach (var member in members)
                    {
                        using var data = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(disc.RootDir, member)));
                        if (data.RootElement.TryGetProperty("name", out var n) && n.GetString() is { } name) names.Add(name);
                    }
                    foreach (var member in members.Prepend(project))
                    {
                        var manifest = Path.Combine(disc.RootDir, member);
                        var ctx = Path.GetRelativePath(Path.GetDirectoryName(path)!, Path.GetDirectoryName(manifest)!).Replace((char)92, '/');
                        CheckNpm(manifest, member, byProject[project].Where(o => o.Context == ctx), names, report);
                    }
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or InvalidDataException or System.Xml.XmlException or InvalidOperationException)
            {
                report.Issues.Add(new(project, "unreadable-manifest"));
            }
        }
    }

    private static void CheckNuGet(string path, string root, string project, IEnumerable<PackageOccurrence> packages, FeedReport report)
    {
        static string? Value(XElement e, string key) => e.Attribute(key)?.Value ?? e.Elements().FirstOrDefault(c => c.Name.LocalName == key)?.Value;
        var info = NuGetProjectInspector.Inspect(path, root);
        var pins = info.DirectoryPackagesPropsPath is { } props
            ? NuGetProjectInspector.LoadMsBuildXml(props).Descendants().Where(e => e.Name.LocalName == "PackageVersion").ToArray() : [];
        var xml = NuGetProjectInspector.LoadMsBuildXml(path);
        foreach (var link in xml.Descendants().Where(e => e.Name.LocalName == "ProjectReference"))
            report.Skipped.Add(new(project, "local-project-reference"));
        foreach (var reference in xml.Descendants().Where(e => e.Name.LocalName == "PackageReference"))
        {
            var name = Value(reference, "Include");
            if (name is null) continue;
            var spec = Value(reference, "VersionOverride") ?? Value(reference, "Version");
            var pin = pins.FirstOrDefault(e => string.Equals(Value(e, "Include"), name, StringComparison.OrdinalIgnoreCase));
            spec ??= pin is null ? null : Value(pin, "Version");
            var matches = packages.Where(o => string.Equals(o.Name, name, StringComparison.OrdinalIgnoreCase)).ToList();
            var exact = spec?.Trim('[', ']');
            if (matches.Count == 0 || (exact is not null && FeedClient.ValidVersion(Ecosystems.NuGet, exact)
                && matches.Any(o => !FeedClient.Equal(Ecosystems.NuGet, o.ResolvedVersion, exact))))
                report.Issues.Add(new(project, "check-declaration " + name + " " + (exact is not null && FeedClient.ValidVersion(Ecosystems.NuGet, exact) ? exact : "")));
        }
    }

    private static void CheckNpm(string path, string project, IEnumerable<PackageOccurrence> packages, HashSet<string> members, FeedReport report)
    {
        using var stream = File.OpenRead(path);
        using var doc = JsonDocument.Parse(stream);
        foreach (var section in new[] { "dependencies", "devDependencies", "optionalDependencies" })
        {
            if (!doc.RootElement.TryGetProperty(section, out var map)) continue;
            foreach (var d in map.EnumerateObject())
            {
                var spec = d.Value.GetString() ?? "";
                if (members.Contains(d.Name) && !packages.Any(o => (o.LocalAlias ?? o.Name) == d.Name))
                {
                    report.Skipped.Add(new(project, "local-workspace " + d.Name));
                    continue;
                }
                var matches = packages.Where(o => (o.LocalAlias ?? o.Name) == d.Name && o.DependencyContext == DependencyRelationships.Direct).ToArray();
                var alias = spec.StartsWith("npm:", StringComparison.Ordinal) ? spec.LastIndexOf('@') : -1;
                if (alias > 4)
                {
                    matches = matches.Where(o => o.Name == spec[4..alias]).ToArray();
                    spec = spec[(alias + 1)..];
                }
                var floor = NpmSpec.FloorVersion(spec);
                if (matches.Length == 0 || (floor is not null && !matches.Any(o => Satisfies(o.ResolvedVersion, floor, spec)))
                    || spec.Contains(':', StringComparison.Ordinal))
                    report.Issues.Add(new(project, "check-declaration " + d.Name + " " + (floor ?? "")));
            }
        }
    }

    private static bool Satisfies(string version, string floor, string spec)
    {
        if (SemVer.Compare(version, floor) < 0) return false;
        var v = SemVer.Parse(version);
        var f = SemVer.Parse(floor);
        if (spec.StartsWith(">=", StringComparison.Ordinal)) return true;
        if (spec.StartsWith('~')) return v.Major == f.Major && v.Minor == f.Minor;
        if (spec.StartsWith('^')) return v.Major == f.Major && (f.Major > 0 || v.Minor == f.Minor && (f.Minor > 0 || v.Patch == f.Patch));
        return version == floor;
    }
}
