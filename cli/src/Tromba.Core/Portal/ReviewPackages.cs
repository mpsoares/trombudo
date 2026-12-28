using System.Text.Json;
using System.Xml;
using System.Xml.Linq;

namespace Tromba.Portal;

/// <summary>Compare dependency declarations at both ends of a changed manifest. No restore or build.</summary>
internal static class ReviewPackages
{
    internal static bool IsManifest(string path) => Path.GetFileName(path).ToLowerInvariant() is
        "package.json" or "packages.config" or "directory.packages.props" ||
        Path.GetExtension(path).ToLowerInvariant() is ".csproj" or ".fsproj" or ".vbproj";

    public static PrReviewPackage[] Read(string path, string content)
    {
        var packages = new List<PrReviewPackage>();
        void Add(string ecosystem, string? name, string? version)
        {
            // Avoid treating arbitrary URLs, local paths and embedded credentials as versions.
            if (string.IsNullOrWhiteSpace(name) || name.Length > 200 || name.Any(char.IsControl) ||
                string.IsNullOrWhiteSpace(version) || version.Length > 128 || version.Any(char.IsControl) ||
                version.IndexOfAny(['/', '\\', ':', '@']) >= 0 || ReviewFilter.Scrub(name) != name ||
                ReviewFilter.Scrub(version) != version) return;
            packages.Add(new(ecosystem, name, version));
        }

        try
        {
            if (Path.GetFileName(path).Equals("package.json", StringComparison.OrdinalIgnoreCase))
            {
                using var doc = JsonDocument.Parse(content);
                if (doc.RootElement.ValueKind != JsonValueKind.Object) return [];
                foreach (var group in doc.RootElement.EnumerateObject())
                {
                    if (group.Name is not ("dependencies" or "optionalDependencies" or "peerDependencies" or "devDependencies")
                        || group.Value.ValueKind != JsonValueKind.Object) continue;
                    foreach (var dep in group.Value.EnumerateObject())
                        if (dep.Value.ValueKind == JsonValueKind.String) Add("npm", dep.Name, dep.Value.GetString());
                }
            }
            else
            {
                using var reader = XmlReader.Create(new StringReader(content), new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit });
                foreach (var item in XDocument.Load(reader).Descendants())
                {
                    if (item.Name.LocalName is "PackageReference" or "PackageVersion")
                        Add("nuget", (string?)item.Attribute("Include") ?? (string?)item.Attribute("Update"),
                            (string?)item.Attribute("VersionOverride") ?? (string?)item.Attribute("Version") ??
                            item.Elements().FirstOrDefault(e => e.Name.LocalName == "Version")?.Value);
                    else if (item.Name.LocalName == "package")
                        Add("nuget", (string?)item.Attribute("id"), (string?)item.Attribute("version"));
                }
            }
        }
        catch (Exception ex) when (ex is JsonException or XmlException)
        {
            // A malformed manifest is still eligible for review as a diff.
            return [];
        }
        return packages.ToArray();
    }
}
