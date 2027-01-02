using System.Text.Json;

namespace TrombaPortal.Modules.Ingestion.Sbom;

/// <summary>
/// Rewrites the element graph of an SPDX 3.0 JSON-LD file as an SPDX 2.3 document, so that one reader handles both. Nothing is
/// downloaded: the file has to use the names of the official SPDX context, as all known tools do.
/// </summary>
internal static class Spdx3Reader
{
    /// <summary>Real files have a few for each package. More would only use up memory.</summary>
    private const int MaxLinksPerComponent = 20;
    /// <summary>A file describes one thing, or a few. They come on top of the packages.</summary>
    private const int MaxSubjects = 100;
    /// <summary>One more than the importer keeps, so that it can still tell that a license was too long. Many packages can share one.</summary>
    private const int MaxLicenseLength = 201;
    private const string ListedLicense = "https://spdx.org/licenses/";

    /// <param name="Document">In the form of SPDX 2.3.</param>
    /// <param name="IsDev">By package ID, for the direct dependencies whose use the file tells.</param>
    internal sealed record Result(string SpecVersion, JsonElement Document, IReadOnlyDictionary<string, bool> IsDev);

    private sealed record Link(string From, string Type, string[] To, string? Scope);

    /// <summary>The spec version of the file, or null when it is not SPDX 3.</summary>
    public static string? SpecVersion(JsonElement root) =>
        Graph(root).Where(e => Text(e, "type") == "CreationInfo").Select(e => Text(e, "specVersion")).FirstOrDefault(v => v is not null);

    /// <returns>Null when the file has more packages or links than allowed.</returns>
    public static Result? Read(JsonElement root, int maxComponents)
    {
        var graph = Graph(root).ToList();
        var creation = graph.First(e => Text(e, "type") == "CreationInfo");
        var byId = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        foreach (var element in graph)
            if (Id(element) is { } id) byId.TryAdd(id, element);

        var links = graph.Where(e => Text(e, "type") is "Relationship" or "LifecycleScopedRelationship")
            .Select(e => new Link(Refs(e, "from").FirstOrDefault() ?? "", Text(e, "relationshipType") ?? "", Refs(e, "to"), Text(e, "scope")))
            .Where(l => l.From.Length > 0).ToList();
        var subjects = Subjects(graph, byId);

        // Short names for the packages. The IDs in the file are as long as its author likes, and every link repeats two of them.
        var keys = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var (id, element) in byId)
            if (Text(element, "type") == "software_Package") keys[id] = $"SPDXRef-{keys.Count + 1}";
        // A link to "no assertion", or out of the file, names no package.
        var edges = links.Where(l => l.Type is "dependsOn" or "contains" && keys.ContainsKey(l.From))
            .SelectMany(l => l.To.Where(keys.ContainsKey).Select(to => new { spdxElementId = keys[l.From], relationshipType = l.Type == "contains" ? "CONTAINS" : "DEPENDS_ON", relatedSpdxElement = keys[to] }))
            .Take((maxComponents * MaxLinksPerComponent) + 1).ToList();
        if (subjects.Count > MaxSubjects || keys.Count - subjects.Count > maxComponents || edges.Count > maxComponents * MaxLinksPerComponent) return null;

        var licenses = links.Where(l => l.Type is "hasConcludedLicense" or "hasDeclaredLicense").ToLookup(l => (l.From, l.Type));

        string? License(string package, string type) =>
            licenses[(package, type)].SelectMany(l => l.To).Select(to => LicenseText(to, byId)).FirstOrDefault(l => l is not null);

        var packages = keys.Select(k =>
        {
            var (id, e) = (k.Key, byId[k.Key]);
            var purl = Text(e, "software_packageUrl") ?? Items(e, "externalIdentifier")
                .Where(i => Text(i, "externalIdentifierType") == "packageUrl").Select(i => Text(i, "identifier")).FirstOrDefault(p => p is not null);
            return new
            {
                SPDXID = k.Value,
                name = Text(e, "name"),
                versionInfo = Text(e, "software_packageVersion"),
                licenseConcluded = License(id, "hasConcludedLicense"),
                licenseDeclared = License(id, "hasDeclaredLicense"),
                checksums = Items(e, "verifiedUsing").Where(h => Text(h, "type") == "Hash")
                    .Select(h => new { algorithm = Text(h, "algorithm"), checksumValue = Text(h, "hashValue") }),
                externalRefs = purl is null ? [] : new[] { new { referenceType = "purl", referenceLocator = purl } }
            };
        });

        return new(Text(creation, "specVersion")!, JsonSerializer.SerializeToElement(new
        {
            creationInfo = new
            {
                created = Text(creation, "created"),
                creators = Refs(creation, "createdUsing").Where(byId.ContainsKey).Select(id => Text(byId[id], "name")).OfType<string>().Take(1).Select(n => $"Tool: {n}")
            },
            documentDescribes = subjects.Select(s => keys[s]),
            packages,
            relationships = edges
        }), ScopesOf(links, subjects).Where(s => keys.ContainsKey(s.Key)).ToDictionary(s => keys[s.Key], s => s.Value, StringComparer.Ordinal));
    }

    /// <summary>What the document is about: its root element, or the root of that when it is an SBOM.</summary>
    private static HashSet<string> Subjects(List<JsonElement> graph, Dictionary<string, JsonElement> byId)
    {
        var documents = graph.Where(e => Text(e, "type") == "SpdxDocument").ToList();
        var start = documents.Count > 0 ? documents : graph.Where(e => Text(e, "type") == "software_Sbom").ToList();
        var (open, seen, subjects) = (new Queue<string>(start.SelectMany(e => Refs(e, "rootElement"))), new HashSet<string>(StringComparer.Ordinal), new HashSet<string>(StringComparer.Ordinal));
        while (open.TryDequeue(out var id))
        {
            if (!seen.Add(id) || !byId.TryGetValue(id, out var element)) continue;
            if (Text(element, "type") == "software_Package") subjects.Add(id);
            else foreach (var root in Refs(element, "rootElement")) open.Enqueue(root);
        }
        return subjects;
    }

    /// <summary>A package is only for development when every link from the subject says so.</summary>
    private static Dictionary<string, bool> ScopesOf(List<Link> links, HashSet<string> subjects) => links
        .Where(l => l.Type == "dependsOn" && subjects.Contains(l.From)).SelectMany(l => l.To.Select(to => (to, l.Scope)))
        .GroupBy(x => x.to, x => x.Scope, StringComparer.Ordinal)
        .Where(g => g.Contains("runtime") || g.All(s => s is "development" or "test"))
        .ToDictionary(g => g.Key, g => !g.Contains("runtime"), StringComparer.Ordinal);

    private static string? LicenseText(string id, Dictionary<string, JsonElement> byId) =>
        byId.TryGetValue(id, out var element) && Text(element, "simplelicensing_licenseExpression") is { } expression
            ? expression[..Math.Min(expression.Length, MaxLicenseLength)]
        : id.StartsWith(ListedLicense, StringComparison.Ordinal) ? id[ListedLicense.Length..Math.Min(id.Length, MaxLicenseLength)]
        : null;

    private static IEnumerable<JsonElement> Graph(JsonElement root) => Items(root, "@graph");

    private static IEnumerable<JsonElement> Items(JsonElement element, string property) =>
        element.TryGetProperty(property, out var list) && list.ValueKind == JsonValueKind.Array
            ? list.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.Object) : [];

    private static string? Id(JsonElement element) => Text(element, "spdxId") ?? Text(element, "@id");

    /// <summary>A reference is an ID, or the element itself. One that stands alone may be without a list.</summary>
    private static string[] Refs(JsonElement element, string property)
    {
        if (!element.TryGetProperty(property, out var value)) return [];
        var items = value.ValueKind == JsonValueKind.Array ? value.EnumerateArray().ToArray() : [value];
        return [.. items.Select(i => i.ValueKind == JsonValueKind.String ? i.GetString() : i.ValueKind == JsonValueKind.Object ? Id(i) : null).OfType<string>()];
    }

    private static string? Text(JsonElement element, string property) =>
        element.TryGetProperty(property, out var value) && value.ValueKind == JsonValueKind.String && value.GetString()!.Trim() is { Length: > 0 } text ? text : null;
}
