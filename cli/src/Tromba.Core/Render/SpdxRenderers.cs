using System.Globalization;
using System.Text.Json;
using Tromba.Model;

namespace Tromba.Render;

internal static class SpdxText
{
    public const string Creator = "Tromba";

    /// <summary>The only date form SPDX allows: UTC, whole seconds, "Z".</summary>
    public static string Created(AssessmentReport r) =>
        DateTimeOffset.Parse(r.Metadata.ScanTimestamp, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal)
            .ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);

    /// <summary>A namespace that is unique for this content, and the same for the same content.</summary>
    public static string Namespace(string content) => "https://tromba.local/spdx/" + CycloneDxRenderer.ContentSerial(content)["urn:uuid:".Length..];

    public static string Version(AssessmentReport r) => r.Metadata.SourceRevision ?? "unknown";
}

/// <summary>SPDX 2.3 JSON SBOM. It never contains vulnerability data.</summary>
internal static class SpdxRenderer
{
    private const string Document = "SPDXRef-DOCUMENT";
    private const string Root = "SPDXRef-Project";

    public static string Render(AssessmentReport r, IReadOnlyList<PackageOccurrence> occurrences)
    {
        var graph = new SbomGraph(r, occurrences);
        var ids = graph.Components.Keys.Select((purl, i) => (purl, Id: $"SPDXRef-Package-{i + 1}-{SpdxLicenses.SafeId(graph.Components[purl].Name)}"))
            .ToDictionary(x => x.purl, x => x.Id, StringComparer.Ordinal);
        return Write(SpdxText.Namespace(Write("")));

        string Write(string ns) => JsonOut.Write(w =>
        {
            var licenses = new SpdxLicenses();
            w.WriteStartObject();
            w.WriteString("spdxVersion", "SPDX-2.3");
            w.WriteString("dataLicense", "CC0-1.0");
            w.WriteString("SPDXID", Document);
            w.WriteString("name", graph.RootName + " SBOM");
            w.WriteString("documentNamespace", ns);
            w.WriteString("comment", $"Completeness of the dependencies: {graph.Completeness}.");
            w.WriteStartObject("creationInfo");
            w.WriteString("created", SpdxText.Created(r));
            w.Strings("creators", [$"Tool: {ToolInfo.Name}-{r.Metadata.ToolVersion}"]);
            w.WriteString("licenseListVersion", string.Join('.', SpdxLicenses.ListVersion.Split('.').Take(2)));
            w.WriteEndObject();

            w.WriteStartArray("packages");
            w.WriteStartObject();
            w.WriteString("SPDXID", Root);
            w.WriteString("name", graph.RootName);
            w.WriteString("versionInfo", SpdxText.Version(r));
            w.WriteString("downloadLocation", "NOASSERTION");
            w.WriteBoolean("filesAnalyzed", false);
            w.WriteString("primaryPackagePurpose", "APPLICATION");
            w.WriteEndObject();
            foreach (var (purl, c) in graph.Components)
            {
                var license = licenses.Convert(c.License, c.Name, c.Version);
                w.WriteStartObject();
                w.WriteString("SPDXID", ids[purl]);
                w.WriteString("name", c.Name);
                w.WriteString("versionInfo", c.Version);
                w.WriteString("downloadLocation", "NOASSERTION");
                w.WriteBoolean("filesAnalyzed", false);
                w.WriteString("primaryPackagePurpose", "LIBRARY");
                w.WriteString("licenseConcluded", license);
                w.WriteString("licenseDeclared", "NOASSERTION");
                w.WriteString("copyrightText", "NOASSERTION");
                if (c.Hashes.Count > 0)
                {
                    w.WriteStartArray("checksums");
                    foreach (var h in c.SortedHashes)
                    {
                        w.WriteStartObject();
                        w.WriteString("algorithm", h.Algorithm.Replace("-", "", StringComparison.Ordinal));
                        w.WriteString("checksumValue", h.Content);
                        w.WriteEndObject();
                    }

                    w.WriteEndArray();
                }

                w.WriteStartArray("externalRefs");
                w.WriteStartObject();
                w.WriteString("referenceCategory", "PACKAGE-MANAGER");
                w.WriteString("referenceType", "purl");
                w.WriteString("referenceLocator", purl);
                w.WriteEndObject();
                w.WriteEndArray();
                w.WriteEndObject();
            }

            w.WriteEndArray();

            w.WriteStartArray("relationships");
            Relationship(w, Document, "DESCRIBES", Root);
            foreach (var (purl, c) in graph.Components)
            {
                if (c.Direct) Relationship(w, Root, "DEPENDS_ON", ids[purl]);
                foreach (var child in c.DependsOn) Relationship(w, ids[purl], "DEPENDS_ON", ids[child]);
            }

            // SPDX 2.3 says "there may be more" with a dependency on NOASSERTION.
            if (graph.Completeness != "complete") Relationship(w, Root, "DEPENDS_ON", "NOASSERTION");
            w.WriteEndArray();

            if (licenses.Extracted.Count > 0)
            {
                w.WriteStartArray("hasExtractedLicensingInfos");
                foreach (var (id, declared) in licenses.Extracted)
                {
                    w.WriteStartObject();
                    w.WriteString("licenseId", id);
                    w.WriteString("name", declared);
                    w.WriteString("extractedText", SpdxLicenses.MissingText(declared));
                    w.WriteEndObject();
                }

                w.WriteEndArray();
            }

            w.WriteEndObject();
        });
    }

    private static void Relationship(Utf8JsonWriter w, string from, string type, string to)
    {
        w.WriteStartObject();
        w.WriteString("spdxElementId", from);
        w.WriteString("relationshipType", type);
        w.WriteString("relatedSpdxElement", to);
        w.WriteEndObject();
    }
}

/// <summary>SPDX 3.0.1 JSON-LD SBOM. It never contains vulnerability data.</summary>
internal static class Spdx3Renderer
{
    private const string NoAssertionElement = "https://spdx.org/rdf/3.0.1/terms/Core/NoAssertionElement";
    private const string NoneElement = "https://spdx.org/rdf/3.0.1/terms/Core/NoneElement";
    private const string NoAssertionLicense = "https://spdx.org/rdf/3.0.1/terms/ExpandedLicensing/NoAssertionLicense";

    public static string Render(AssessmentReport r, IReadOnlyList<PackageOccurrence> occurrences)
    {
        var graph = new SbomGraph(r, occurrences);
        return new Writer(r, graph, SpdxText.Namespace(new Writer(r, graph, "").Write()) + "#").Write();
    }

    private sealed class Writer(AssessmentReport report, SbomGraph graph, string ns)
    {
        private readonly SpdxLicenses _licenses = new();
        private readonly Dictionary<string, string> _licenseIds = new(StringComparer.Ordinal);
        private readonly List<string> _sbomElements = [];
        private int _relationships;

        public string Write() => JsonOut.Write(w =>
        {
            w.WriteStartObject();
            w.WriteString("@context", "https://spdx.org/rdf/3.0.1/spdx-context.jsonld");
            w.WriteStartArray("@graph");
            w.WriteStartObject();
            w.WriteString("type", "CreationInfo");
            w.WriteString("@id", "_:creationInfo");
            w.WriteString("specVersion", "3.0.1");
            w.WriteString("created", SpdxText.Created(report));
            w.Strings("createdBy", [ns + "creator"]);
            w.Strings("createdUsing", [ns + "tool"]);
            w.WriteEndObject();
            Element(w, "SoftwareAgent", "creator", () => w.WriteString("name", SpdxText.Creator));
            Element(w, "Tool", "tool", () => w.WriteString("name", $"{ToolInfo.Name} {report.Metadata.ToolVersion}"));

            WritePackages(w);

            Element(w, "software_Sbom", "sbom", () =>
            {
                w.WriteString("name", graph.RootName + " SBOM");
                w.Strings("profileConformance", ["core", "software", "simpleLicensing"]);
                w.Strings("software_sbomType", ["source"]);
                w.Strings("rootElement", [ns + "project"]);
                w.Strings("element", _sbomElements);
            });
            Element(w, "simplelicensing_LicenseExpression", "data-license", () => Expression(w, "CC0-1.0"));
            Element(w, "SpdxDocument", "document", () =>
            {
                w.WriteString("name", graph.RootName + " SBOM");
                w.WriteString("comment", "Lists what the package managers of the project declare. Code that was copied into the project is not included.");
                w.Strings("profileConformance", ["core", "software", "simpleLicensing"]);
                w.WriteString("dataLicense", ns + "data-license");
                w.Strings("rootElement", [ns + "sbom"]);
                w.Strings("element", [ns + "sbom", ns + "creator", ns + "tool", ns + "data-license"]);
            });
            w.WriteEndArray();
            w.WriteEndObject();
        });

        private void WritePackages(Utf8JsonWriter w)
        {
            InSbom(w, "software_Package", "project", () =>
            {
                w.WriteString("name", graph.RootName);
                w.WriteString("software_packageVersion", SpdxText.Version(report));
                w.WriteString("software_primaryPurpose", "application");
            });
            var ids = graph.Components.Keys.Select((purl, i) => (purl, Id: $"package-{i + 1}")).ToDictionary(x => x.purl, x => x.Id, StringComparer.Ordinal);
            foreach (var (purl, c) in graph.Components)
            {
                InSbom(w, "software_Package", ids[purl], () =>
                {
                    w.WriteString("name", c.Name);
                    w.WriteString("software_packageVersion", c.Version);
                    w.WriteString("software_primaryPurpose", "library");
                    w.WriteString("software_packageUrl", purl);
                    w.WriteStartArray("externalIdentifier");
                    w.WriteStartObject();
                    w.WriteString("type", "ExternalIdentifier");
                    w.WriteString("externalIdentifierType", "packageUrl");
                    w.WriteString("identifier", purl);
                    w.WriteEndObject();
                    w.WriteEndArray();
                    if (c.Hashes.Count == 0) return;
                    w.WriteStartArray("verifiedUsing");
                    foreach (var h in c.SortedHashes)
                    {
                        w.WriteStartObject();
                        w.WriteString("type", "Hash");
                        w.WriteString("algorithm", h.Algorithm.Replace("-", "", StringComparison.Ordinal).ToLowerInvariant());
                        w.WriteString("hashValue", h.Content);
                        w.WriteEndObject();
                    }

                    w.WriteEndArray();
                });
                if (c.DependsOn.Count > 0) Relationship(w, ids[purl], "dependsOn", c.DependsOn.Select(d => ns + ids[d]), graph.Completeness);
                else Relationship(w, ids[purl], "dependsOn", [NoAssertionElement], "noAssertion");
                WriteLicense(w, ids[purl], c);
                // What the package itself says is not kept apart from our own conclusion.
                Relationship(w, ids[purl], "hasDeclaredLicense", [NoAssertionLicense], "noAssertion");
            }

            var direct = graph.Components.Values.Where(c => c.Direct).ToList();
            if (direct.Count == 0)
            {
                Relationship(w, "project", "dependsOn", [graph.Completeness == "complete" ? NoneElement : NoAssertionElement], graph.Completeness);
            }

            // One relationship for each way of use, because the scope is a property of the relationship.
            foreach (var group in direct.GroupBy(c => !c.HasDev ? null : c.AllDev ? "development" : "runtime"))
            {
                Relationship(w, "project", "dependsOn", group.Select(c => ns + ids[c.Purl]), graph.Completeness, group.Key);
            }

            foreach (var (id, declared) in _licenses.Extracted)
            {
                InSbom(w, "simplelicensing_SimpleLicensingText", id, () =>
                {
                    w.WriteString("name", declared);
                    w.WriteString("simplelicensing_licenseText", SpdxLicenses.MissingText(declared));
                });
            }
        }

        private void WriteLicense(Utf8JsonWriter w, string package, SbomComponent c)
        {
            if (SpdxLicenses.IsMissing(c.License))
            {
                Relationship(w, package, "hasConcludedLicense", [NoAssertionLicense], "noAssertion");
                return;
            }

            var expression = _licenses.Convert(c.License, c.Name, c.Version);
            if (!_licenseIds.TryGetValue(expression, out var id))
            {
                _licenseIds[expression] = id = $"license-{_licenseIds.Count + 1}";
                InSbom(w, "simplelicensing_LicenseExpression", id, () => Expression(w, expression));
            }

            Relationship(w, package, "hasConcludedLicense", [ns + id], "complete");
        }

        private void Expression(Utf8JsonWriter w, string expression)
        {
            w.WriteString("simplelicensing_licenseExpression", expression);
            w.WriteString("simplelicensing_licenseListVersion", SpdxLicenses.ListVersion);
            var references = SpdxLicenses.ReferencesIn(expression).ToList();
            if (references.Count == 0) return;
            w.WriteStartArray("simplelicensing_customIdToUri");
            foreach (var reference in references)
            {
                w.WriteStartObject();
                w.WriteString("type", "DictionaryEntry");
                w.WriteString("key", reference);
                w.WriteString("value", ns + reference);
                w.WriteEndObject();
            }

            w.WriteEndArray();
        }

        private void Relationship(Utf8JsonWriter w, string from, string type, IEnumerable<string> to, string completeness, string? scope = null) =>
            InSbom(w, scope is null ? "Relationship" : "LifecycleScopedRelationship", $"relationship-{++_relationships}", () =>
            {
                w.WriteString("relationshipType", type);
                w.WriteString("from", ns + from);
                w.Strings("to", to);
                w.WriteString("completeness", completeness);
                if (scope is not null) w.WriteString("scope", scope);
            });

        private void InSbom(Utf8JsonWriter w, string type, string id, Action body)
        {
            _sbomElements.Add(ns + id);
            Element(w, type, id, body);
        }

        private void Element(Utf8JsonWriter w, string type, string id, Action body)
        {
            w.WriteStartObject();
            w.WriteString("type", type);
            w.WriteString("spdxId", ns + id);
            w.WriteString("creationInfo", "_:creationInfo");
            body();
            w.WriteEndObject();
        }
    }
}
