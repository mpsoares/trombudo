using System.Text.Json;
using Tromba.Model;

namespace Tromba.Render;

/// <summary>CycloneDX 1.6 VEX: the vulnerability statements without the components, which are in the SBOM.</summary>
internal static class CycloneDxVexRenderer
{
    /// <param name="sbomSerial">The <c>serialNumber</c> of the SBOM that lists the components. Without it, statements refer to purls.</param>
    public static string Render(AssessmentReport r, IReadOnlyList<PackageOccurrence> occurrences, string? sbomSerial)
    {
        var graph = new SbomGraph(r, occurrences);
        var vulnerabilities = CycloneDxRenderer.BuildVulnerabilities(r, graph);
        var refPrefix = sbomSerial is null ? "" : VexLink.Document(sbomSerial) + "#";
        return Write(CycloneDxRenderer.ContentSerial(Write(null)));

        string Write(string? serial) => JsonOut.Write(w =>
        {
            w.WriteStartObject();
            w.WriteString("$schema", "http://cyclonedx.org/schema/bom-1.6.schema.json");
            w.WriteString("bomFormat", "CycloneDX");
            w.WriteString("specVersion", "1.6");
            if (serial is not null) w.WriteString("serialNumber", serial);
            w.WriteNumber("version", 1);
            w.WriteStartObject("metadata");
            w.WriteString("timestamp", r.Metadata.ScanTimestamp);
            if (VexMapper.Gaps(r) is { } gaps)
            {
                w.WriteStartArray("properties");
                w.WriteStartObject();
                w.WriteString("name", "tromba:vex-incomplete");
                w.WriteString("value", gaps);
                w.WriteEndObject();
                w.WriteEndArray();
            }

            CycloneDxRenderer.WriteToolAndSubject(w, r, graph.RootName);
            w.WriteEndObject();
            w.WriteStartArray("vulnerabilities");
            foreach (var v in vulnerabilities) CycloneDxRenderer.WriteVulnerability(w, v, refPrefix);
            w.WriteEndArray();
            w.WriteEndObject();
        });
    }
}

/// <summary>OpenVEX 0.2.0. The scanned project is the product, and its packages are the subcomponents.</summary>
internal static class OpenVexRenderer
{
    public static string Render(AssessmentReport r, IReadOnlyList<PackageOccurrence> occurrences, string? author, string? sbomSerial)
    {
        var graph = new SbomGraph(r, occurrences);
        var vulnerabilities = CycloneDxRenderer.BuildVulnerabilities(r, graph);
        var product = sbomSerial is not null
            ? VexLink.Document(sbomSerial) + "#root"
            : $"pkg:generic/{Uri.EscapeDataString(graph.RootName)}" + (r.Metadata.SourceRevision is { } revision ? "@" + Uri.EscapeDataString(revision) : "");
        return Write(CycloneDxRenderer.ContentSerial(Write("")));

        string Write(string id) => JsonOut.Write(w =>
        {
            w.WriteStartObject();
            w.WriteString("@context", "https://openvex.dev/ns/v0.2.0");
            w.WriteString("@id", id);
            w.WriteString("author", author ?? "Tromba");
            w.WriteString("timestamp", r.Metadata.ScanTimestamp);
            w.WriteNumber("version", 1);
            // OpenVEX has no other field for a remark about the whole document.
            w.WriteString("tooling", $"{ToolInfo.Name} {r.Metadata.ToolVersion}" + (VexMapper.Gaps(r) is { } gaps ? $" (incomplete: {gaps})" : ""));
            w.WriteStartArray("statements");
            foreach (var v in vulnerabilities) WriteStatement(w, v, product, r.Metadata.ScanTimestamp);
            w.WriteEndArray();
            w.WriteEndObject();
        });
    }

    private static void WriteStatement(Utf8JsonWriter w, CycloneDxRenderer.VulnEntry entry, string product, string timestamp)
    {
        var f = entry.Representative;
        var (verdict, detail) = entry.Analysis;
        w.WriteStartObject();
        w.WriteStartObject("vulnerability");
        w.WriteString("name", f.Advisory.Id);
        var aliases = f.Advisory.Aliases.Where(a => !string.IsNullOrWhiteSpace(a) && a != f.Advisory.Id)
            .Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
        if (aliases.Count > 0) w.Strings("aliases", aliases);
        w.WriteEndObject();
        w.WriteString("timestamp", timestamp);
        w.WriteStartArray("products");
        w.WriteStartObject();
        w.WriteString("@id", product);
        w.WriteStartArray("subcomponents");
        foreach (var (purl, _) in entry.Affects)
        {
            w.WriteStartObject();
            w.WriteString("@id", purl);
            w.WriteEndObject();
        }

        w.WriteEndArray();
        w.WriteEndObject();
        w.WriteEndArray();
        w.WriteString("status", verdict.Status);
        if (verdict.OpenVexJustification is not null) w.WriteString("justification", verdict.OpenVexJustification);
        w.WriteString(verdict.Status == "not_affected" ? "impact_statement" : "status_notes", detail);
        if (verdict.Status == "affected")
        {
            // OpenVEX requires an action for every affected product.
            w.WriteString("action_statement", string.IsNullOrWhiteSpace(f.SuggestedVersion)
                ? "No fixed version is known. Replace the package or mitigate the vulnerability."
                : $"Upgrade to >= {TerminalText.Sanitize(f.SuggestedVersion)}");
        }

        w.WriteEndObject();
    }
}

internal static class VexLink
{
    /// <summary>The CycloneDX BOM-Link of the first version of an SBOM.</summary>
    public static string Document(string serial) => "urn:cdx:" + serial["urn:uuid:".Length..] + "/1";
}
