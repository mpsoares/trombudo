using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Infrastructure.Vex;

/// <summary>The application a statement is about.</summary>
/// <param name="Id">A BOM-Link to the application in its SBOM, else a generic purl.</param>
/// <param name="ComponentPrefix">Goes before a purl to name that component in the SBOM. Empty without an SBOM.</param>
public sealed record VexProduct(string Id, string ComponentPrefix)
{
    /// <param name="sbomSerialNumber">The <c>serialNumber</c> (<c>urn:uuid:...</c>) of the CycloneDX SBOM the portal made for the project.</param>
    public static VexProduct ForProject(string slug, string version, string? sbomSerialNumber) =>
        sbomSerialNumber is null
            ? new($"pkg:generic/{Uri.EscapeDataString(slug)}@{Uri.EscapeDataString(version)}", "")
            : InSbom(sbomSerialNumber, $"project:{slug}");

    /// <param name="rootRef">The <c>bom-ref</c> of the application in that SBOM.</param>
    public static VexProduct InSbom(string serialNumber, string rootRef) => new(Link(serialNumber) + rootRef, Link(serialNumber));

    private static string Link(string serialNumber) => $"urn:cdx:{serialNumber["urn:uuid:".Length..]}/1#";

    /// <summary>Null when the text is not a serial number of CycloneDX.</summary>
    public static string? ReadSerialNumber(string? text) =>
        text?.Trim() is { } t && t.StartsWith("urn:uuid:", StringComparison.OrdinalIgnoreCase) && Guid.TryParseExact(t["urn:uuid:".Length..], "D", out var id)
            ? $"urn:uuid:{id:D}"
            : null;
}

public sealed record VexStatement(
    VexProduct Product,
    string AdvisoryId,
    IReadOnlyCollection<string> Aliases,
    string Purl,
    FindingSeverity Severity,
    decimal? CvssScore,
    string? FixedVersion,
    VexVerdict Verdict,
    string Detail);

/// <summary>Everything a VEX document says. Both formats are written from it, so they agree.</summary>
/// <param name="Gaps">What was not checked, for a reader who takes a missing statement as "not affected". Null when nothing is missing.</param>
public sealed record VexDocument(
    string SubjectName,
    string? SubjectVersion,
    string? CompanyName,
    DateTimeOffset GeneratedAt,
    string? Gaps,
    IReadOnlyList<VexStatement> Statements)
{
    private const string Tool = "Tromba Portal";
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { WriteIndented = true };

    private string Timestamp => GeneratedAt.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);

    private IEnumerable<VexStatement> Sorted => Statements
        .OrderBy(s => s.Product.Id, StringComparer.Ordinal).ThenBy(s => s.AdvisoryId, StringComparer.Ordinal).ThenBy(s => s.Purl, StringComparer.Ordinal);

    /// <summary>CycloneDX 1.6 VEX: the statements without the components, which are in the SBOM.</summary>
    public string ToCycloneDx()
    {
        var subject = new Dictionary<string, object> { ["type"] = "application", ["name"] = SubjectName };
        if (SubjectVersion is not null) subject["version"] = SubjectVersion;
        var metadata = new Dictionary<string, object>
        {
            ["timestamp"] = Timestamp,
            ["tools"] = new { components = new[] { new { type = "application", name = Tool } } },
            ["component"] = subject
        };
        if (CompanyName is not null) metadata["manufacturer"] = new { name = CompanyName };
        if (Gaps is not null) metadata["properties"] = new[] { new { name = "tromba:vex-incomplete", value = Gaps } };

        return JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["$schema"] = "http://cyclonedx.org/schema/bom-1.6.schema.json",
            ["bomFormat"] = "CycloneDX",
            ["specVersion"] = "1.6",
            ["serialNumber"] = $"urn:uuid:{Guid.NewGuid()}",
            ["version"] = 1,
            ["metadata"] = metadata,
            ["vulnerabilities"] = Sorted.Select(Vulnerability)
        }, Json);
    }

    private static Dictionary<string, object> Vulnerability(VexStatement s)
    {
        var rating = new Dictionary<string, object> { ["severity"] = s.Severity.ToString().ToLowerInvariant() };
        if (s.CvssScore is { } score) rating["score"] = score;
        var analysis = new Dictionary<string, object> { ["state"] = s.Verdict.State, ["detail"] = s.Detail };
        if (s.Verdict.Justification is { } justification) analysis["justification"] = justification;
        if (s.Verdict.Response is { } response) analysis["response"] = new[] { response };
        var result = new Dictionary<string, object>
        {
            ["id"] = s.AdvisoryId,
            ["source"] = Source(s.AdvisoryId),
            ["ratings"] = new[] { rating },
            ["analysis"] = analysis,
            ["affects"] = new[] { new Dictionary<string, object> { ["ref"] = s.Product.ComponentPrefix + s.Purl } }
        };
        if (OtherIds(s) is { Length: > 0 } others) result["references"] = others.Select(id => new { id, source = Source(id) });
        if (!string.IsNullOrWhiteSpace(s.FixedVersion)) result["recommendation"] = $"Upgrade to {s.FixedVersion}";
        return result;
    }

    private static object Source(string advisoryId) => new
    {
        name = advisoryId.StartsWith("CVE-", StringComparison.OrdinalIgnoreCase) ? "NVD"
            : advisoryId.StartsWith("GHSA-", StringComparison.OrdinalIgnoreCase) ? "GitHub Advisories" : "OSV"
    };

    private static string[] OtherIds(VexStatement s) =>
        [.. s.Aliases.Where(a => !string.IsNullOrWhiteSpace(a) && a != s.AdvisoryId).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal)];

    /// <summary>OpenVEX 0.2.0. The application is the product, and the package is its subcomponent.</summary>
    public string ToOpenVex()
    {
        var timestamp = Timestamp;
        var document = new Dictionary<string, object>
        {
            ["@context"] = "https://openvex.dev/ns/v0.2.0",
            ["@id"] = "",
            ["author"] = CompanyName ?? Tool,
            ["timestamp"] = timestamp,
            ["version"] = 1,
            // OpenVEX has no other field for a remark about the whole document.
            ["tooling"] = Gaps is null ? Tool : $"{Tool} (incomplete: {Gaps})",
            ["statements"] = Sorted.Select(s => Statement(s, timestamp)).ToList()
        };
        // The same content gives the same ID.
        document["@id"] = $"urn:uuid:{new Guid(SHA256.HashData(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(document, Json))).AsSpan(0, 16))}";
        return JsonSerializer.Serialize(document, Json);
    }

    private static Dictionary<string, object> Statement(VexStatement s, string timestamp)
    {
        var vulnerability = new Dictionary<string, object> { ["name"] = s.AdvisoryId };
        if (OtherIds(s) is { Length: > 0 } others) vulnerability["aliases"] = others;
        var result = new Dictionary<string, object>
        {
            ["vulnerability"] = vulnerability,
            ["timestamp"] = timestamp,
            ["products"] = new[]
            {
                new Dictionary<string, object>
                {
                    ["@id"] = s.Product.Id,
                    ["subcomponents"] = new[] { new Dictionary<string, object> { ["@id"] = s.Purl } }
                }
            },
            ["status"] = s.Verdict.Status,
            [s.Verdict.Status == "not_affected" ? "impact_statement" : "status_notes"] = s.Detail
        };
        if (s.Verdict.OpenVexJustification is { } justification) result["justification"] = justification;
        if (s.Verdict.Status == "affected")
        {
            // OpenVEX requires an action for every affected product.
            result["action_statement"] = string.IsNullOrWhiteSpace(s.FixedVersion)
                ? "No fixed version is known. Replace the package or mitigate the vulnerability."
                : $"Upgrade to {s.FixedVersion}";
        }

        return result;
    }
}
