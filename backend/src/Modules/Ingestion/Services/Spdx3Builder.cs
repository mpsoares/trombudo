using System.Globalization;
using System.Text.Json;
using TrombaPortal.Infrastructure.Assessments;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;

namespace TrombaPortal.Modules.Ingestion.Services;

/// <summary>Writes one project's SBOM as SPDX 3.0.1 JSON-LD. Rules: <c>plan/specs/spdx3-export.md</c>.</summary>
public sealed class Spdx3Builder
{
    private const string CreationInfoId = "_:creationInfo";
    private const string NoAssertionElement = "https://spdx.org/rdf/3.0.1/terms/Core/NoAssertionElement";
    private const string NoneElement = "https://spdx.org/rdf/3.0.1/terms/Core/NoneElement";
    private const string NoAssertionLicense = "https://spdx.org/rdf/3.0.1/terms/ExpandedLicensing/NoAssertionLicense";

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { WriteIndented = true };

    private readonly Spdx3Source _source;
    private readonly string _namespace;
    private readonly SpdxLicenseExporter _licenses = new();
    private readonly List<Dictionary<string, object>> _sbomElements = [];
    private readonly Dictionary<string, string> _licenseIds = new(StringComparer.Ordinal);
    private int _relationships;

    private Spdx3Builder(Spdx3Source source)
    {
        _source = source;
        _namespace = $"https://tromba-portal.local/spdx/{Uri.EscapeDataString(source.Project.Slug)}/{Guid.NewGuid()}#";
    }

    public static string Build(Spdx3Source source, DateTimeOffset generatedAt) => new Spdx3Builder(source).Build(generatedAt);

    private string Build(DateTimeOffset generatedAt)
    {
        var project = _source.Project;
        var creator = Creator();
        var tool = Element("Tool", "tool");
        tool["name"] = "Tromba Portal";

        var root = Element("software_Package", "project");
        root["name"] = project.Name;
        root["software_packageVersion"] = ProjectVersion();
        root["software_primaryPurpose"] = "application";
        if (_source.Company is not null)
        {
            root["originatedBy"] = Refs(creator);
        }

        if (RepositoryAddress() is { } repository)
        {
            root["externalRef"] = new[]
            {
                new Dictionary<string, object> { ["type"] = "ExternalRef", ["externalRefType"] = "vcs", ["locator"] = new[] { repository } }
            };
        }

        _sbomElements.Add(root);
        var packages = _source.Packages.Select(AddPackage).ToList();
        AddProjectDependencies(root, packages);
        foreach (var (id, declared) in _licenses.Extracted)
        {
            var text = Element("simplelicensing_SimpleLicensingText", id);
            text["name"] = declared;
            text["simplelicensing_licenseText"] = SpdxLicenseExporter.MissingText(declared);
            _sbomElements.Add(text);
        }

        var sbom = Element("software_Sbom", "sbom");
        sbom["name"] = $"{project.Name} SBOM";
        sbom["profileConformance"] = Profiles;
        if (_source.BaselineScan?.Source == ScanSource.CI)
        {
            sbom["software_sbomType"] = new[] { "source" };
        }

        sbom["rootElement"] = Refs(root);
        sbom["element"] = Refs([.. _sbomElements]);

        var dataLicense = Element("simplelicensing_LicenseExpression", "data-license");
        dataLicense["simplelicensing_licenseExpression"] = "CC0-1.0";
        dataLicense["simplelicensing_licenseListVersion"] = SpdxLicenseExporter.ListVersion;

        var document = Element("SpdxDocument", "document");
        document["name"] = $"{project.Name} SBOM";
        document["comment"] = "Lists what the package managers of the project declare. Code that was copied into the project is not included.";
        document["profileConformance"] = Profiles;
        document["dataLicense"] = Id(dataLicense);
        document["rootElement"] = Refs(sbom);
        document["element"] = Refs(sbom, creator, tool, dataLicense);

        var creationInfo = new Dictionary<string, object>
        {
            ["type"] = "CreationInfo",
            ["@id"] = CreationInfoId,
            ["specVersion"] = "3.0.1",
            ["created"] = generatedAt.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture),
            ["createdBy"] = Refs(creator),
            ["createdUsing"] = Refs(tool)
        };

        return JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["@context"] = "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
            ["@graph"] = new[] { creationInfo, document, sbom, creator, tool, dataLicense }.Concat(_sbomElements)
        }, Json);
    }

    private static string[] Profiles => ["core", "software", "simpleLicensing"];

    private Dictionary<string, object> Creator()
    {
        if (_source.Company is not { } company)
        {
            var portal = Element("SoftwareAgent", "creator");
            portal["name"] = "Tromba Portal";
            return portal;
        }

        var organization = Element("Organization", "creator");
        organization["name"] = company.Name;
        organization["externalIdentifier"] = new[]
        {
            company.ContactEmail is { } email ? Identifier("email", email) : Identifier("urlScheme", company.Website!)
        };
        return organization;
    }

    /// <summary>The scanned commit, else the default branch. An SBOM import without a commit has a made-up one.</summary>
    private string ProjectVersion()
    {
        var scan = _source.BaselineScan;
        var commit = scan?.SourceRevision ?? scan?.CommitSha;
        return string.IsNullOrWhiteSpace(commit) || (scan!.Source == ScanSource.SbomImport && commit.StartsWith("sbom-", StringComparison.Ordinal))
            ? _source.Project.DefaultBranch
            : commit;
    }

    /// <summary>Without a user name, which Azure DevOps puts into its clone addresses. Null for <c>git@host:path</c>.</summary>
    private string? RepositoryAddress() =>
        Uri.TryCreate(_source.Project.RepositoryUrl, UriKind.Absolute, out var url) && url.Scheme is "http" or "https"
            ? url.GetComponents(UriComponents.AbsoluteUri & ~UriComponents.UserInfo, UriFormat.UriEscaped)
            : null;

    private (Spdx3Package Package, Dictionary<string, object> Element) AddPackage(Spdx3Package package, int index)
    {
        var purl = ComplianceReportBuilder.BuildPurl(package.Ecosystem, package.Name, package.Version);
        var element = Element("software_Package", $"package-{index + 1}");
        element["name"] = package.Name;
        element["software_packageVersion"] = package.Version;
        element["software_primaryPurpose"] = "library";
        element["software_packageUrl"] = purl;
        element["externalIdentifier"] = new[] { Identifier("packageUrl", purl) };
        if (package.IsTransitive)
        {
            element["comment"] = "Indirect dependency. Which package brings it in is not known.";
        }

        if (package.Hashes.Count > 0)
        {
            element["verifiedUsing"] = package.Hashes.Select(h =>
            {
                var (algorithm, content) = AssessmentRules.SplitHash(h);
                return new Dictionary<string, object>
                {
                    ["type"] = "Hash",
                    ["algorithm"] = algorithm.Replace("-", "", StringComparison.Ordinal).ToLowerInvariant(),
                    ["hashValue"] = content
                };
            }).ToList();
        }

        _sbomElements.Add(element);
        AddRelationship(element, "dependsOn", [NoAssertionElement], "noAssertion");
        AddLicense(element, "hasConcludedLicense", package.Concluded, package);
        AddLicense(element, "hasDeclaredLicense", package.Declared, package);
        return (package, element);
    }

    /// <summary>One relationship for each way of use, because the scope is a property of the relationship.</summary>
    private void AddProjectDependencies(
        Dictionary<string, object> root, List<(Spdx3Package Package, Dictionary<string, object> Element)> packages)
    {
        var completeness = _source.Completeness;
        var direct = packages.Where(p => !p.Package.IsTransitive).ToList();
        if (direct.Count == 0)
        {
            // Indirect packages without a direct one cannot be all there is.
            var none = completeness == "complete" && packages.Count == 0;
            AddRelationship(root, "dependsOn", [none ? NoneElement : NoAssertionElement],
                completeness == "complete" && !none ? "noAssertion" : completeness);
            return;
        }

        foreach (var group in direct.GroupBy(p => Scope(p.Package)))
        {
            AddRelationship(root, "dependsOn", group.Select(p => Id(p.Element)).ToArray(), completeness, group.Key);
        }
    }

    private static string? Scope(Spdx3Package package) => package switch
    {
        { IsTestProject: true } => "test",
        { IsDev: true } => "development",
        { IsDev: false } => "runtime",
        _ => null
    };

    private void AddLicense(Dictionary<string, object> element, string type, string? license, Spdx3Package package)
    {
        if (EffectiveLicense.IsMissing(license))
        {
            AddRelationship(element, type, [NoAssertionLicense], "noAssertion");
            return;
        }

        var expression = _licenses.Convert(license, package.Name, package.Version);
        if (!_licenseIds.TryGetValue(expression, out var id))
        {
            var info = Element("simplelicensing_LicenseExpression", $"license-{_licenseIds.Count + 1}");
            info["simplelicensing_licenseExpression"] = expression;
            info["simplelicensing_licenseListVersion"] = SpdxLicenseExporter.ListVersion;
            var references = SpdxLicenseExporter.ReferencesIn(expression);
            if (references.Count > 0)
            {
                info["simplelicensing_customIdToUri"] = references.Select(r => new Dictionary<string, object>
                {
                    ["type"] = "DictionaryEntry",
                    ["key"] = r,
                    ["value"] = _namespace + r
                }).ToList();
            }

            _sbomElements.Add(info);
            _licenseIds[expression] = id = Id(info);
        }

        AddRelationship(element, type, [id], "complete");
    }

    private void AddRelationship(Dictionary<string, object> from, string type, string[] to, string completeness, string? scope = null)
    {
        var relationship = Element(scope is null ? "Relationship" : "LifecycleScopedRelationship", $"relationship-{++_relationships}");
        relationship["relationshipType"] = type;
        relationship["from"] = Id(from);
        relationship["to"] = to;
        relationship["completeness"] = completeness;
        if (scope is not null)
        {
            relationship["scope"] = scope;
        }

        _sbomElements.Add(relationship);
    }

    private Dictionary<string, object> Element(string type, string id) => new()
    {
        ["type"] = type,
        ["spdxId"] = _namespace + id,
        ["creationInfo"] = CreationInfoId
    };

    private static Dictionary<string, object> Identifier(string type, string value) =>
        new() { ["type"] = "ExternalIdentifier", ["externalIdentifierType"] = type, ["identifier"] = value };

    private static string Id(Dictionary<string, object> element) => (string)element["spdxId"];

    private static string[] Refs(params Dictionary<string, object>[] elements) => elements.Select(Id).ToArray();
}
