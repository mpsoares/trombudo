using System.Globalization;
using System.Text.Json;
using TrombaPortal.Infrastructure.Assessments;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Packages;

namespace TrombaPortal.Modules.Ingestion.Services;

/// <summary>Writes one project's SBOM as CycloneDX 1.6 JSON. Rules: <c>plan/specs/cyclonedx-16-export.md</c>.</summary>
public static class CycloneDxBuilder
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { WriteIndented = true };

    public static string Build(SbomSource source, DateTimeOffset generatedAt)
    {
        var rootRef = $"project:{source.Project.Slug}";
        var components = source.Packages.Select(Component).ToList();

        // CycloneDX allows no null values, so optional parts are only added when there is something to say.
        var metadata = new Dictionary<string, object>
        {
            ["timestamp"] = generatedAt.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture),
            ["tools"] = new { components = new[] { new { type = "application", name = "Tromba Portal" } } }
        };
        if (source.BaselineScan?.Source == ScanSource.CI)
        {
            metadata["lifecycles"] = new[] { new { phase = "pre-build" } };
        }

        var subject = new Dictionary<string, object>
        {
            ["type"] = "application",
            ["bom-ref"] = rootRef,
            ["name"] = source.Project.Name,
            ["version"] = source.ProjectVersion
        };
        if (Manufacturer(source.Company) is { } manufacturer)
        {
            metadata["manufacturer"] = manufacturer;
            subject["manufacturer"] = manufacturer;
        }

        if (source.RepositoryAddress is { } repository)
        {
            subject["externalReferences"] = new[] { new { type = "vcs", url = repository } };
        }

        metadata["component"] = subject;
        if (AssessmentProperties(source) is { Count: > 0 } properties)
        {
            metadata["properties"] = properties;
        }

        var compositions = new List<object>
        {
            new { aggregate = source.Completeness == SbomSource.NotKnown ? "unknown" : source.Completeness, dependencies = new[] { rootRef } }
        };
        if (components.Count > 0)
        {
            // An empty entry in "dependencies" would claim that a package has none. Theirs are not stored.
            compositions.Add(new { aggregate = "unknown", dependencies = components.Select(c => c["bom-ref"]) });
        }

        return JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["$schema"] = "http://cyclonedx.org/schema/bom-1.6.schema.json",
            ["bomFormat"] = "CycloneDX",
            ["specVersion"] = "1.6",
            ["serialNumber"] = $"urn:uuid:{Guid.NewGuid()}",
            ["version"] = 1,
            ["metadata"] = metadata,
            ["components"] = components,
            ["dependencies"] = new[]
            {
                new Dictionary<string, object>
                {
                    ["ref"] = rootRef,
                    ["dependsOn"] = source.Packages.Where(p => !p.IsTransitive).Select(Purl)
                }
            },
            ["compositions"] = compositions
        }, Json);
    }

    private static string Purl(SbomPackage p) => PackageUrl.Build(p.Ecosystem, p.Name, p.Version);

    private static object? Manufacturer(CompanyProfile? company) =>
        company is null ? null
        : company.ContactEmail is { } email ? new { name = company.Name, contact = new[] { new { email } } }
        : new { name = company.Name, url = new[] { company.Website } };

    private static Dictionary<string, object> Component(SbomPackage p)
    {
        var purl = Purl(p);
        var scope = AssessmentRules.Classify(p.IsDev, p.IsTestProject);
        var component = new Dictionary<string, object>
        {
            ["type"] = "library",
            ["bom-ref"] = purl,
            ["name"] = p.Name,
            ["version"] = p.Version,
            ["purl"] = purl,
            // Build-time and test-only packages are not part of what ships, so they are "optional". An unclassified package
            // stays "required".
            ["scope"] = scope == DependencyScope.Production ? "required" : "optional"
        };
        if (p.Hashes.Count > 0)
        {
            // CycloneDX names the algorithms exactly as the portal stores them.
            component["hashes"] = p.Hashes.Select(AssessmentRules.SplitHash).Select(h => new { alg = h.Algorithm, content = h.Content });
        }

        // Only the concluded license: CycloneDX 1.6 cannot hold two expressions, and a tool may read two entries as both applying.
        if (SpdxLicenseExporter.ToCycloneDx(p.Concluded) is { } license)
        {
            component["licenses"] = new[] { license };
        }

        var properties = new List<object>
        {
            Property("ecosystem", p.Ecosystem),
            Property("relationship", p.IsTransitive ? "transitive" : "direct"),
            Property("dependency-scope", scope.ToString().ToLowerInvariant())
        };
        if (p.IsExcluded)
        {
            properties.Add(Property("excluded", "true"));
        }

        if (p.Declared is not null)
        {
            properties.Add(Property("license-declared", p.Declared));
        }

        component["properties"] = properties;
        return component;
    }

    /// <summary>
    /// What the assessment behind this inventory said about itself. A BOM built on a partial or failed assessment says so, so
    /// nobody mistakes a missing component for an absent one.
    /// </summary>
    private static List<object> AssessmentProperties(SbomSource source)
    {
        var project = source.Project;
        var properties = new List<object>();
        if (project.BaselineAssessmentStatus is { } status)
        {
            properties.Add(Property("assessment-status", status.ToString().ToLowerInvariant()));
        }

        if (project.BaselineReportView is { } view)
        {
            properties.Add(Property("report-view", view));
        }

        if (source.BaselineScan?.AssessmentId is { } assessmentId)
        {
            properties.Add(Property("assessment-id", assessmentId));
        }

        if (source.BaselineScan?.SourceRevision is { } revision)
        {
            properties.Add(Property("source-revision", revision));
        }

        if (AssessmentRules.IsIncomplete(project.BaselineAssessmentStatus, project.BaselineReportView))
        {
            properties.Add(Property("inventory-incomplete", "true"));
        }

        return properties;
    }

    private static object Property(string name, string value) => new { name = $"tromba:{name}", value };
}
