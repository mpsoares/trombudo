using Tromba.Engine;
using Tromba.Model;

namespace Tromba.Render;

/// <summary>One resolved package version in an SBOM.</summary>
internal sealed class SbomComponent
{
    public required string Purl { get; init; }
    public required string Eco { get; init; }
    public required string Name { get; init; }
    public required string Version { get; init; }
    public bool Direct { get; set; }
    public bool AllOptional { get; set; } = true;
    public bool HasOptional { get; set; }
    public bool AllDev { get; set; } = true;
    public bool HasDev { get; set; }
    public LicenseInventoryItem? Inventory { get; init; }
    public string? License { get; set; }
    public string? Tier { get; set; }
    public HashSet<ComponentHash> Hashes { get; } = [];
    /// <summary>purls of the components this one depends on.</summary>
    public SortedSet<string> DependsOn { get; } = new(StringComparer.Ordinal);

    public IEnumerable<ComponentHash> SortedHashes =>
        Hashes.OrderBy(x => x.Algorithm, StringComparer.Ordinal).ThenBy(x => x.Content, StringComparer.Ordinal);
}

/// <summary>Every resolved component with its edges. All SBOM formats are written from it, so they list the same packages.</summary>
internal sealed class SbomGraph
{
    private readonly Dictionary<(string, string, string), LicenseInventoryItem> _inventory;

    /// <summary>By purl, in ordinal order.</summary>
    public SortedDictionary<string, SbomComponent> Components { get; } = new(StringComparer.Ordinal);
    public string RootName { get; }
    /// <summary>How much of the dependencies the SBOM lists, in SPDX 3 words: complete, incomplete or noAssertion.</summary>
    public string Completeness { get; }

    public SbomGraph(AssessmentReport r, IReadOnlyList<PackageOccurrence> occurrences)
    {
        // Preserve the inventory's display casing for every reference to the same component.
        _inventory = (r.Licenses?.Packages ?? []).ToDictionary(p => LicenseInventory.Identity(p.Ecosystem, p.Name, p.ResolvedVersion));
        RootName = ReportText.ScopeTitle(r.Metadata.TargetPath) is { Length: > 0 } t ? t : "project";
        Completeness = CompletenessOf(r);

        var lookup = new Dictionary<string, string>(StringComparer.Ordinal);
        var children = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
        foreach (var o in occurrences)
        {
            var item = _inventory.GetValueOrDefault(LicenseInventory.Identity(o.Ecosystem, o.Name, o.ResolvedVersion));
            var name = item?.Name ?? o.Name;
            var purl = CycloneDxRenderer.Purl(o.Ecosystem, name, o.ResolvedVersion);
            if (!Components.TryGetValue(purl, out var a))
            {
                Components[purl] = a = new SbomComponent
                {
                    Purl = purl, Eco = o.Ecosystem, Name = name, Version = o.ResolvedVersion,
                    Inventory = item, License = item?.License, Tier = item?.Tier,
                };
                children[purl] = new HashSet<string>(StringComparer.Ordinal);
            }

            a.Direct |= o.DependencyContext == DependencyRelationships.Direct;
            if (o.IsOptional is { } opt) { a.HasOptional = true; a.AllOptional &= opt; } else a.AllOptional = false;
            if (o.IsDev is { } dev) { a.HasDev = true; a.AllDev &= dev; } else a.AllDev = false;
            var lic = (o.License ?? o.RawLicense)?.Trim();
            if (a.License is null && !string.IsNullOrEmpty(lic)) a.License = lic;
            if (a.Tier is null && !string.IsNullOrEmpty(o.LicenseTier)) a.Tier = o.LicenseTier;
            lookup[Key(o.Ecosystem, o.Name, o.ResolvedVersion)] = purl;
            foreach (var h in o.Hashes ?? []) a.Hashes.Add(h);
            children[purl].UnionWith(o.Dependencies ?? []);
        }

        foreach (var (purl, a) in Components)
        {
            foreach (var child in children[purl])
            {
                var at = child.LastIndexOf('@');
                if (at <= 0 || at == child.Length - 1) continue;
                if (lookup.TryGetValue(Key(a.Eco, child[..at], child[(at + 1)..]), out var cref) && cref != purl) a.DependsOn.Add(cref);
            }
        }
    }

    /// <summary>The purl used for a package everywhere in the SBOM.</summary>
    public string Ref(string eco, string name, string version) =>
        CycloneDxRenderer.Purl(eco, _inventory.GetValueOrDefault(LicenseInventory.Identity(eco, name, version))?.Name ?? name, version);

    private static string Key(string eco, string name, string ver) =>
        eco + "|" + (eco == Ecosystems.NuGet ? name.ToLowerInvariant() : name) + "@" + ver.ToLowerInvariant();

    private static string CompletenessOf(AssessmentReport r)
    {
        var options = r.Metadata.EffectiveOptions;
        if (r.AssessmentStatus != AssessmentStatuses.Complete || options is { ExcludePaths.Count: > 0 } || options is { Ecosystem: not "all" })
        {
            return "incomplete";
        }

        return r.Metadata.ReportView is null or { Kind: "full" } ? "complete" : "noAssertion";
    }
}
