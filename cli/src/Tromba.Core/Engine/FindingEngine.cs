using Tromba.Advisory;
using Tromba.Model;
using Tromba.Text;
using Tromba.Versioning;

namespace Tromba.Engine;

public sealed record PackageExclusionRule(string Raw, string Ecosystem, string Pattern)
{
    /// <summary>Parses "nuget:Pattern" / "npm:pattern" (ecosystem prefix case-insensitive). Returns null when malformed.</summary>
    public static PackageExclusionRule? Parse(string raw)
    {
        var idx = raw.IndexOf(':', StringComparison.Ordinal);
        if (idx <= 0 || idx == raw.Length - 1)
        {
            return null;
        }

        var eco = raw[..idx].Trim().ToLowerInvariant() switch { "nuget" => Ecosystems.NuGet, "npm" => Ecosystems.Npm, _ => null };
        var pattern = raw[(idx + 1)..].Trim();
        return eco is null || pattern.Length == 0 ? null : new PackageExclusionRule(raw, eco, pattern);
    }
}

public static class FindingEngine
{
    private sealed class Cluster
    {
        public required string PrimaryId { get; init; }
        public required List<AdvisoryRecord> Records { get; init; }
        public required FindingAdvisory Advisory { get; init; }
        public required SeverityInfo Severity { get; init; }
    }

    /// <summary>Splits occurrences matching --exclude-package rules (dropped from queries, retained in coverage).</summary>
    public static (List<PackageOccurrence> Included, List<ExcludedPackageItem> Excluded) FilterExcludedPackages(
        IReadOnlyList<PackageOccurrence> occurrences, IReadOnlyList<PackageExclusionRule> rules)
    {
        var included = new List<PackageOccurrence>(occurrences.Count);
        var excluded = new List<ExcludedPackageItem>();
        foreach (var occ in occurrences)
        {
            var rule = rules.FirstOrDefault(r => r.Ecosystem == occ.Ecosystem && Glob.MatchPackage(r.Pattern, occ.Name, Ecosystems.IsCaseInsensitive(occ.Ecosystem)));
            if (rule is null)
            {
                included.Add(occ);
                continue;
            }

            excluded.Add(new ExcludedPackageItem
            {
                Ecosystem = occ.Ecosystem, Name = occ.Name, ResolvedVersion = occ.ResolvedVersion, Pattern = rule.Raw, ProjectPath = occ.ProjectPath, Context = occ.Context,
            });
        }

        excluded = excluded
            .OrderBy(e => e.Ecosystem, StringComparer.Ordinal).ThenBy(e => e.Name, StringComparer.Ordinal).ThenBy(e => e.ResolvedVersion, StringComparer.Ordinal)
            .ThenBy(e => e.ProjectPath, StringComparer.Ordinal).ThenBy(e => e.Context, StringComparer.Ordinal).ToList();
        return (included, excluded);
    }

    /// <summary>Removes findings whose id or any alias matches (case-insensitive); returns matched primary ids sorted.</summary>
    public static (List<Finding> Kept, List<string> ExcludedIds) ExcludeAdvisories(IReadOnlyList<Finding> findings, IReadOnlyList<string> ignoreIds)
    {
        var ignore = new HashSet<string>(ignoreIds.Select(i => i.Trim()).Where(i => i.Length > 0), StringComparer.OrdinalIgnoreCase);
        if (ignore.Count == 0)
        {
            return (findings.ToList(), []);
        }

        var kept = new List<Finding>();
        var matched = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var f in findings)
        {
            if (ignore.Contains(f.Advisory.Id) || f.Advisory.Aliases.Any(ignore.Contains))
            {
                matched.Add(f.Advisory.Id);
            }
            else
            {
                kept.Add(f);
            }
        }

        return (kept, [.. matched]);
    }

    /// <summary>
    /// One finding per (coordinate, advisory equivalence cluster). Clusters merge strictly on id/alias intersection
    /// (transitively, via union-find); never on summary similarity.
    /// </summary>
    public static List<Finding> BuildFindings(IReadOnlyList<PackageOccurrence> occurrences, QueryResult query)
    {
        if (occurrences.Count == 0 || query.Advisories.Count == 0)
        {
            return [];
        }

        var clusters = BuildClusters(query.Advisories);
        var occsByCoord = occurrences.GroupBy(o => o.Coordinate).ToDictionary(g => g.Key, g => g.ToList());

        var findingClusters = new Dictionary<(PackageCoordinate, string), Cluster>();
        foreach (var (coord, ids) in query.Matches)
        {
            if (!occsByCoord.ContainsKey(coord))
            {
                continue;
            }

            foreach (var id in ids)
            {
                if (clusters.TryGetValue(id, out var cl))
                {
                    findingClusters[(coord, cl.PrimaryId)] = cl;
                }
            }
        }

        var findings = new List<Finding>(findingClusters.Count);
        foreach (var ((coord, _), cl) in findingClusters)
        {
            var occs = occsByCoord[coord];
            var (locations, alias, depCtx, depPath) = BuildLocations(occs);
            var affected = cl.Records.SelectMany(r => r.Affected).Where(af => MatchesPackage(af, coord)).ToList();
            var (remediation, recommended, fixable) = ExtractRemediation(cl.Records, coord, affected);
            findings.Add(new Finding
            {
                Package = new FindingPackage
                {
                    Ecosystem = coord.Ecosystem,
                    Name = coord.Name,
                    ResolvedVersion = coord.ResolvedVersion,
                    LocalAlias = alias,
                    License = occs.Select(o => o.License).FirstOrDefault(l => !string.IsNullOrEmpty(l)),
                    LicenseTier = occs.FirstOrDefault(o => !string.IsNullOrEmpty(o.License))?.LicenseTier,
                },
                Locations = locations,
                DependencyContext = depCtx,
                DependencyPath = depPath,
                Advisory = cl.Advisory,
                Severity = cl.Severity,
                Remediation = remediation,
                RecommendedFix = recommended,
                UpgradeType = SemVer.ClassifyUpgrade(coord.ResolvedVersion, recommended),
                IsFixable = fixable,
                TestOnly = locations.Count > 0 && locations.All(l => l.IsTestProject),
                Limitations = BuildLimitations(cl, fixable),
                Affected = affected.Count > 0 ? affected : null,
            });
        }

        return FindingSorter.Sort(findings, "cvss");
    }

    private static Dictionary<string, Cluster> BuildClusters(Dictionary<string, AdvisoryRecord> advisories)
    {
        var ids = advisories.Keys.Order(StringComparer.Ordinal).ToArray();
        var parent = Enumerable.Range(0, ids.Length).ToArray();
        int Find(int x)
        {
            while (parent[x] != x)
            {
                parent[x] = parent[parent[x]];
                x = parent[x];
            }

            return x;
        }

        void Union(int a, int b)
        {
            int ra = Find(a), rb = Find(b);
            if (ra != rb)
            {
                if (ra < rb) parent[rb] = ra;
                else parent[ra] = rb;
            }
        }

        var owner = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < ids.Length; i++)
        {
            var rec = advisories[ids[i]];
            foreach (var ident in rec.Aliases.Prepend(rec.Id).Select(a => a.Trim()).Where(a => a.Length > 0))
            {
                if (owner.TryGetValue(ident, out var o)) Union(o, i);
                else owner[ident] = i;
            }
        }

        var result = new Dictionary<string, Cluster>(StringComparer.Ordinal);
        foreach (var group in Enumerable.Range(0, ids.Length).GroupBy(Find))
        {
            var members = group.Select(i => ids[i]).Order(StringComparer.Ordinal).ToList();
            var cl = Merge(members, members.Select(m => advisories[m]).ToList());
            foreach (var m in members)
            {
                result[m] = cl;
            }
        }

        return result;
    }

    private static Cluster Merge(List<string> memberIds, List<AdvisoryRecord> recs)
    {
        var primary = memberIds[0];
        var aliases = new SortedSet<string>(StringComparer.Ordinal);
        var refs = new HashSet<AdvisoryReference>();
        var sources = new SortedSet<string>(StringComparer.Ordinal);
        string summary = "";
        string? published = null, modified = null, retrieved = null;
        foreach (var r in recs)
        {
            if (r.Id != primary) aliases.Add(r.Id);
            foreach (var a in r.Aliases.Where(a => a.Length > 0 && a != primary)) aliases.Add(a);
            if (summary.Length == 0 && r.Summary.Length > 0) summary = r.Summary;
            if (!string.IsNullOrEmpty(r.Published) && (published is null || string.CompareOrdinal(r.Published, published) < 0)) published = r.Published;
            if (!string.IsNullOrEmpty(r.Modified) && (modified is null || string.CompareOrdinal(r.Modified, modified) > 0)) modified = r.Modified;
            if (!string.IsNullOrEmpty(r.RetrievedAt) && (retrieved is null || string.CompareOrdinal(r.RetrievedAt, retrieved) > 0)) retrieved = r.RetrievedAt;
            refs.UnionWith(r.References);
            if (!string.IsNullOrEmpty(r.DatabaseSource)) sources.Add(r.DatabaseSource);
            foreach (var af in r.Affected.Where(af => !string.IsNullOrEmpty(af.DatabaseSource))) sources.Add(af.DatabaseSource!);
        }

        return new Cluster
        {
            PrimaryId = primary,
            Records = recs,
            Advisory = new FindingAdvisory
            {
                Id = primary,
                Aliases = [.. aliases],
                Summary = summary,
                References = refs.OrderBy(r => r.Type ?? "", StringComparer.Ordinal).ThenBy(r => r.Url, StringComparer.Ordinal).ToList(),
                Published = published,
                Modified = modified,
                Sources = [.. sources],
                RetrievedAt = retrieved ?? "",
            },
            Severity = SeverityNormalizer.ResolveHighest(recs),
        };
    }

    private static (List<FindingLocation>, string?, FindingDependencyContext, List<string>?) BuildLocations(List<PackageOccurrence> occs)
    {
        var seen = new Dictionary<(string, string, string, string), FindingLocation>();
        foreach (var o in occs)
        {
            var key = (o.ProjectPath, o.Context, o.InventoryPath, o.LocalAlias ?? "");
            if (!seen.TryGetValue(key, out var loc))
            {
                seen[key] = new FindingLocation
                {
                    ProjectPath = o.ProjectPath,
                    Context = o.Context,
                    InventoryPath = o.InventoryPath,
                    LocalAlias = o.LocalAlias,
                    DependencyContext = o.DependencyContext,
                    IsDev = o.IsDev,
                    IsOptional = o.IsOptional,
                    IsTestProject = o.IsTestProject || TestProjectDetector.IsTestPath(o.ProjectPath),
                    DependencyPath = o.DependencyPath is { Count: > 0 } ? [.. o.DependencyPath] : null,
                };
                continue;
            }

            // direct > transitive > unknown; prod > dev-only; required > optional; keep the shortest chain.
            loc.IsTestProject |= o.IsTestProject;
            if (o.DependencyContext == DependencyRelationships.Direct)
            {
                loc.DependencyContext = DependencyRelationships.Direct;
                loc.DependencyPath = null;
            }
            else if (loc.DependencyContext == DependencyRelationships.Unknown && o.DependencyContext == DependencyRelationships.Transitive)
            {
                loc.DependencyContext = DependencyRelationships.Transitive;
            }

            if (loc.DependencyContext == DependencyRelationships.Transitive && o.DependencyPath is { Count: > 0 }
                && (loc.DependencyPath is not { Count: > 0 } || IsShorter(o.DependencyPath, loc.DependencyPath)))
            {
                loc.DependencyPath = [.. o.DependencyPath];
            }

            if (loc.IsDev is not null && o.IsDev == false) loc.IsDev = false;
            if (loc.IsOptional is not null && o.IsOptional == false) loc.IsOptional = false;
        }

        var locations = seen.Values
            .OrderBy(l => l.ProjectPath, StringComparer.Ordinal).ThenBy(l => l.Context, StringComparer.Ordinal)
            .ThenBy(l => l.InventoryPath, StringComparer.Ordinal).ThenBy(l => l.LocalAlias ?? "", StringComparer.Ordinal).ToList();
        var (ctx, path) = SummarizeContext(locations);
        return (locations, locations.Select(l => l.LocalAlias).FirstOrDefault(a => !string.IsNullOrEmpty(a)), ctx, path);
    }

    internal static (FindingDependencyContext, List<string>?) SummarizeContext(IReadOnlyList<FindingLocation> locations)
    {
        var rel = DependencyRelationships.Unknown;
        bool hasDev = false, allDev = true, hasOpt = false, allOpt = true;
        List<string>? best = null;
        foreach (var l in locations)
        {
            if (l.DependencyContext == DependencyRelationships.Direct) rel = DependencyRelationships.Direct;
            else if (rel == DependencyRelationships.Unknown && l.DependencyContext == DependencyRelationships.Transitive) rel = DependencyRelationships.Transitive;
            if (l.DependencyPath is { Count: > 0 } && (best is null || IsShorter(l.DependencyPath, best))) best = [.. l.DependencyPath];
            if (l.IsDev is { } d) { hasDev = true; allDev &= d; }
            if (l.IsOptional is { } op) { hasOpt = true; allOpt &= op; }
        }

        return (new FindingDependencyContext { Relationship = rel, IsDev = hasDev ? allDev : null, IsOptional = hasOpt ? allOpt : null }, best);
    }

    private static bool IsShorter(List<string> a, List<string> b)
    {
        if (a.Count != b.Count) return a.Count < b.Count;
        for (var i = 0; i < a.Count; i++)
        {
            var c = string.CompareOrdinal(a[i], b[i]);
            if (c != 0) return c < 0;
        }

        return false;
    }

    private static (List<RemediationCandidate>, string?, bool) ExtractRemediation(List<AdvisoryRecord> recs, PackageCoordinate coord, List<RawAffected> affected)
    {
        var seen = new Dictionary<(string, string, string), RemediationCandidate>();
        var installed = SemVer.Parse(coord.ResolvedVersion);
        foreach (var rec in recs)
        {
            foreach (var af in rec.Affected.Where(af => MatchesPackage(af, coord)))
            {
                foreach (var range in af.Ranges)
                {
                    foreach (var ev in range.Events)
                    {
                        var fixedV = ev.Fixed?.Trim();
                        if (!string.IsNullOrEmpty(fixedV) && !(installed.Valid && SemVer.Parse(fixedV) is { Valid: true } pf && SemVer.Compare(pf, installed) <= 0))
                        {
                            seen.TryAdd(("fixed", fixedV, range.Type), new RemediationCandidate { Type = "fixed", Version = fixedV, RangeType = NullIfEmpty(range.Type), AdvisoryId = rec.Id });
                        }

                        var last = ev.LastAffected?.Trim();
                        if (!string.IsNullOrEmpty(last))
                        {
                            seen.TryAdd(("last_affected", last, range.Type), new RemediationCandidate { Type = "last_affected", Version = last, RangeType = NullIfEmpty(range.Type), AdvisoryId = rec.Id });
                        }
                    }
                }
            }
        }

        var list = seen.Values.ToList();
        list.Sort((a, b) =>
        {
            var c = string.CompareOrdinal(a.Type, b.Type); // "fixed" < "last_affected"
            if (c != 0) return c;
            c = SemVer.Compare(a.Version, b.Version);
            if (c != 0) return c;
            c = string.CompareOrdinal(a.RangeType, b.RangeType);
            return c != 0 ? c : string.CompareOrdinal(a.AdvisoryId, b.AdvisoryId);
        });
        var fixedVersions = list
            .Where(c => c.Type == "fixed")
            .Select(c => c.Version)
            .Distinct(StringComparer.Ordinal)
            .Where(v => affected.Count == 0 || !OsvRanges.IsAffected(affected, v))
            .ToList();
        var recommended = SemVer.ChooseRecommendedFix(coord.ResolvedVersion, fixedVersions);
        return (list, recommended, fixedVersions.Count > 0);
    }

    private static bool MatchesPackage(RawAffected af, PackageCoordinate coord) =>
        (af.Ecosystem.Length == 0 || string.Equals(af.Ecosystem, coord.Ecosystem, StringComparison.OrdinalIgnoreCase))
        && af.PackageName.Length > 0
        && string.Equals(af.PackageName, coord.Name, Ecosystems.NameComparison(coord.Ecosystem));

    private static List<string> BuildLimitations(Cluster cl, bool fixable)
    {
        var lims = new List<string>();
        if (cl.Severity.Normalized == Severities.Unknown) lims.Add("Severity could not be determined from available advisory metadata (mapped to unknown).");
        if (cl.Advisory.Summary.Length == 0) lims.Add("Advisory record does not include a summary.");
        lims.Add(fixable
            ? "Published remediation candidates are sourced from advisory affected ranges; compatibility and transitive resolution are unverified."
            : "No published fixed version is listed in advisory affected ranges.");
        return lims;
    }

    private static string? NullIfEmpty(string s) => s.Length == 0 ? null : s;
}
