using Tromba.Advisory;
using Tromba.Engine;
using Tromba.Model;
using Tromba.Render;

namespace Tromba.Tests.Unit;

public class FindingEngineTests
{
    private static PackageOccurrence Occ(string name, string version, string project = "a/App.csproj", string rel = DependencyRelationships.Direct, string eco = Ecosystems.NuGet,
        bool? dev = null, bool test = false, List<string>? path = null, string ctx = "net8.0") => new()
    {
        Ecosystem = eco, Name = name, ResolvedVersion = version, ProjectPath = project, Context = ctx, InventoryPath = project + ".lock",
        DependencyContext = rel, IsDev = dev, IsTestProject = test, DependencyPath = path,
    };

    private static AdvisoryRecord Rec(string id, string pkg, string[]? aliases = null, string? fixedV = null, string? cvss = null, string summary = "s", string eco = Ecosystems.NuGet) => new()
    {
        Id = id,
        Aliases = [.. aliases ?? []],
        Summary = summary,
        Severity = cvss is null ? [] : [new RawSeverity("CVSS_V3", cvss, id)],
        Affected = [new RawAffected
        {
            Ecosystem = eco, PackageName = pkg,
            Ranges = [new RawRange("ECOSYSTEM", fixedV is null ? [new RawRangeEvent("0", null, null, null)] : [new RawRangeEvent("0", null, null, null), new RawRangeEvent(null, fixedV, null, null)])],
        }],
        RetrievedAt = "2026-01-01T00:00:00Z",
    };

    private static QueryResult Query(PackageCoordinate coord, params AdvisoryRecord[] recs)
    {
        var q = new QueryResult();
        q.Matches[coord] = recs.Select(r => r.Id).Order(StringComparer.Ordinal).ToList();
        foreach (var r in recs) q.Advisories[r.Id] = r;
        return q;
    }

    [Fact]
    public void Transitive_alias_links_merge_into_one_finding_but_summary_similarity_does_not()
    {
        var occ = Occ("Pkg", "1.0.0");
        var a = Rec("GHSA-a", "Pkg", ["CVE-1"]);
        var b = Rec("OSV-b", "Pkg", ["CVE-1", "CVE-2"]);
        var c = Rec("ZZZ-c", "Pkg", ["cve-2"]); // case-insensitive alias link via B
        var d = Rec("GHSA-d", "Pkg", summary: "s");  // same summary, no link
        var findings = FindingEngine.BuildFindings([occ], Query(occ.Coordinate, a, b, c, d));
        Assert.Equal(2, findings.Count);
        var merged = findings.Single(f => f.Advisory.Id == "GHSA-a");
        Assert.Equal(["CVE-1", "CVE-2", "OSV-b", "ZZZ-c", "cve-2"], merged.Advisory.Aliases);
    }

    [Fact]
    public void Merged_cluster_takes_earliest_published_latest_modified_and_union_of_sources()
    {
        var occ = Occ("Pkg", "1.0.0");
        var a = Rec("A", "Pkg", ["CVE-9"]);
        a.Published = "2024-02-01T00:00:00Z"; a.Modified = "2024-02-01T00:00:00Z"; a.DatabaseSource = "src-a";
        var b = Rec("B", "Pkg", ["CVE-9"]);
        b.Published = "2024-01-01T00:00:00Z"; b.Modified = "2024-03-01T00:00:00Z"; b.DatabaseSource = "src-b";
        var f = Assert.Single(FindingEngine.BuildFindings([occ], Query(occ.Coordinate, a, b)));
        Assert.Equal("2024-01-01T00:00:00Z", f.Advisory.Published);
        Assert.Equal("2024-03-01T00:00:00Z", f.Advisory.Modified);
        Assert.Equal(["src-a", "src-b"], f.Advisory.Sources);
    }

    [Fact]
    public void Remediation_omits_fixes_at_or_below_installed_and_recommends_same_major()
    {
        var occ = Occ("Pkg", "7.0.3");
        var rec = Rec("A", "Pkg");
        rec.Affected = [new RawAffected
        {
            Ecosystem = "NuGet", PackageName = "pkg",
            Ranges =
            [
                new RawRange("ECOSYSTEM", [new RawRangeEvent("6.0.0", null, null, null), new RawRangeEvent(null, "6.0.7", null, null)]),
                new RawRange("ECOSYSTEM", [new RawRangeEvent("7.0.0", null, null, null), new RawRangeEvent(null, "7.0.5", null, null)]),
                new RawRange("ECOSYSTEM", [new RawRangeEvent("8.0.0", null, null, null), new RawRangeEvent(null, null, "8.0.1", null)]),
            ],
        }];
        var f = Assert.Single(FindingEngine.BuildFindings([occ], Query(occ.Coordinate, rec)));
        Assert.Equal(["fixed:7.0.5", "last_affected:8.0.1"], f.Remediation.Select(r => $"{r.Type}:{r.Version}"));
        Assert.Equal("7.0.5", f.RecommendedFix);
        Assert.Equal("patch", f.UpgradeType);
        Assert.True(f.IsFixable);
    }

    [Fact]
    public void Unknown_severity_missing_summary_and_no_fix_produce_limitations()
    {
        var occ = Occ("Pkg", "1.0.0");
        var f = Assert.Single(FindingEngine.BuildFindings([occ], Query(occ.Coordinate, Rec("A", "Pkg", summary: ""))));
        Assert.Equal(Severities.Unknown, f.Severity.Normalized);
        Assert.False(f.IsFixable);
        Assert.Equal(3, f.Limitations.Count);
    }

    [Fact]
    public void Locations_dedupe_and_prefer_direct_prod_and_shortest_chain()
    {
        var p1 = Occ("Pkg", "1.0.0", rel: DependencyRelationships.Transitive, eco: Ecosystems.Npm, dev: true, path: ["root", "x@1", "y@1", "Pkg@1.0.0"], ctx: ".");
        var p2 = Occ("Pkg", "1.0.0", rel: DependencyRelationships.Transitive, eco: Ecosystems.Npm, dev: false, path: ["root", "z@1", "Pkg@1.0.0"], ctx: ".");
        var t = Occ("Pkg", "1.0.0", project: "tests/Unit.Tests/package.json", rel: DependencyRelationships.Direct, eco: Ecosystems.Npm, dev: true, ctx: ".");
        var f = Assert.Single(FindingEngine.BuildFindings([p1, p2, t], Query(p1.Coordinate, Rec("A", "Pkg", eco: Ecosystems.Npm))));
        Assert.Equal(2, f.Locations.Count);
        var prod = f.Locations[0];
        Assert.Equal(["root", "z@1", "Pkg@1.0.0"], prod.DependencyPath);
        Assert.False(prod.IsDev);
        Assert.True(f.Locations[1].IsTestProject); // path heuristic
        Assert.Equal(DependencyRelationships.Direct, f.DependencyContext.Relationship);
        Assert.False(f.DependencyContext.IsDev);
        Assert.False(f.TestOnly);

        var filtered = FindingFilter.Apply([f], new FilterOptions { ExcludeTestProjects = true });
        var g = Assert.Single(filtered);
        Assert.Single(g.Locations);
        Assert.Equal(DependencyRelationships.Transitive, g.DependencyContext.Relationship);
        Assert.Equal(2, f.Locations.Count); // original untouched
    }

    [Fact]
    public void Exclude_package_and_exclude_advisory()
    {
        var occs = new[] { Occ("Microsoft.Foo", "1.0.0"), Occ("lodash", "1.0.0", eco: Ecosystems.Npm), Occ("Lodash", "1.0.0", eco: Ecosystems.Npm) };
        var rules = new[] { PackageExclusionRule.Parse("nuget:microsoft.*")!, PackageExclusionRule.Parse("npm:lodash")! };
        var (included, excluded) = FindingEngine.FilterExcludedPackages(occs, rules);
        Assert.Equal(["Lodash"], included.Select(o => o.Name));
        Assert.Equal(["Microsoft.Foo", "lodash"], excluded.Select(e => e.Name));
        Assert.Null(PackageExclusionRule.Parse("pypi:x"));
        Assert.Null(PackageExclusionRule.Parse("nuget:"));

        var occ = Occ("Pkg", "1.0.0");
        var findings = FindingEngine.BuildFindings([occ], Query(occ.Coordinate, Rec("GHSA-1", "Pkg", ["CVE-2020-1"]), Rec("GHSA-2", "Pkg")));
        var (kept, ids) = FindingEngine.ExcludeAdvisories(findings, ["cve-2020-1"]);
        Assert.Equal(["GHSA-2"], kept.Select(f => f.Advisory.Id));
        Assert.Equal(["GHSA-1"], ids);
    }

    private static Finding F(string sev, double? score, bool fixable = true, string? upgrade = "patch", bool? dev = false, string rel = DependencyRelationships.Direct, string name = "P", string id = "A") => new()
    {
        Package = new FindingPackage { Ecosystem = Ecosystems.NuGet, Name = name, ResolvedVersion = "1.0.0" },
        DependencyContext = new FindingDependencyContext { Relationship = rel, IsDev = dev },
        Advisory = new FindingAdvisory { Id = id },
        Severity = new SeverityInfo { Normalized = sev, RawScore = score },
        IsFixable = fixable,
        UpgradeType = fixable ? upgrade : null,
    };

    [Fact]
    public void Policy_records_overlapping_rules_without_double_counting_findings()
    {
        var high = F(Severities.High, 7.5);
        high.ThreatIntel = new ThreatIntel { KnownExploited = true, EpssScore = 0.9 };
        var dev = F(Severities.Critical, 9.8, dev: true);
        var decision = PolicyEvaluator.Decide(AssessmentStatuses.Complete, [high, dev], new CoverageSummary(),
            new PolicyOptions { FailOnKev = true, FailOnEpss = 0.5, IgnoreDevInPolicy = true }, [], 2, 1);
        Assert.Equal(PolicyStatuses.Fail, decision.Status);
        Assert.Equal(1, decision.BlockingFindings);
        Assert.Equal(2, decision.InputFindings);
        Assert.Equal(["dev", "epss", "health", "kev", "license", "severity"], decision.Reasons.Select(r => r.Code));
        Assert.Contains(decision.Reasons, r => r.Code == "dev" && r.Effect == "exclude");
        Assert.Contains(decision.Reasons, r => r.Code == "license" && r.Count == 2);
        var failed = PolicyEvaluator.Decide(AssessmentStatuses.Failed, [high], new CoverageSummary(), new PolicyOptions(), [], 1, 1);
        Assert.Equal(PolicyStatuses.NotEvaluated, failed.Status);
        Assert.Equal("unavailable", Assert.Single(failed.Reasons).Effect);
    }

    [Fact]
    public void Policy_thresholds_unknown_fixable_dev_and_coverage_gates()
    {
        var cov = new CoverageSummary();
        var high = F(Severities.High, 7.5);
        Assert.Equal(PolicyStatuses.Fail, PolicyEvaluator.Evaluate(AssessmentStatuses.Complete, [high], cov, new PolicyOptions()));
        Assert.Equal(PolicyStatuses.Pass, PolicyEvaluator.Evaluate(AssessmentStatuses.Complete, [high], cov, new PolicyOptions { FailOn = "critical" }));
        Assert.Equal(PolicyStatuses.Pass, PolicyEvaluator.Evaluate(AssessmentStatuses.Complete, [high], cov, new PolicyOptions { FailOn = "none" }));
        Assert.Equal(PolicyStatuses.NotEvaluated, PolicyEvaluator.Evaluate(AssessmentStatuses.Failed, [high], cov, new PolicyOptions()));

        var unknown = F(Severities.Unknown, null);
        Assert.Equal(PolicyStatuses.Pass, PolicyEvaluator.Evaluate(AssessmentStatuses.Complete, [unknown], cov, new PolicyOptions { FailOn = "low" }));
        Assert.Equal(PolicyStatuses.Fail, PolicyEvaluator.Evaluate(AssessmentStatuses.Complete, [unknown], cov, new PolicyOptions { FailOnUnknown = true }));

        var unfixable = F(Severities.Critical, 9.8, fixable: false);
        Assert.Equal(PolicyStatuses.Pass, PolicyEvaluator.Evaluate(AssessmentStatuses.Complete, [unfixable], cov, new PolicyOptions { FailOnFixableOnly = true }));

        var dev = F(Severities.Critical, 9.8, dev: true);
        Assert.Equal(PolicyStatuses.Pass, PolicyEvaluator.Evaluate(AssessmentStatuses.Complete, [dev], cov, new PolicyOptions { IgnoreDevInPolicy = true }));

        var gaps = new CoverageSummary { Discovered = 4, Assessed = 3, Unassessed = 1 };
        gaps.RecomputePercent();
        Assert.Equal(75.0, gaps.CoveragePercent);
        Assert.Equal(PolicyStatuses.Fail, PolicyEvaluator.Evaluate(AssessmentStatuses.Complete, [], gaps, new PolicyOptions { FailOnUnassessed = true }));
        Assert.Equal(PolicyStatuses.Fail, PolicyEvaluator.Evaluate(AssessmentStatuses.Complete, [], gaps, new PolicyOptions { MinCoverage = 80 }));
        Assert.Equal(PolicyStatuses.Pass, PolicyEvaluator.Evaluate(AssessmentStatuses.Complete, [], gaps, new PolicyOptions { MinCoverage = 75 }));
    }

    [Fact]
    public void Exit_code_precedence_operational_beats_policy()
    {
        Assert.Equal(0, ExitCodes.Compute(AssessmentStatuses.Complete, PolicyStatuses.Pass));
        Assert.Equal(1, ExitCodes.Compute(AssessmentStatuses.Complete, PolicyStatuses.Fail));
        Assert.Equal(2, ExitCodes.Compute(AssessmentStatuses.Partial, PolicyStatuses.Fail));
        Assert.Equal(2, ExitCodes.Compute(AssessmentStatuses.Partial, PolicyStatuses.Pass));
        Assert.Equal(2, ExitCodes.Compute(AssessmentStatuses.Failed, PolicyStatuses.NotEvaluated));
    }

    [Fact]
    public void Filters_and_sort_modes_are_deterministic()
    {
        var list = new List<Finding>
        {
            F(Severities.High, 7.1, name: "b"),
            F(Severities.High, 8.8, name: "z", fixable: false),
            F(Severities.Critical, null, name: "a", upgrade: "major"),
            F(Severities.Unknown, null, name: "c", dev: true, rel: DependencyRelationships.Transitive),
            F(Severities.Low, 2.0, name: "a", id: "B", upgrade: "minor"),
        };
        Assert.Equal(["a", "z", "b", "a", "c"], FindingSorter.Sort(list, "cvss").Select(f => f.Package.Name));
        Assert.Equal(["a", "b", "z", "a", "c"], FindingSorter.Sort(list, "severity").Select(f => f.Package.Name));
        Assert.Equal(["a:A", "a:B", "b:A", "c:A", "z:A"], FindingSorter.Sort(list, "package").Select(f => $"{f.Package.Name}:{f.Advisory.Id}"));

        Assert.Equal(2, FindingFilter.Apply(list, new FilterOptions { MinSeverity = Severities.High }).Count(f => f.Severity.Normalized == Severities.High));
        Assert.DoesNotContain(FindingFilter.Apply(list, new FilterOptions { MinSeverity = Severities.Low }), f => f.Severity.Normalized == Severities.Unknown);
        Assert.Equal(["b", "c", "a"], FindingFilter.Apply(list, new FilterOptions { QuickWinsOnly = true }).Select(f => f.Package.Name));
        Assert.Single(FindingFilter.Apply(list, new FilterOptions { UnfixableOnly = true }));
        Assert.DoesNotContain(FindingFilter.Apply(list, new FilterOptions { ProdOnly = true }), f => f.Package.Name == "c");
        Assert.DoesNotContain(FindingFilter.Apply(list, new FilterOptions { DirectOnly = true }), f => f.Package.Name == "c");
        Assert.Single(FindingFilter.Apply(list, new FilterOptions { Severities = [Severities.Unknown] }));

        var m = MetricsCalculator.Compute(list, 7);
        Assert.Equal(2, m.FilteredOutFindings);
        Assert.Equal(4, m.FixableFindings);
        Assert.Equal(3, m.QuickWinFindings);
        Assert.Equal(1, m.MajorUpgradeFindings);
        Assert.Equal(1, m.DevOnlyFindings);
        Assert.Equal(2, m.UniqueAdvisories);
    }

    [Fact]
    public void Grouped_and_single_remediation_avoid_overlapping_and_multi_branch_affected_ranges()
    {
        var occ = Occ("Pkg", "1.0.0");

        // Multi-branch overlap across two advisories:
        // Adv 1 affects [1.0.0, 2.0.0) -> fixed 2.0.0
        // Adv 2 affects [1.0.0, 1.5.0) and [2.0.0, 2.1.0) -> same-major fix 1.5.0, 2.x fix 2.1.0
        // Naive Max(2.0.0, 1.5.0) = 2.0.0 is STILL vulnerable to Adv 2; safe target is 2.1.0.
        var adv1 = new AdvisoryRecord
        {
            Id = "GHSA-1",
            Affected = [new RawAffected
            {
                Ecosystem = Ecosystems.NuGet,
                PackageName = "Pkg",
                Ranges = [new RawRange("SEMVER", [new RawRangeEvent("1.0.0", null, null, null), new RawRangeEvent(null, "2.0.0", null, null)])],
            }],
        };
        var adv2 = new AdvisoryRecord
        {
            Id = "GHSA-2",
            Affected = [new RawAffected
            {
                Ecosystem = Ecosystems.NuGet,
                PackageName = "Pkg",
                Ranges =
                [
                    new RawRange("SEMVER", [new RawRangeEvent("1.0.0", null, null, null), new RawRangeEvent(null, "1.5.0", null, null)]),
                    new RawRange("SEMVER", [new RawRangeEvent("2.0.0", null, null, null), new RawRangeEvent(null, "2.1.0", null, null)]),
                ],
            }],
        };

        var findings = FindingEngine.BuildFindings([occ], Query(occ.Coordinate, adv1, adv2));
        var group = Assert.Single(Grouping.ByPackage(findings, "cvss"));
        Assert.Equal("2.1.0", group.TargetFix);

        // Overlapping ranges within a single advisory: [1.0.0, 1.5.0) and [1.4.0, 1.8.0) -> 1.5.0 is still vulnerable, pick 1.8.0.
        var overlapping = new AdvisoryRecord
        {
            Id = "GHSA-3",
            Affected = [new RawAffected
            {
                Ecosystem = Ecosystems.NuGet,
                PackageName = "Pkg",
                Ranges =
                [
                    new RawRange("SEMVER", [new RawRangeEvent("1.0.0", null, null, null), new RawRangeEvent(null, "1.5.0", null, null)]),
                    new RawRange("SEMVER", [new RawRangeEvent("1.4.0", null, null, null), new RawRangeEvent(null, "1.8.0", null, null)]),
                ],
            }],
        };
        var single = Assert.Single(FindingEngine.BuildFindings([occ], Query(occ.Coordinate, overlapping)));
        Assert.Equal("1.8.0", single.RecommendedFix);

        // Unfixable open-ended advisory alongside a fixable advisory: no single candidate avoids all advisories -> TargetFix is null.
        var unfixable = new AdvisoryRecord
        {
            Id = "GHSA-4",
            Affected = [new RawAffected
            {
                Ecosystem = Ecosystems.NuGet,
                PackageName = "Pkg",
                Ranges = [new RawRange("SEMVER", [new RawRangeEvent("0", null, null, null)])],
            }],
        };
        var mixed = FindingEngine.BuildFindings([occ], Query(occ.Coordinate, adv1, unfixable));
        var mixedGroup = Assert.Single(Grouping.ByPackage(mixed, "cvss"));
        Assert.Null(mixedGroup.TargetFix);
    }

    [Fact]
    public void Grouped_remediation_respects_unpatched_ghsa_ranges_and_missing_safety_evidence()
    {
        var occ = Occ("demo", "1.0.0", eco: Ecosystems.Npm);

        // Real GHSA JSON parser: patched in 1.1.0 alongside unpatched advisory affecting >= 1.0.0.
        using var patchedDoc = System.Text.Json.JsonDocument.Parse("""
            {
              "ghsa_id": "GHSA-aaaa-1111-2222",
              "summary": "Patched advisory",
              "severity": "high",
              "vulnerabilities": [{
                "package": {"ecosystem": "npm", "name": "demo"},
                "vulnerable_version_range": ">= 1.0.0, < 1.1.0",
                "first_patched_version": "1.1.0"
              }]
            }
            """);
        using var unpatchedDoc = System.Text.Json.JsonDocument.Parse("""
            {
              "ghsa_id": "GHSA-bbbb-3333-4444",
              "summary": "Unpatched advisory",
              "severity": "high",
              "vulnerabilities": [{
                "package": {"ecosystem": "npm", "name": "demo"},
                "vulnerable_version_range": ">= 1.0.0",
                "first_patched_version": null
              }]
            }
            """);
        var patched = GhsaProvider.ToRecord(patchedDoc.RootElement, "2026-01-01T00:00:00Z", "https://api.github.com/advisories");
        var unpatched = GhsaProvider.ToRecord(unpatchedDoc.RootElement, "2026-01-01T00:00:00Z", "https://api.github.com/advisories");

        var findings = FindingEngine.BuildFindings([occ], Query(occ.Coordinate, patched, unpatched));
        var group = Assert.Single(Grouping.ByPackage(findings, "cvss"));
        Assert.Null(group.TargetFix);

        // Conservative fallback: unfixable finding with no Affected range/version evidence at all also prevents a TargetFix.
        var fFixable = new Finding
        {
            Package = new FindingPackage { Ecosystem = Ecosystems.Npm, Name = "demo", ResolvedVersion = "1.0.0" },
            DependencyContext = new FindingDependencyContext { Relationship = DependencyRelationships.Direct },
            Advisory = new FindingAdvisory { Id = "GHSA-1" },
            Severity = new SeverityInfo { Normalized = Severities.High },
            IsFixable = true,
            RecommendedFix = "1.1.0",
        };
        var fUnknownBounds = new Finding
        {
            Package = new FindingPackage { Ecosystem = Ecosystems.Npm, Name = "demo", ResolvedVersion = "1.0.0" },
            DependencyContext = new FindingDependencyContext { Relationship = DependencyRelationships.Direct },
            Advisory = new FindingAdvisory { Id = "GHSA-2" },
            Severity = new SeverityInfo { Normalized = Severities.High },
            IsFixable = false,
            Affected = null,
        };
        var conservativeGroup = Assert.Single(Grouping.ByPackage([fFixable, fUnknownBounds], "cvss"));
        Assert.Null(conservativeGroup.TargetFix);
    }
}
