using System.Text.Json;
using Tromba.Advisory;
using Tromba.Engine;
using Tromba.Model;
using Tromba.Reachability;

namespace Tromba.Tests.Reachability;

public sealed class ReachabilityUnitTests
{
    private static Finding F(string? status, bool kev = false, string sev = Severities.High) => new()
    {
        Package = new FindingPackage { Ecosystem = Ecosystems.NuGet, Name = "P", ResolvedVersion = "1.0.0" },
        DependencyContext = new FindingDependencyContext { Relationship = DependencyRelationships.Direct, IsDev = false },
        Advisory = new FindingAdvisory { Id = "A", Aliases = ["CVE-1"] },
        Severity = new SeverityInfo { Normalized = sev, RawScore = 7.5 },
        ThreatIntel = kev ? new ThreatIntel { KnownExploited = true } : null,
        Reachability = status is null ? null : new ReachabilityInfo { Status = status },
    };

    [Fact]
    public void Ignore_unreachable_in_policy_skips_only_unreachable_and_never_kev()
    {
        var cov = new CoverageSummary();
        var opts = new PolicyOptions { IgnoreUnreachableInPolicy = true };
        Assert.Equal(PolicyStatuses.Pass, PolicyEvaluator.Evaluate(AssessmentStatuses.Complete, [F(ReachabilityStatuses.Unreachable)], cov, opts));
        Assert.Equal(PolicyStatuses.Fail, PolicyEvaluator.Evaluate(AssessmentStatuses.Complete, [F(ReachabilityStatuses.Unknown)], cov, opts));
        Assert.Equal(PolicyStatuses.Fail, PolicyEvaluator.Evaluate(AssessmentStatuses.Complete, [F(ReachabilityStatuses.PackageReachable)], cov, opts));
        Assert.Equal(PolicyStatuses.Fail, PolicyEvaluator.Evaluate(AssessmentStatuses.Complete, [F(null)], cov, opts));
        Assert.Equal(PolicyStatuses.Fail, PolicyEvaluator.Evaluate(AssessmentStatuses.Complete, [F(ReachabilityStatuses.Unreachable)], cov, new PolicyOptions()));
        var kevOpts = new PolicyOptions { IgnoreUnreachableInPolicy = true, FailOnKev = true, FailOn = "none" };
        Assert.Equal(PolicyStatuses.Fail, PolicyEvaluator.Evaluate(AssessmentStatuses.Complete, [F(ReachabilityStatuses.Unreachable, kev: true)], cov, kevOpts));
    }

    [Fact]
    public void Rollup_prefers_reachable_then_package_then_unknown_then_unreachable()
    {
        FindingLocation L(string project, string status, string ev) => new()
        {
            ProjectPath = project, Context = "net10.0", InventoryPath = project + "/obj/project.assets.json", DependencyContext = "direct",
            Reachability = new ReachabilityInfo { Status = status, Level = ReachabilityLevels.Package, Evidence = [ev] },
        };

        var r = ReachabilityAnalyzer.Rollup([L("a", ReachabilityStatuses.Unreachable, "x"), L("b", ReachabilityStatuses.Unknown, "y")], ["S"]);
        Assert.Equal(ReachabilityStatuses.Unknown, r.Status);
        Assert.Equal(["b (net10.0): y"], r.Evidence);
        Assert.Equal(["S"], r.Symbols);
        var top = ReachabilityAnalyzer.Rollup([L("a", ReachabilityStatuses.PackageReachable, "p"), L("b", ReachabilityStatuses.Reachable, "q")], []);
        Assert.Equal(ReachabilityStatuses.Reachable, top.Status);
        Assert.Null(top.Symbols);
        Assert.Equal(ReachabilityStatuses.Unknown, ReachabilityAnalyzer.Rollup([], []).Status);
    }

    [Fact]
    public void Symbols_come_from_matching_package_records_of_all_aliases_and_user_entries()
    {
        var q = new QueryResult();
        q.Advisories["A"] = new AdvisoryRecord { Id = "A", Affected = [new RawAffected { Ecosystem = "NuGet", PackageName = "p", VulnerableSymbols = ["X.Y"] }, new RawAffected { Ecosystem = "NuGet", PackageName = "Other", VulnerableSymbols = ["No.No"] }] };
        q.Advisories["CVE-1"] = new AdvisoryRecord { Id = "CVE-1", Affected = [new RawAffected { Ecosystem = "NuGet", PackageName = "P", VulnerableSymbols = ["Z.W"] }] };
        var input = new ReachabilityInput
        {
            RootDir = "/", Occurrences = [], Query = q,
            UserSymbols = [new UserSymbolEntry("cve-1", null, ["U.V"]), new UserSymbolEntry("A", "Other", ["Not.Mine"])],
        };
        Assert.Equal(["U.V", "X.Y", "Z.W"], ReachabilityAnalyzer.SymbolsFor(F(null), input));
    }

    [Fact]
    public void Filter_hides_unreachable_keeps_unknown_and_sort_ranks_reachability()
    {
        List<Finding> all = [F(ReachabilityStatuses.Unreachable), F(ReachabilityStatuses.Unknown), F(ReachabilityStatuses.Reachable), F(ReachabilityStatuses.PackageReachable)];
        var kept = FindingFilter.Apply(all, new FilterOptions { HideUnreachable = true });
        Assert.Equal(3, kept.Count);
        Assert.DoesNotContain(kept, f => f.Reachability!.Status == ReachabilityStatuses.Unreachable);
        Assert.Equal(
            [ReachabilityStatuses.Reachable, ReachabilityStatuses.PackageReachable, ReachabilityStatuses.Unknown, ReachabilityStatuses.Unreachable],
            FindingSorter.Sort(all, "reachability").Select(f => f.Reachability!.Status));
        var m = MetricsCalculator.Compute(all, 4, reachability: true);
        Assert.Equal((1, 1, 1, 1), (m.Reachability!.Reachable, m.Reachability.PackageReachable, m.Reachability.Unknown, m.Reachability.Unreachable));
        Assert.Null(MetricsCalculator.Compute(all, 4).Reachability);
    }

    [Fact]
    public async Task Ghsa_vulnerable_functions_are_carried_into_records()
    {
        var body = JsonSerializer.Serialize(new[]
        {
            new
            {
                ghsa_id = "GHSA-vf", summary = "s", severity = "high", published_at = "2024-01-01T00:00:00Z", updated_at = "2024-01-01T00:00:00Z",
                vulnerabilities = new[] { new { package = new { ecosystem = "npm", name = "lodash" }, vulnerable_version_range = "< 4.17.21", first_patched_version = "4.17.21", vulnerable_functions = new[] { "lodash.template", "" } } },
            },
        });
        var handler = new MockHttpHandler(_ => MockHttpHandler.Json(body));
        var http = new AdvisoryHttp(new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan }, new HttpPolicy { Delay = (_, _) => Task.CompletedTask, Clock = () => TestSupport.FixedNow });
        var p = new GhsaProvider(http, () => TestSupport.FixedNow, null, _ => { });
        var res = await p.QueryAsync([new PackageCoordinate(Ecosystems.Npm, "lodash", "4.17.20")], TestContext.Current.CancellationToken);
        Assert.Equal(["lodash.template"], res.Advisories["GHSA-vf"].Affected[0].VulnerableSymbols);
    }
}
