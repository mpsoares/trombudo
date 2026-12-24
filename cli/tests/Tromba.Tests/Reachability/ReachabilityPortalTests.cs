using System.Net;
using System.Text;
using System.Text.Json;
using Tromba.Cli;
using Tromba.Model;
using Tromba.Portal;
using Tromba.Scanning;

namespace Tromba.Tests.Reachability;

/// <summary>
/// Reachability verdicts on the Tromba Portal upload. The portal stores the per-finding rollup as information only, so the
/// CLI sends it faithfully, sends nothing when the scan did not run --reachability (the portal reads that as "not analysed"),
/// and never lets a local display filter decide what the portal sees.
/// </summary>
public sealed class ReachabilityPortalTests
{
    private static readonly PortalContext Context = new(
        new Uri("https://portal.internal.test/"), "trmb_test_key", "demo", "Demo", "main", "main", "deadbeef", null);

    private static Finding F(string advisoryId, ReachabilityInfo? reachability, string cve = "CVE-2099-0001") => new()
    {
        Package = new() { Ecosystem = "npm", Name = "lib", ResolvedVersion = "1.0.0" },
        Severity = SeverityInfo.Unknown,
        Advisory = new() { Id = advisoryId, Aliases = [cve] },
        DependencyContext = new() { Relationship = "direct" },
        Reachability = reachability,
    };

    private static ReachabilityInfo Info(string status, string? level = null) => new() { Status = status, Level = level };

    private static PortalScanUploadRequest Build(IReadOnlyList<Finding> active, IReadOnlyList<SuppressedFinding>? suppressed = null) =>
        PortalClient.BuildUploadRequest(Context, [], active, suppressed, null, null, TestSupport.FixedNow);

    private static JsonElement Serialize(PortalScanUploadRequest request) =>
        JsonDocument.Parse(JsonSerializer.Serialize(request, PortalJsonContext.Default.PortalScanUploadRequest)).RootElement;

    [Fact]
    public void Verdict_maps_to_the_portal_shape_and_drops_empty_parts()
    {
        Assert.Null(PortalClient.ToPortalReachability(null));

        var full = PortalClient.ToPortalReachability(new ReachabilityInfo
        {
            Status = ReachabilityStatuses.Reachable,
            Level = ReachabilityLevels.Symbol,
            Symbols = ["Lib.Vuln.Parse"],
            Evidence = ["Program.Main → Lib.Safe.RunVuln → Lib.Vuln.Parse"],
            Reason = "called",
        })!;
        Assert.Equal("reachable", full.Status);
        Assert.Equal("symbol", full.Level);
        Assert.Equal(["Lib.Vuln.Parse"], full.Symbols);
        Assert.Equal(["Program.Main → Lib.Safe.RunVuln → Lib.Vuln.Parse"], full.Evidence);
        Assert.Equal("called", full.Reason);

        var bare = PortalClient.ToPortalReachability(new ReachabilityInfo { Status = ReachabilityStatuses.Unknown, Level = " ", Symbols = [], Evidence = [], Reason = "  " })!;
        Assert.Equal("unknown", bare.Status);
        Assert.Null(bare.Level);
        Assert.Null(bare.Symbols);
        Assert.Null(bare.Evidence);
        Assert.Null(bare.Reason);
    }

    [Fact]
    public void Upload_carries_the_finding_rollup_and_leaves_unanalysed_findings_without_one()
    {
        var analysed = F("ADV-A", new ReachabilityInfo
        {
            Status = ReachabilityStatuses.PackageReachable,
            Level = ReachabilityLevels.Package,
            Evidence = ["referenced at src/app.ts:3"],
        }, cve: "CVE-2099-0001");
        var notAnalysed = F("ADV-B", null, cve: "CVE-2099-0002");

        var findings = Serialize(Build([analysed, notAnalysed])).GetProperty("findings").EnumerateArray()
            .ToDictionary(f => f.GetProperty("externalId").GetString()!);

        var verdict = findings["CVE-2099-0001"].GetProperty("reachability");
        Assert.Equal("package-reachable", verdict.GetProperty("status").GetString());
        Assert.Equal("package", verdict.GetProperty("level").GetString());
        Assert.Equal("referenced at src/app.ts:3", verdict.GetProperty("evidence")[0].GetString());
        Assert.False(verdict.TryGetProperty("symbols", out _));
        Assert.False(verdict.TryGetProperty("reason", out _));

        // No verdict is omitted, never sent as a made-up "unknown": the portal reads absence as "not analysed".
        Assert.False(findings["CVE-2099-0002"].TryGetProperty("reachability", out _));
    }

    [Theory]
    [InlineData("unreachable", "reachable", "reachable")]
    [InlineData("reachable", "unreachable", "reachable")]
    [InlineData("unreachable", "package-reachable", "package-reachable")]
    [InlineData("unknown", "unreachable", "unknown")]
    [InlineData("unreachable", "unreachable", "unreachable")]
    public void Two_advisories_with_one_external_id_never_hide_the_more_reachable_verdict(string first, string second, string expected)
    {
        var request = Build([F("GHSA-one", Info(first)), F("GHSA-two", Info(second))]);

        var only = Assert.Single(request.Findings);
        Assert.Equal(expected, only.Reachability!.Status);
    }

    [Fact]
    public void A_duplicate_without_a_verdict_counts_as_unknown_so_merging_never_looks_safer()
    {
        var request = Build([F("GHSA-one", Info(ReachabilityStatuses.Unreachable)), F("GHSA-two", null)]);
        Assert.Equal("unknown", Assert.Single(request.Findings).Reachability!.Status);

        var neither = Build([F("GHSA-one", null), F("GHSA-two", null)]);
        Assert.Null(Assert.Single(neither.Findings).Reachability);
    }

    [Fact]
    public void A_suppressed_finding_never_hides_that_it_is_reachable()
    {
        var suppressed = new SuppressedFinding { Finding = F("GHSA-two", Info(ReachabilityStatuses.Reachable)), RuleId = "GHSA-two", Reason = "accepted", Expires = "2099-01-01" };
        var request = Build([F("GHSA-one", Info(ReachabilityStatuses.Unreachable))], [suppressed]);

        var only = Assert.Single(request.Findings);
        Assert.False(only.IsSuppressed);
        Assert.Equal("reachable", only.Reachability!.Status);
    }

    private static async Task<List<JsonElement>> UploadedFindingsAsync(string repo, string source, params string[] extra)
    {
        string? uploaded = null;
        var handler = new MockHttpHandler(req =>
        {
            if (req.Method == HttpMethod.Get && req.Path == "/api/v1/policy")
            {
                return MockHttpHandler.Json("""{ "projectSlug": "demo", "projectId": "11111111-1111-1111-1111-111111111111", "licenseRules": [], "suppressions": [] }""");
            }

            if (req.Method == HttpMethod.Post && req.Path == "/api/v1/scans")
            {
                uploaded = req.Body;
                return MockHttpHandler.Json("""
                    { "scanId": "33333333-3333-3333-3333-333333333333", "projectId": "11111111-1111-1111-1111-111111111111",
                      "projectSlug": "demo", "branch": "main", "commitSha": "deadbeef", "defaultBranchUpdated": true }
                    """, HttpStatusCode.Created);
            }

            return MockHttpHandler.Status(HttpStatusCode.NotFound);
        });

        var deps = new ScanDependencies
        {
            Clock = () => TestSupport.FixedNow,
            HttpHandler = handler,
            Delay = (_, _) => Task.CompletedTask,
        };
        var stdout = new StringWriter(new StringBuilder()) { NewLine = "\n" };
        var stderr = new StringWriter(new StringBuilder()) { NewLine = "\n" };
        string[] args =
        [
            "scan", repo, "--source", source,
            "--portal-url", "https://portal.internal.test", "--api-key", "trmb_test_key",
            "--portal-project", "demo", "--portal-branch", "main",
            "--fail-on", "none", "--format", "json", "--no-tui", "--no-config", "--no-cache",
            .. extra,
        ];

        var exit = await CliApp.RunAsync(args, stdout, stderr, stdoutIsTerminal: false, deps, TestContext.Current.CancellationToken);
        Assert.Equal(ExitCodes.Ok, exit);
        Assert.NotNull(uploaded);
        using var doc = JsonDocument.Parse(uploaded);
        return doc.RootElement.GetProperty("findings").EnumerateArray().Select(f => f.Clone()).ToList();
    }

    [Fact]
    public async Task Scan_with_reachability_uploads_each_finding_rollup_and_call_chain()
    {
        var (repo, src) = ReachabilityCliTests.NuGetRepo();

        var findings = (await UploadedFindingsAsync(repo, src, "--reachability"))
            .ToDictionary(f => f.GetProperty("externalId").GetString()!);

        var parse = findings["ADV-LIB-PARSE"].GetProperty("reachability");
        Assert.Equal("reachable", parse.GetProperty("status").GetString());
        Assert.Equal("symbol", parse.GetProperty("level").GetString());
        Assert.Equal("Program.Main → Lib.Safe.RunVuln → Lib.Vuln.Parse", parse.GetProperty("evidence")[0].GetString());
        Assert.Equal("unreachable", findings["ADV-LIB-OTHER"].GetProperty("reachability").GetProperty("status").GetString());
        Assert.Equal("package-reachable", findings["ADV-LIB-NOSYM"].GetProperty("reachability").GetProperty("status").GetString());
        Assert.Equal("unknown", findings["ADV-ANALYZER"].GetProperty("reachability").GetProperty("status").GetString());
        Assert.All(findings.Values, f => Assert.True(f.TryGetProperty("reachability", out _)));
    }

    [Fact]
    public async Task Scan_without_reachability_uploads_no_verdicts_so_the_portal_shows_not_analysed()
    {
        var (repo, src) = ReachabilityCliTests.NuGetRepo();

        var findings = await UploadedFindingsAsync(repo, src);

        Assert.NotEmpty(findings);
        Assert.All(findings, f => Assert.False(f.TryGetProperty("reachability", out _)));
    }

    [Fact]
    public async Task Hide_unreachable_is_a_local_display_filter_and_the_portal_still_gets_unreachable_findings()
    {
        var (repo, src) = ReachabilityCliTests.NuGetRepo();

        var findings = (await UploadedFindingsAsync(repo, src, "--hide-unreachable"))
            .ToDictionary(f => f.GetProperty("externalId").GetString()!);

        Assert.Equal("unreachable", findings["ADV-LIB-OTHER"].GetProperty("reachability").GetProperty("status").GetString());
        Assert.Equal("unreachable", findings["ADV-UNUSED"].GetProperty("reachability").GetProperty("status").GetString());
        Assert.Equal("reachable", findings["ADV-LIB-PARSE"].GetProperty("reachability").GetProperty("status").GetString());
    }
}
