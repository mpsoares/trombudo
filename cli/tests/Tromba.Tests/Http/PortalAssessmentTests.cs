using System.Net;
using System.Text.Json.Nodes;
using Tromba.Advisory;
using Tromba.Managed;
using Tromba.Model;
using Tromba.Portal;
using Tromba.Scanning;
using Xunit;

namespace Tromba.Tests;

/// <summary>An upload says how good the scan was, so the portal never reads a finding a bad scan missed as fixed (CLI-06).</summary>
public sealed class PortalAssessmentTests
{
    private const string Revision = "9fceb02d0ae598e95dc970b74767f19372d61af8";

    [Fact]
    public async Task Complete_scan_sends_id_revision_status_and_a_full_view()
    {
        var (assessment, outcome) = await UploadAsync(new QueryResult());

        Assert.Equal("complete", (string?)assessment["status"]);
        Assert.Equal(outcome.Report!.Metadata.AssessmentId, (string?)assessment["id"]);
        Assert.Equal(Revision, (string?)assessment["sourceRevision"]);
        Assert.Equal("full", (string?)assessment["reportView"]!["kind"]);
    }

    [Theory]
    [InlineData(true, "failed")]
    [InlineData(false, "partial")]
    public async Task Scan_whose_advisory_source_failed_says_so(bool all, string expected)
    {
        var (assessment, _) = await UploadAsync(new QueryResult { Failed = all, Partial = !all });

        Assert.Equal(expected, (string?)assessment["status"]);
    }

    [Fact]
    public async Task Without_a_known_revision_the_field_is_left_out()
    {
        // The upload's commitSha is then "unknown", which the portal refuses as a revision.
        var (assessment, _) = await UploadAsync(new QueryResult(), revision: null);

        Assert.Null(assessment["sourceRevision"]);
        Assert.Equal("complete", (string?)assessment["status"]);
    }

    [Fact]
    public async Task Display_filter_does_not_make_the_upload_a_filtered_view()
    {
        var (assessment, outcome) = await UploadAsync(null, o =>
        {
            o.Target = TestSupport.Mixed;
            o.Sources = [$"local:{TestSupport.Advisories}"];
            (o.MinSeverity, o.FailOn) = ("critical", "none");
        });

        Assert.Equal("filtered", outcome.Report!.Metadata.ReportView!.Kind);
        var view = assessment["reportView"]!;
        Assert.Equal(("full", outcome.AllActiveFindings!.Count, outcome.AllActiveFindings.Count), ((string?)view["kind"], (int)view["total"]!, (int)view["visible"]!));
        Assert.True(outcome.AllActiveFindings.Count > outcome.Report.Findings.Count);
    }

    [Fact]
    public async Task License_only_scan_does_not_claim_to_have_looked_for_vulnerabilities()
    {
        var (assessment, _) = await UploadAsync(null, o => o.LicensesOnly = true);

        Assert.Equal("complete", (string?)assessment["status"]);
        Assert.Equal("filtered", (string?)assessment["reportView"]!["kind"]);
        Assert.Equal("licenses-only", (string?)Assert.Single(assessment["reportView"]!["filters"]!.AsArray()));
    }

    [Fact]
    public async Task Trivy_scan_without_package_inventories_does_not_claim_there_are_no_packages()
    {
        var (assessment, outcome) = await UploadAsync(null, o => o.Trivy = [ManagedCategories.Secrets], withPackages: false);

        Assert.Equal("complete", outcome.Report!.AssessmentStatus);
        Assert.Equal("failed", (string?)assessment["status"]);
    }

    private static async Task<(JsonNode Assessment, ScanOutcome Outcome)> UploadAsync(
        QueryResult? result, Action<ScanOptions>? arrange = null, bool withPackages = true, string? revision = Revision)
    {
        JsonNode? upload = null;
        var handler = new MockHttpHandler(req =>
        {
            if (req.Path == "/api/v1/policy") return MockHttpHandler.Json("""{"licenseRules":[],"suppressions":[]}""");
            if (req.Path != "/api/v1/scans") return MockHttpHandler.Status(HttpStatusCode.NotFound);
            upload = JsonNode.Parse(req.Body);
            return MockHttpHandler.Json("""{"projectId":"11111111-1111-1111-1111-111111111111","projectSlug":"demo"}""", HttpStatusCode.Created);
        });
        var dir = TestSupport.NewTempDir();
        try
        {
            if (withPackages)
            {
                File.WriteAllText(Path.Combine(dir, "package.json"), """{"name":"demo","dependencies":{"mit-lib":"1.0.0"}}""");
                File.WriteAllText(Path.Combine(dir, "package-lock.json"),
                    """{"name":"demo","lockfileVersion":3,"packages":{"":{"name":"demo","dependencies":{"mit-lib":"1.0.0"}},"node_modules/mit-lib":{"version":"1.0.0","license":"MIT"}}}""");
            }

            var options = new ScanOptions { Target = dir, PortalUrl = "https://portal", ApiKey = "trmb_test_secret", PortalProject = "demo", NoCache = true };
            options.ExplicitFlags.Add("--no-config");
            arrange?.Invoke(options);
            var outcome = await ScanPipeline.ExecuteAsync(options, new ScanDependencies
            {
                Clock = () => TestSupport.FixedNow,
                HttpHandler = handler,
                Delay = (_, _) => Task.CompletedTask,
                GetEnvironmentVariable = name => revision is null ? null : name switch { "GITHUB_WORKSPACE" => options.Target, "GITHUB_SHA" => revision, _ => null },
                ProviderFactory = result is null ? null : (_, _, _) => new StubProvider(result),
                ManagedScannerFactory = (_, _) => new CleanScanner(),
            }, _ => { }, TestContext.Current.CancellationToken);
            Assert.NotNull(upload);
            Assert.NotNull(upload["assessment"]);
            return (upload["assessment"]!, outcome);
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    private sealed class StubProvider(QueryResult result) : IAdvisoryProvider
    {
        public string Name => "stub";
        public Task<QueryResult> QueryAsync(IReadOnlyCollection<PackageCoordinate> coordinates, CancellationToken cancellationToken) => Task.FromResult(result);
    }

    private sealed class CleanScanner : IManagedScanner
    {
        public Task<ManagedScanResult> ExecuteAsync(ManagedScanRequest request, CancellationToken ct) => Task.FromResult(new ManagedScanResult(
            new ManagedRun { Id = "trivy:secrets", Engine = ManagedEngines.Trivy, Category = request.Category, Target = request.Target, Status = ManagedRunStatuses.Complete }, []));
    }
}
