using System.Net;
using System.Text.Json;
using Tromba.Advisory;
using Tromba.Model;
using Tromba.Scanning;
using Tromba.Tests.Unit;

namespace Tromba.Tests;

/// <summary>End-to-end scans against an in-process fake OSV API backed by the local advisory fixtures.</summary>
public sealed class NetworkSourceCliTests
{
    private static string Src => "local:" + TestSupport.Advisories;

    private static readonly Lazy<Dictionary<string, string>> Fixtures = new(() =>
    {
        var map = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var f in Directory.EnumerateFiles(TestSupport.Advisories, "*.json", SearchOption.AllDirectories))
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(f));
            var root = doc.RootElement;
            var items = root.ValueKind == JsonValueKind.Array ? root.EnumerateArray().ToList()
                : root.TryGetProperty("advisories", out var a) ? a.EnumerateArray().ToList()
                : root.TryGetProperty("vulns", out var v) ? v.EnumerateArray().ToList()
                : [root];
            foreach (var e in items)
            {
                var id = e.GetProperty("id").GetString()!;
                Assert.False(map.ContainsKey(id), "duplicate fixture id " + id);
                map[id] = e.GetRawText();
            }
        }

        return map;
    });

    /// <summary>Fake OSV: matches with the same range semantics as the local provider; withdrawn ids are still returned (server-side), so the client must filter them.</summary>
    internal static MockHttpHandler FakeOsv() => new(r =>
    {
        if (r.Path == "/v1/querybatch")
        {
            var queries = JsonDocument.Parse(r.Body).RootElement.GetProperty("queries").EnumerateArray().Select(q =>
                new PackageCoordinate(q.GetProperty("package").GetProperty("ecosystem").GetString()!, q.GetProperty("package").GetProperty("name").GetString()!, q.GetProperty("version").GetString()!)).ToList();
            var results = queries.Select(c => new
            {
                vulns = Fixtures.Value.Where(kv =>
                {
                    using var d = JsonDocument.Parse(kv.Value);
                    var rec = OsvJson.ToRecord(d.RootElement, "", "", out _);
                    return rec is not null && LocalOsvProvider.Affects(rec, c);
                }).Select(kv => new { id = kv.Key }).ToList(),
            });
            return MockHttpHandler.Json(JsonSerializer.Serialize(new { results }));
        }

        if (r.Path.StartsWith("/v1/vulns/", StringComparison.Ordinal) && Fixtures.Value.TryGetValue(Uri.UnescapeDataString(r.Path["/v1/vulns/".Length..]), out var json))
        {
            return MockHttpHandler.Json(json);
        }

        return MockHttpHandler.Status(HttpStatusCode.NotFound);
    });

    private static ScanDependencies Deps(MockHttpHandler h) => new() { Clock = () => TestSupport.FixedNow, HttpHandler = h, Delay = (_, _) => Task.CompletedTask };

    private static async Task<TestSupport.CliResult> Run(ScanDependencies deps, params string[] args)
    {
        var stdout = new StringWriter { NewLine = "\n" };
        var stderr = new StringWriter { NewLine = "\n" };
        var code = await Tromba.Cli.CliApp.RunAsync(args, stdout, stderr, stdoutIsTerminal: false, deps, TestContext.Current.CancellationToken);
        return new TestSupport.CliResult(code, stdout.ToString(), stderr.ToString());
    }

    private static List<string> FindingKeys(string json) =>
        JsonDocument.Parse(json).RootElement.GetProperty("findings").EnumerateArray()
            .Select(f => f.GetProperty("advisory").GetProperty("id").GetString() + "|" + f.GetProperty("package").GetProperty("name").GetString() + "@" + f.GetProperty("package").GetProperty("resolvedVersion").GetString())
            .Order(StringComparer.Ordinal).ToList();

    [Fact]
    public async Task Osv_source_yields_the_same_findings_as_the_local_source_and_is_the_default()
    {
        var local = await TestSupport.RunCli("scan", TestSupport.Mixed, "--source", Src, "--format", "json");
        var osvHandler = FakeOsv();
        var osv = await Run(Deps(osvHandler), "scan", TestSupport.Mixed, "--source", "osv", "--format", "json");
        var dflt = await Run(Deps(FakeOsv()), "scan", TestSupport.Mixed, "--format", "json");

        Assert.Equal(local.ExitCode, osv.ExitCode);
        Assert.NotEmpty(FindingKeys(local.Stdout));
        Assert.Equal(FindingKeys(local.Stdout), FindingKeys(osv.Stdout));
        Assert.Equal(osv.Stdout, dflt.Stdout);

        var root = JsonDocument.Parse(osv.Stdout).RootElement;
        Assert.Equal("OSV (https://api.osv.dev/v1)", root.GetProperty("metadata").GetProperty("advisorySource").GetString());
        Assert.Equal(["osv"], root.GetProperty("metadata").GetProperty("effectiveOptions").GetProperty("sources").EnumerateArray().Select(e => e.GetString()));
        Assert.Equal(JsonDocument.Parse(local.Stdout).RootElement.GetProperty("metadata").GetProperty("withdrawnFiltered").GetInt32(), root.GetProperty("metadata").GetProperty("withdrawnFiltered").GetInt32());
        using var schema = JsonDocument.Parse(File.ReadAllText(TestSupport.SchemaPath));
        Assert.Empty(JsonSchemaValidator.Validate(schema.RootElement, root));

        // Only coordinates leave the machine: no paths, project names or file contents in any request.
        Assert.All(osvHandler.Requests, r =>
        {
            Assert.DoesNotContain("csproj", r.Body, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(TestSupport.Mixed.Replace('\\', '/'), r.Body.Replace("\\\\", "/", StringComparison.Ordinal), StringComparison.Ordinal);
        });
        Assert.Single(osvHandler.Requests, r => r.Path == "/v1/querybatch");
    }

    [Fact]
    public async Task Osv_outage_yields_failed_assessment_and_exit_two()
    {
        var down = new MockHttpHandler(_ => MockHttpHandler.Status(HttpStatusCode.ServiceUnavailable));
        var r = await Run(Deps(down), "scan", TestSupport.Mixed, "--source", "osv", "--format", "json", "--fail-on", "none");

        Assert.Equal(2, r.ExitCode);
        var root = JsonDocument.Parse(r.Stdout).RootElement;
        Assert.Equal("failed", root.GetProperty("assessmentStatus").GetString());
        Assert.Contains(root.GetProperty("operationalErrors").EnumerateArray(), e => e.GetProperty("code").GetString() == "OSV_QUERYBATCH_ERROR");
        Assert.Equal(4, down.Requests.Count); // 1 + 3 retries
    }

    [Fact]
    public async Task Osv_and_local_sources_merge_without_duplicate_findings()
    {
        var both = await Run(Deps(FakeOsv()), "scan", TestSupport.Mixed, "--source", "osv," + Src, "--format", "json");
        var local = await TestSupport.RunCli("scan", TestSupport.Mixed, "--source", Src, "--format", "json");

        Assert.Equal(FindingKeys(local.Stdout), FindingKeys(both.Stdout));
        Assert.Equal("OSV (https://api.osv.dev/v1) + Local (" + TestSupport.Advisories.Replace('\\', '/') + ")",
            JsonDocument.Parse(both.Stdout).RootElement.GetProperty("metadata").GetProperty("advisorySource").GetString());
    }

    [Fact]
    public async Task Ghsa_source_reads_token_from_environment_and_reports_its_source_name()
    {
        var gh = new MockHttpHandler(_ => MockHttpHandler.Json("[]"));
        var deps = new ScanDependencies
        {
            Clock = () => TestSupport.FixedNow,
            HttpHandler = gh,
            Delay = (_, _) => Task.CompletedTask,
            GetEnvironmentVariable = n => n == "GITHUB_TOKEN" ? "ghp_envtoken" : null,
        };
        var r = await Run(deps, "scan", TestSupport.Mixed, "--source", "ghsa", "--format", "json", "--verbose");

        Assert.NotEmpty(gh.Requests);
        Assert.All(gh.Requests, q => Assert.Equal("Bearer ghp_envtoken", q.Headers["Authorization"]));
        Assert.DoesNotContain("ghp_envtoken", r.Stderr + r.Stdout, StringComparison.Ordinal);
        Assert.Equal("GHSA (https://api.github.com/advisories)", JsonDocument.Parse(r.Stdout).RootElement.GetProperty("metadata").GetProperty("advisorySource").GetString());
    }
}
