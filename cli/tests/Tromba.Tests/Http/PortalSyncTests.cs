using System.Net;
using System.Text.Json.Nodes;
using Tromba.Cache;
using Tromba.Cli;
using Tromba.Config;
using Tromba.Model;
using Tromba.Scanning;
using Xunit;

namespace Tromba.Tests;

/// <summary>`tromba sync` copies the portal's decisions for reading, and with --push requests the repository's own rules.</summary>
public sealed class PortalSyncTests : IDisposable
{
    private const string Cve = "CVE-2021-23337";
    private const string Rules = $"""
        suppressions:
          - id: {Cve}
            reason: "Not reachable"
            author: dev@example.test
            expires: "2026-06-01"
          - id: "*"
            package: left-pad
            reason: "Going away"
            expires: "2026-06-01"
          - id: CVE-2020-0001
            reason: "Too late"
            expires: "2020-01-01"
        """;

    private const string Policy = """
        {"projectSlug":"demo","licenseRules":[{"spdxId":"MIT","decision":"Approved","scope":"Global","updatedAt":"2026-01-01T00:00:00Z"}],
         "suppressions":[{"id":"22222222-2222-2222-2222-222222222222","targetType":"Cve","targetValue":"CVE-2021-23337","reasonType":"Temporary",
           "vexKind":"risk-accepted","justification":"Line one\nkey: \"value\" # not a comment\u001b[31m","expiresAt":"2026-06-01T23:59:59Z","scope":"Project"}]}
        """;

    private readonly PortalSuppressionTests.Repo _repo = new("lodash", "4.17.20");
    private readonly string _cache = TestSupport.NewTempDir();
    private string? _policy = Policy;
    private Func<JsonNode, HttpResponseMessage> _sync = Answer("Approved", "Pending");
    private JsonNode? _asked;
    private DateTimeOffset _now = TestSupport.FixedNow;
    private string? _etag;
    private int _unchanged;

    private string PolicyFile => Path.Combine(_repo.Root, ".tromba", "portal-policy.yaml");

    [Fact]
    public async Task Writes_the_portals_decisions_and_the_state_of_each_rule_and_requests_nothing()
    {
        _repo.Rules(Rules);

        var run = await SyncAsync();

        Assert.True(run.Exit == ExitCodes.Ok, run.Error);
        Assert.False((bool)_asked!["submit"]!);
        Assert.Equal([Cve, "left-pad"], _asked["rules"]!.AsArray().Select(r => (string?)r!["targetValue"]));
        Assert.Matches($@"approved\s+{Cve}", run.Output);
        Assert.Matches(@"waiting\s+left-pad", run.Output);
        Assert.Matches(@"cannot be sent\s+CVE-2020-0001 \(expired", run.Output);

        var root = Assert.IsType<YamlMapping>(YamlParser.Parse(await File.ReadAllTextAsync(PolicyFile, TestContext.Current.CancellationToken)));
        var text = await File.ReadAllTextAsync(PolicyFile, TestContext.Current.CancellationToken);
        Assert.Equal(["project", "license_rules", "suppressions", "package_decisions", "license_identifications"], root.Entries.Select(e => e.Key.Value!));
        Assert.Contains("Line one key: \\\"value\\\" # not a comment", text);
        Assert.DoesNotContain('\u001b', text);
        Assert.Contains("nuget:Acme.*", text);
        Assert.Contains("npm:bad@1.0.0", text);
        Assert.StartsWith("# Written by `tromba sync`", text);
    }

    [Fact]
    public async Task Push_requests_the_rules_and_names_the_branch()
    {
        _repo.Rules(Rules);

        var run = await SyncAsync("--push", "--portal-branch", "feature/a");

        Assert.True(run.Exit == ExitCodes.Ok, run.Error);
        Assert.Equal((true, "feature/a"), ((bool)_asked!["submit"]!, (string?)_asked["branch"]));
        Assert.Equal(("Cve", "Not reachable", "risk-accepted", "dev@example.test"), ((string?)_asked["rules"]![0]!["targetType"], (string?)_asked["rules"]![0]!["justification"],
            (string?)_asked["rules"]![0]!["kind"], (string?)_asked["rules"]![0]!["author"]));
        Assert.Contains("Requested 1 rule(s)", run.Output);
    }

    [Fact]
    public async Task Rules_the_portal_does_not_know_point_to_push()
    {
        _repo.Rules(Rules);
        _sync = Answer("NotRequested", "Rejected");

        var run = await SyncAsync();

        Assert.Matches($@"not requested\s+{Cve}", run.Output);
        Assert.Matches(@"rejected\s+left-pad", run.Output);
        Assert.Contains("tromba sync --push", run.Output);
    }

    [Fact]
    public async Task A_second_sync_changes_nothing()
    {
        await SyncAsync();
        var first = await File.ReadAllBytesAsync(PolicyFile, TestContext.Current.CancellationToken);

        var run = await SyncAsync();

        Assert.Contains("Unchanged:", run.Output);
        Assert.Equal(first, await File.ReadAllBytesAsync(PolicyFile, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task A_folder_inside_the_repository_uses_the_repositorys_settings_folder()
    {
        _repo.Rules(Rules);
        var inner = Directory.CreateDirectory(Path.Combine(_repo.Root, "src", "web")).FullName;

        var run = await RunAsync(["sync", inner, "--cache-dir", _cache]);

        Assert.True(run.Exit == ExitCodes.Ok, run.Error);
        Assert.True(File.Exists(PolicyFile));
        Assert.False(Directory.Exists(Path.Combine(inner, ".tromba")));
        Assert.Equal(2, _asked!["rules"]!.AsArray().Count);
    }

    [Fact]
    public async Task Without_a_settings_folder_the_file_goes_to_the_repository_root()
    {
        Directory.CreateDirectory(Path.Combine(_repo.Root, ".git"));
        var inner = Directory.CreateDirectory(Path.Combine(_repo.Root, "src")).FullName;

        Assert.Equal(ExitCodes.Ok, (await RunAsync(["sync", inner, "--cache-dir", _cache])).Exit);

        Assert.True(File.Exists(PolicyFile));
        Assert.False(Directory.Exists(Path.Combine(inner, ".tromba")));
    }

    [Fact]
    public async Task A_scan_never_reads_the_file()
    {
        var before = await _repo.ScanAsync(null);
        await SyncAsync();
        Assert.Contains(Cve, await File.ReadAllTextAsync(PolicyFile, TestContext.Current.CancellationToken));

        var after = await _repo.ScanAsync(null);

        Assert.Equal((ExitCodes.PolicyFailure, "lodash"), (after.Exit, Assert.Single(after.Findings)));
        Assert.Equal(before.Exit, after.Exit);
        await File.WriteAllTextAsync(PolicyFile, "not: [valid", TestContext.Current.CancellationToken);
        Assert.Equal(before.Exit, (await _repo.ScanAsync(null)).Exit);
    }

    [Fact]
    public async Task A_scan_during_an_outage_uses_the_synced_decisions()
    {
        await SyncAsync();
        _policy = null;

        var run = await RunAsync(["scan", _repo.Root, "--source", $"local:{TestSupport.Advisories}", "--no-tui", "--cache-dir", _cache]);

        Assert.True(run.Exit == ExitCodes.Ok, run.Error);
        Assert.Contains("using cached portal policy", run.Error);
    }

    [Theory]
    [InlineData("false-positive")]
    [InlineData("not-affected")]
    [InlineData("mitigated")]
    [InlineData("risk-accepted")]
    public async Task Sync_sends_only_the_repository_kind(string kind)
    {
        _repo.Rules(Rules.Replace("author: dev@example.test", $"kind: {kind}", StringComparison.Ordinal));
        var run = await SyncAsync("--push");
        Assert.True(run.Exit == ExitCodes.Ok, run.Error);
        var rule = _asked!["rules"]![0]!.AsObject();
        Assert.Equal(kind, (string?)rule["kind"]);
        Assert.False(rule.ContainsKey("reasonType"));
    }

    [Fact]
    public async Task A_cached_suppression_without_a_kind_forces_an_unconditional_fetch()
    {
        _etag = "\"v1\"";
        _policy = Policy.Replace("\"vexKind\":\"risk-accepted\",", "", StringComparison.Ordinal);
        Assert.Equal(ExitCodes.Ok, (await SyncAsync()).Exit);
        _policy = Policy;
        Assert.Equal(ExitCodes.Ok, (await SyncAsync()).Exit);
        Assert.Equal(0, _unchanged);
        Assert.Equal(ExitCodes.Ok, (await SyncAsync()).Exit);
        Assert.Equal(1, _unchanged);
    }

    [Fact]
    public async Task A_sync_that_finds_no_change_makes_the_saved_copy_last_longer()
    {
        _etag = "\"v1\"";
        await SyncAsync();
        _now += DiskCache.DefaultTtl - TimeSpan.FromHours(1);
        await SyncAsync();
        Assert.Equal(1, _unchanged);
        _now += TimeSpan.FromHours(2);
        _policy = null;

        var run = await RunAsync(["scan", _repo.Root, "--source", $"local:{TestSupport.Advisories}", "--no-tui", "--cache-dir", _cache]);

        Assert.Contains("using cached portal policy", run.Error);
    }

    [Theory]
    [InlineData("outage", "portal unreachable")]
    [InlineData("missing", "project \"demo\" does not exist")]
    [InlineData("refused", "HTTP 400")]
    [InlineData("garbage", "unexpected answer")]
    [InlineData("short", "unexpected answer")]
    public async Task A_failed_sync_leaves_the_file_as_it_was(string failure, string message)
    {
        _repo.Rules(Rules);
        await SyncAsync();
        var before = await File.ReadAllTextAsync(PolicyFile, TestContext.Current.CancellationToken);
        _policy = failure switch { "outage" => null, "missing" => "404", _ => Policy.Replace("MIT", "ISC") };
        _sync = failure switch
        {
            "refused" => _ => MockHttpHandler.Json("""{"title":"Bad"}""", HttpStatusCode.BadRequest),
            "garbage" => _ => MockHttpHandler.Json("<html>"),
            "short" => Answer("Approved"),
            _ => _sync,
        };

        var run = await SyncAsync();

        Assert.Equal(ExitCodes.OperationalError, run.Exit);
        Assert.Contains(message, run.Error);
        Assert.DoesNotContain("local policy", run.Error);
        Assert.Equal(before, await File.ReadAllTextAsync(PolicyFile, TestContext.Current.CancellationToken));
    }

    [Theory]
    [InlineData(null, "key", "needs a portal")]
    [InlineData("https://portal", null, "API key")]
    [InlineData("portal", "key", "is invalid")]
    public async Task Needs_portal_mode(string? url, string? key, string message)
    {
        var run = await RunAsync(["sync", _repo.Root], env: n => n switch { "TROMBA_PORTAL_URL" => url, "TROMBA_API_KEY" => key, _ => null });

        Assert.Equal(ExitCodes.OperationalError, run.Exit);
        Assert.Contains(message, run.Error);
        Assert.DoesNotContain("degraded", run.Error);
        Assert.False(File.Exists(PolicyFile));
    }

    [Theory]
    [InlineData("--nonsense")]
    [InlineData("--push=yes")]
    [InlineData("--portal-url")]
    public async Task Refuses_wrong_options(string option)
    {
        var run = await SyncAsync(option);

        Assert.Equal(ExitCodes.OperationalError, run.Exit);
        Assert.Contains(option.Split('=')[0], run.Error);
        Assert.Null(_asked);
    }

    public void Dispose()
    {
        _repo.Dispose();
        Directory.Delete(_cache, recursive: true);
    }

    private static Func<JsonNode, HttpResponseMessage> Answer(params string[] states) => asked => MockHttpHandler.Json(new JsonObject
    {
        ["projectSlug"] = "demo",
        ["requested"] = (bool)asked["submit"]! ? 1 : 0,
        ["rules"] = new JsonArray([.. states.Take(Math.Min(states.Length, asked["rules"]!.AsArray().Count))
            .Select((s, i) => (JsonNode)new JsonObject { ["targetValue"] = (string?)asked["rules"]![i]!["targetValue"], ["state"] = s })]),
        ["packageDecisions"] = new JsonArray(new JsonObject { ["ecosystem"] = "npm", ["namePattern"] = "bad", ["versionPattern"] = "1.0.0", ["decision"] = "Denied", ["scope"] = "Global" }),
        ["licenseIdentifications"] = new JsonArray(new JsonObject { ["ecosystem"] = "nuget", ["namePattern"] = "Acme.*", ["licenseId"] = "LicenseRef-Acme" }),
    }.ToJsonString());

    private Task<(int Exit, string Output, string Error)> SyncAsync(params string[] flags) => RunAsync(["sync", _repo.Root, "--cache-dir", _cache, .. flags]);

    private async Task<(int Exit, string Output, string Error)> RunAsync(string[] args, Func<string, string?>? env = null)
    {
        var deps = new ScanDependencies
        {
            Clock = () => _now,
            Delay = (_, _) => Task.CompletedTask,
            GetEnvironmentVariable = env ?? (name => name switch { "TROMBA_PORTAL_URL" => "https://portal", "TROMBA_API_KEY" => "trmb_test_secret", "TROMBA_PORTAL_PROJECT" => "demo", _ => null }),
            HttpHandler = new MockHttpHandler(req =>
            {
                if (_policy is null) throw new HttpRequestException("DNS failure");
                Assert.Equal("trmb_test_secret", req.Headers["X-Api-Key"]);
                if (req.Path == "/api/v1/policy")
                {
                    if (_etag is not null && req.Headers.GetValueOrDefault("If-None-Match") == _etag)
                    {
                        _unchanged++;
                        return MockHttpHandler.Status(HttpStatusCode.NotModified);
                    }
                    var response = _policy == "404" ? MockHttpHandler.Status(HttpStatusCode.NotFound) : MockHttpHandler.Json(_policy);
                    if (_etag is not null) response.Headers.TryAddWithoutValidation("ETag", _etag);
                    return response;
                }
                Assert.Equal("/api/v1/policy/sync?project=demo", req.PathAndQuery);
                _asked = JsonNode.Parse(req.Body);
                return _sync(_asked!);
            }),
        };
        var (output, error) = (new StringWriter(), new StringWriter());
        var exit = await CliApp.RunAsync(args, output, error, false, deps, TestContext.Current.CancellationToken);
        return (exit, output.ToString(), error.ToString());
    }
}
