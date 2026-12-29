using System.Net;
using System.Text.Json.Nodes;
using Tromba.Cli;
using Tromba.Cli.Tui;
using Tromba.Model;
using Tromba.Portal;
using Tromba.Scanning;
using Xunit;

namespace Tromba.Tests;

/// <summary>With a portal, only its approvals hide a finding. What the repository says is a request.</summary>
public sealed class PortalSuppressionTests
{
    private const string Cve = "CVE-2021-23337";
    private const string Ghsa = "GHSA-35jh-r3h4-6jhm";

    [Theory]
    [InlineData("mitigated", "mitigated")]
    [InlineData(null, "risk-accepted")]
    [InlineData("unrecognized", "risk-accepted")]
    public void Approved_kind_comes_only_from_vexKind(string? vexKind, string expected)
    {
        var now = TestSupport.FixedNow;
        var rule = new PortalSuppressionRule(Guid.NewGuid(), "Cve", Cve, "FalsePositive", "reviewed", now.AddDays(2), "Project", vexKind);
        var approved = PortalClient.ApplyPolicy(new ScanOptions(), new PortalEffectivePolicy("demo", null, [], [rule]), now);
        Assert.Equal(expected, Assert.Single(approved).Kind);
    }

    [Theory]
    [InlineData("false-positive")]
    [InlineData("not-affected")]
    [InlineData("mitigated")]
    [InlineData("risk-accepted")]
    public async Task Scan_requests_the_repository_kind(string kind)
    {
        using var repo = new Repo("lodash", "4.17.20");
        repo.Rules(Rule(Cve) + $"    kind: {kind}\n");
        var run = await repo.ScanAsync(Policy());
        var rule = Assert.Single(run.Upload!["localSuppressions"]!.AsArray())!.AsObject();
        Assert.Equal(kind, (string?)rule["kind"]);
        Assert.False(rule.ContainsKey("reasonType"));
    }

    [Theory]
    [InlineData("dev@example.test")]
    [InlineData("tromba-portal")] // A repository must not pass its own rule off as the portal's.
    public async Task Repository_rule_without_an_approval_does_not_pass_the_gate_but_is_requested(string author)
    {
        using var repo = new Repo("lodash", "4.17.20");
        repo.Rules(Rule(Cve, author));

        var run = await repo.ScanAsync(Policy());

        Assert.Equal(ExitCodes.PolicyFailure, run.Exit);
        Assert.Equal("lodash", Assert.Single(run.Findings));
        Assert.Contains($"1 suppression rule(s) of the repository are not approved in the portal, so their findings still count: {Cve}", run.Error);
        Assert.False((bool)Assert.Single(run.Upload!["findings"]!.AsArray())!["isSuppressed"]!);
        var request = Assert.Single(run.Upload["localSuppressions"]!.AsArray())!;
        Assert.Equal("risk-accepted", (string?)request["kind"]);
        Assert.Equal((Cve, author), ((string?)request["targetValue"], (string?)request["author"]));
    }

    [Theory]
    [InlineData(Cve, Cve)]
    [InlineData(Ghsa, Cve)]
    [InlineData(Cve, Ghsa)]
    public async Task Rule_passes_the_gate_once_the_portal_approves_it_under_any_id(string requested, string approved)
    {
        using var repo = new Repo("lodash", "4.17.20");
        repo.Rules(Rule(requested));

        var run = await repo.ScanAsync(Policy(("Cve", approved, "2026-06-01")));

        Assert.Equal(ExitCodes.Ok, run.Exit);
        Assert.Empty(run.Findings);
        Assert.DoesNotContain("not approved in the portal", run.Error);
        Assert.True((bool)Assert.Single(run.Upload!["findings"]!.AsArray())!["isSuppressed"]!);
    }

    [Theory]
    [InlineData("npm:@babel/traverse", ExitCodes.Ok)]
    [InlineData("@babel/traverse", ExitCodes.Ok)]
    [InlineData("npm:@babel/traverse@7.0.0", ExitCodes.Ok)]
    [InlineData("npm:@babel/traverse@7.0.1", ExitCodes.PolicyFailure)]
    public async Task Approval_of_a_scoped_package_covers_it(string target, int expected)
    {
        using var repo = new Repo("@babel/traverse", "7.0.0");
        Assert.Equal(ExitCodes.PolicyFailure, (await repo.ScanAsync(Policy())).Exit);

        Assert.Equal(expected, (await repo.ScanAsync(Policy(("Package", target, "2026-06-01")))).Exit);
    }

    [Theory]
    [InlineData("npm:@acme/ui@7.0.0", ExitCodes.Ok)]
    [InlineData("@acme/ui", ExitCodes.Ok)]
    [InlineData("npm:@acme/ui@7.0.1", ExitCodes.PolicyFailure)]
    [InlineData("npm:@acme/other@7.0.0", ExitCodes.PolicyFailure)]
    public async Task Package_approval_lifts_a_license_denial_only_for_what_it_names_when_the_package_check_is_not_available(string target, int expected)
    {
        using var repo = new Repo("@acme/ui", "7.0.0"); // No advisory, so only its license can fail the build.
        var denied = Policy(("Package", target, "2026-06-01")).Replace("\"licenseRules\":[]", "\"licenseRules\":[{\"spdxId\":\"MIT\",\"decision\":\"Denied\"}]");

        Assert.Equal(expected, (await repo.ScanAsync(denied)).Exit);
    }

    [Theory]
    [InlineData("--exclude-advisory")]
    [InlineData(null)]
    public async Task Excluding_an_advisory_does_not_pass_the_gate(string? flag)
    {
        using var repo = new Repo("lodash", "4.17.20");
        if (flag is null) repo.Config($"exclude_advisories: [{Cve}]\n");
        string[] flags = flag is null ? [] : [flag, Cve];

        var run = await repo.ScanAsync(Policy(), flags);

        Assert.Equal(ExitCodes.PolicyFailure, run.Exit);
        Assert.Equal("lodash", Assert.Single(run.Findings));
        Assert.Contains($"excluded advisories are not used, because the portal decides which findings may be ignored: {Cve}", run.Error);
    }

    [Fact]
    public async Task Cached_policy_decides_while_the_portal_is_down()
    {
        using var repo = new Repo("lodash", "4.17.20");
        repo.Rules(Rule(Cve));
        await repo.ScanAsync(Policy());
        Assert.Equal(ExitCodes.PolicyFailure, (await repo.ScanAsync(null)).Exit);

        await repo.ScanAsync(Policy(("Cve", Cve, "2026-06-01")));
        Assert.Equal(ExitCodes.Ok, (await repo.ScanAsync(null)).Exit);
    }

    [Fact]
    public async Task Cached_approval_ends_when_it_expires()
    {
        using var repo = new Repo("lodash", "4.17.20");

        // The test clock says 03:04 on this day.
        var run = await repo.ScanAsync("""{"licenseRules":[],"suppressions":[{"targetType":"Cve","targetValue":"CVE-2021-23337","reasonType":"Temporary","justification":"accepted","expiresAt":"2026-01-02T01:00:00Z","scope":"Project"}]}""");

        Assert.Equal(ExitCodes.PolicyFailure, run.Exit);
    }

    [Fact]
    public async Task Without_any_policy_from_the_portal_repository_rules_apply_with_a_warning()
    {
        using var repo = new Repo("lodash", "4.17.20");
        repo.Rules(Rule(Cve));

        var run = await repo.ScanAsync(null);

        Assert.Equal(ExitCodes.Ok, run.Exit);
        Assert.Contains("the repository's own suppressions and exclusions hid 1 finding(s) without the portal's approval", run.Error);
        Assert.Equal(ExitCodes.OperationalError, (await repo.ScanAsync(null, "--portal-strict")).Exit);
    }

    [Fact]
    public async Task Register_shows_which_rules_are_not_approved()
    {
        using var repo = new Repo("lodash", "4.17.20");
        repo.Rules(Rule(Cve));

        var waiting = await repo.ScanAsync(Policy(), "--format", "suppressions-html");
        Assert.Contains("Not approved rules (1)", waiting.Output);
        Assert.Contains("1 configured rules</strong> (1 native) · 0 suppressed findings", waiting.Output);

        // The approval stands for the rule, so it is not listed a second time.
        var approved = await repo.ScanAsync(Policy(("Cve", Cve, "2026-06-01")), "--format", "suppressions-html");
        Assert.Contains("Applied rules (1)", approved.Output);
        Assert.Contains("1 configured rules</strong> (1 native) · 1 suppressed findings", approved.Output);
    }

    [Fact]
    public async Task Rule_added_in_the_interactive_view_is_saved_as_a_request_and_hides_nothing()
    {
        using var repo = new Repo("lodash", "4.17.20");
        repo.Config("");
        var app = TuiRunner.CreateApp([repo.Root, "--source", $"local:{TestSupport.Advisories}"], repo.Dependencies(Policy()), color: false, autoRun: true);
        await app.PendingScan!;
        app.Poll();
        app.HandleKey(new ConsoleKeyInfo('g', ConsoleKey.G, false, false, false));
        app.HandleKey(new ConsoleKeyInfo('\r', ConsoleKey.Enter, false, false, false));
        Assert.True(app.OpenSuppress());
        app.SuppressValues[2] = "not reachable";
        app.PerformSuppress();

        Assert.Null(app.SuppressError);
        Assert.Contains("until it is approved in the portal", app.Toast);
        Assert.Single(app.Filtered);
        Assert.Null(app.Outcome!.Report.SuppressedFindings);
        Assert.Contains("not reachable", File.ReadAllText(Path.Combine(repo.Root, ".tromba", "suppressions.yaml")));
    }

    private static string Rule(string id, string author = "dev@example.test") =>
        $"suppressions:\n  - id: {id}\n    reason: accepted locally\n    author: {author}\n    expires: 2026-06-01\n";

    private static string Policy(params (string Type, string Target, string Until)[] approved) => new JsonObject
    {
        ["licenseRules"] = new JsonArray(),
        ["suppressions"] = new JsonArray([.. approved.Select(a => (JsonNode)new JsonObject
        {
            ["targetType"] = a.Type, ["targetValue"] = a.Target, ["reasonType"] = "Temporary", ["vexKind"] = "risk-accepted", ["justification"] = "accepted",
            ["expiresAt"] = $"{a.Until}T00:00:00Z", ["scope"] = "Project",
        })]),
    }.ToJsonString();

    internal sealed record Run(int Exit, string Output, string Error, JsonNode? Upload)
    {
        public string[] Findings => JsonNode.Parse(Output)!["findings"]!.AsArray().Select(f => (string)f!["package"]!["name"]!).ToArray();
    }

    internal sealed class Repo : IDisposable
    {
        private readonly string _dir = TestSupport.NewTempDir();
        private JsonNode? _upload;

        public Repo(string package, string version)
        {
            Directory.CreateDirectory(Root);
            var project = new JsonObject { ["name"] = "demo", ["dependencies"] = new JsonObject { [package] = version } };
            File.WriteAllText(Path.Combine(Root, "package.json"), project.ToJsonString());
            File.WriteAllText(Path.Combine(Root, "package-lock.json"), new JsonObject
            {
                ["name"] = "demo", ["lockfileVersion"] = 3,
                ["packages"] = new JsonObject { [""] = project, [$"node_modules/{package}"] = new JsonObject { ["version"] = version, ["license"] = "MIT" } },
            }.ToJsonString());
        }

        public string Root => Path.Combine(_dir, "repo");

        public void Config(string yaml) => Write("config.yaml", yaml);

        public void Rules(string yaml)
        {
            Config("");
            Write("suppressions.yaml", yaml);
        }

        public string[] Arguments(string[] flags) =>
        [
            "scan", Root, "--source", $"local:{TestSupport.Advisories}", "--no-tui", "--cache-dir", Path.Combine(_dir, "cache"),
            .. flags.Contains("--format") ? Array.Empty<string>() : ["--format", "json"], .. flags,
        ];

        /// <param name="policy">What the portal answers, or null when it cannot be reached.</param>
        public ScanDependencies Dependencies(string? policy) => new()
        {
            Clock = () => TestSupport.FixedNow,
            Delay = (_, _) => Task.CompletedTask,
            GetEnvironmentVariable = name => name switch { "TROMBA_PORTAL_URL" => "https://portal", "TROMBA_API_KEY" => "trmb_test_secret", "TROMBA_PORTAL_PROJECT" => "demo", _ => null },
            HttpHandler = new MockHttpHandler(req =>
            {
                if (policy is null) throw new HttpRequestException("DNS failure");
                if (req.Path == "/api/v1/policy") return MockHttpHandler.Json(policy);
                if (req.Path != "/api/v1/scans") return MockHttpHandler.Status(HttpStatusCode.NotFound);
                _upload = JsonNode.Parse(req.Body);
                return MockHttpHandler.Json("""{"projectId":"11111111-1111-1111-1111-111111111111","projectSlug":"demo"}""", HttpStatusCode.Created);
            }),
        };

        public async Task<Run> ScanAsync(string? policy, params string[] flags)
        {
            _upload = null;
            var (output, error) = (new StringWriter(), new StringWriter());
            var exit = await CliApp.RunAsync(Arguments(flags), output, error, false, Dependencies(policy), TestContext.Current.CancellationToken);
            return new(exit, output.ToString(), error.ToString(), _upload);
        }

        public void Dispose() => Directory.Delete(_dir, recursive: true);

        private void Write(string file, string content)
        {
            Directory.CreateDirectory(Path.Combine(Root, ".tromba"));
            File.WriteAllText(Path.Combine(Root, ".tromba", file), content);
        }
    }
}
