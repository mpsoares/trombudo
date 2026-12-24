using System.Net;
using System.Text.Json.Nodes;
using Tromba.Cli;
using Tromba.Enrichment;
using Tromba.Model;
using Tromba.Scanning;
using Xunit;

namespace Tromba.Tests;

/// <summary>What a repository leaves out of its scan is reported to the portal, so leaving it out never looks like fixing it.</summary>
public sealed class PortalUncheckedTests
{
    private const string Lodash = "npm:lodash@4.17.20";

    [Fact]
    public async Task Everything_checked_reports_nothing_left_out()
    {
        var (upload, _) = await ScanAsync();

        Assert.Empty(Unchecked(upload));
        Assert.False((bool)Package(upload, "lodash")["excluded"]!);
        Assert.Null(Package(upload, "lodash")["excludedBy"]);
    }

    [Theory]
    [InlineData("missing")]
    [InlineData("unreadable")]
    [InlineData("excluded")]
    public async Task Folder_that_was_not_checked_is_named(string why)
    {
        var (upload, _) = await ScanAsync(arrange: repo =>
        {
            var lockFile = Path.Combine(repo, "apps", "api", "package-lock.json");
            if (why == "missing") File.Delete(lockFile);
            if (why == "unreadable") File.WriteAllText(lockFile, "{ broken");
        }, flags: why == "excluded" ? ["--exclude-path", "apps/api/**"] : []);

        Assert.Equal(["apps/api/package.json"], Unchecked(upload));
        Assert.Equal(["apps/web/package.json"], upload["components"]!.AsArray().Select(c => (string)c!["path"]!));
    }

    [Fact]
    public async Task Paths_are_relative_to_the_repository_when_a_folder_is_scanned()
    {
        var (upload, _) = await ScanAsync(arrange: repo => File.Delete(Path.Combine(repo, "apps", "api", "package-lock.json")), target: "apps");

        Assert.Equal("apps", (string?)upload["scanRoot"]);
        Assert.Equal(["apps/api/package.json"], Unchecked(upload));
    }

    [Fact]
    public async Task Projects_of_an_ecosystem_that_was_not_selected_are_named()
    {
        var (upload, _) = await ScanAsync(arrange: repo => File.WriteAllText(Path.Combine(repo, "Svc.csproj"),
            "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup></Project>"),
            flags: ["--ecosystem", "npm"]);

        Assert.Equal(["Svc.csproj"], Unchecked(upload));
    }

    [Theory]
    [InlineData("package-lock.json", "")]
    [InlineData("package-lock.json", "{ broken")]
    [InlineData("yarn.lock", "")]
    [InlineData("pnpm-lock.yaml", "")]
    [InlineData("pnpm-lock.yaml", "\tbroken: [")]
    public async Task Every_member_of_an_unchecked_workspace_is_named(string lockFile, string content)
    {
        var (upload, _) = await ScanAsync(arrange: repo =>
        {
            var shop = Path.Combine(repo, "shop");
            foreach (var member in new[] { "a", "b" })
            {
                Directory.CreateDirectory(Path.Combine(shop, "packages", member));
                File.WriteAllText(Path.Combine(shop, "packages", member, "package.json"), new JsonObject { ["name"] = member, ["dependencies"] = new JsonObject { ["ms"] = "2.0.0" } }.ToJsonString());
            }
            File.WriteAllText(Path.Combine(shop, "package.json"), """{"name":"shop","workspaces":["packages/*"]}""");
            if (content.Length > 0) File.WriteAllText(Path.Combine(shop, lockFile), content);
        });

        Assert.Equal(["shop/package.json", "shop/packages/a/package.json", "shop/packages/b/package.json"], Unchecked(upload));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("{ broken")]
    public async Task DotNet_project_without_a_usable_restore_result_is_named(string? lockContent)
    {
        var (upload, _) = await ScanAsync(arrange: repo =>
        {
            var dir = Directory.CreateDirectory(Path.Combine(repo, "svc")).FullName;
            File.WriteAllText(Path.Combine(dir, "Svc.csproj"),
                "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup></Project>");
            if (lockContent is not null) File.WriteAllText(Path.Combine(dir, "packages.lock.json"), lockContent);
        });

        Assert.Equal(["svc/Svc.csproj"], Unchecked(upload));
    }

    [Fact]
    public async Task Deleted_folder_is_not_named()
    {
        var (upload, _) = await ScanAsync(arrange: repo => Directory.Delete(Path.Combine(repo, "apps", "api"), recursive: true));

        Assert.Empty(Unchecked(upload));
    }

    [Fact]
    public async Task Excluded_package_is_marked_with_the_rule_that_excluded_it()
    {
        var (upload, _) = await ScanAsync(flags: ["--exclude-package", "npm:lod*"]);

        Assert.True((bool)Package(upload, "lodash")["excluded"]!);
        Assert.Equal("npm:lod*", (string?)Package(upload, "lodash")["excludedBy"]);
        Assert.False((bool)Package(upload, "left-pad")["excluded"]!);
        Assert.Empty(Findings(upload));
    }

    [Theory]
    [InlineData("GHSA-35jh-r3h4-6jhm")]
    [InlineData("CVE-2021-23337")]
    public async Task Excluded_advisory_is_still_uploaded_but_does_not_fail_the_build(string id)
    {
        var (plain, plainExit) = await ScanAsync();
        var (upload, exit) = await ScanAsync(flags: ["--exclude-advisory", id]);

        Assert.Equal(ExitCodes.PolicyFailure, plainExit);
        Assert.Equal(ExitCodes.Ok, exit);
        Assert.Contains((Lodash, false), Findings(plain));
        // Everything the portal acts on is the same, exploited status included.
        Assert.True((bool)Assert.Single(plain["findings"]!.AsArray())!["isKev"]!);
        Assert.Equal(plain["findings"]!.ToJsonString(), upload["findings"]!.ToJsonString());
        plain["assessment"]!["id"] = upload["assessment"]!["id"] = null;
        Assert.Equal(plain["assessment"]!.ToJsonString(), upload["assessment"]!.ToJsonString());
    }

    [Fact]
    public async Task Excluded_advisory_that_the_portal_suppressed_stays_suppressed()
    {
        var (upload, _) = await ScanAsync(flags: ["--exclude-advisory", "CVE-2021-23337"],
            suppressions: """[{"targetType":"Cve","targetValue":"CVE-2021-23337","reasonType":"Temporary","justification":"accepted","expiresAt":"2026-06-01T00:00:00Z","scope":"Project"}]""");

        Assert.Equal([(Lodash, true)], Findings(upload));
    }

    [Theory]
    [InlineData("GHSA-35jh-r3h4-6jhm")]
    [InlineData("cve-2021-23337")]
    public async Task Repository_suppression_is_uploaded_as_a_request_with_everything_the_portal_needs_to_decide(string id)
    {
        var (plain, plainExit) = await ScanAsync();
        var (upload, exit) = await ScanAsync(localRules: $"suppressions:\n  - id: {id}\n    reason: accepted locally\n    expires: 2026-06-01\n");

        Assert.Equal(ExitCodes.PolicyFailure, plainExit);
        Assert.Equal(ExitCodes.Ok, exit);
        var finding = Assert.Single(upload["findings"]!.AsArray())!;
        Assert.Equal(["GHSA-35jh-r3h4-6jhm"], finding["aliases"]!.AsArray().Select(a => (string)a!));
        // The portal opens it until someone approves, so it needs the same threat data as any other finding.
        Assert.True((bool)finding["isKev"]!);
        finding["isSuppressed"] = false;
        Assert.Equal(Assert.Single(plain["findings"]!.AsArray())!.ToJsonString(), finding.ToJsonString());
        // The request names the ID the portal stores, so that the finding shows it.
        Assert.Equal("CVE-2021-23337", (string?)Assert.Single(upload["localSuppressions"]!.AsArray())!["targetValue"], ignoreCase: true);
    }

    [Theory]
    [InlineData("GHSA-35jh-r3h4-6jhm", null)]
    [InlineData("GHSA-35jh-r3h4-6jhm", "npm:left-pad")]
    public async Task Repository_suppression_that_hides_nothing_in_this_scan_is_not_requested(string id, string? package)
    {
        var (upload, _) = await ScanAsync(
            arrange: repo => { if (package is null) Npm(Path.Combine(repo, "apps", "api"), "lodash", "4.17.21"); },
            localRules: $"suppressions:\n  - id: {id}\n{(package is null ? "" : $"    package: {package}\n")}    reason: accepted locally\n    expires: 2026-06-01\n");

        Assert.Null(upload["localSuppressions"]);
    }

    private static string[] Unchecked(JsonNode upload) => upload["uncheckedComponents"]?.AsArray().Select(p => (string)p!).ToArray() ?? [];

    private static JsonNode Package(JsonNode upload, string name) => upload["packages"]!.AsArray().Single(p => (string)p!["name"]! == name)!;

    private static (string, bool)[] Findings(JsonNode upload) => upload["findings"]!.AsArray()
        .Select(f => ($"{f!["ecosystem"]}:{f["packageName"]}@{f["packageVersion"]}", (bool)f["isSuppressed"]!)).Order().ToArray();

    private static async Task<(JsonNode Upload, int Exit)> ScanAsync(string[]? flags = null, Action<string>? arrange = null, string target = "", string suppressions = "[]", string? localRules = null)
    {
        JsonNode? upload = null;
        var handler = new MockHttpHandler(req =>
        {
            if (req.Path == "/api/v1/policy") return MockHttpHandler.Json($$"""{"licenseRules":[],"suppressions":{{suppressions}}}""");
            if (req.Path != "/api/v1/scans") return MockHttpHandler.Status(HttpStatusCode.NotFound);
            upload = JsonNode.Parse(req.Body);
            return MockHttpHandler.Json("""{"projectId":"11111111-1111-1111-1111-111111111111","projectSlug":"demo"}""", HttpStatusCode.Created);
        });
        var repo = TestSupport.NewTempDir();
        try
        {
            Directory.CreateDirectory(Path.Combine(repo, ".git"));
            File.WriteAllText(Path.Combine(repo, ".git", "HEAD"), "ref: refs/heads/main\n");
            Npm(Path.Combine(repo, "apps", "web"), "left-pad", "1.3.0");
            Npm(Path.Combine(repo, "apps", "api"), "lodash", "4.17.20");
            arrange?.Invoke(repo);
            if (localRules is not null)
            {
                Directory.CreateDirectory(Path.Combine(repo, ".tromba"));
                File.WriteAllText(Path.Combine(repo, ".tromba", "config.yaml"), "");
                File.WriteAllText(Path.Combine(repo, ".tromba", "suppressions.yaml"), localRules);
            }
            var stderr = new StringWriter();
            var exit = await CliApp.RunAsync(
                ["scan", Path.Combine(repo, target), "--source", $"local:{TestSupport.Advisories}", "--portal-url", "https://portal", "--api-key", "trmb_test_secret",
                 "--portal-project", "demo", "--no-tui", "--no-cache", "--format", "json", .. localRules is null ? ["--no-config"] : Array.Empty<string>(), .. flags ?? []],
                new StringWriter(), stderr, false,
                new ScanDependencies { Clock = () => TestSupport.FixedNow, HttpHandler = handler, Delay = (_, _) => Task.CompletedTask, GetEnvironmentVariable = _ => null, EnricherFactory = (_, _) => [new Exploited()] },
                TestContext.Current.CancellationToken);
            Assert.True(upload is not null, stderr.ToString());
            return (upload!, exit);
        }
        finally
        {
            Directory.Delete(repo, recursive: true);
        }
    }

    private sealed class Exploited : IEnricher
    {
        public string Name => "kev";

        public Task<IReadOnlyList<OperationalError>> EnrichAsync(IReadOnlyList<Finding> findings, CancellationToken cancellationToken)
        {
            foreach (var f in findings) f.ThreatIntel = new ThreatIntel { KnownExploited = true, EpssScore = 0.9 };
            return Task.FromResult<IReadOnlyList<OperationalError>>([]);
        }
    }

    private static void Npm(string dir, string package, string version)
    {
        Directory.CreateDirectory(dir);
        var name = Path.GetFileName(dir);
        var root = new JsonObject { ["name"] = name, ["dependencies"] = new JsonObject { [package] = version } };
        File.WriteAllText(Path.Combine(dir, "package.json"), root.ToJsonString());
        File.WriteAllText(Path.Combine(dir, "package-lock.json"), new JsonObject
        {
            ["name"] = name, ["lockfileVersion"] = 3,
            ["packages"] = new JsonObject { [""] = root, [$"node_modules/{package}"] = new JsonObject { ["version"] = version, ["license"] = "MIT" } },
        }.ToJsonString());
    }
}
