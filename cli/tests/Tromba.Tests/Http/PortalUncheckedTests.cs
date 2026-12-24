using System.Net;
using System.Text.Json.Nodes;
using Tromba.Cli;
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
        Assert.Equal(Findings(plain), Findings(upload));
        Assert.Equal((int)plain["assessment"]!["reportView"]!["total"]!, (int)upload["assessment"]!["reportView"]!["total"]!);
    }

    [Fact]
    public async Task Excluded_advisory_that_the_portal_suppressed_stays_suppressed()
    {
        var (upload, _) = await ScanAsync(flags: ["--exclude-advisory", "CVE-2021-23337"],
            suppressions: """[{"targetType":"Cve","targetValue":"CVE-2021-23337","reasonType":"Temporary","justification":"accepted","expiresAt":"2026-06-01T00:00:00Z","scope":"Project"}]""");

        Assert.Equal([(Lodash, true)], Findings(upload));
    }

    private static string[] Unchecked(JsonNode upload) => upload["uncheckedComponents"]?.AsArray().Select(p => (string)p!).ToArray() ?? [];

    private static JsonNode Package(JsonNode upload, string name) => upload["packages"]!.AsArray().Single(p => (string)p!["name"]! == name)!;

    private static (string, bool)[] Findings(JsonNode upload) => upload["findings"]!.AsArray()
        .Select(f => ($"{f!["ecosystem"]}:{f["packageName"]}@{f["packageVersion"]}", (bool)f["isSuppressed"]!)).Order().ToArray();

    private static async Task<(JsonNode Upload, int Exit)> ScanAsync(string[]? flags = null, Action<string>? arrange = null, string target = "", string suppressions = "[]")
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
            var stderr = new StringWriter();
            var exit = await CliApp.RunAsync(
                ["scan", Path.Combine(repo, target), "--source", $"local:{TestSupport.Advisories}", "--portal-url", "https://portal", "--api-key", "trmb_test_secret",
                 "--portal-project", "demo", "--no-tui", "--no-cache", "--no-config", "--format", "json", .. flags ?? []],
                new StringWriter(), stderr, false,
                new ScanDependencies { Clock = () => TestSupport.FixedNow, HttpHandler = handler, Delay = (_, _) => Task.CompletedTask, GetEnvironmentVariable = _ => null },
                TestContext.Current.CancellationToken);
            Assert.True(upload is not null, stderr.ToString());
            return (upload!, exit);
        }
        finally
        {
            Directory.Delete(repo, recursive: true);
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
