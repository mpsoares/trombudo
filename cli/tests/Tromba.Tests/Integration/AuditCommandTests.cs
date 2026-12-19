using System.Text.Json;

namespace Tromba.Tests;

/// <summary><c>tromba audit</c>: recorded license and suppression decisions, offline.</summary>
public sealed class AuditCommandTests
{
    // FixedNow is 2026-01-02.
    private static string Repo()
    {
        var dir = TestSupport.NewTempDir();
        File.WriteAllText(Path.Combine(dir, "package.json"), """{"name":"app","dependencies":{"@vendor/a":"1.0.0","@vendor/b":"1.0.0","left-pad":"1.3.0"}}""");
        File.WriteAllText(Path.Combine(dir, "package-lock.json"), """
            {"name":"app","lockfileVersion":3,"packages":{
              "":{"name":"app","dependencies":{"@vendor/a":"1.0.0","@vendor/b":"1.0.0","left-pad":"1.3.0"}},
              "node_modules/@vendor/a":{"version":"1.0.0"},
              "node_modules/@vendor/b":{"version":"1.0.0"},
              "node_modules/left-pad":{"version":"1.3.0","license":"MIT"}}}
            """);
        var cfg = Directory.CreateDirectory(Path.Combine(dir, ".tromba")).FullName;
        File.WriteAllText(Path.Combine(cfg, "config.yaml"), """
            licenses:
              tiers:
                LicenseRef-Vendor: proprietary
                LicenseRef-Gone: proprietary
              allow:
                - package: npm:left-pad
                  reason: legal sign-off
            """);
        File.WriteAllText(Path.Combine(cfg, "licenses.yaml"), """
            overrides:
              - package: "npm:@vendor/*"
                version: "1.*"
                license: LicenseRef-Vendor
                reason: vendor EULA
                author: alice
                reference: TICKET-1
                review_by: "2026-06-01"
              - package: npm:gone
                version: 1.0.0
                license: MIT
                reason: removed dependency
                author: bob
                review_by: "2025-12-01"
            """);
        File.WriteAllText(Path.Combine(cfg, "suppressions.yaml"), """
            suppressions:
              - id: GHSA-aaaa-bbbb-cccc
                package: npm:left-pad
                reason: not reachable
                author: carol
                expires: "2025-12-31"
              - id: CVE-2025-0001
                reason: mitigated by proxy
                author: carol
                expires: "2026-01-20"
            """);
        return dir;
    }

    private static Dictionary<string, JsonElement> Entries(string json) =>
        JsonDocument.Parse(json).RootElement.GetProperty("entries").EnumerateArray()
            .ToDictionary(e => e.GetProperty("rule").GetString()!);

    private static string[] Flags(JsonElement e) => [.. e.GetProperty("flags").EnumerateArray().Select(f => f.GetString()!)];

    [Fact]
    public async Task Reports_every_decision_with_breadth_dates_and_stale_rules()
    {
        var r = await TestSupport.RunCli("audit", Repo(), "--format", "json");
        Assert.Equal(0, r.ExitCode);
        var root = JsonDocument.Parse(r.Stdout).RootElement;
        Assert.Equal(3, root.GetProperty("packages").GetInt32());
        var e = Entries(r.Stdout);
        Assert.Equal(7, e.Count);

        var vendor = e["npm:@vendor/*@1.*"];
        Assert.Equal(2, vendor.GetProperty("matches").GetInt32());
        Assert.Equal("licenses.yaml", vendor.GetProperty("source").GetString());
        Assert.Equal("TICKET-1", vendor.GetProperty("reference").GetString());
        Assert.Empty(Flags(vendor));
        Assert.Equal(["review-overdue", "stale"], Flags(e["npm:gone@1.0.0"]));
        Assert.Equal(["undated", "no-author"], Flags(e["npm:left-pad"]));
        Assert.Equal(2, e["LicenseRef-Vendor"].GetProperty("matches").GetInt32());
        Assert.Equal(["stale"], Flags(e["LicenseRef-Gone"]));

        var expired = e["GHSA-aaaa-bbbb-cccc in npm:left-pad"];
        Assert.Equal(1, expired.GetProperty("matches").GetInt32());
        Assert.Equal(["expired"], Flags(expired));
        var unscoped = e["CVE-2025-0001"];
        Assert.Equal(JsonValueKind.Null, unscoped.GetProperty("matches").ValueKind);
        Assert.Equal(["expiring-soon"], Flags(unscoped));
        Assert.Contains("suppressions-html", root.GetProperty("notes")[0].GetString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Scope_flags_and_fail_on_expired()
    {
        var dir = Repo();
        var licenses = await TestSupport.RunCli("audit", dir, "--licenses", "--format", "json", "--fail-on-expired");
        Assert.Equal(1, licenses.ExitCode); // review overdue
        Assert.All(Entries(licenses.Stdout).Values, x => Assert.StartsWith("license-", x.GetProperty("kind").GetString(), StringComparison.Ordinal));

        var supp = await TestSupport.RunCli("audit", dir, "--suppressions", "--format", "json");
        Assert.Equal(0, supp.ExitCode);
        Assert.Equal(2, Entries(supp.Stdout).Count);

        File.WriteAllText(Path.Combine(dir, ".tromba", "suppressions.yaml"), "suppressions: []\n");
        Assert.Equal(0, (await TestSupport.RunCli("audit", dir, "--suppressions", "--fail-on-expired")).ExitCode);
    }

    [Theory]
    [InlineData("table", "FLAGS: review-overdue, stale")]
    [InlineData("markdown", "| license-override | `npm:@vendor/*@1.*`")]
    [InlineData("html", "<title>Tromba | Decision audit</title>")]
    public async Task Renders_each_format(string format, string expected)
    {
        var r = await TestSupport.RunCli("audit", Repo(), "--format", format);
        Assert.Equal(0, r.ExitCode);
        Assert.Contains(expected, r.Stdout, StringComparison.Ordinal);
        Assert.Contains("7 decisions: 1 expired, 1 review-overdue, 1 expiring-soon, 1 undated, 1 no-author, 2 stale", r.Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Without_inventory_matches_are_not_checked()
    {
        var dir = Repo();
        File.Delete(Path.Combine(dir, "package-lock.json"));
        File.Delete(Path.Combine(dir, "package.json"));
        var r = await TestSupport.RunCli("audit", dir, "--format", "json");
        Assert.Equal(0, r.ExitCode);
        Assert.All(Entries(r.Stdout).Values, x => Assert.DoesNotContain("stale", Flags(x)));
        Assert.Contains("not checked", r.Stdout, StringComparison.Ordinal);
    }
}
