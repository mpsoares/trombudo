using System.Text.Json;
using System.Text.Json.Nodes;
using Tromba.Tests.Unit;

namespace Tromba.Tests.Reachability;

/// <summary>--reachability end to end through the CLI against real (emitted) assemblies and an npm source tree. Offline.</summary>
public sealed class ReachabilityCliTests
{
    private const string Cvss = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"; // 7.5 high

    private static JsonElement Root(string json) => JsonDocument.Parse(json).RootElement;

    private static void AssertSchemaValid(string json)
    {
        using var schema = JsonDocument.Parse(File.ReadAllText(TestSupport.SchemaPath));
        Assert.Empty(JsonSchemaValidator.Validate(schema.RootElement, Root(json)));
    }

    private static Dictionary<string, JsonElement> ByAdvisory(JsonElement root) =>
        root.GetProperty("findings").EnumerateArray().ToDictionary(f => f.GetProperty("advisory").GetProperty("id").GetString()!, f => f);

    private static string Status(JsonElement finding) => finding.GetProperty("reachability").GetProperty("status").GetString()!;

    private static JsonObject Advisory(string id, string eco, string pkg, params string[] symbols)
    {
        var affected = new JsonObject
        {
            ["package"] = new JsonObject { ["ecosystem"] = eco, ["name"] = pkg },
            ["ranges"] = new JsonArray(new JsonObject { ["type"] = eco == "npm" ? "SEMVER" : "ECOSYSTEM", ["events"] = new JsonArray(new JsonObject { ["introduced"] = "0" }) }),
        };
        if (symbols.Length > 0)
        {
            affected["ecosystem_specific"] = new JsonObject { ["affected_functions"] = new JsonArray(symbols.Select(s => (JsonNode)JsonValue.Create(s)!).ToArray()) };
        }

        return new JsonObject
        {
            ["id"] = id,
            ["summary"] = id,
            ["severity"] = new JsonArray(new JsonObject { ["type"] = "CVSS_V3", ["score"] = Cvss }),
            ["affected"] = new JsonArray(affected),
        };
    }

    private static string WriteAdvisories(string dir, params JsonObject[] advisories)
    {
        Directory.CreateDirectory(dir);
        File.WriteAllText(Path.Combine(dir, "advisories.json"), new JsonArray(advisories).ToJsonString());
        return "local:" + dir;
    }

    /// <summary>repo/App (built as AppVuln) referencing FixtureLib (→ FixtureDeep), FixtureUnused and a build-only analyzer package.</summary>
    internal static (string Repo, string Source) NuGetRepo(string app = "AppVuln", bool built = true)
    {
        var root = TestSupport.NewTempDir();
        var pkgs = Path.Combine(root, "pkgs");
        foreach (var lib in new[] { "FixtureLib", "FixtureDeep", "FixtureUnused" })
        {
            var d = Path.Combine(pkgs, lib.ToLowerInvariant(), "1.0.0", "lib", "net10.0");
            Directory.CreateDirectory(d);
            File.Copy(IlFixtures.PathOf(lib), Path.Combine(d, lib + ".dll"));
        }

        var repo = Path.Combine(root, "repo");
        var proj = Path.Combine(repo, "App");
        Directory.CreateDirectory(Path.Combine(proj, "obj"));
        File.WriteAllText(Path.Combine(proj, "App.csproj"), $"""
            <Project Sdk="Microsoft.NET.Sdk">
              <PropertyGroup><TargetFramework>net10.0</TargetFramework><AssemblyName>{app}</AssemblyName></PropertyGroup>
              <ItemGroup>
                <PackageReference Include="FixtureLib" Version="1.0.0" />
                <PackageReference Include="FixtureUnused" Version="1.0.0" />
                <PackageReference Include="Fixture.Analyzers" Version="1.0.0" />
              </ItemGroup>
            </Project>
            """);
        static JsonObject Pkg(string dll, JsonObject? deps = null)
        {
            var o = new JsonObject { ["type"] = "package", ["runtime"] = new JsonObject { [dll] = new JsonObject() } };
            if (deps is not null)
            {
                o["dependencies"] = deps;
            }

            return o;
        }

        var assets = new JsonObject
        {
            ["version"] = 3,
            ["targets"] = new JsonObject
            {
                ["net10.0"] = new JsonObject
                {
                    ["FixtureLib/1.0.0"] = Pkg("lib/net10.0/FixtureLib.dll", new JsonObject { ["FixtureDeep"] = "1.0.0" }),
                    ["FixtureDeep/1.0.0"] = Pkg("lib/net10.0/FixtureDeep.dll"),
                    ["FixtureUnused/1.0.0"] = Pkg("lib/net10.0/FixtureUnused.dll"),
                    ["Fixture.Analyzers/1.0.0"] = Pkg("lib/net10.0/_._"),
                },
            },
            ["libraries"] = new JsonObject
            {
                ["FixtureLib/1.0.0"] = new JsonObject { ["type"] = "package", ["path"] = "fixturelib/1.0.0" },
                ["FixtureDeep/1.0.0"] = new JsonObject { ["type"] = "package", ["path"] = "fixturedeep/1.0.0" },
                ["FixtureUnused/1.0.0"] = new JsonObject { ["type"] = "package", ["path"] = "fixtureunused/1.0.0" },
                ["Fixture.Analyzers/1.0.0"] = new JsonObject { ["type"] = "package", ["path"] = "fixture.analyzers/1.0.0" },
            },
            ["packageFolders"] = new JsonObject { [pkgs + Path.DirectorySeparatorChar] = new JsonObject() },
            ["project"] = new JsonObject
            {
                ["frameworks"] = new JsonObject
                {
                    ["net10.0"] = new JsonObject
                    {
                        ["targetAlias"] = "net10.0",
                        ["dependencies"] = new JsonObject { ["FixtureLib"] = new JsonObject(), ["FixtureUnused"] = new JsonObject(), ["Fixture.Analyzers"] = new JsonObject() },
                    },
                },
            },
        };
        File.WriteAllText(Path.Combine(proj, "obj", "project.assets.json"), assets.ToJsonString());
        if (built)
        {
            var bin = Path.Combine(proj, "bin", "Release", "net10.0");
            Directory.CreateDirectory(bin);
            File.Copy(IlFixtures.PathOf(app), Path.Combine(bin, app + ".dll"));
            // A stale reference assembly must never be picked as the build output.
            Directory.CreateDirectory(Path.Combine(proj, "obj", "Release", "net10.0", "ref"));
            File.Copy(IlFixtures.PathOf("AppNone"), Path.Combine(proj, "obj", "Release", "net10.0", "ref", app + ".dll"));
        }

        var src = WriteAdvisories(Path.Combine(root, "adv"),
            Advisory("ADV-LIB-PARSE", "NuGet", "FixtureLib", "Lib.Vuln.Parse"),
            Advisory("ADV-LIB-OTHER", "NuGet", "FixtureLib", "Lib.Vuln::Other()"),
            Advisory("ADV-LIB-NOSYM", "NuGet", "FixtureLib"),
            Advisory("ADV-DEEP", "NuGet", "FixtureDeep"),
            Advisory("ADV-UNUSED", "NuGet", "FixtureUnused"),
            Advisory("ADV-ANALYZER", "NuGet", "Fixture.Analyzers"));
        return (repo, src);
    }

    [Fact]
    public async Task Reachability_reports_per_project_progress()
    {
        var (repo, src) = NuGetRepo();
        var events = new List<Tromba.Scanning.ScanProgress>();
        await Tromba.Scanning.ScanPipeline.ExecuteAsync(Tromba.Cli.ArgParser.Parse(["scan", repo, "--source", src, "--reachability", "--no-cache"]).Options,
            new Tromba.Scanning.ScanDependencies { Clock = () => TestSupport.FixedNow }, _ => { }, TestContext.Current.CancellationToken, events.Add);
        var p = Assert.Single(events, e => e.Activity.StartsWith("Reachability: ", StringComparison.Ordinal));
        Assert.Equal((1, 1), (p.Processed, p.Total));
    }

    [Fact]
    public async Task NuGet_verdicts_from_the_built_assembly()
    {
        var (repo, src) = NuGetRepo();
        var r = await TestSupport.RunCli("scan", repo, "--source", src, "--reachability", "--format", "json", "--fail-on", "none");
        Assert.Equal(0, r.ExitCode);
        AssertSchemaValid(r.Stdout);
        var root = Root(r.Stdout);
        var f = ByAdvisory(root);
        Assert.Equal("reachable", Status(f["ADV-LIB-PARSE"]));
        Assert.Equal("symbol", f["ADV-LIB-PARSE"].GetProperty("reachability").GetProperty("level").GetString());
        Assert.Equal("Program.Main → Lib.Safe.RunVuln → Lib.Vuln.Parse", f["ADV-LIB-PARSE"].GetProperty("reachability").GetProperty("evidence")[0].GetString());
        Assert.Equal("unreachable", Status(f["ADV-LIB-OTHER"]));
        Assert.Equal("package-reachable", Status(f["ADV-LIB-NOSYM"]));
        Assert.Equal("package-reachable", Status(f["ADV-DEEP"]));
        Assert.Equal("unreachable", Status(f["ADV-UNUSED"]));
        Assert.Equal("package", f["ADV-UNUSED"].GetProperty("reachability").GetProperty("level").GetString());
        Assert.Equal("unknown", Status(f["ADV-ANALYZER"]));
        var loc = f["ADV-LIB-PARSE"].GetProperty("locations")[0].GetProperty("reachability");
        Assert.Equal("reachable", loc.GetProperty("status").GetString());

        var m = root.GetProperty("metrics").GetProperty("reachability");
        Assert.Equal(1, m.GetProperty("reachable").GetInt32());
        Assert.Equal(2, m.GetProperty("packageReachable").GetInt32());
        Assert.Equal(2, m.GetProperty("unreachable").GetInt32());
        Assert.Equal(1, m.GetProperty("unknown").GetInt32());
        var eff = root.GetProperty("metadata").GetProperty("effectiveOptions");
        Assert.True(eff.GetProperty("reachability").GetBoolean());
        Assert.Contains("Static reachability", root.GetProperty("metadata").GetProperty("assessmentBoundary").GetString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Boundary_footer_says_reachability_was_not_evaluated_without_the_flag()
    {
        var (repo, src) = NuGetRepo();
        var r = await TestSupport.RunCli("scan", repo, "--source", src, "--format", "json", "--fail-on", "none");
        Assert.Equal(0, r.ExitCode);
        var boundary = Root(r.Stdout).GetProperty("metadata").GetProperty("assessmentBoundary").GetString()!;
        Assert.Contains("Code reachability was not evaluated for this scan (enable with --reachability)", boundary, StringComparison.Ordinal);
        Assert.DoesNotContain("does not evaluate code reachability", boundary, StringComparison.Ordinal);
        Assert.False(Root(r.Stdout).TryGetProperty("findings", out var fs) && fs.EnumerateArray().Any(f => f.TryGetProperty("reachability", out var re) && re.ValueKind != JsonValueKind.Null));
    }

    [Fact]
    public async Task Interface_dispatch_and_unbuilt_projects()
    {
        var (repoB, srcB) = NuGetRepo("AppStepB");
        var b = ByAdvisory(Root((await TestSupport.RunCli("scan", repoB, "--source", srcB, "--reachability", "--format", "json")).Stdout));
        Assert.Equal("unreachable", Status(b["ADV-LIB-PARSE"]));
        Assert.Equal("unreachable", Status(b["ADV-DEEP"])); // FixtureDeep is only reachable through Lib.A.Do

        var (repoA, srcA) = NuGetRepo("AppStepA");
        var a = ByAdvisory(Root((await TestSupport.RunCli("scan", repoA, "--source", srcA, "--reachability", "--format", "json")).Stdout));
        Assert.Equal("reachable", Status(a["ADV-LIB-PARSE"]));
        Assert.Equal("package-reachable", Status(a["ADV-DEEP"]));

        var (repoU, srcU) = NuGetRepo(built: false);
        var u = ByAdvisory(Root((await TestSupport.RunCli("scan", repoU, "--source", srcU, "--reachability", "--format", "json")).Stdout));
        Assert.All(u.Values, f => Assert.Equal("unknown", Status(f)));
        Assert.Contains("no build output", u["ADV-LIB-PARSE"].GetProperty("reachability").GetProperty("reason").GetString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task User_symbols_file_upgrades_package_reachable_to_symbol_level()
    {
        var (repo, src) = NuGetRepo();
        var symbols = Path.Combine(TestSupport.NewTempDir(), "symbols.json");
        File.WriteAllText(symbols, """{"ADV-LIB-NOSYM": {"package": "FixtureLib", "symbols": ["Lib.Safe.RunVuln"]}, "ADV-UNUSED": ["Unused.Thing.Go"]}""");
        var r = await TestSupport.RunCli("scan", repo, "--source", src, "--reachability-symbols", symbols, "--format", "json");
        var f = ByAdvisory(Root(r.Stdout));
        Assert.Equal("reachable", Status(f["ADV-LIB-NOSYM"]));
        Assert.Equal(["Lib.Safe.RunVuln"], f["ADV-LIB-NOSYM"].GetProperty("reachability").GetProperty("symbols").EnumerateArray().Select(e => e.GetString()));
        Assert.Equal("unreachable", Status(f["ADV-UNUSED"]));

        File.WriteAllText(symbols, "[1]");
        var bad = await TestSupport.RunCli("scan", repo, "--source", src, "--reachability-symbols", symbols, "--format", "json");
        Assert.Equal(2, bad.ExitCode);
        Assert.Contains("reachability symbols", bad.Stderr, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Built_in_symbol_map_raises_to_reachable_and_never_lowers()
    {
        // GHSA-v7vf-f5q6-m899 maps to System.Formats.Nrbf.NrbfDecoder; FixtureLib reaches it only via Lib.Vuln.Other (AppAsync).
        static string Source()
        {
            var byAlias = Advisory("ADV-NRBF", "NuGet", "FixtureLib");
            byAlias["aliases"] = new JsonArray("GHSA-v7vf-f5q6-m899");
            return WriteAdvisories(Path.Combine(TestSupport.NewTempDir(), "adv"), Advisory("GHSA-v7vf-f5q6-m899", "NuGet", "FixtureLib"), byAlias);
        }

        var (hitRepo, _) = NuGetRepo("AppAsync");
        var hit = await TestSupport.RunCli("scan", hitRepo, "--source", Source(), "--reachability", "--format", "json", "--fail-on", "none");
        AssertSchemaValid(hit.Stdout);
        foreach (var f in ByAdvisory(Root(hit.Stdout)).Values)
        {
            var re = f.GetProperty("reachability");
            Assert.Equal("reachable", Status(f));
            Assert.Equal("symbol", re.GetProperty("level").GetString());
            Assert.EndsWith("Lib.Vuln.Other → System.Formats.Nrbf.NrbfDecoder.Decode", re.GetProperty("evidence")[0].GetString(), StringComparison.Ordinal);
            Assert.Contains("built-in .NET symbol map", re.GetProperty("reason").GetString(), StringComparison.Ordinal);
            Assert.Contains("System.Formats.Nrbf.NrbfDecoder", re.GetProperty("symbols").EnumerateArray().Select(e => e.GetString()));
        }

        var (missRepo, _) = NuGetRepo("AppSafe"); // package referenced, mapped symbol not reached
        var miss = ByAdvisory(Root((await TestSupport.RunCli("scan", missRepo, "--source", Source(), "--reachability", "--format", "json", "--fail-on", "none")).Stdout));
        Assert.All(miss.Values, f =>
        {
            Assert.Equal("package-reachable", Status(f));
            Assert.Contains("never lowers", f.GetProperty("reachability").GetProperty("reason").GetString(), StringComparison.Ordinal);
        });
    }

    [Fact]
    public async Task Hide_filter_policy_gate_sort_and_table()
    {
        var (repo, src) = NuGetRepo();
        string[] onlyUnreachable = ["--exclude-advisory", "ADV-LIB-PARSE,ADV-LIB-NOSYM,ADV-DEEP,ADV-ANALYZER"];

        var gated = await TestSupport.RunCli(["scan", repo, "--source", src, "--reachability", "--format", "json", .. onlyUnreachable]);
        Assert.Equal(1, gated.ExitCode);
        var ignored = await TestSupport.RunCli(["scan", repo, "--source", src, "--ignore-unreachable-in-policy", "--format", "json", .. onlyUnreachable]);
        Assert.Equal(0, ignored.ExitCode);
        Assert.Equal("pass", Root(ignored.Stdout).GetProperty("policyStatus").GetString());

        var hidden = await TestSupport.RunCli("scan", repo, "--source", src, "--hide-unreachable", "--format", "json", "--fail-on", "none");
        var ids = ByAdvisory(Root(hidden.Stdout)).Keys.Order(StringComparer.Ordinal).ToList();
        Assert.Equal(["ADV-ANALYZER", "ADV-DEEP", "ADV-LIB-NOSYM", "ADV-LIB-PARSE"], ids);
        Assert.Equal(2, Root(hidden.Stdout).GetProperty("metrics").GetProperty("filteredOutFindings").GetInt32());

        var sorted = await TestSupport.RunCli("scan", repo, "--source", src, "--sort", "reachability", "--format", "json", "--fail-on", "none");
        var order = Root(sorted.Stdout).GetProperty("findings").EnumerateArray().Select(f => Status(f)).ToList();
        Assert.Equal(["reachable", "package-reachable", "package-reachable", "unknown", "unreachable", "unreachable"], order);

        var table = await TestSupport.RunCli("scan", repo, "--source", src, "--reachability", "--view", "detailed", "--fail-on", "none", "--max-width", "0");
        Assert.Contains("REACH", table.Stdout, StringComparison.Ordinal);
        Assert.Contains("Reachability: reachable 1  package-reachable 2  unreachable 2  unknown 1", table.Stdout, StringComparison.Ordinal);
        Assert.Contains("reachability: reachable (symbol level)", table.Stdout, StringComparison.Ordinal);
        Assert.Contains("Program.Main → Lib.Safe.RunVuln → Lib.Vuln.Parse", table.Stdout, StringComparison.Ordinal);

        var csv = await TestSupport.RunCli("scan", repo, "--source", src, "--reachability", "--format", "csv", "--fail-on", "none");
        Assert.Contains(",reachability,reachability_evidence", csv.Stdout.Split("\r\n")[0], StringComparison.Ordinal);
        var sarif = await TestSupport.RunCli("scan", repo, "--source", src, "--reachability", "--format", "sarif", "--fail-on", "none");
        Assert.Contains("\"reachability\": \"reachable\"", sarif.Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Human_reports_tag_reachability()
    {
        var (repo, src) = NuGetRepo();
        var action = await TestSupport.RunCli("scan", repo, "--source", src, "--reachability", "--format", "action-md", "--fail-on", "none");
        Assert.Contains("· REACHABLE", action.Stdout, StringComparison.Ordinal);
        Assert.Contains("· UNREACHABLE", action.Stdout, StringComparison.Ordinal);
        Assert.Contains("- **Reachability:** `reachable` — Program.Main → Lib.Safe.RunVuln → Lib.Vuln.Parse", action.Stdout, StringComparison.Ordinal);
        var pr = await TestSupport.RunCli("scan", repo, "--source", src, "--reachability", "--format", "pr-comment", "--fail-on", "none");
        Assert.Contains("reachability: 1 reachable, 2 in use, 2 unreachable, 1 unknown", pr.Stdout, StringComparison.Ordinal);
        var html = await TestSupport.RunCli("scan", repo, "--source", src, "--reachability", "--format", "html", "--fail-on", "none");
        Assert.Contains("UNREACHABLE", html.Stdout, StringComparison.Ordinal);
        var plain = await TestSupport.RunCli("scan", repo, "--source", src, "--format", "action-md", "--fail-on", "none");
        Assert.DoesNotContain("REACHABLE", plain.Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Without_the_flag_reports_carry_no_reachability()
    {
        var (repo, src) = NuGetRepo();
        var r = await TestSupport.RunCli("scan", repo, "--source", src, "--format", "json", "--fail-on", "none");
        Assert.DoesNotContain("\"reachability\"", r.Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Config_keys_enable_reachability()
    {
        var (repo, src) = NuGetRepo();
        File.WriteAllText(TestSupport.ProjectFile(repo), "reachability:\n  enabled: true\n  hide_unreachable: true\n");
        var r = await TestSupport.RunCli("scan", repo, "--source", src, "--format", "json", "--fail-on", "none");
        var root = Root(r.Stdout);
        Assert.Equal(4, root.GetProperty("findings").GetArrayLength());
        Assert.True(root.GetProperty("metadata").GetProperty("effectiveOptions").GetProperty("hideUnreachable").GetBoolean());

        File.WriteAllText(TestSupport.ProjectFile(repo), "reachability:\n  enable: true\n");
        var bad = await TestSupport.RunCli("scan", repo, "--source", src, "--format", "json");
        Assert.Equal(2, bad.ExitCode);
    }

    [Fact]
    public async Task Npm_verdicts_from_source_imports_and_lockfile_closure()
    {
        var repo = TestSupport.NewTempDir();
        File.WriteAllText(Path.Combine(repo, "package.json"), """
            {"name":"app","version":"1.0.0","dependencies":{"lodash":"4.17.20","express":"4.17.1","left-pad":"1.3.0","pug":"3.0.0","aliased":"npm:real-pkg@1.0.0"},
             "devDependencies":{"jest":"29.0.0","eslint":"8.0.0"},"scripts":{"test":"jest --ci"}}
            """);
        File.WriteAllText(Path.Combine(repo, "package-lock.json"), """
            {"name":"app","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{
            "":{"name":"app","version":"1.0.0","dependencies":{"lodash":"4.17.20","express":"4.17.1","left-pad":"1.3.0","pug":"3.0.0","aliased":"npm:real-pkg@1.0.0"},"devDependencies":{"jest":"29.0.0","eslint":"8.0.0"}},
            "node_modules/lodash":{"version":"4.17.20"},
            "node_modules/express":{"version":"4.17.1","dependencies":{"qs":"6.7.0"}},
            "node_modules/qs":{"version":"6.7.0"},
            "node_modules/left-pad":{"version":"1.3.0"},
            "node_modules/pug":{"version":"3.0.0"},
            "node_modules/aliased":{"name":"real-pkg","version":"1.0.0"},
            "node_modules/jest":{"version":"29.0.0","dev":true},
            "node_modules/eslint":{"version":"8.0.0","dev":true,"dependencies":{"minimatch":"3.0.4"}},
            "node_modules/minimatch":{"version":"3.0.4","dev":true}
            }}
            """);
        Directory.CreateDirectory(Path.Combine(repo, "src"));
        File.WriteAllText(Path.Combine(repo, "src", "app.ts"), """
            import express from 'express';
            import { merge } from "lodash";
            import { thing } from 'aliased';
            // require('left-pad')
            const app = express();
            app.set('view engine', 'pug');
            merge({}, thing);
            """);
        Directory.CreateDirectory(Path.Combine(repo, "node_modules", "left-pad"));
        File.WriteAllText(Path.Combine(repo, "node_modules", "left-pad", "index.js"), "require('left-pad')");
        var src = WriteAdvisories(Path.Combine(TestSupport.NewTempDir(), "adv"),
            Advisory("N-TPL", "npm", "lodash", "lodash.template"),
            Advisory("N-MERGE", "npm", "lodash", "_.merge"),
            Advisory("N-QS", "npm", "qs", "qs.parse"),
            Advisory("N-LP", "npm", "left-pad"),
            Advisory("N-PUG", "npm", "pug"),
            Advisory("N-ALIAS", "npm", "real-pkg", "thing"),
            Advisory("N-JEST", "npm", "jest"),
            Advisory("N-MM", "npm", "minimatch"));

        var r = await TestSupport.RunCli("scan", repo, "--source", src, "--reachability", "--format", "json", "--fail-on", "none");
        Assert.Equal(0, r.ExitCode);
        AssertSchemaValid(r.Stdout);
        var f = ByAdvisory(Root(r.Stdout));
        Assert.Equal("reachable", Status(f["N-MERGE"]));
        Assert.Equal("unreachable", Status(f["N-TPL"]));
        Assert.Equal("package-reachable", Status(f["N-QS"]));
        Assert.Contains("dependency of express", f["N-QS"].GetProperty("reachability").GetProperty("evidence")[0].GetString(), StringComparison.Ordinal);
        Assert.Equal("unreachable", Status(f["N-LP"]));
        Assert.Equal("package-reachable", Status(f["N-PUG"]));
        Assert.Equal("reachable", Status(f["N-ALIAS"]));
        Assert.Equal("package-reachable", Status(f["N-JEST"]));
        Assert.Equal("unknown", Status(f["N-MM"]));
    }

    [Fact]
    public async Task Npm_project_without_sources_is_unknown()
    {
        var repo = TestSupport.NewTempDir();
        File.WriteAllText(Path.Combine(repo, "package.json"), """{"name":"app","version":"1.0.0","dependencies":{"left-pad":"1.3.0"}}""");
        File.WriteAllText(Path.Combine(repo, "package-lock.json"), """{"name":"app","lockfileVersion":3,"packages":{"":{"name":"app","dependencies":{"left-pad":"1.3.0"}},"node_modules/left-pad":{"version":"1.3.0"}}}""");
        var src = WriteAdvisories(Path.Combine(TestSupport.NewTempDir(), "adv"), Advisory("N-LP", "npm", "left-pad"));
        var f = ByAdvisory(Root((await TestSupport.RunCli("scan", repo, "--source", src, "--reachability", "--format", "json")).Stdout));
        Assert.Equal("unknown", Status(f["N-LP"]));
    }
}
