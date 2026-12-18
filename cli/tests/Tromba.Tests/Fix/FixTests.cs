using System.Text;
using System.Text.Json;
using Tromba.Cli;
using Tromba.Fix;
using Tromba.Scanning;

namespace Tromba.Tests.Fix;

public sealed class FixEditorTests
{
    [Fact]
    public void ItemVersion_prefers_VersionOverride_and_reads_child_elements()
    {
        const string a = """<PackageReference Include="X" Version="1.0.0" VersionOverride="1.2.0" />""";
        var slot = MsBuildText.ItemVersion(a, MsBuildText.Tag(a, "PackageReference", "X")!, "PackageReference")!;
        Assert.Equal(("1.2.0", "VersionOverride"), (slot.Value, slot.Kind));

        const string b = "<PackageReference Include=\"X\">\n  <Version>2.0.0</Version>\n</PackageReference>";
        var child = MsBuildText.ItemVersion(b, MsBuildText.Tag(b, "PackageReference", "X")!, "PackageReference")!;
        Assert.Equal("2.0.0", child.Value);
        Assert.Equal("<PackageReference Include=\"X\">\n  <Version>2.1.0</Version>\n</PackageReference>", MsBuildText.SetSlot(b, child, "2.1.0"));
    }

    [Fact]
    public void Tag_ignores_commented_out_references()
    {
        const string t = "<!-- <PackageReference Include=\"X\" Version=\"0.1.0\" /> -->\n<PackageReference Include=\"X\" Version=\"1.0.0\" />";
        var tag = MsBuildText.Tag(t, "PackageReference", "X")!;
        Assert.Contains("1.0.0", tag.Value, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("1.2.3", true)]
    [InlineData("1.2.3-beta.1", true)]
    [InlineData("[1.0,2.0)", false)]
    [InlineData("1.*", false)]
    [InlineData("$(V)", false)]
    public void IsLiteralVersion(string v, bool expected) => Assert.Equal(expected, MsBuildText.IsLiteralVersion(v));

    [Fact]
    public void InsertItem_keeps_alphabetical_order_and_indentation()
    {
        var t = "<Project>\n  <ItemGroup>\n    <PackageVersion Include=\"A\" Version=\"1.0.0\" />\n    <PackageVersion Include=\"C\" Version=\"1.0.0\" />\n  </ItemGroup>\n</Project>\n";
        var r = MsBuildText.InsertItem(t, "PackageVersion", "B", "<PackageVersion Include=\"B\" Version=\"2.0.0\" />");
        Assert.Equal("<Project>\n  <ItemGroup>\n    <PackageVersion Include=\"A\" Version=\"1.0.0\" />\n    <PackageVersion Include=\"B\" Version=\"2.0.0\" />\n    <PackageVersion Include=\"C\" Version=\"1.0.0\" />\n  </ItemGroup>\n</Project>\n", r);
    }

    [Fact]
    public void InsertItem_stays_inside_a_single_line_ItemGroup_and_creates_one_when_missing()
    {
        var compact = "<Project>\n  <ItemGroup><PackageVersion Include=\"Z\" Version=\"1.0.0\" /></ItemGroup>\n</Project>\n";
        Assert.Equal("<Project>\n  <ItemGroup><PackageVersion Include=\"Z\" Version=\"1.0.0\" /><PackageVersion Include=\"Y\" Version=\"2.0.0\" /></ItemGroup>\n</Project>\n",
            MsBuildText.InsertItem(compact, "PackageVersion", "Y", "<PackageVersion Include=\"Y\" Version=\"2.0.0\" />"));

        var none = "<Project>\r\n\t<PropertyGroup />\r\n</Project>\r\n";
        Assert.Equal("<Project>\r\n\t<PropertyGroup />\r\n\t<ItemGroup>\r\n\t\t<PackageReference Include=\"Y\" />\r\n\t</ItemGroup>\r\n</Project>\r\n",
            MsBuildText.InsertItem(none, "PackageReference", "Y", "<PackageReference Include=\"Y\" />"));
    }

    [Fact]
    public void SetOrAddProperty_updates_or_inserts()
    {
        Assert.Equal("<P><A>true</A></P>", MsBuildText.SetOrAddProperty("<P><A>false</A></P>", "A", "true"));
        var t = "<Project>\n  <PropertyGroup>\n    <X>1</X>\n  </PropertyGroup>\n</Project>";
        Assert.Equal("<Project>\n  <PropertyGroup>\n    <A>true</A>\n    <X>1</X>\n  </PropertyGroup>\n</Project>", MsBuildText.SetOrAddProperty(t, "A", "true"));
        var c = "<Project>\n  <PropertyGroup><X>1</X></PropertyGroup>\n</Project>";
        Assert.Equal("<Project>\n  <PropertyGroup><A>true</A><X>1</X></PropertyGroup>\n</Project>", MsBuildText.SetOrAddProperty(c, "A", "true"));
    }

    [Theory]
    [InlineData("^1.2.3", "^1.4.0")]
    [InlineData("~1.2.3", "~1.4.0")]
    [InlineData("1.2.3", "1.4.0")]
    [InlineData(">=1.2.3", ">=1.4.0")]
    [InlineData("npm:lodash@^1.2.3", "npm:lodash@^1.4.0")]
    [InlineData("npm:@scope/pkg@1.2.3", "npm:@scope/pkg@1.4.0")]
    [InlineData("1.x", null)]
    [InlineData(">=1.0.0 <2.0.0", null)]
    [InlineData("^1.0.0 || ^2.0.0", null)]
    [InlineData("latest", null)]
    [InlineData("workspace:*", null)]
    [InlineData("git+https://github.com/a/b.git", null)]
    public void NpmSpec_rewrite(string spec, string? expected) => Assert.Equal(expected, NpmSpec.Rewrite(spec, "1.4.0"));

    [Fact]
    public void JsonText_inserts_nested_objects_with_the_file_indentation_and_newline()
    {
        var t = "{\r\n    \"name\": \"x\",\r\n    \"dependencies\": {\r\n        \"a\": \"1.0.0\"\r\n    }\r\n}\r\n";
        var r = JsonText.SetString(t, ["pnpm", "overrides"], "ms@2.0.0", "2.1.1");
        Assert.Equal("{\r\n    \"name\": \"x\",\r\n    \"dependencies\": {\r\n        \"a\": \"1.0.0\"\r\n    },\r\n    \"pnpm\": {\r\n        \"overrides\": {\r\n            \"ms@2.0.0\": \"2.1.1\"\r\n        }\r\n    }\r\n}\r\n", r);

        var again = JsonText.SetString(r, ["pnpm", "overrides"], "ms@2.0.0", "2.1.2");
        Assert.Contains("\"ms@2.0.0\": \"2.1.2\"", again, StringComparison.Ordinal);
        var added = JsonText.SetString(again, ["pnpm", "overrides"], "qs@1.0.0", "1.0.1");
        Assert.Contains("\"ms@2.0.0\": \"2.1.2\",\r\n            \"qs@1.0.0\": \"1.0.1\"\r\n        }", added, StringComparison.Ordinal);
    }

    [Fact]
    public void JsonText_handles_empty_and_compact_objects_and_rejects_invalid_json()
    {
        Assert.Equal("{\n  \"overrides\": {\n    \"a\": \"1\"\n  }\n}", JsonText.SetString("{\n  \"overrides\": {}\n}", ["overrides"], "a", "1"));
        Assert.Equal("{\"a\": {\"b\": \"1\", \"c\": \"2\"}}", JsonText.SetString("{\"a\": {\"b\": \"1\"}}", ["a"], "c", "2"));
        Assert.Throws<FixFileException>(() => JsonText.SetString("{\"a\": 1,}", ["x"], "y", "z"));
        Assert.Throws<FixFileException>(() => JsonText.SetString("{\"overrides\": {\"a\": {\".\": \"1\"}}}", ["overrides"], "a", "2"));
    }

    [Fact]
    public void UnifiedDiff_emits_hunks_with_context()
    {
        var before = string.Join('\n', Enumerable.Range(1, 20).Select(i => $"line {i}")) + "\n";
        var after = before.Replace("line 10\n", "line ten\n", StringComparison.Ordinal);
        var d = UnifiedDiff.Create("f.txt", before, after);
        Assert.Equal("--- a/f.txt\n+++ b/f.txt\n@@ -7,7 +7,7 @@\n line 7\n line 8\n line 9\n-line 10\n+line ten\n line 11\n line 12\n line 13\n", d);
    }

    [Fact]
    public void TextDoc_preserves_bom_and_refuses_utf16()
    {
        var dir = TestSupport.NewTempDir();
        var p = Path.Combine(dir, "a.csproj");
        File.WriteAllBytes(p, [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes("<Project>\r\n</Project>\r\n")]);
        var doc = TextDoc.Load("a.csproj", p);
        Assert.True(doc.Bom);
        Assert.Equal("\r\n", doc.NewLine);
        Assert.Equal(File.ReadAllBytes(p), doc.Encode());

        File.WriteAllBytes(p, Encoding.Unicode.GetPreamble().Concat(Encoding.Unicode.GetBytes("<Project/>")).ToArray());
        Assert.Throws<FixFileException>(() => TextDoc.Load("a.csproj", p));
    }
}

public sealed class FixOptionsTests
{
    [Theory]
    [InlineData("patch", true, false, false)]
    [InlineData("minor", true, true, false)]
    [InlineData("major", true, true, true)]
    [InlineData(null, true, true, false)]
    [InlineData("unknown", false, false, false)]
    public void Allows_only_known_upgrades_up_to_the_maximum(string? maximum, bool patch, bool minor, bool major)
    {
        var options = maximum is null ? new FixOptions() : new FixOptions { MaxUpgrade = maximum };
        Assert.Equal(patch, options.AllowsUpgrade("patch"));
        Assert.Equal(minor, options.AllowsUpgrade("minor"));
        Assert.Equal(major, options.AllowsUpgrade("major"));
        Assert.False(options.AllowsUpgrade("upgrade")); // Unclassified by ActionPlan.
        Assert.False(options.AllowsUpgrade("unknown"));
    }
}

public sealed class FixCommandTests
{
    private const string Bom = "﻿";

    /// <summary>A repo with a CPM NuGet project, a non-CPM project using a version property, and an npm project.</summary>
    private static (string Repo, string Advisories) Setup()
    {
        var root = TestSupport.NewTempDir();
        var repo = Path.Combine(root, "repo");
        var adv = Path.Combine(root, "adv");
        void W(string rel, string content)
        {
            var p = Path.Combine(repo, rel);
            Directory.CreateDirectory(Path.GetDirectoryName(p)!);
            File.WriteAllText(p, content, new UTF8Encoding(false));
        }

        W("src/Directory.Packages.props", "<Project>\n  <PropertyGroup>\n    <ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally>\n  </PropertyGroup>\n  <ItemGroup>\n    <PackageVersion Include=\"Acme.Http\" Version=\"1.0.0\" />\n    <PackageVersion Include=\"Newtonsoft.Json\" Version=\"12.0.1\" />\n  </ItemGroup>\n</Project>\n");
        W("src/App/App.csproj", Bom + "<Project Sdk=\"Microsoft.NET.Sdk\">\r\n  <PropertyGroup>\r\n    <TargetFramework>net8.0</TargetFramework>\r\n  </PropertyGroup>\r\n  <ItemGroup>\r\n    <PackageReference Include=\"Acme.Http\" />\r\n    <PackageReference Include=\"Newtonsoft.Json\" />\r\n  </ItemGroup>\r\n</Project>\r\n");
        W("src/App/packages.lock.json", Lock(cpm: true));
        W("legacy/Lib/Lib.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\">\n  <PropertyGroup>\n    <TargetFramework>net8.0</TargetFramework>\n    <JsonVersion>12.0.1</JsonVersion>\n  </PropertyGroup>\n  <ItemGroup>\n    <PackageReference Include=\"Acme.Http\" Version=\"1.0.0\" />\n    <PackageReference Include=\"Newtonsoft.Json\" Version=\"$(JsonVersion)\" />\n  </ItemGroup>\n</Project>\n");
        W("legacy/Lib/packages.lock.json", Lock(cpm: false));
        W("web/package.json", "{\n  \"name\": \"web\",\n  \"version\": \"1.0.0\",\n  \"dependencies\": {\n    \"debug\": \"2.6.8\",\n    \"lodash\": \"^4.17.20\"\n  }\n}\n");
        W("web/package-lock.json", NpmLock("2.0.0", "4.17.20"));

        Directory.CreateDirectory(adv);
        void A(string id, string eco, string name, string fixedIn) => File.WriteAllText(Path.Combine(adv, id + ".json"),
            $$"""{"schema_version":"1.6.0","id":"{{id}}","modified":"2024-02-01T00:00:00Z","published":"2024-01-01T00:00:00Z","summary":"{{name}} issue","affected":[{"package":{"ecosystem":"{{eco}}","name":"{{name}}"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"{{fixedIn}}"}]}],"versions":[]}],"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}""");
        A("TEST-NJ", "NuGet", "Newtonsoft.Json", "13.0.1");
        A("TEST-STEW", "NuGet", "System.Text.Encodings.Web", "4.5.1");
        A("TEST-MS", "npm", "ms", "2.1.1");
        A("TEST-LD", "npm", "lodash", "4.17.21");
        return (repo, adv);
    }

    private static string Lock(bool cpm) => $$"""
        {
          "version": 1,
          "dependencies": {
            "net8.0": {
              "Acme.Http": {
                "type": "{{(cpm ? "Direct" : "Direct")}}",
                "requested": "[1.0.0, )",
                "resolved": "1.0.0",
                "contentHash": "x",
                "dependencies": { "System.Text.Encodings.Web": "4.5.0" }
              },
              "Newtonsoft.Json": {
                "type": "Direct",
                "requested": "[12.0.1, )",
                "resolved": "12.0.1",
                "contentHash": "y"
              },
              "System.Text.Encodings.Web": {
                "type": "Transitive",
                "resolved": "4.5.0",
                "contentHash": "z"
              }
            }
          }
        }
        """;

    private static string NpmLock(string ms, string lodash) => $$"""
        {
          "name": "web",
          "version": "1.0.0",
          "lockfileVersion": 3,
          "requires": true,
          "packages": {
            "": { "name": "web", "version": "1.0.0", "dependencies": { "debug": "2.6.8", "lodash": "^4.17.20" } },
            "node_modules/debug": { "version": "2.6.8", "resolved": "https://registry.npmjs.org/debug/-/debug-2.6.8.tgz", "dependencies": { "ms": "2.0.0" } },
            "node_modules/ms": { "version": "{{ms}}", "resolved": "https://registry.npmjs.org/ms/-/ms-{{ms}}.tgz" },
            "node_modules/lodash": { "version": "{{lodash}}", "resolved": "https://registry.npmjs.org/lodash/-/lodash-{{lodash}}.tgz" }
          }
        }
        """;

    private sealed class FakeTools(Func<string, IReadOnlyList<string>, string, ToolResult> onRun) : IToolRunner
    {
        public List<string> Calls { get; } = [];

        public Task<ToolResult> RunAsync(string tool, IReadOnlyList<string> args, string workingDirectory, TimeSpan timeout, CancellationToken ct)
        {
            Calls.Add(tool + " " + string.Join(' ', args));
            return Task.FromResult(onRun(tool, args, workingDirectory));
        }
    }

    private static readonly ToolResult Ok = new(0, false, false, "", TimeSpan.Zero);

    private static async Task<TestSupport.CliResult> Fix(IToolRunner? tools, params string[] args)
    {
        var stdout = new StringWriter(new StringBuilder()) { NewLine = "\n" };
        var stderr = new StringWriter(new StringBuilder()) { NewLine = "\n" };
        var baseDeps = TestSupport.Deps;
        var deps = new ScanDependencies
        {
            Clock = baseDeps.Clock,
            HttpHandler = baseDeps.HttpHandler,
            Delay = baseDeps.Delay,
            RestoreRunnerFactory = baseDeps.RestoreRunnerFactory,
            ToolRunnerFactory = tools is null ? baseDeps.ToolRunnerFactory : () => tools,
        };
        var code = await CliApp.RunAsync(["fix", .. args, "--no-cache"], stdout, stderr, stdoutIsTerminal: false, deps, TestContext.Current.CancellationToken);
        return new TestSupport.CliResult(code, stdout.ToString(), stderr.ToString());
    }

    private static Dictionary<string, byte[]> Snapshot(string dir) =>
        Directory.GetFiles(dir, "*", SearchOption.AllDirectories).ToDictionary(f => f, File.ReadAllBytes);

    private static void AssertUnchanged(Dictionary<string, byte[]> before, string dir)
    {
        var after = Snapshot(dir);
        Assert.Equal(before.Keys.Order(), after.Keys.Order());
        foreach (var (k, v) in before)
        {
            Assert.True(v.AsSpan().SequenceEqual(after[k]), $"{k} changed");
        }
    }

    [Theory]
    [InlineData("patch", false, false)]
    [InlineData("minor", true, false)]
    [InlineData("major", true, true)]
    [InlineData(null, true, false)]
    public async Task Max_upgrade_is_inclusive_for_NuGet_and_npm(string? maximum, bool minor, bool major)
    {
        var (repo, adv) = Setup();
        File.WriteAllText(Path.Combine(adv, "TEST-DEBUG.json"), """
            {"id":"TEST-DEBUG","modified":"2024-02-01T00:00:00Z","summary":"No fix yet",
             "affected":[{"package":{"ecosystem":"npm","name":"debug"},"versions":["2.6.8"]}]}
            """);
        string[] limit = maximum is null ? [] : ["--max-upgrade", maximum];
        var r = await Fix(null, [repo, "--source", "local:" + adv, "--json", "--apply", .. limit]);
        Assert.Equal(0, r.ExitCode);

        using var doc = JsonDocument.Parse(r.Stdout);
        var changes = doc.RootElement.GetProperty("changes").EnumerateArray()
            .Select(c => c.GetProperty("package").GetString()).ToHashSet(StringComparer.Ordinal);
        Assert.Contains("System.Text.Encodings.Web", changes); // NuGet patch
        Assert.Contains("lodash", changes); // npm patch
        Assert.Equal(minor, changes.Contains("ms"));
        Assert.Equal(major, changes.Contains("Newtonsoft.Json"));
        Assert.DoesNotContain("debug", changes);
        Assert.Contains(doc.RootElement.GetProperty("skipped").EnumerateArray(), s =>
            s.GetProperty("package").GetString() == "debug" && s.GetProperty("reason").GetString() == "no published fixed version");
    }

    [Fact]
    public async Task Dry_run_prints_a_diff_and_writes_nothing()
    {
        var (repo, adv) = Setup();
        var before = Snapshot(repo);
        var r = await Fix(null, repo, "--source", "local:" + adv);
        Assert.Equal(0, r.ExitCode);
        AssertUnchanged(before, repo);
        Assert.Contains("dry run, nothing written", r.Stdout, StringComparison.Ordinal);
        Assert.Contains("+    <PackageVersion Include=\"System.Text.Encodings.Web\" Version=\"4.5.1\" />", r.Stdout, StringComparison.Ordinal);
        Assert.Contains("+    \"lodash\": \"^4.17.21\"", r.Stdout, StringComparison.Ordinal);
        Assert.Contains("Newtonsoft.Json@12.0.1 -> 13.0.1: major upgrade exceeds --max-upgrade minor", r.Stdout, StringComparison.Ordinal);
        Assert.Contains("--verify would run:", r.Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Apply_edits_cpm_property_and_npm_files_preserving_bom_and_crlf()
    {
        var (repo, adv) = Setup();
        var r = await Fix(null, repo, "--source", "local:" + adv, "--apply", "--max-upgrade", "major");
        Assert.Equal(0, r.ExitCode);

        var props = File.ReadAllText(Path.Combine(repo, "src/Directory.Packages.props"));
        Assert.Contains("<CentralPackageTransitivePinningEnabled>true</CentralPackageTransitivePinningEnabled>", props, StringComparison.Ordinal);
        Assert.Contains("    <PackageVersion Include=\"Newtonsoft.Json\" Version=\"13.0.1\" />\n", props, StringComparison.Ordinal);
        Assert.Contains("    <PackageVersion Include=\"Acme.Http\" Version=\"1.0.0\" />\n    <PackageVersion Include=\"Newtonsoft.Json\" Version=\"13.0.1\" />\n    <PackageVersion Include=\"System.Text.Encodings.Web\" Version=\"4.5.1\" />\n", props, StringComparison.Ordinal);

        // Version-less CPM reference: the csproj itself is untouched (BOM + CRLF intact).
        var app = File.ReadAllBytes(Path.Combine(repo, "src/App/App.csproj"));
        Assert.Equal([0xEF, 0xBB, 0xBF], app[..3]);
        Assert.DoesNotContain("13.0.1", Encoding.UTF8.GetString(app), StringComparison.Ordinal);

        var lib = File.ReadAllText(Path.Combine(repo, "legacy/Lib/Lib.csproj"));
        Assert.Contains("<JsonVersion>13.0.1</JsonVersion>", lib, StringComparison.Ordinal);
        Assert.Contains("Version=\"$(JsonVersion)\"", lib, StringComparison.Ordinal);
        Assert.Contains("    <PackageReference Include=\"System.Text.Encodings.Web\" Version=\"4.5.1\" />\n", lib, StringComparison.Ordinal);

        var pkg = File.ReadAllText(Path.Combine(repo, "web/package.json"));
        Assert.Equal("{\n  \"name\": \"web\",\n  \"version\": \"1.0.0\",\n  \"dependencies\": {\n    \"debug\": \"2.6.8\",\n    \"lodash\": \"^4.17.21\"\n  },\n  \"overrides\": {\n    \"ms@2.0.0\": \"2.1.1\"\n  }\n}\n", pkg);
        Assert.Contains("Lockfiles were not regenerated", r.Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public async Task No_transitive_leaves_pins_out()
    {
        var (repo, adv) = Setup();
        var r = await Fix(null, repo, "--source", "local:" + adv, "--apply", "--no-transitive");
        Assert.Equal(0, r.ExitCode);
        Assert.DoesNotContain("System.Text.Encodings.Web", File.ReadAllText(Path.Combine(repo, "src/Directory.Packages.props")), StringComparison.Ordinal);
        Assert.DoesNotContain("overrides", File.ReadAllText(Path.Combine(repo, "web/package.json")), StringComparison.Ordinal);
        Assert.Contains("transitive (--no-transitive)", r.Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Verify_succeeds_when_the_rescan_no_longer_reports_the_targets()
    {
        var (repo, adv) = Setup();
        var tools = new FakeTools((tool, args, cwd) =>
        {
            // Simulate restore/install regenerating the lock files at the pinned versions.
            if (tool == "npm") File.WriteAllText(Path.Combine(cwd, "package-lock.json"), NpmLock("2.1.1", "4.17.21"));
            if (tool == "dotnet" && args[0] == "restore")
            {
                var lockPath = Path.Combine(Path.GetDirectoryName(args[1])!, "packages.lock.json");
                File.WriteAllText(lockPath, File.ReadAllText(lockPath).Replace("12.0.1", "13.0.1", StringComparison.Ordinal).Replace("4.5.0", "4.5.1", StringComparison.Ordinal));
            }

            return Ok;
        });
        var r = await Fix(tools, repo, "--source", "local:" + adv, "--verify", "--max-upgrade", "major");
        Assert.True(r.ExitCode == 0, r.Stdout + r.Stderr);
        Assert.Contains("Verified:", r.Stdout, StringComparison.Ordinal);
        Assert.Contains(tools.Calls, c => c.StartsWith("dotnet restore", StringComparison.Ordinal) && c.EndsWith("--force-evaluate", StringComparison.Ordinal));
        Assert.Contains(tools.Calls, c => c.StartsWith("dotnet build", StringComparison.Ordinal) && c.Contains("--no-restore", StringComparison.Ordinal));
        Assert.Contains("npm install --package-lock-only --ignore-scripts --no-audit --no-fund", tools.Calls);
        Assert.Contains("13.0.1", File.ReadAllText(Path.Combine(repo, "src/Directory.Packages.props")), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Verify_failure_rolls_back_every_file_including_lockfiles()
    {
        var (repo, adv) = Setup();
        var before = Snapshot(repo);
        var tools = new FakeTools((tool, args, cwd) =>
        {
            if (tool == "npm")
            {
                File.WriteAllText(Path.Combine(cwd, "package-lock.json"), "garbage");
                File.WriteAllText(Path.Combine(cwd, "npm-shrinkwrap.json"), "{}");
                return new ToolResult(1, false, false, "npm ERR! ETARGET No matching version", TimeSpan.Zero);
            }

            return Ok;
        });
        var r = await Fix(tools, repo, "--source", "local:" + adv, "--verify");
        Assert.Equal(1, r.ExitCode);
        AssertUnchanged(before, repo);
        Assert.Contains("all changes were rolled back", r.Stderr, StringComparison.Ordinal);
        Assert.Contains("ETARGET", r.Stderr, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Verify_fails_and_rolls_back_when_findings_survive_the_rescan()
    {
        var (repo, adv) = Setup();
        var before = Snapshot(repo);
        var r = await Fix(new FakeTools((_, _, _) => Ok), repo, "--source", "local:" + adv, "--verify");
        Assert.Equal(1, r.ExitCode);
        AssertUnchanged(before, repo);
        Assert.Contains("still vulnerable: ms@2.0.0 in web/package.json", r.Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Missing_tool_rolls_back_and_names_it()
    {
        var (repo, adv) = Setup();
        var before = Snapshot(repo);
        var r = await Fix(new FakeTools((_, _, _) => new ToolResult(-1, false, true, "", TimeSpan.Zero)), repo, "--source", "local:" + adv, "--verify");
        Assert.Equal(1, r.ExitCode);
        AssertUnchanged(before, repo);
        Assert.Contains("dotnet not found on PATH", r.Stderr, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Ranges_and_multiply_defined_properties_become_manual_items()
    {
        var (repo, adv) = Setup();
        var lib = Path.Combine(repo, "legacy/Lib/Lib.csproj");
        File.WriteAllText(lib, File.ReadAllText(lib).Replace("<JsonVersion>12.0.1</JsonVersion>", "<JsonVersion>12.0.1</JsonVersion>\n    <JsonVersion Condition=\"'$(X)'=='1'\">12.0.2</JsonVersion>", StringComparison.Ordinal));
        var pkg = Path.Combine(repo, "web/package.json");
        File.WriteAllText(pkg, File.ReadAllText(pkg).Replace("^4.17.20", ">=4.0.0 <5.0.0", StringComparison.Ordinal));
        var before = Snapshot(repo);
        var r = await Fix(null, repo, "--source", "local:" + adv, "--max-upgrade", "major", "--json");
        Assert.Equal(0, r.ExitCode);
        AssertUnchanged(before, repo);
        using var doc = System.Text.Json.JsonDocument.Parse(r.Stdout);
        var reasons = doc.RootElement.GetProperty("manual").EnumerateArray().Select(m => m.GetProperty("reason").GetString()!).ToList();
        Assert.Contains(reasons, x => x.Contains("property JsonVersion is defined 2 times", StringComparison.Ordinal));
        Assert.Contains(reasons, x => x.Contains("spec \">=4.0.0 <5.0.0\" for lodash", StringComparison.Ordinal));
        Assert.Equal("dry-run", doc.RootElement.GetProperty("mode").GetString());
    }

    [Fact]
    public async Task Overrides_are_not_added_for_packages_the_root_declares_directly()
    {
        var (repo, adv) = Setup();
        var pkg = Path.Combine(repo, "web/package.json");
        File.WriteAllText(pkg, File.ReadAllText(pkg).Replace("\n}\n", ",\n  \"peerDependencies\": {\n    \"ms\": \"*\"\n  }\n}\n", StringComparison.Ordinal));
        var r = await Fix(null, repo, "--source", "local:" + adv, "--json");
        using var doc = System.Text.Json.JsonDocument.Parse(r.Stdout);
        Assert.DoesNotContain(doc.RootElement.GetProperty("changes").EnumerateArray(), c => c.GetProperty("package").GetString() == "ms");
        Assert.Contains(doc.RootElement.GetProperty("manual").EnumerateArray(), m => m.GetProperty("reason").GetString()!.Contains("also a direct dependency", StringComparison.Ordinal));
    }

    /// <summary>
    /// Non-CPM solution where Microsoft.Bcl.Cryptography@10.0.2 reaches Api only through ProjectReference Infra (Infra itself
    /// resolves an older System.IdentityModel.Tokens.Jwt that does not depend on it), Tests through Api, and Web through a package.
    /// </summary>
    private static (string Repo, string Advisories) SetupProjectChain()
    {
        var root = TestSupport.NewTempDir();
        var repo = Path.Combine(root, "repo");
        var adv = Path.Combine(root, "adv");
        void W(string rel, string content)
        {
            var p = Path.Combine(repo, rel);
            Directory.CreateDirectory(Path.GetDirectoryName(p)!);
            File.WriteAllText(p, content, new UTF8Encoding(false));
        }

        static string Proj(string items) => $"<Project Sdk=\"Microsoft.NET.Sdk\">\n  <PropertyGroup>\n    <TargetFramework>net10.0</TargetFramework>\n  </PropertyGroup>\n  <ItemGroup>\n{items}  </ItemGroup>\n</Project>\n";
        W("svc/Infra/Infra.csproj", Proj("    <PackageReference Include=\"System.IdentityModel.Tokens.Jwt\" Version=\"8.12.0\" />\n"));
        W("svc/Infra/packages.lock.json", """
            {"version": 1, "dependencies": {"net10.0": {
              "System.IdentityModel.Tokens.Jwt": {"type": "Direct", "requested": "[8.12.0, )", "resolved": "8.12.0", "contentHash": "j"}
            }}}
            """);
        W("svc/Api/Api.csproj", Proj("    <PackageReference Include=\"Acme.Web\" Version=\"1.0.0\" />\n    <ProjectReference Include=\"..\\Infra\\Infra.csproj\" />\n"));
        W("svc/Api/packages.lock.json", ApiLock("10.0.2"));
        W("svc/Tests/Tests.csproj", Proj("    <PackageReference Include=\"xunit\" Version=\"2.9.2\" />\n    <ProjectReference Include=\"..\\Api\\Api.csproj\" />\n    <ProjectReference Include=\"..\\Infra\\Infra.csproj\" />\n"));
        W("svc/Tests/packages.lock.json", TestsLock("10.0.2"));
        W("web/Web/Web.csproj", Proj("    <PackageReference Include=\"Acme.Crypto\" Version=\"1.0.0\" />\n"));
        W("web/Web/packages.lock.json", WebLock("10.0.2"));

        Directory.CreateDirectory(adv);
        File.WriteAllText(Path.Combine(adv, "TEST-BCL.json"),
            """{"schema_version":"1.6.0","id":"TEST-BCL","modified":"2026-02-01T00:00:00Z","published":"2026-01-01T00:00:00Z","summary":"bcl","affected":[{"package":{"ecosystem":"NuGet","name":"Microsoft.Bcl.Cryptography"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"10.0.0"},{"fixed":"10.0.16"}]}],"versions":[]}],"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}""");
        return (repo, adv);
    }

    private static string ApiLock(string bcl) => $$$$"""
        {"version": 1, "dependencies": {"net10.0": {
          "Acme.Web": {"type": "Direct", "requested": "[1.0.0, )", "resolved": "1.0.0", "contentHash": "a",
            "dependencies": {"System.IdentityModel.Tokens.Jwt": "8.15.0"}},
          "Microsoft.Bcl.Cryptography": {"type": "Transitive", "resolved": "{{{{bcl}}}}", "contentHash": "b"},
          "System.IdentityModel.Tokens.Jwt": {"type": "Transitive", "resolved": "8.15.0", "contentHash": "j",
            "dependencies": {"Microsoft.Bcl.Cryptography": "10.0.2"}},
          "infra": {"type": "Project", "dependencies": {"System.IdentityModel.Tokens.Jwt": "[8.12.0, )"}}
        }}}
        """;

    private static string TestsLock(string bcl) => $$$$"""
        {"version": 1, "dependencies": {"net10.0": {
          "xunit": {"type": "Direct", "requested": "[2.9.2, )", "resolved": "2.9.2", "contentHash": "x"},
          "Acme.Web": {"type": "Transitive", "resolved": "1.0.0", "contentHash": "a",
            "dependencies": {"System.IdentityModel.Tokens.Jwt": "8.15.0"}},
          "Microsoft.Bcl.Cryptography": {"type": "Transitive", "resolved": "{{{{bcl}}}}", "contentHash": "b"},
          "System.IdentityModel.Tokens.Jwt": {"type": "Transitive", "resolved": "8.15.0", "contentHash": "j",
            "dependencies": {"Microsoft.Bcl.Cryptography": "10.0.2"}},
          "api": {"type": "Project", "dependencies": {"Acme.Web": "[1.0.0, )", "Infra": "[1.0.0, )"}},
          "infra": {"type": "Project", "dependencies": {"System.IdentityModel.Tokens.Jwt": "[8.12.0, )"}}
        }}}
        """;

    private static string WebLock(string bcl) => $$$$"""
        {"version": 1, "dependencies": {"net10.0": {
          "Acme.Crypto": {"type": "Direct", "requested": "[1.0.0, )", "resolved": "1.0.0", "contentHash": "c",
            "dependencies": {"Microsoft.Bcl.Cryptography": "10.0.2"}},
          "Microsoft.Bcl.Cryptography": {"type": "Transitive", "resolved": "{{{{bcl}}}}", "contentHash": "b"}
        }}}
        """;

    [Fact]
    public async Task Transitive_pin_covers_projects_that_reach_the_package_through_a_ProjectReference()
    {
        var (repo, adv) = SetupProjectChain();
        var r = await Fix(null, repo, "--source", "local:" + adv, "--json");
        Assert.True(r.ExitCode == 0, r.Stdout + r.Stderr);
        using var doc = System.Text.Json.JsonDocument.Parse(r.Stdout);
        var changed = doc.RootElement.GetProperty("changes").EnumerateArray().Select(c => c.GetProperty("file").GetString()).Order(StringComparer.Ordinal).ToList();

        // Web reaches it through a package; Api only through Infra, which does not resolve it itself, so Api needs its own pin.
        // Tests reaches it through Api, whose pin flows to it.
        Assert.Equal(["svc/Api/Api.csproj", "web/Web/Web.csproj"], changed);
        Assert.Contains(doc.RootElement.GetProperty("notes").EnumerateArray(), n => n.GetString() == "svc/Tests/Tests.csproj: Microsoft.Bcl.Cryptography@10.0.2 arrives through svc/Api/Api.csproj, which is fixed by this plan");
    }

    [Fact]
    public async Task Verify_fails_when_a_project_outside_the_edited_set_still_resolves_the_vulnerable_version()
    {
        var (repo, adv) = SetupProjectChain();
        var before = Snapshot(repo);

        // Restore picks up the pins in Api and Web, but Tests keeps 10.0.2 (e.g. the Api pin does not flow).
        var tools = new FakeTools((tool, args, cwd) =>
        {
            if (tool == "dotnet" && args[0] == "restore")
            {
                var dir = Path.GetDirectoryName(args[1])!;
                var lockPath = Path.Combine(dir, "packages.lock.json");
                if (Path.GetFileName(dir) is "Api") File.WriteAllText(lockPath, ApiLock("10.0.16"));
                if (Path.GetFileName(dir) is "Web") File.WriteAllText(lockPath, WebLock("10.0.16"));
            }

            return Ok;
        });
        var r = await Fix(tools, repo, "--source", "local:" + adv, "--verify");
        Assert.Equal(1, r.ExitCode);
        AssertUnchanged(before, repo);
        Assert.Contains("still vulnerable: Microsoft.Bcl.Cryptography@10.0.2 in svc/Tests/Tests.csproj", r.Stdout, StringComparison.Ordinal);
        Assert.DoesNotContain("Verified:", r.Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Verify_passes_once_every_occurrence_is_gone()
    {
        var (repo, adv) = SetupProjectChain();
        var tools = new FakeTools((tool, args, cwd) =>
        {
            if (tool == "dotnet" && args[0] == "restore")
            {
                var dir = Path.GetDirectoryName(args[1])!;
                var lockPath = Path.Combine(dir, "packages.lock.json");
                if (Path.GetFileName(dir) is "Api") File.WriteAllText(lockPath, ApiLock("10.0.16"));
                if (Path.GetFileName(dir) is "Web") File.WriteAllText(lockPath, WebLock("10.0.16"));
                File.WriteAllText(Path.Combine(repo, "svc/Tests/packages.lock.json"), TestsLock("10.0.16"));
            }

            return Ok;
        });
        var r = await Fix(tools, repo, "--source", "local:" + adv, "--verify");
        Assert.True(r.ExitCode == 0, r.Stdout + r.Stderr);
        Assert.Contains("Verified: 3 targeted finding(s) resolved", r.Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Executor_checks_every_occurrence_not_only_planned_projects()
    {
        var (repo, adv) = SetupProjectChain();
        var opts = ArgParser.Parse(["scan", repo, "--source", "local:" + adv, "--no-tui", "--no-cache"]).Options;
        var outcome = await ScanPipeline.ExecuteAsync(opts, TestSupport.Deps, _ => { }, TestContext.Current.CancellationToken);
        var plan = FixPlanner.Build(outcome.Report, outcome.Occurrences, new FixOptions());

        // Simulate the old planner: Tests is neither a target nor a known manual location.
        plan.Targets.RemoveAll(t => t.ProjectPath == "svc/Tests/Tests.csproj");
        var run = await FixExecutor.RunAsync(plan, verify: true, new FakeTools((_, _, _) => Ok), TimeSpan.FromMinutes(1),
            ct => ScanPipeline.ExecuteAsync(opts, TestSupport.Deps, _ => { }, ct), _ => { }, TestContext.Current.CancellationToken);
        Assert.False(run.Verified);
        Assert.Contains(run.Remaining, t => t.ProjectPath == "svc/Tests/Tests.csproj");
    }

    [Fact]
    public async Task Verify_fails_and_rolls_back_when_rescan_is_incomplete()
    {
        var (repo, adv) = SetupProjectChain();
        var before = Snapshot(repo);
        var opts = ArgParser.Parse(["scan", repo, "--source", "local:" + adv, "--no-tui", "--no-cache"]).Options;
        var initial = await ScanPipeline.ExecuteAsync(opts, TestSupport.Deps, _ => { }, TestContext.Current.CancellationToken);
        var plan = FixPlanner.Build(initial.Report, initial.Occurrences, new FixOptions());
        Assert.NotEmpty(plan.Files);

        // Simulate a failed re-scan that returns zero findings and AssessmentStatus = failed.
        var missingAdv = Path.Combine(TestSupport.NewTempDir(), "missing.json");
        var brokenOpts = ArgParser.Parse(["scan", repo, "--source", "local:" + missingAdv, "--no-tui", "--no-cache"]).Options;
        var run = await FixExecutor.RunAsync(plan, verify: true, new FakeTools((_, _, _) => Ok), TimeSpan.FromMinutes(1),
            ct => ScanPipeline.ExecuteAsync(brokenOpts, TestSupport.Deps, _ => { }, ct), _ => { }, TestContext.Current.CancellationToken);

        Assert.False(run.Verified);
        Assert.True(run.RolledBack);
        Assert.Contains("expected complete", run.Failure, StringComparison.OrdinalIgnoreCase);
        AssertUnchanged(before, repo);
    }

    [Fact]
    public async Task Verify_fails_and_rolls_back_when_replacement_version_has_an_advisory()
    {
        var (repo, adv) = SetupProjectChain();
        // Add a second advisory that affects the replacement version 10.0.16 itself.
        File.WriteAllText(Path.Combine(adv, "TEST-BCL.json"), """
            [
              {
                "id": "GHSA-bcl-old-0001",
                "summary": "Old bug",
                "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}],
                "affected": [{"package": {"ecosystem": "NuGet", "name": "Microsoft.Bcl.Cryptography"},
                  "ranges": [{"type": "SEMVER", "events": [{"introduced": "10.0.0"}, {"fixed": "10.0.16"}]}]}]
              },
              {
                "id": "GHSA-bcl-new-0002",
                "summary": "Replacement version bug",
                "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}],
                "affected": [{"package": {"ecosystem": "NuGet", "name": "Microsoft.Bcl.Cryptography"},
                  "ranges": [{"type": "SEMVER", "events": [{"introduced": "10.0.16"}, {"fixed": "10.0.17"}]}]}]
              }
            ]
            """);

        var before = Snapshot(repo);
        var tools = new FakeTools((tool, args, cwd) =>
        {
            if (tool == "dotnet" && args[0] == "restore")
            {
                var dir = Path.GetDirectoryName(args[1])!;
                var lockPath = Path.Combine(dir, "packages.lock.json");
                if (Path.GetFileName(dir) is "Api") File.WriteAllText(lockPath, ApiLock("10.0.16"));
                if (Path.GetFileName(dir) is "Web") File.WriteAllText(lockPath, WebLock("10.0.16"));
                File.WriteAllText(Path.Combine(repo, "svc/Tests/packages.lock.json"), TestsLock("10.0.16"));
            }

            return Ok;
        });

        var r = await Fix(tools, repo, "--source", "local:" + adv, "--verify");
        Assert.Equal(1, r.ExitCode);
        AssertUnchanged(before, repo);
        Assert.Contains("GHSA-bcl-new-0002", r.Stdout, StringComparison.Ordinal);
        Assert.DoesNotContain("Verified:", r.Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Verify_does_not_roll_back_for_unrelated_pre_existing_vulnerable_version_of_same_package()
    {
        var dir = TestSupport.NewTempDir();
        var repo = Path.Combine(dir, "repo");
        var adv = Path.Combine(dir, "adv.json");
        Directory.CreateDirectory(Path.Combine(repo, "appA"));
        Directory.CreateDirectory(Path.Combine(repo, "appB"));

        File.WriteAllText(Path.Combine(repo, "appA", "package.json"), """{"name":"appA","dependencies":{"demo":"^1.0.0"}}""");
        File.WriteAllText(Path.Combine(repo, "appA", "package-lock.json"), """
            {"name":"appA","lockfileVersion":3,"packages":{
              "":{"dependencies":{"demo":"^1.0.0"}},
              "node_modules/demo":{"version":"1.0.0"}
            }}
            """);

        File.WriteAllText(Path.Combine(repo, "appB", "package.json"), """{"name":"appB","dependencies":{"demo":"^2.0.0"}}""");
        File.WriteAllText(Path.Combine(repo, "appB", "package-lock.json"), """
            {"name":"appB","lockfileVersion":3,"packages":{
              "":{"dependencies":{"demo":"^2.0.0"}},
              "node_modules/demo":{"version":"2.0.0"}
            }}
            """);

        // demo@1.0.0 -> 1.1.0 is a minor upgrade (applied); demo@2.0.0 -> 3.0.0 is a major upgrade (skipped under --max-upgrade minor).
        File.WriteAllText(adv, """
            [
              {
                "id": "GHSA-demo-1000-0001",
                "summary": "1.x bug",
                "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}],
                "affected": [{"package": {"ecosystem": "npm", "name": "demo"},
                  "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "1.1.0"}]}]}]
              },
              {
                "id": "GHSA-demo-2000-0002",
                "summary": "2.x bug",
                "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}],
                "affected": [{"package": {"ecosystem": "npm", "name": "demo"},
                  "ranges": [{"type": "SEMVER", "events": [{"introduced": "2.0.0"}, {"fixed": "3.0.0"}]}]}]
              }
            ]
            """);

        var tools = new FakeTools((tool, args, cwd) =>
        {
            if (tool == "npm")
            {
                File.WriteAllText(Path.Combine(repo, "appA", "package-lock.json"), """
                    {"name":"appA","lockfileVersion":3,"packages":{
                      "":{"dependencies":{"demo":"^1.1.0"}},
                      "node_modules/demo":{"version":"1.1.0"}
                    }}
                    """);
            }

            return Ok;
        });

        var r = await Fix(tools, repo, "--source", "local:" + adv, "--max-upgrade", "minor", "--verify");
        Assert.True(r.ExitCode == 0, r.Stdout + r.Stderr);
        Assert.Contains("Verified:", r.Stdout, StringComparison.Ordinal);
        Assert.Contains("^1.1.0", File.ReadAllText(Path.Combine(repo, "appA", "package.json")), StringComparison.Ordinal);
        Assert.Contains("^2.0.0", File.ReadAllText(Path.Combine(repo, "appB", "package.json")), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Verify_fails_and_rolls_back_when_replacement_version_already_existed_transitively_with_an_advisory_in_same_project()
    {
        var dir = TestSupport.NewTempDir();
        var repo = Path.Combine(dir, "repo");
        var adv = Path.Combine(dir, "adv.json");
        Directory.CreateDirectory(repo);

        // Initially: direct demo@1.0.0 AND transitive demo@1.1.0 (nested under helper) in the same project.
        File.WriteAllText(Path.Combine(repo, "package.json"), """{"name":"app","dependencies":{"demo":"^1.0.0","helper":"^1.0.0"}}""");
        File.WriteAllText(Path.Combine(repo, "package-lock.json"), """
            {"name":"app","lockfileVersion":3,"packages":{
              "":{"dependencies":{"demo":"^1.0.0","helper":"^1.0.0"}},
              "node_modules/demo":{"version":"1.0.0"},
              "node_modules/helper":{"version":"1.0.0","dependencies":{"demo":"^1.1.0"}},
              "node_modules/helper/node_modules/demo":{"version":"1.1.0"}
            }}
            """);

        // Adv 1 recommends upgrading 1.0.0 -> 1.1.0 (minor); Adv 2 affects 1.1.0 and requires 2.0.0 (major, skipped under --max-upgrade minor).
        File.WriteAllText(adv, """
            [
              {
                "id": "GHSA-demo-1000-0001",
                "summary": "1.0.0 bug",
                "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}],
                "affected": [{"package": {"ecosystem": "npm", "name": "demo"},
                  "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "1.1.0"}]}]}]
              },
              {
                "id": "GHSA-demo-1100-0002",
                "summary": "1.1.0 bug",
                "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}],
                "affected": [{"package": {"ecosystem": "npm", "name": "demo"},
                  "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.1.0"}, {"fixed": "2.0.0"}]}]}]
              }
            ]
            """);

        var before = Snapshot(repo);
        var tools = new FakeTools((tool, args, cwd) =>
        {
            if (tool == "npm")
            {
                // Restore upgrades direct demo to 1.1.0, which is still affected by GHSA-demo-1100-0002.
                File.WriteAllText(Path.Combine(repo, "package-lock.json"), """
                    {"name":"app","lockfileVersion":3,"packages":{
                      "":{"dependencies":{"demo":"^1.1.0","helper":"^1.0.0"}},
                      "node_modules/demo":{"version":"1.1.0"},
                      "node_modules/helper":{"version":"1.0.0","dependencies":{"demo":"^1.1.0"}}
                    }}
                    """);
            }

            return Ok;
        });

        var r = await Fix(tools, repo, "--source", "local:" + adv, "--max-upgrade", "minor", "--verify");
        Assert.Equal(1, r.ExitCode);
        AssertUnchanged(before, repo);
        Assert.Contains("GHSA-demo-1100-0002", r.Stdout, StringComparison.Ordinal);
        Assert.DoesNotContain("Verified:", r.Stdout, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("demo", "1.2.0", "demo@1.2.0 REPLACEMENT")]
    [InlineData("demo", "1.1.1", null)]
    [InlineData("demo", null, "did not resolve")]
    [InlineData("demo", "0.9.0", "below 1.1.0")]
    [InlineData("renamed", "1.2.0", "demo@1.2.0 REPLACEMENT")]
    [InlineData("renamed", "1.1.1", null)]
    [InlineData("workspace", "1.2.0", "demo@1.2.0 REPLACEMENT")]
    [InlineData("workspace", "1.1.1", null)]
    public async Task Verify_checks_the_resolved_npm_range_at_the_edited_declaration(string declaration, string? resolved, string? failure)
    {
        var dir = TestSupport.NewTempDir();
        var repo = Path.Combine(dir, "repo");
        var adv = Path.Combine(dir, "adv.json");
        Directory.CreateDirectory(repo);
        var workspace = declaration == "workspace";
        var name = workspace ? "demo" : declaration;
        var other = declaration == "demo" ? "other-demo" : "demo";
        var member = workspace ? "packages/web/" : "";
        Directory.CreateDirectory(Path.Combine(repo, member));
        var manifest = Path.Combine(repo, member, "package.json");
        var lockPath = Path.Combine(repo, "package-lock.json");
        string Spec(string floor) => name == "demo" ? "^" + floor : "npm:demo@^" + floor;
        var unchanged = other == "demo" ? "1.2.0" : "npm:demo@1.2.0";
        object Manifest(string floor)
        {
            var dependencies = new Dictionary<string, string> { [name] = Spec(floor) };
            if (!workspace) dependencies.Add(other, unchanged);
            return new { name = "web", dependencies };
        }

        string Lock(string floor, string? version)
        {
            var packages = new Dictionary<string, object>
            {
                ["node_modules/" + other] = new { name = "demo", version = "1.2.0" },
            };
            if (workspace)
            {
                packages[""] = new { dependencies = new { demo = unchanged }, workspaces = new[] { "packages/*" } };
            }

            packages[member.TrimEnd('/')] = Manifest(floor);
            if (version is not null)
            {
                packages[member + "node_modules/" + name] = new { name = "demo", version };
            }

            return JsonSerializer.Serialize(new { lockfileVersion = 3, packages });
        }

        if (workspace)
        {
            File.WriteAllText(Path.Combine(repo, "package.json"), """{"name":"root","workspaces":["packages/*"],"dependencies":{"demo":"1.2.0"}}""");
        }

        File.WriteAllText(manifest, JsonSerializer.Serialize(Manifest("1.0.0")));
        File.WriteAllText(lockPath, Lock("1.0.0", "1.0.0"));
        File.WriteAllText(adv, """
            [
              {"id":"OLD","affected":[{"package":{"ecosystem":"npm","name":"demo"},
                "ranges":[{"type":"SEMVER","events":[{"introduced":"1.0.0"},{"fixed":"1.1.0"}]}]}]},
              {"id":"REPLACEMENT","affected":[{"package":{"ecosystem":"npm","name":"demo"},
                "ranges":[{"type":"SEMVER","events":[{"introduced":"1.2.0"},{"fixed":"2.0.0"}]}]}]}
            ]
            """);

        var before = Snapshot(repo);
        var tools = new FakeTools((tool, _, _) =>
        {
            Assert.Equal("npm", tool);
            Assert.Contains(Spec("1.1.0"), File.ReadAllText(manifest), StringComparison.Ordinal);
            File.WriteAllText(lockPath, Lock("1.1.0", resolved));
            return Ok;
        });

        var r = await Fix(tools, repo, "--source", "local:" + adv, "--verify");
        Assert.Single(tools.Calls);
        if (failure is null)
        {
            Assert.True(r.ExitCode == 0, r.Stdout + r.Stderr);
            Assert.Contains("Verified:", r.Stdout, StringComparison.Ordinal);
            Assert.Equal(Lock("1.1.0", resolved), File.ReadAllText(lockPath));
        }
        else
        {
            Assert.Equal(1, r.ExitCode);
            AssertUnchanged(before, repo);
            Assert.Contains(failure, r.Stdout + r.Stderr, StringComparison.Ordinal);
        }
    }

    [Theory]
    [InlineData("--max-upgrade", "huge")]
    [InlineData("--max-upgrade", "")]
    [InlineData("--max-upgrade", "MAJOR")]
    [InlineData("--format", "json")]
    [InlineData("--verify-timeout", "soon")]
    [InlineData("--bogus", "x")]
    public async Task Usage_errors_exit_2_without_writing(string flag, string value)
    {
        var (repo, adv) = Setup();
        var before = Snapshot(repo);
        var r = await Fix(null, repo, "--source", "local:" + adv, "--apply", flag, value);
        Assert.Equal(2, r.ExitCode);
        AssertUnchanged(before, repo);
    }

    [Fact]
    public async Task Executor_refuses_to_write_when_a_planned_file_changed_on_disk()
    {
        var (repo, adv) = Setup();
        var opts = ArgParser.Parse(["scan", repo, "--source", "local:" + adv, "--no-tui", "--no-cache"]).Options;
        var outcome = await ScanPipeline.ExecuteAsync(opts, TestSupport.Deps, _ => { }, TestContext.Current.CancellationToken);
        var plan = FixPlanner.Build(outcome.Report, outcome.Occurrences, new FixOptions());
        Assert.NotEmpty(plan.Files);
        File.AppendAllText(Path.Combine(repo, "web/package.json"), " ");
        var before = Snapshot(repo);
        var run = await FixExecutor.RunAsync(plan, verify: false, new FakeTools((_, _, _) => Ok), TimeSpan.FromMinutes(1),
            _ => throw new InvalidOperationException(), _ => { }, TestContext.Current.CancellationToken);
        Assert.False(run.Applied);
        Assert.Contains("changed on disk", run.Failure, StringComparison.Ordinal);
        AssertUnchanged(before, repo);
    }

    [Fact]
    public async Task Help_lists_the_safety_contract()
    {
        var r = await TestSupport.RunCli("fix", "--help");
        Assert.Equal(0, r.ExitCode);
        Assert.Contains("Without --apply or --verify nothing is written", r.Stdout, StringComparison.Ordinal);
    }
}
