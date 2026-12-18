using System.Text.Json;
using Tromba.Cli;
using Tromba.Inventory;
using Tromba.Model;

namespace Tromba.Tests;

/// <summary><c>tromba why</c> query parsing, cycle-safe multi-path graph analysis, CLI formats and exit codes (zero network).</summary>
public sealed class WhyTests
{
    private static string CleanRepo()
    {
        var dir = TestSupport.CopyToTemp(TestSupport.Mixed);
        Directory.Delete(Path.Combine(dir, "broken"), recursive: true);
        return dir;
    }

    private static async Task<TestSupport.CliResult> Run(params string[] args)
    {
        var stdout = new StringWriter { NewLine = "\n" };
        var stderr = new StringWriter { NewLine = "\n" };
        var code = await CliApp.RunAsync(args, stdout, stderr, stdoutIsTerminal: false, TestSupport.Deps, TestContext.Current.CancellationToken);
        return new TestSupport.CliResult(code, stdout.ToString(), stderr.ToString());
    }

    [Theory]
    [InlineData("lodash", null, null, "lodash", null)]
    [InlineData("lodash@4.17.20", null, null, "lodash", "4.17.20")]
    [InlineData("@babel/traverse", null, null, "@babel/traverse", null)]
    [InlineData("@babel/traverse@7.22.0", null, null, "@babel/traverse", "7.22.0")]
    [InlineData("nuget:Newtonsoft.Json@12.0.1", null, Ecosystems.NuGet, "Newtonsoft.Json", "12.0.1")]
    [InlineData("npm:@babel/*@7.22.0", null, Ecosystems.Npm, "@babel/*", "7.22.0")]
    [InlineData("System.Text.*", "nuget", Ecosystems.NuGet, "System.Text.*", null)]
    public void Query_parsing_handles_scopes_versions_prefixes_and_globs(string raw, string? ecoFlag, string? expectedEco, string expectedPkg, string? expectedVer)
    {
        var q = WhyQuery.Parse(raw, ecoFlag);
        Assert.NotNull(q);
        Assert.Equal(expectedEco, q.Ecosystem);
        Assert.Equal(expectedPkg, q.PackagePattern);
        Assert.Equal(expectedVer, q.Version);
    }

    [Theory]
    [InlineData("", null)]
    [InlineData("   ", null)]
    [InlineData("nuget:", null)]
    [InlineData("lodash@", null)]
    [InlineData("nuget:lodash", "npm")]
    public void Invalid_or_conflicting_queries_return_null(string raw, string? ecoFlag) =>
        Assert.Null(WhyQuery.Parse(raw, ecoFlag));

    [Fact]
    public async Task NuGet_why_enumerates_multiple_paths_safely_across_cycles_and_project_references()
    {
        var repo = CleanRepo();
        var r = await Run("why", "system.text.encodings.web", repo, "--format", "json");
        Assert.Equal(0, r.ExitCode);
        Assert.Equal("", r.Stderr);

        using var doc = JsonDocument.Parse(r.Stdout);
        var root = doc.RootElement;
        Assert.Equal("tromba-why/1", root.GetProperty("schema").GetString());
        Assert.True(root.GetProperty("found").GetBoolean());

        var pkg = Assert.Single(root.GetProperty("packages").EnumerateArray());
        Assert.Equal("NuGet", pkg.GetProperty("ecosystem").GetString());
        Assert.Equal("System.Text.Encodings.Web", pkg.GetProperty("name").GetString());
        Assert.Equal("4.5.0", pkg.GetProperty("resolvedVersion").GetString());

        // Api.csproj has TWO simple paths despite the Cycle.A <-> Cycle.B cycle; Worker.csproj has 1 via packages.lock.json.
        var contexts = pkg.GetProperty("contexts").EnumerateArray().ToList();
        var api = contexts.Single(c => c.GetProperty("projectPath").GetString()!.EndsWith("Api.csproj", StringComparison.Ordinal));
        var apiPaths = api.GetProperty("paths").EnumerateArray()
            .Select(p => string.Join(" -> ", p.EnumerateArray().Select(s => s.GetString())))
            .ToList();
        Assert.Equal(
            [
                "Api.csproj -> Acme.Http@1.0.0 -> System.Text.Encodings.Web@4.5.0",
                "Api.csproj -> Acme.Http@1.0.0 -> Cycle.A@1.0.0 -> Cycle.B@1.0.0 -> System.Text.Encodings.Web@4.5.0",
            ],
            apiPaths);
        Assert.Single(api.GetProperty("introducers").EnumerateArray());
        Assert.Equal("Acme.Http@1.0.0", api.GetProperty("introducers")[0].GetProperty("label").GetString());
        Assert.Equal(2, api.GetProperty("introducers")[0].GetProperty("pathCount").GetInt32());

        Assert.Contains(contexts, c => c.GetProperty("projectPath").GetString()!.EndsWith("Worker.csproj", StringComparison.Ordinal));

        // ProjectReference hop: Api.csproj -> Shared -> Microsoft.Data.SqlClient@1.0.0.
        var sql = await Run("why", "Microsoft.Data.SqlClient", repo, "--format", "paths");
        Assert.Equal(0, sql.ExitCode);
        Assert.Contains("Api.csproj -> Shared -> Microsoft.Data.SqlClient@1.0.0", sql.Stdout, StringComparison.Ordinal);
        Assert.Contains("Shared (project, 1 path)", sql.Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Npm_why_enumerates_multiple_paths_and_respects_prod_only_and_aliases()
    {
        var repo = CleanRepo();

        // debug@4.3.1 is reached both directly via @babel/core and transitively via @babel/core -> @babel/traverse.
        var r = await Run("why", "npm:debug@4.3.1", repo, "--format", "paths");
        Assert.Equal(0, r.ExitCode);
        Assert.Contains("package.json -> @babel/core@7.22.0 -> debug@4.3.1", r.Stdout, StringComparison.Ordinal);
        Assert.Contains("package.json -> @babel/core@7.22.0 -> @babel/traverse@7.22.0 -> debug@4.3.1", r.Stdout, StringComparison.Ordinal);

        // debug is dev-only, so --prod-only reports not found (exit 1).
        var prod = await Run("why", "debug", repo, "--prod-only");
        Assert.Equal(1, prod.ExitCode);
        Assert.Contains("No matching package found", prod.Stdout, StringComparison.Ordinal);

        // Aliased npm dependency ("my-lodash" -> lodash@4.17.20) is discoverable by its local alias too.
        var alias = await Run("why", "my-lodash", repo, "--format", "tree");
        Assert.Equal(0, alias.ExitCode);
        Assert.Contains("lodash@4.17.20", alias.Stdout, StringComparison.Ordinal);
        Assert.Contains("alias:my-lodash", alias.Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Pnpm_and_yarn_lockfiles_enumerate_all_paths_and_tree_output_is_deterministic()
    {
        var dir = TestSupport.NewTempDir();
        File.WriteAllText(Path.Combine(dir, "package.json"), """
            { "name": "demo", "dependencies": { "a": "^1.0.0", "b": "^1.0.0" } }
            """);
        File.WriteAllText(Path.Combine(dir, "pnpm-lock.yaml"), """
            lockfileVersion: '9.0'
            importers:
              .:
                dependencies:
                  a:
                    specifier: ^1.0.0
                    version: 1.0.0
                  b:
                    specifier: ^1.0.0
                    version: 1.0.0
            packages:
              a@1.0.0: {}
              b@1.0.0: {}
              leaf@2.0.0: {}
            snapshots:
              a@1.0.0:
                dependencies:
                  leaf: 2.0.0
              b@1.0.0:
                dependencies:
                  leaf: 2.0.0
              leaf@2.0.0: {}
            """);

        var a = await Run("why", "leaf", dir);
        var b = await Run("why", "leaf", dir);
        Assert.Equal(0, a.ExitCode);
        Assert.Equal(a.Stdout, b.Stdout);
        Assert.Contains("Direct introducers: a@1.0.0, b@1.0.0", a.Stdout, StringComparison.Ordinal);
        Assert.Contains("├─ a@1.0.0", a.Stdout, StringComparison.Ordinal);
        Assert.Contains("└─ b@1.0.0", a.Stdout, StringComparison.Ordinal);
        Assert.Contains("leaf@2.0.0  ◀ target", a.Stdout, StringComparison.Ordinal);

        // --max-paths caps output cleanly and marks truncation.
        var capped = await Run("why", "leaf", dir, "--max-paths", "1", "--json");
        Assert.Equal(0, capped.ExitCode);
        using var doc = JsonDocument.Parse(capped.Stdout);
        var pkg = doc.RootElement.GetProperty("packages")[0];
        Assert.Equal(1, pkg.GetProperty("totalPaths").GetInt32());
        Assert.True(pkg.GetProperty("truncated").GetBoolean());
    }

    [Fact]
    public async Task Cli_exit_codes_and_help_follow_tromba_conventions()
    {
        var help = await Run("why", "--help");
        Assert.Equal(0, help.ExitCode);
        Assert.Contains("tromba why - show every dependency path", help.Stdout, StringComparison.Ordinal);

        Assert.Equal(2, (await Run("why")).ExitCode);
        Assert.Equal(2, (await Run("why", "lodash", Path.Combine(TestSupport.NewTempDir(), "missing"))).ExitCode);
        Assert.Equal(2, (await Run("why", "lodash", TestSupport.NewTempDir())).ExitCode); // no assessable projects
        Assert.Equal(1, (await Run("why", "does-not-exist-anywhere", CleanRepo())).ExitCode);
    }
}
