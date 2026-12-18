using Tromba.Discovery;
using Tromba.Inventory;
using Tromba.Model;

namespace Tromba.Tests.Integration;

public class InventoryTests
{
    private static DiscoveryResult Discover(string? target = null, string ecosystem = "all", params string[] excludes) =>
        Discoverer.DiscoverAndParse(new DiscoveryOptions { Target = target ?? TestSupport.Mixed, Ecosystem = ecosystem, ExcludePaths = excludes });

    private static List<PackageOccurrence> Occ(DiscoveryResult r, string name, string? project = null) =>
        r.Occurrences.Where(o => o.Name == name && (project is null || o.ProjectPath == project)).ToList();

    [Fact]
    public void Pnpm_preserves_each_direct_key_when_aliases_share_a_resolution()
    {
        var path = Path.Combine(TestSupport.NewTempDir(), "pnpm-lock.yaml");
        File.WriteAllText(path, """
            lockfileVersion: '9.0'
            importers:
              .:
                dependencies:
                  demo:
                    specifier: ^1.1.0
                    version: 1.2.0
                  other-demo:
                    specifier: npm:demo@1.2.0
                    version: demo@1.2.0
            """);

        var parsed = PnpmLockParser.Parse(path, "package.json", "pnpm-lock.yaml");
        var direct = parsed.Occurrences.Where(o => o.Name == "demo" && o.DependencyContext == DependencyRelationships.Direct);
        Assert.Equal(["demo", "other-demo"], direct.Select(o => o.LocalAlias ?? o.Name).Order(StringComparer.Ordinal));
    }

    [Fact]
    public void Mixed_repo_coverage_classifies_every_input()
    {
        var r = Discover();
        var byPath = r.Coverage.Items.ToDictionary(i => i.ProjectPath, i => i.Status);
        Assert.Equal(CoverageStatuses.Assessed, byPath["src/Api/Api.csproj"]);
        Assert.Equal(CoverageStatuses.Assessed, byPath["src/Worker/Worker.csproj"]);
        Assert.Equal(CoverageStatuses.Assessed, byPath["web/package.json"]);
        Assert.Equal(CoverageStatuses.Unassessed, byPath["src/NoRestore/NoRestore.csproj"]);
        Assert.Equal(CoverageStatuses.Assessed, byPath["legacy/Old/Old.csproj"]);           // via packages.config
        Assert.Equal("legacy/Old/packages.config", r.Coverage.Items.Single(i => i.ProjectPath == "legacy/Old/Old.csproj").InventoryPath);
        Assert.Equal(CoverageStatuses.Assessed, byPath["yarn-app/package.json"]);            // via yarn.lock
        Assert.Equal(CoverageStatuses.Unsupported, byPath["old-npm/package.json"]);
        Assert.Equal(CoverageStatuses.Failed, byPath["broken/package.json"]);
        Assert.DoesNotContain("web/packages/ui/package.json", byPath.Keys); // covered by workspace lockfile
        Assert.DoesNotContain(byPath.Keys, k => k.Contains("/bin/", StringComparison.Ordinal) || k.Contains("node_modules", StringComparison.Ordinal));
        Assert.Equal(10, r.Coverage.Discovered);
        Assert.Equal(70.0, r.Coverage.CoveragePercent);
        Assert.Contains("dotnet restore", r.Coverage.Items.Single(i => i.Status == CoverageStatuses.Unassessed).Instructions, StringComparison.Ordinal);

        var err = Assert.Single(r.OperationalErrors);
        Assert.Equal("NPM_LOCK_PARSE_ERROR", err.Code);
    }

    [Fact]
    public void Assessed_files_record_sha256_kind_and_ecosystem_hashing_raw_bytes()
    {
        var r = Discover();
        var worker = r.AssessedFiles.Single(f => f.Path == "src/Worker/packages.lock.json");
        Assert.Equal("packages.lock.json", worker.Kind);
        Assert.Equal(Ecosystems.NuGet, worker.Ecosystem);
        var expected = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(Path.Combine(TestSupport.Mixed, "src/Worker/packages.lock.json"))));
        Assert.Equal(expected, worker.Sha256);
        Assert.Equal(r.AssessedFiles.Select(f => f.Path).Order(StringComparer.Ordinal), r.AssessedFiles.Select(f => f.Path));
    }

    [Fact]
    public void Exclude_path_matches_ancestor_directory_and_is_recorded()
    {
        var r = Discover(null, "all", "legacy", "web/**");
        var excluded = r.Coverage.Items.Where(i => i.Status == CoverageStatuses.Excluded).Select(i => i.ProjectPath).ToList();
        Assert.Contains("legacy/Old/Old.csproj", excluded);
        Assert.Contains("legacy/Old/packages.config", excluded);
        Assert.Contains("web/package.json", excluded);
        Assert.All(r.Coverage.Items.Where(i => i.Status == CoverageStatuses.Excluded), i => Assert.StartsWith("excluded by --exclude-path", i.Reason, StringComparison.Ordinal));
        Assert.DoesNotContain(r.Occurrences, o => o.ProjectPath.StartsWith("web/", StringComparison.Ordinal) || o.ProjectPath.StartsWith("legacy/", StringComparison.Ordinal));
    }

    [Fact]
    public void Ecosystem_filter_limits_discovery()
    {
        Assert.All(Discover(null, "nuget").Coverage.Items, i => Assert.Equal(Ecosystems.NuGet, i.Ecosystem));
        Assert.All(Discover(null, "npm").Coverage.Items, i => Assert.Equal(Ecosystems.Npm, i.Ecosystem));
    }

    [Fact]
    public void NuGet_multi_tfm_aliases_direct_transitive_and_project_reference_edges()
    {
        var r = Discover();
        var nj = Occ(r, "Newtonsoft.Json", "src/Api/Api.csproj");
        Assert.Equal(["net8.0", "net9.0"], nj.Select(o => o.Context).Order(StringComparer.Ordinal));
        Assert.All(nj, o => Assert.Equal(DependencyRelationships.Direct, o.DependencyContext));

        var stew = Occ(r, "System.Text.Encodings.Web", "src/Api/Api.csproj").Single();
        Assert.Equal(DependencyRelationships.Transitive, stew.DependencyContext);
        Assert.Equal(["Api.csproj", "Acme.Http@1.0.0", "System.Text.Encodings.Web@4.5.0"], stew.DependencyPath);

        // Project references are graph edges, never packages; their packages chain through the project node.
        Assert.Empty(Occ(r, "Shared"));
        var sql = Occ(r, "Microsoft.Data.SqlClient", "src/Api/Api.csproj").Single();
        Assert.Equal(["Api.csproj", "Shared", "Microsoft.Data.SqlClient@1.0.0"], sql.DependencyPath);

        // Cycle A <-> B terminates; shortest chain via direct Acme.Http.
        Assert.Equal(["Api.csproj", "Acme.Http@1.0.0", "Cycle.A@1.0.0", "Cycle.B@1.0.0"], Occ(r, "Cycle.B").Single().DependencyPath);
        Assert.Equal(["Cycle.B@1.0.0"], Occ(r, "Cycle.A").Single().Dependencies);

        // 4-part + build metadata normalization.
        Assert.Equal("2.1.0", Occ(r, "Legacy.Lib").Single().ResolvedVersion);
        Assert.Equal(["Cycle.A@1.0.0", "System.Text.Encodings.Web@4.5.0"], Occ(r, "Acme.Http", "src/Api/Api.csproj").Single().Dependencies);
    }

    [Fact]
    public void Packages_lock_fallback_with_bom_and_central_package_management()
    {
        var r = Discover();
        var direct = Occ(r, "Acme.Http", "src/Worker/Worker.csproj").Single();
        Assert.Equal(DependencyRelationships.Direct, direct.DependencyContext);
        Assert.Equal("src/Worker/packages.lock.json", direct.InventoryPath);
        var trans = Occ(r, "System.Text.Encodings.Web", "src/Worker/Worker.csproj").Single();
        Assert.Equal(["Worker.csproj", "Acme.Http@1.0.0", "System.Text.Encodings.Web@4.5.0"], trans.DependencyPath);
        Assert.Contains("Central Package Management", r.Coverage.Items.Single(i => i.ProjectPath == "src/Api/Api.csproj").Reason, StringComparison.Ordinal);
    }

    [Fact]
    public void Test_projects_detected_from_test_sdk_reference()
    {
        var r = Discover();
        Assert.All(r.Occurrences.Where(o => o.ProjectPath.StartsWith("tests/", StringComparison.Ordinal)), o => Assert.True(o.IsTestProject));
        Assert.All(r.Occurrences.Where(o => o.ProjectPath.StartsWith("src/", StringComparison.Ordinal)), o => Assert.False(o.IsTestProject));
    }

    [Fact]
    public void Npm_workspaces_aliases_scopes_nesting_flags_and_unresolved()
    {
        var r = Discover();
        var lodash = Occ(r, "lodash");
        Assert.Equal(2, lodash.Count);
        Assert.Contains(lodash, o => o.LocalAlias == "my-lodash" && o.DependencyContext == DependencyRelationships.Direct && o.IsDev == false);
        Assert.Contains(lodash, o => o.LocalAlias is null && o.License is null);

        // Hoisted package attributed to the workspace that declares it.
        var leftPad = Occ(r, "left-pad").Single();
        Assert.Equal("packages/ui", leftPad.Context);
        Assert.Equal(DependencyRelationships.Direct, leftPad.DependencyContext);

        // Workspace link is an internal edge, not a package.
        Assert.Empty(Occ(r, "@acme/ui"));

        var traverse = Occ(r, "@babel/traverse").Single();
        Assert.Equal(DependencyRelationships.Transitive, traverse.DependencyContext);
        Assert.True(traverse.IsDev);
        Assert.Equal(["package.json", "@babel/core@7.22.0", "@babel/traverse@7.22.0"], traverse.DependencyPath);

        // Nested node_modules resolution: debug -> its own nested ms@2.1.2, not hoisted ms@2.0.0.
        Assert.Equal(["ms@2.1.2"], Occ(r, "debug").Single().Dependencies);
        Assert.Equal(["package.json", "@babel/core@7.22.0", "debug@4.3.1", "ms@2.1.2"], Occ(r, "ms").Single(o => o.ResolvedVersion == "2.1.2").DependencyPath);

        // dev+optional transitive via workspace dev dep; devOptional = optional but not dev-only.
        var fse = Occ(r, "fsevents-ish").Single();
        Assert.True(fse.IsDev);
        Assert.True(fse.IsOptional);
        Assert.Equal(["packages/ui", "jest-thing@1.0.0", "fsevents-ish@1.0.0"], fse.DependencyPath);
        var devOpt = Occ(r, "devopt-pkg").Single();
        Assert.False(devOpt.IsDev);
        Assert.True(devOpt.IsOptional);

        var git = Assert.Single(r.Coverage.UnresolvedItems);
        Assert.Equal("gitdep", git.Name);
        Assert.StartsWith("git+ssh://", git.RawSpec, StringComparison.Ordinal);
        Assert.Empty(Occ(r, "gitdep"));
    }

    [Fact]
    public void Single_manifest_target_and_target_errors()
    {
        var single = Discover(Path.Combine(TestSupport.Mixed, "src", "Worker", "Worker.csproj"));
        Assert.Equal(1, single.Coverage.Assessed);
        Assert.Equal("Worker.csproj", single.Coverage.Items.Single().ProjectPath);

        var yarn = Discover(Path.Combine(TestSupport.Mixed, "yarn-app", "yarn.lock"));
        Assert.Equal(CoverageStatuses.Assessed, yarn.Coverage.Items.Single().Status);
        Assert.Equal("package.json", yarn.Coverage.Items.Single().ProjectPath);

        Assert.Throws<TargetException>(() => Discover(Path.Combine(TestSupport.Mixed, "src", "Directory.Packages.props")));
        Assert.Throws<TargetException>(() => Discover(Path.Combine(TestSupport.Mixed, "does-not-exist")));
    }

    [Fact]
    public void Npm_lockfile_v1_raises_unsupported_and_malformed_raises_invalid_data()
    {
        var dir = TestSupport.NewTempDir();
        var lockPath = Path.Combine(dir, "package-lock.json");
        File.WriteAllText(lockPath, """{"lockfileVersion": 1}""");
        Assert.Throws<UnsupportedLockfileException>(() => NpmLockfileParser.Parse(lockPath, null, "package.json", "package-lock.json", "package-lock.json"));
        File.WriteAllText(lockPath, """{"lockfileVersion": 3}""");
        Assert.Throws<InvalidDataException>(() => NpmLockfileParser.Parse(lockPath, null, "package.json", "package-lock.json", "package-lock.json"));
    }

    [Fact]
    public void Assets_without_targets_or_malformed_json_are_invalid()
    {
        var dir = TestSupport.NewTempDir();
        var p = Path.Combine(dir, "project.assets.json");
        File.WriteAllText(p, """{"version": 3}""");
        Assert.Throws<InvalidDataException>(() => ProjectAssetsParser.Parse(p, "a.csproj", "obj/project.assets.json"));
        File.WriteAllText(p, "{ nope");
        Assert.Throws<InvalidDataException>(() => ProjectAssetsParser.Parse(p, "a.csproj", "obj/project.assets.json"));
    }

    [Fact]
    public void Custom_base_intermediate_output_path_from_directory_build_props_is_honoured()
    {
        var dir = TestSupport.NewTempDir();
        File.WriteAllText(Path.Combine(dir, "Directory.Build.props"),
            "<Project><PropertyGroup><BaseIntermediateOutputPath>$(MSBuildThisFileDirectory)artifacts\\obj\\$(MSBuildProjectName)\\</BaseIntermediateOutputPath></PropertyGroup></Project>");
        var proj = Path.Combine(dir, "App");
        Directory.CreateDirectory(proj);
        File.WriteAllText(Path.Combine(proj, "App.csproj"), "<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><PackageReference Include=\"A\" Version=\"1.0.0\" /></ItemGroup></Project>");
        var assetsDir = Path.Combine(dir, "artifacts", "obj", "App");
        Directory.CreateDirectory(assetsDir);
        File.WriteAllText(Path.Combine(assetsDir, "project.assets.json"),
            """{"version":3,"targets":{"net8.0":{"A/1.0.0":{"type":"package"}}},"project":{"frameworks":{"net8.0":{"targetAlias":"net8.0","dependencies":{"A":{}}}}}}""");

        var r = Discover(dir);
        Assert.Equal("artifacts/obj/App/project.assets.json", r.Coverage.Items.Single().InventoryPath);
        Assert.Equal(DependencyRelationships.Direct, r.Occurrences.Single().DependencyContext);
    }

    [Fact]
    public void Xml_with_dtd_is_rejected_without_resolving_entities()
    {
        var dir = TestSupport.NewTempDir();
        File.WriteAllText(Path.Combine(dir, "Evil.csproj"),
            "<?xml version=\"1.0\"?><!DOCTYPE p [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><Project Sdk=\"Microsoft.NET.Sdk\">&x;</Project>");
        var r = Discover(dir);
        Assert.Equal(CoverageStatuses.Failed, r.Coverage.Items.Single().Status);
        Assert.Equal("NUGET_PROJECT_PARSE_ERROR", r.OperationalErrors.Single().Code);
    }

    [Theory]
    [InlineData("net8.0", ".NETCoreApp,Version=v8.0")]
    [InlineData("netcoreapp3.1", ".NETCoreApp,Version=v3.1")]
    [InlineData("netstandard2.0", ".NETStandard,Version=v2.0")]
    [InlineData("net472", ".NETFramework,Version=v4.7.2")]
    [InlineData("net8.0-windows", null)]
    public void Short_tfm_maps_to_verbose_moniker(string tfm, string? expected) => Assert.Equal(expected, TargetFrameworks.ToVerbose(tfm));
}
