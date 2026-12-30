using System.Net;
using System.Text;
using System.Text.Json;
using Tromba.Cli;
using Tromba.Config;
using Tromba.Inventory;
using Tromba.Model;
using Tromba.Portal;
using Tromba.Scanning;
using Xunit;

namespace Tromba.Tests;

public sealed class PortalComponentPayloadTests
{
    private static PackageOccurrence Occ(
        string ecosystem,
        string name,
        string version,
        string projectPath,
        string context = ".",
        string dependencyContext = DependencyRelationships.Direct,
        bool? isDev = null,
        bool isTestProject = false) => new()
    {
        Ecosystem = ecosystem,
        Name = name,
        ResolvedVersion = version,
        ProjectPath = projectPath,
        Context = context,
        InventoryPath = projectPath,
        DependencyContext = dependencyContext,
        IsDev = isDev,
        IsTestProject = isTestProject,
    };

    [Fact]
    public void Upload_merges_valid_lockfile_hashes_per_version_and_omits_missing_hashes()
    {
        using var repo = new PortalSuppressionTests.Repo("lodash", "4.17.20");
        var context = PortalContext.Resolve(new ScanOptions { PortalUrl = "https://portal.test", ApiKey = "test-key" }, repo.Root, null, _ => null, [])!;
        var first = Occ("npm", "lodash", "4.17.20", "a/package.json");
        var second = Occ("npm", "lodash", "4.17.20", "b/package.json");
        var other = Occ("npm", "lodash", "4.17.21", "c/package.json");
        var sha256 = "sha256-" + Convert.ToBase64String(new byte[32]);
        var sha512 = "sha512-" + Convert.ToBase64String(Enumerable.Repeat((byte)0xab, 64).ToArray());
        first.Hashes = PackageHashes.FromSri(sha256);
        second.Hashes = PackageHashes.FromSri($"{sha256} sha384-invalid {sha512}");
        other.Hashes = PackageHashes.FromSri("sha512-AAAA");

        var payload = PortalClient.BuildUploadRequest(context, [first, second, other], [], null, null, null, TestSupport.FixedNow);
        var packages = JsonSerializer.SerializeToElement(payload, PortalJsonContext.Default.PortalScanUploadRequest).GetProperty("packages");
        var hashes = packages[0].GetProperty("hashes");
        Assert.Equal(2, hashes.GetArrayLength());
        Assert.Equal("SHA-512", hashes[0].GetProperty("algorithm").GetString());
        Assert.Equal(string.Concat(Enumerable.Repeat("ab", 64)), hashes[0].GetProperty("content").GetString());
        Assert.Equal("SHA-256", hashes[1].GetProperty("algorithm").GetString());
        Assert.Equal(new string('0', 64), hashes[1].GetProperty("content").GetString());
        Assert.False(packages[1].TryGetProperty("hashes", out _));
    }

    [Fact]
    public void Upload_selects_eight_hashes_in_the_same_order_regardless_of_discovery_order()
    {
        using var repo = new PortalSuppressionTests.Repo("lodash", "4.17.20");
        var context = PortalContext.Resolve(new ScanOptions { PortalUrl = "https://portal.test", ApiKey = "test-key" }, repo.Root, null, _ => null, [])!;
        var occurrences = Enumerable.Range(0, 20).Select(i =>
        {
            var occurrence = Occ("npm", "lodash", "4.17.20", $"app{i}/package.json");
            var bits = new[] { 1, 256, 384, 512 }[i % 4];
            var bytes = Enumerable.Repeat((byte)i, bits == 1 ? 20 : bits / 8).ToArray();
            occurrence.Hashes = PackageHashes.FromSri($"sha{bits}-{Convert.ToBase64String(bytes)}");
            return occurrence;
        }).ToArray();

        IReadOnlyList<ComponentHash> Upload(PackageOccurrence[] packages) =>
            Assert.Single(PortalClient.BuildUploadRequest(context, packages, [], null, null, null, TestSupport.FixedNow).Packages).Hashes!;

        var selected = Upload(occurrences);
        Assert.Equal([3, 7, 11, 15, 19, 2, 6, 10], selected.Select(h => Convert.ToInt32(h.Content[..2], 16)));
        Assert.Equal(selected, Upload(occurrences.Reverse().ToArray()));
    }

    [Fact]
    public void BuildUploadRequest_FromRootAndSubfolder_SendsComponentsSolutionsWorkspaceAndSlug()
    {
        var repoParent = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"tromba-comp-{Guid.NewGuid():N}"));
        var repoRoot = Directory.CreateDirectory(Path.Combine(repoParent.FullName, "my-monorepo")).FullName;

        try
        {
            // Create minimal git worktree marker.
            var gitDir = Directory.CreateDirectory(Path.Combine(repoRoot, ".git")).FullName;
            File.WriteAllText(Path.Combine(gitDir, "HEAD"), "ref: refs/heads/main\n");

            // a.sln referencing two .csproj files (one prod, one test).
            Directory.CreateDirectory(Path.Combine(repoRoot, "src", "Api"));
            Directory.CreateDirectory(Path.Combine(repoRoot, "tests", "Api.Tests"));
            File.WriteAllText(Path.Combine(repoRoot, "src", "Api", "Api.csproj"),
                "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup></Project>");
            File.WriteAllText(Path.Combine(repoRoot, "tests", "Api.Tests", "Api.Tests.csproj"),
                "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><IsTestProject>true</IsTestProject></PropertyGroup></Project>");
            File.WriteAllText(Path.Combine(repoRoot, "a.sln"), """
                Microsoft Visual Studio Solution File, Format Version 12.00
                Project("{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}") = "Api", "src\Api\Api.csproj", "{11111111-1111-1111-1111-111111111111}"
                EndProject
                Project("{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}") = "Api.Tests", "tests\Api.Tests\Api.Tests.csproj", "{22222222-2222-2222-2222-222222222222}"
                EndProject
                """);

            // Also place a .slnx at root and a malformed .slnx (criteria #22 & #23).
            File.WriteAllText(Path.Combine(repoRoot, "root.slnx"), """
                <Solution>
                  <Folder Name="/src/">
                    <Project Path="src/Api/Api.csproj" />
                  </Folder>
                </Solution>
                """);
            File.WriteAllText(Path.Combine(repoRoot, "broken.slnx"), "<NotValidXml");

            // Angular/npm workspace with apps/portal (production) and apps/portal-e2e (test via -e2e suffix).
            File.WriteAllText(Path.Combine(repoRoot, "package.json"), """{"name":"workspace-root","workspaces":["apps/*"]}""");
            Directory.CreateDirectory(Path.Combine(repoRoot, "apps", "portal"));
            Directory.CreateDirectory(Path.Combine(repoRoot, "apps", "portal-e2e"));
            File.WriteAllText(Path.Combine(repoRoot, "apps", "portal", "package.json"),
                """{"name":"portal-ui","dependencies":{"lodash":"4.17.21"}}""");
            File.WriteAllText(Path.Combine(repoRoot, "apps", "portal-e2e", "package.json"),
                """{"name":"portal-e2e","devDependencies":{"playwright":"1.40.0"}}""");

            var opts = new ScanOptions { PortalUrl = "https://portal.test", ApiKey = "test-key" };

            // 1. Criterion #21: Root scan -> scanRoot == "", 4 components with solutions, workspaceRoot, classifications & packages[].components[].
            var rootCtx = PortalContext.Resolve(opts, repoRoot, null, _ => null, [])!;
            Assert.Equal("my-monorepo", rootCtx.ProjectSlug);
            Assert.Equal("repository directory name", rootCtx.ProjectSlugSource);

            var rootOccurrences = new List<PackageOccurrence>
            {
                Occ("nuget", "Newtonsoft.Json", "13.0.3", "src/Api/Api.csproj", "net10.0"),
                Occ("nuget", "Newtonsoft.Json", "13.0.3", "tests/Api.Tests/Api.Tests.csproj", "net10.0", DependencyRelationships.Transitive, isTestProject: true),
                Occ("npm", "lodash", "4.17.21", "package.json", "apps/portal", isDev: false),
                Occ("npm", "playwright", "1.40.0", "package.json", "apps/portal-e2e", isDev: true),
            };

            var rootPayload = PortalClient.BuildUploadRequest(rootCtx, rootOccurrences, [], null, null, null, TestSupport.FixedNow);
            Assert.Equal(string.Empty, rootPayload.ScanRoot);
            Assert.NotNull(rootPayload.Components);
            Assert.Equal(4, rootPayload.Components!.Count);

            var apiComp = rootPayload.Components.Single(c => c.Path == "src/Api/Api.csproj");
            Assert.Equal("dotnet-project", apiComp.Kind);
            Assert.Equal("production", apiComp.Classification);
            Assert.Equal("default", apiComp.ClassificationReason);
            Assert.Equal(["a.sln", "root.slnx"], apiComp.Solutions);

            var testComp = rootPayload.Components.Single(c => c.Path == "tests/Api.Tests/Api.Tests.csproj");
            Assert.Equal("test", testComp.Classification);
            Assert.Equal("msbuild IsTestProject", testComp.ClassificationReason);
            Assert.Equal(["a.sln"], testComp.Solutions);

            var portalComp = rootPayload.Components.Single(c => c.Path == "apps/portal/package.json");
            Assert.Equal("npm-package", portalComp.Kind);
            Assert.Equal("portal-ui", portalComp.Name);
            Assert.Equal("package.json", portalComp.WorkspaceRoot);
            Assert.Equal("production", portalComp.Classification);

            var e2eComp = rootPayload.Components.Single(c => c.Path == "apps/portal-e2e/package.json");
            Assert.Equal("test", e2eComp.Classification);
            Assert.Equal("test path pattern", e2eComp.ClassificationReason);
            Assert.Equal("package.json", e2eComp.WorkspaceRoot);

            var newtonsoftPkg = rootPayload.Packages.Single(p => p.Name == "Newtonsoft.Json");
            Assert.Equal(2, newtonsoftPkg.Components!.Count);
            Assert.False(newtonsoftPkg.IsTestProject);

            var playwrightPkg = rootPayload.Packages.Single(p => p.Name == "playwright");
            Assert.True(playwrightPkg.IsTestProject);

            // Verify source-gen JSON serialization includes scanRoot, components, and packages[].components[].
            var json = JsonSerializer.Serialize(rootPayload, PortalJsonContext.Default.PortalScanUploadRequest);
            Assert.Contains("\"scanRoot\":\"\"", json, StringComparison.Ordinal);
            Assert.Contains("\"workspaceRoot\":\"package.json\"", json, StringComparison.Ordinal);

            // 2. Criteria #22 & #24: Subfolder scan of apps/ -> scanRoot=="apps", repo-relative paths, local slug still "my-monorepo" ("repository directory name").
            var appsDir = Path.Combine(repoRoot, "apps");
            var appsCtx = PortalContext.Resolve(opts, appsDir, null, _ => null, [])!;
            Assert.Equal("my-monorepo", appsCtx.ProjectSlug);
            Assert.Equal("repository directory name", appsCtx.ProjectSlugSource);

            var appsOccurrences = new List<PackageOccurrence>
            {
                Occ("npm", "lodash", "4.17.21", "portal/package.json", ".", isDev: false),
            };
            var appsPayload = PortalClient.BuildUploadRequest(appsCtx, appsOccurrences, [], null, null, null, TestSupport.FixedNow);
            Assert.Equal("apps", appsPayload.ScanRoot);
            var subPortalComp = Assert.Single(appsPayload.Components!);
            Assert.Equal("apps/portal/package.json", subPortalComp.Path);
            Assert.Equal("package.json", subPortalComp.WorkspaceRoot);

            // 3. Criterion #22: Scanning src/ below root still discovers ancestor root.slnx & a.sln.
            var srcDir = Path.Combine(repoRoot, "src");
            var srcCtx = PortalContext.Resolve(opts, srcDir, null, _ => null, [])!;
            var srcOccurrences = new List<PackageOccurrence>
            {
                Occ("nuget", "Newtonsoft.Json", "13.0.3", "Api/Api.csproj", "net10.0"),
            };
            var srcPayload = PortalClient.BuildUploadRequest(srcCtx, srcOccurrences, [], null, null, null, TestSupport.FixedNow);
            Assert.Equal("src", srcPayload.ScanRoot);
            var subApiComp = Assert.Single(srcPayload.Components!);
            Assert.Equal("src/Api/Api.csproj", subApiComp.Path);
            Assert.Equal(["a.sln", "root.slnx"], subApiComp.Solutions);
        }
        finally
        {
            if (repoParent.Exists) repoParent.Delete(true);
        }
    }

    [Fact]
    public void BuildUploadRequest_ClassifiesTestFrameworkDevOnlyAndDevDepsRules()
    {
        var repoRoot = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"tromba-cls-{Guid.NewGuid():N}")).FullName;
        try
        {
            Directory.CreateDirectory(Path.Combine(repoRoot, "src", "FrameworkTest"));
            Directory.CreateDirectory(Path.Combine(repoRoot, "src", "App.Benchmarks"));
            Directory.CreateDirectory(Path.Combine(repoRoot, "tools", "helper"));
            Directory.CreateDirectory(Path.Combine(repoRoot, "web", "dev-tooling"));

            File.WriteAllText(Path.Combine(repoRoot, "src", "FrameworkTest", "FrameworkTest.csproj"), """
                <Project Sdk="Microsoft.NET.Sdk">
                  <ItemGroup><PackageReference Include="xunit" Version="2.9.0" /></ItemGroup>
                </Project>
                """);
            File.WriteAllText(Path.Combine(repoRoot, "src", "App.Benchmarks", "App.Benchmarks.csproj"),
                "<Project Sdk=\"Microsoft.NET.Sdk\"></Project>");
            File.WriteAllText(Path.Combine(repoRoot, "tools", "helper", "package.json"),
                """{"name":"helper","dependencies":{"chalk":"5.0.0"}}""");
            File.WriteAllText(Path.Combine(repoRoot, "web", "dev-tooling", "package.json"),
                """{"name":"dev-tooling","devDependencies":{"eslint":"9.0.0"}}""");

            var opts = new ScanOptions { PortalUrl = "https://portal.test", ApiKey = "test-key", PortalProject = "cls-test" };
            var ctx = PortalContext.Resolve(opts, repoRoot, null, _ => null, [])!;
            var occurrences = new List<PackageOccurrence>
            {
                Occ("nuget", "xunit", "2.9.0", "src/FrameworkTest/FrameworkTest.csproj", "net10.0"),
                Occ("nuget", "BenchmarkDotNet", "0.14.0", "src/App.Benchmarks/App.Benchmarks.csproj", "net10.0"),
                Occ("npm", "chalk", "5.0.0", "tools/helper/package.json", "."),
                Occ("npm", "eslint", "9.0.0", "web/dev-tooling/package.json", ".", isDev: true),
            };

            var payload = PortalClient.BuildUploadRequest(ctx, occurrences, [], null, null, null, TestSupport.FixedNow);

            var fw = payload.Components!.Single(c => c.Path == "src/FrameworkTest/FrameworkTest.csproj");
            Assert.Equal("test", fw.Classification);
            Assert.Equal("test framework reference", fw.ClassificationReason);

            var bench = payload.Components!.Single(c => c.Path == "src/App.Benchmarks/App.Benchmarks.csproj");
            Assert.Equal("dev-only", bench.Classification);
            Assert.Equal("dev-only path pattern", bench.ClassificationReason);

            var tools = payload.Components!.Single(c => c.Path == "tools/helper/package.json");
            Assert.Equal("dev-only", tools.Classification);
            Assert.Equal("dev-only path pattern", tools.ClassificationReason);

            var devOnly = payload.Components!.Single(c => c.Path == "web/dev-tooling/package.json");
            Assert.Equal("dev-only", devOnly.Classification);
            Assert.Equal("devDependencies only", devOnly.ClassificationReason);

            Assert.True(payload.Packages.Single(p => p.Name == "eslint").IsDev);
            Assert.True(payload.Packages.Single(p => p.Name == "BenchmarkDotNet").IsDev);
            Assert.True(payload.Packages.Single(p => p.Name == "xunit").IsTestProject);
        }
        finally
        {
            if (Directory.Exists(repoRoot)) Directory.Delete(repoRoot, true);
        }
    }

    [Fact]
    public async Task Scan_EndToEndMonorepoFixture_UploadsComponentsAndMalformedSlnDoesNotFail()
    {
        var repoParent = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"tromba-e2e-{Guid.NewGuid():N}"));
        var repoRoot = Directory.CreateDirectory(Path.Combine(repoParent.FullName, "acme-mono")).FullName;

        try
        {
            var gitDir = Directory.CreateDirectory(Path.Combine(repoRoot, ".git")).FullName;
            File.WriteAllText(Path.Combine(gitDir, "HEAD"), "ref: refs/heads/main\n");

            Directory.CreateDirectory(Path.Combine(repoRoot, "src", "Api"));
            File.WriteAllText(Path.Combine(repoRoot, "src", "Api", "Api.csproj"),
                "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup></Project>");
            File.WriteAllText(Path.Combine(repoRoot, "src", "Api", "packages.lock.json"), """
                {
                  "version": 1,
                  "dependencies": {
                    "net10.0": {
                      "Newtonsoft.Json": { "type": "Direct", "resolved": "13.0.3" }
                    }
                  }
                }
                """);

            File.WriteAllText(Path.Combine(repoRoot, "root.slnx"), """
                <Solution>
                  <Project Path="src/Api/Api.csproj" />
                </Solution>
                """);
            File.WriteAllText(Path.Combine(repoRoot, "corrupt.slnx"), "<Solution><Broken");

            // npm workspace with apps/portal and apps/portal-e2e
            Directory.CreateDirectory(Path.Combine(repoRoot, "apps", "portal"));
            Directory.CreateDirectory(Path.Combine(repoRoot, "apps", "portal-e2e"));
            File.WriteAllText(Path.Combine(repoRoot, "package.json"), """{"name":"acme-mono","workspaces":["apps/*"]}""");
            File.WriteAllText(Path.Combine(repoRoot, "apps", "portal", "package.json"),
                """{"name":"portal","dependencies":{"lodash":"4.17.21"}}""");
            File.WriteAllText(Path.Combine(repoRoot, "apps", "portal-e2e", "package.json"),
                """{"name":"portal-e2e","devDependencies":{"playwright":"1.40.0"}}""");
            File.WriteAllText(Path.Combine(repoRoot, "package-lock.json"), """
                {
                  "name": "acme-mono",
                  "lockfileVersion": 3,
                  "packages": {
                    "": { "name": "acme-mono", "workspaces": ["apps/*"] },
                    "apps/portal": { "name": "portal", "dependencies": { "lodash": "4.17.21" } },
                    "apps/portal-e2e": { "name": "portal-e2e", "devDependencies": { "playwright": "1.40.0" } },
                    "node_modules/lodash": { "version": "4.17.21", "license": "MIT" },
                    "node_modules/playwright": { "version": "1.40.0", "dev": true, "license": "Apache-2.0" }
                  }
                }
                """);

            string? uploadedBody = null;
            var handler = new MockHttpHandler(req =>
            {
                if (req.Method == HttpMethod.Get && req.Path == "/api/v1/policy")
                {
                    return MockHttpHandler.Json("""
                        {
                          "projectSlug": "acme-mono",
                          "projectId": "11111111-1111-1111-1111-111111111111",
                          "licenseRules": [],
                          "suppressions": []
                        }
                        """);
                }
                if (req.Method == HttpMethod.Post && req.Path == "/api/v1/scans")
                {
                    uploadedBody = req.Body;
                    return MockHttpHandler.Json("""
                        {
                          "scanId": "33333333-3333-3333-3333-333333333333",
                          "projectId": "11111111-1111-1111-1111-111111111111",
                          "projectSlug": "acme-mono",
                          "branch": "main",
                          "commitSha": "unknown",
                          "defaultBranchUpdated": true
                        }
                        """, HttpStatusCode.Created);
                }
                return MockHttpHandler.Status(HttpStatusCode.NotFound);
            });

            var deps = new ScanDependencies
            {
                Clock = () => TestSupport.FixedNow,
                HttpHandler = handler,
                Delay = (_, _) => Task.CompletedTask,
                GetEnvironmentVariable = _ => null,
            };

            var exit = await CliApp.RunAsync(
                [
                    "scan", repoRoot,
                    "--source", $"local:{TestSupport.Advisories}",
                    "--portal-url", "https://portal.internal.test",
                    "--api-key", "trmb_test_key",
                    "--no-tui",
                ],
                new StringWriter(new StringBuilder()),
                new StringWriter(new StringBuilder()),
                false,
                deps,
                CancellationToken.None);

            Assert.Equal(0, exit);
            Assert.NotNull(uploadedBody);

            using var doc = JsonDocument.Parse(uploadedBody!);
            var root = doc.RootElement;
            Assert.Equal("acme-mono", root.GetProperty("projectSlug").GetString());
            Assert.Equal("", root.GetProperty("scanRoot").GetString());

            var components = root.GetProperty("components").EnumerateArray().ToList();
            Assert.Equal(3, components.Count);
            Assert.Contains(components, c => c.GetProperty("path").GetString() == "src/Api/Api.csproj"
                && c.GetProperty("solutions").EnumerateArray().Select(s => s.GetString()).Contains("root.slnx"));
            Assert.Contains(components, c => c.GetProperty("path").GetString() == "apps/portal/package.json"
                && c.GetProperty("workspaceRoot").GetString() == "package.json"
                && c.GetProperty("classification").GetString() == "production");
            Assert.Contains(components, c => c.GetProperty("path").GetString() == "apps/portal-e2e/package.json"
                && c.GetProperty("workspaceRoot").GetString() == "package.json"
                && c.GetProperty("classification").GetString() == "test");
        }
        finally
        {
            if (repoParent.Exists) repoParent.Delete(true);
        }
    }

    [Fact]
    public void BuildUploadRequest_IncludesDependencyPathSummaryAndCvssScore()
    {
        using var repo = new PortalSuppressionTests.Repo("vite", "5.1.5");
        var context = PortalContext.Resolve(new ScanOptions { PortalUrl = "https://portal.test", ApiKey = "test-key" }, repo.Root, null, _ => null, [])!;

        var occ = Occ("npm", "vite", "5.1.5", "package.json", ".", DependencyRelationships.Transitive, isDev: true);
        occ.DependencyPath = ["package.json", "@angular-devkit/build-angular@17.3.2", "vite@5.1.5"];

        var finding = new Finding
        {
            Package = new FindingPackage { Ecosystem = "npm", Name = "vite", ResolvedVersion = "5.1.5" },
            DependencyContext = new FindingDependencyContext { Relationship = DependencyRelationships.Transitive, IsDev = true },
            Advisory = new FindingAdvisory
            {
                Id = "GHSA-p4f5-76q4-ffq7",
                Aliases = ["CVE-2026-140097"],
                Summary = "Vite dev server RCE"
            },
            Severity = new SeverityInfo { Normalized = Severities.Critical, RawScore = 9.1 },
            RecommendedFix = "6.4.6",
            ThreatIntel = new ThreatIntel { KnownExploited = true, EpssScore = 0.76 }
        };

        var payload = PortalClient.BuildUploadRequest(context, [occ], [finding], null, null, null, TestSupport.FixedNow);

        var pkg = Assert.Single(payload.Packages);
        Assert.Equal(["package.json", "@angular-devkit/build-angular@17.3.2", "vite@5.1.5"], pkg.DependencyPath);
        Assert.NotNull(pkg.Components);
        Assert.Equal(["package.json", "@angular-devkit/build-angular@17.3.2", "vite@5.1.5"], Assert.Single(pkg.Components!).DependencyPath);

        var uploadedFinding = Assert.Single(payload.Findings);
        Assert.Equal("CVE-2026-140097", uploadedFinding.ExternalId);
        Assert.Equal("Vite dev server RCE", uploadedFinding.Summary);
        Assert.Equal(9.1m, uploadedFinding.CvssScore);
    }
}
