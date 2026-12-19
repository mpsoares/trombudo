using System.IO.Compression;
using System.Text.Json;
using Tromba.Cli;
using Tromba.Scanning;

namespace Tromba.Tests;

/// <summary>Dedicated <c>tromba licenses</c> command, local/registry metadata extraction, and auditor report formats.</summary>
public sealed class LicenseCommandTests
{
    private const string MitText = """
        MIT License

        Copyright (c) 2025 Acme Corp

        Permission is hereby granted, free of charge, to any person obtaining a copy
        of this software and associated documentation files (the "Software"), to deal
        in the Software without restriction, including without limitation the rights
        to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
        copies of the Software.
        """;

    private const string ApacheText = """
        Apache License
        Version 2.0, January 2004
        http://www.apache.org/licenses/

        TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION
        """;

    private static async Task<TestSupport.CliResult> Run(MockHttpHandler? handler, params string[] args)
    {
        var deps = handler is null
            ? TestSupport.Deps
            : new ScanDependencies { Clock = () => TestSupport.FixedNow, HttpHandler = handler, Delay = (_, _) => Task.CompletedTask };
        var stdout = new StringWriter { NewLine = "\n" };
        var stderr = new StringWriter { NewLine = "\n" };
        var code = await CliApp.RunAsync(args, stdout, stderr, stdoutIsTerminal: false, deps, TestContext.Current.CancellationToken);
        return new TestSupport.CliResult(code, stdout.ToString(), stderr.ToString());
    }

    /// <summary>Builds a multi-ecosystem fixture with local NuGet .nuspec + LICENSE/NOTICE and pnpm + node_modules metadata.</summary>
    private static string BuildRichRepo()
    {
        var dir = TestSupport.NewTempDir();
        var nugetCache = Path.Combine(dir, ".nuget-cache");

        // NuGet package 1: <license type="file">LICENSE.txt</license> (MIT detected from text) + NOTICE.txt
        var pkgA = Path.Combine(nugetCache, "acme.core", "1.2.3");
        Directory.CreateDirectory(pkgA);
        File.WriteAllText(Path.Combine(pkgA, "acme.core.nuspec"), """
            <?xml version="1.0" encoding="utf-8"?>
            <package>
              <metadata>
                <id>Acme.Core</id>
                <version>1.2.3</version>
                <authors>Acme Engineers</authors>
                <copyright>Copyright (c) 2025 Acme Corp</copyright>
                <projectUrl>https://acme.example/core</projectUrl>
                <repository type="git" url="git+https://github.com/acme/core.git" />
                <license type="file">LICENSE.txt</license>
              </metadata>
            </package>
            """);
        File.WriteAllText(Path.Combine(pkgA, "LICENSE.txt"), MitText);
        File.WriteAllText(Path.Combine(pkgA, "NOTICE.txt"), "Acme.Core includes portions from Example Foundation.");

        // NuGet package 2: Apache-2.0 expression + LICENSE
        var pkgB = Path.Combine(nugetCache, "acme.http", "2.0.0");
        Directory.CreateDirectory(pkgB);
        File.WriteAllText(Path.Combine(pkgB, "acme.http.nuspec"), """
            <?xml version="1.0" encoding="utf-8"?>
            <package>
              <metadata>
                <id>Acme.Http</id>
                <version>2.0.0</version>
                <authors>HTTP Team</authors>
                <license type="expression">Apache-2.0</license>
                <projectUrl>https://acme.example/http</projectUrl>
              </metadata>
            </package>
            """);
        File.WriteAllText(Path.Combine(pkgB, "LICENSE"), ApacheText);

        var apiDir = Path.Combine(dir, "src", "Api");
        Directory.CreateDirectory(Path.Combine(apiDir, "obj"));
        File.WriteAllText(Path.Combine(apiDir, "Api.csproj"), """<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup></Project>""");
        File.WriteAllText(Path.Combine(apiDir, "obj", "project.assets.json"), $$"""
            {
              "version": 3,
              "targets": {
                ".NETCoreApp,Version=v10.0": {
                  "Acme.Core/1.2.3": { "type": "package" },
                  "Acme.Http/2.0.0": { "type": "package" }
                }
              },
              "libraries": {
                "Acme.Core/1.2.3": { "type": "package", "path": "acme.core/1.2.3" },
                "Acme.Http/2.0.0": { "type": "package", "path": "acme.http/2.0.0" }
              },
              "packageFolders": {
                "{{nugetCache.Replace("\\", "\\\\", StringComparison.Ordinal)}}": {}
              },
              "projectFileDependencyGroups": { "net10.0": ["Acme.Core >= 1.2.3", "Acme.Http >= 2.0.0"] },
              "project": { "frameworks": { "net10.0": { "targetAlias": "net10.0", "dependencies": { "Acme.Core": {}, "Acme.Http": {} } } } }
            }
            """);

        // pnpm project with local node_modules metadata (solves pnpm's lockfile-lacks-license gap offline!)
        var webDir = Path.Combine(dir, "web");
        Directory.CreateDirectory(Path.Combine(webDir, "node_modules", "ui-kit"));
        Directory.CreateDirectory(Path.Combine(webDir, "node_modules", "dev-tool"));
        File.WriteAllText(Path.Combine(webDir, "package.json"), """{"name":"web","dependencies":{"ui-kit":"3.0.0"},"devDependencies":{"dev-tool":"1.0.0"}}""");
        File.WriteAllText(Path.Combine(webDir, "pnpm-lock.yaml"), """
            lockfileVersion: '9.0'
            importers:
              .:
                dependencies:
                  ui-kit: { specifier: 3.0.0, version: 3.0.0 }
                devDependencies:
                  dev-tool: { specifier: 1.0.0, version: 1.0.0 }
            packages:
              ui-kit@3.0.0: {}
              dev-tool@1.0.0: {}
            snapshots:
              ui-kit@3.0.0: {}
              dev-tool@1.0.0: {}
            """);
        File.WriteAllText(Path.Combine(webDir, "node_modules", "ui-kit", "package.json"), """
            {
              "name": "ui-kit",
              "version": "3.0.0",
              "license": "MIT",
              "author": { "name": "UI Authors" },
              "homepage": "https://ui-kit.example",
              "repository": "github:acme/ui-kit"
            }
            """);
        File.WriteAllText(Path.Combine(webDir, "node_modules", "ui-kit", "LICENSE"), MitText);
        File.WriteAllText(Path.Combine(webDir, "node_modules", "dev-tool", "package.json"), """
            {
              "name": "dev-tool",
              "version": "1.0.0",
              "license": "GPL-3.0-only",
              "author": "Dev Author"
            }
            """);

        return dir;
    }

    [Fact]
    public async Task Captures_local_nuspec_license_files_and_node_modules_across_all_formats()
    {
        var repo = BuildRichRepo();
        var outDir = TestSupport.NewTempDir();
        var htmlOut = Path.Combine(outDir, "licenses.html");
        var csvOut = Path.Combine(outDir, "licenses.csv");
        var noticesOut = Path.Combine(outDir, "THIRD-PARTY-NOTICES.txt");
        var mdOut = Path.Combine(outDir, "licenses.md");

        var r = await Run(null, "licenses", repo,
            "--format", "json", "--include-license-texts",
            "--emit", $"html={htmlOut}",
            "--emit", $"csv={csvOut}",
            "--emit", $"notices={noticesOut}",
            "--emit", $"md={mdOut}");
        Assert.Equal(0, r.ExitCode);
        Assert.Equal("", r.Stderr);

        // JSON schema + rich metadata assertions
        using var doc = JsonDocument.Parse(r.Stdout);
        var root = doc.RootElement;
        Assert.Equal("tromba-licenses/1", root.GetProperty("schema").GetString());
        Assert.Equal("complete", root.GetProperty("assessmentStatus").GetString());
        Assert.Equal("pass", root.GetProperty("policyStatus").GetString());
        Assert.Equal(4, root.GetProperty("summary").GetProperty("totalPackages").GetInt32());
        Assert.Equal(100.0, root.GetProperty("summary").GetProperty("identifiedPercent").GetDouble());

        var pkgs = root.GetProperty("packages").EnumerateArray().ToDictionary(p => p.GetProperty("name").GetString()!);

        var core = pkgs["Acme.Core"];
        Assert.Equal("MIT", core.GetProperty("license").GetString());
        Assert.Equal("license-file", core.GetProperty("licenseSource").GetString());
        Assert.Equal("Acme Engineers", core.GetProperty("authors").GetString());
        Assert.Equal("Copyright (c) 2025 Acme Corp", core.GetProperty("copyright").GetString());
        Assert.Equal("https://acme.example/core", core.GetProperty("projectUrl").GetString());
        Assert.Equal("https://github.com/acme/core", core.GetProperty("repositoryUrl").GetString());
        Assert.Contains("Acme.Core includes portions", core.GetProperty("noticeText").GetString(), StringComparison.Ordinal);

        var http = pkgs["Acme.Http"];
        Assert.Equal("Apache-2.0", http.GetProperty("license").GetString());
        Assert.Contains("include-notice", http.GetProperty("obligations").EnumerateArray().Select(x => x.GetString()));

        var ui = pkgs["ui-kit"];
        Assert.Equal("MIT", ui.GetProperty("license").GetString());
        Assert.Equal("node_modules", ui.GetProperty("licenseSource").GetString());
        Assert.Equal("UI Authors", ui.GetProperty("authors").GetString());
        Assert.Equal("https://github.com/acme/ui-kit", ui.GetProperty("repositoryUrl").GetString());

        // HTML report: auditor sections, zero scripts, SHA-256 inventories
        var html = File.ReadAllText(htmlOut);
        Assert.StartsWith("<!DOCTYPE html>", html, StringComparison.Ordinal);
        Assert.DoesNotContain("<script", html, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("<summary>Complete Third-Party Package Inventory", html, StringComparison.Ordinal);
        Assert.Contains("Third-Party License Compliance Report", html, StringComparison.Ordinal);
        Assert.Contains("Compliance Obligations Summary", html, StringComparison.Ordinal);
        Assert.Contains("License Distribution", html, StringComparison.Ordinal);
        Assert.Contains("Complete Third-Party Package Inventory (4)", html, StringComparison.Ordinal);
        Assert.Contains("Assessed Dependency Inventories (2)", html, StringComparison.Ordinal);

        // CSV report: ALL 4 packages (CRLF, exact header)
        var csv = File.ReadAllText(csvOut);
        var csvLines = csv.Split("\r\n");
        Assert.StartsWith("ecosystem,package,version,license,tier,policy_status,", csvLines[0], StringComparison.Ordinal);
        Assert.Equal(1 + 4, csvLines.Length - 1);
        Assert.Contains(",Acme.Core,1.2.3,MIT,permissive,", csv, StringComparison.Ordinal);
        Assert.Contains(",ui-kit,3.0.0,MIT,permissive,", csv, StringComparison.Ordinal);

        // THIRD-PARTY-NOTICES: deduplicates identical MIT text across Acme.Core + ui-kit, embeds NOTICE verbatim
        var notices = File.ReadAllText(noticesOut);
        Assert.Contains("THIRD-PARTY SOFTWARE NOTICES AND INFORMATION", notices, StringComparison.Ordinal);
        Assert.Contains("--- Upstream NOTICE ---", notices, StringComparison.Ordinal);
        Assert.Contains("Acme.Core includes portions from Example Foundation.", notices, StringComparison.Ordinal);
        Assert.Contains("APPENDIX: LICENSE TEXTS", notices, StringComparison.Ordinal);
        Assert.Single(System.Text.RegularExpressions.Regex.Matches(notices, @"Permission is hereby granted, free of charge"));

        // Markdown report
        var md = File.ReadAllText(mdOut);
        Assert.Contains("# Third-Party License Compliance Report", md, StringComparison.Ordinal);
        Assert.Contains("## Compliance Obligations", md, StringComparison.Ordinal);
        Assert.Contains("## Package Inventory (4)", md, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Policy_gate_exceptions_and_prod_only_filter_work_end_to_end()
    {
        var repo = BuildRichRepo();

        // dev-tool is GPL-3.0-only -> fails --fail-on-license strong-copyleft (exit 1)
        var fail = await Run(null, "licenses", repo, "--fail-on-license", "strong-copyleft", "--format", "table", "--no-color");
        Assert.Equal(1, fail.ExitCode);
        Assert.Contains("Policy violations (1):", fail.Stdout, StringComparison.Ordinal);
        Assert.Contains("dev-tool@1.0.0", fail.Stdout, StringComparison.Ordinal);

        // --prod-only excludes dev-tool -> passes (exit 0) and notices only includes 3 prod packages
        var prod = await Run(null, "licenses", repo, "--prod-only", "--fail-on-license", "strong-copyleft", "--format", "notices");
        Assert.Equal(0, prod.ExitCode);
        Assert.Contains("3 third-party packages", prod.Stdout, StringComparison.Ordinal);
        Assert.DoesNotContain("dev-tool", prod.Stdout, StringComparison.Ordinal);

        // Repository .tromba/config.yaml license exception exempts dev-tool and appears in HTML Approved Exceptions table
        File.WriteAllText(TestSupport.ProjectFile(repo), """
            licenses:
              fail_on: [strong-copyleft]
              allow:
                - package: "npm:dev-tool"
                  reason: "Build-time CLI only, never distributed"
                  author: "legal@acme.example"
                  expires: "2027-06-30"
            """);
        var excepted = await Run(null, "licenses", repo, "--format", "html");
        Assert.Equal(0, excepted.ExitCode);
        Assert.Contains("Approved License Exceptions (1)", excepted.Stdout, StringComparison.Ordinal);
        Assert.Contains("legal@acme.example", excepted.Stdout, StringComparison.Ordinal);
        Assert.Contains("Build-time CLI only, never distributed", excepted.Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Fetch_metadata_fills_missing_licenses_from_nuget_and_npm_registries()
    {
        var dir = TestSupport.NewTempDir();
        // pnpm lockfile with NO node_modules directory on disk -> needs --fetch-metadata
        File.WriteAllText(Path.Combine(dir, "package.json"), """{"name":"app","dependencies":{"left-pad":"1.3.0"}}""");
        File.WriteAllText(Path.Combine(dir, "pnpm-lock.yaml"), """
            lockfileVersion: '9.0'
            importers:
              .:
                dependencies:
                  left-pad: { specifier: 1.3.0, version: 1.3.0 }
            packages:
              left-pad@1.3.0: {}
            snapshots:
              left-pad@1.3.0: {}
            """);

        // Offline: left-pad is UNKNOWN
        var offline = await Run(null, "licenses", dir, "--format", "json");
        Assert.Equal(0, offline.ExitCode);
        using (var d = JsonDocument.Parse(offline.Stdout))
        {
            Assert.Equal("UNKNOWN", d.RootElement.GetProperty("packages")[0].GetProperty("license").GetString());
        }

        // With --fetch-metadata: npm registry packument resolves license, author, homepage and repository
        var mock = new MockHttpHandler(req => req.Uri.Host switch
        {
            "registry.npmjs.org" => MockHttpHandler.Json("""
                {
                  "name": "left-pad",
                  "dist-tags": { "latest": "1.3.0" },
                  "versions": {
                    "1.3.0": {
                      "license": "WTFPL",
                      "author": { "name": "Azer" },
                      "homepage": "https://left-pad.example",
                      "repository": { "type": "git", "url": "git+https://github.com/azer/left-pad.git" }
                    }
                  },
                  "time": { "1.3.0": "2018-01-01T00:00:00Z" }
                }
                """),
            _ => throw new InvalidOperationException("unexpected host " + req.Uri.Host),
        });

        var online = await Run(mock, "licenses", dir, "--fetch-metadata", "--format", "json");
        Assert.Equal(0, online.ExitCode);
        using var doc = JsonDocument.Parse(online.Stdout);
        var pkg = doc.RootElement.GetProperty("packages")[0];
        Assert.Equal("WTFPL", pkg.GetProperty("license").GetString());
        Assert.Equal("permissive", pkg.GetProperty("tier").GetString());
        Assert.Equal("registry", pkg.GetProperty("licenseSource").GetString());
        Assert.Equal("Azer", pkg.GetProperty("authors").GetString());
        Assert.Equal("https://left-pad.example", pkg.GetProperty("projectUrl").GetString());
        Assert.Equal("https://github.com/azer/left-pad", pkg.GetProperty("repositoryUrl").GetString());
    }

    [Fact]
    public async Task Hostile_metadata_is_escaped_in_html_and_csv_and_traversal_is_blocked()
    {
        var dir = TestSupport.NewTempDir();
        File.WriteAllText(Path.Combine(dir, "secret.txt"), MitText);
        var nugetCache = Path.Combine(dir, ".nuget-cache");
        var pkgDir = Path.Combine(nugetCache, "evil.pkg", "1.0.0");
        Directory.CreateDirectory(pkgDir);
        File.WriteAllText(Path.Combine(pkgDir, "evil.pkg.nuspec"), """
            <?xml version="1.0" encoding="utf-8"?>
            <package>
              <metadata>
                <id>Evil.Pkg</id>
                <version>1.0.0</version>
                <authors>=HYPERLINK("x") &lt;script&gt;alert(1)&lt;/script&gt;</authors>
                <projectUrl>javascript:alert(1)</projectUrl>
                <license type="file">../../../secret.txt</license>
              </metadata>
            </package>
            """);

        Directory.CreateDirectory(Path.Combine(dir, "obj"));
        File.WriteAllText(Path.Combine(dir, "App.csproj"), """<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup></Project>""");
        File.WriteAllText(Path.Combine(dir, "obj", "project.assets.json"), $$"""
            {
              "version": 3,
              "targets": { ".NETCoreApp,Version=v10.0": { "Evil.Pkg/1.0.0": { "type": "package" } } },
              "libraries": { "Evil.Pkg/1.0.0": { "type": "package", "path": "evil.pkg/1.0.0" } },
              "packageFolders": { "{{nugetCache.Replace("\\", "\\\\", StringComparison.Ordinal)}}": {} },
              "projectFileDependencyGroups": { "net10.0": ["Evil.Pkg >= 1.0.0"] },
              "project": { "frameworks": { "net10.0": { "targetAlias": "net10.0", "dependencies": { "Evil.Pkg": {} } } } }
            }
            """);

        var html = await Run(null, "licenses", dir, "--format", "html");
        Assert.Equal(0, html.ExitCode);
        Assert.DoesNotContain("<script>", html.Stdout, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("javascript:", html.Stdout, StringComparison.OrdinalIgnoreCase);
        // Traversal ../../../secret.txt was refused, so license stays SEE LICENSE IN ..., never MIT!
        Assert.Contains("SEE LICENSE IN ../../../secret.txt", html.Stdout, StringComparison.Ordinal);

        var csv = await Run(null, "licenses", dir, "--format", "csv");
        Assert.Contains("\"'=HYPERLINK(\"\"x\"\") <script>alert(1)</script>\"", csv.Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Cli_help_and_usage_errors_follow_conventions()
    {
        var help = await Run(null, "licenses", "--help");
        Assert.Equal(0, help.ExitCode);
        Assert.Contains("tromba licenses - third-party license compliance audit", help.Stdout, StringComparison.Ordinal);

        Assert.Equal(2, (await Run(null, "licenses", "--format", "xml")).ExitCode);
        Assert.Equal(2, (await Run(null, "licenses", Path.Combine(TestSupport.NewTempDir(), "missing"))).ExitCode);
        Assert.Equal(2, (await Run(null, "licenses", TestSupport.NewTempDir())).ExitCode);
    }

    [Fact]
    public async Task Pnpm_virtual_store_resolves_transitive_scoped_and_unscoped_packages_offline()
    {
        var dir = TestSupport.NewTempDir();
        File.WriteAllText(Path.Combine(dir, "package.json"), """{"name":"app","dependencies":{"direct-pkg":"1.0.0"}}""");
        File.WriteAllText(Path.Combine(dir, "pnpm-lock.yaml"), """
            lockfileVersion: '9.0'
            importers:
              .:
                dependencies:
                  direct-pkg: { specifier: 1.0.0, version: 1.0.0 }
            packages:
              direct-pkg@1.0.0: {}
              '@acme/trans@2.0.0': {}
              leaf@1.5.0: {}
            snapshots:
              direct-pkg@1.0.0:
                dependencies:
                  '@acme/trans': 2.0.0
                  leaf: 1.5.0
              '@acme/trans@2.0.0': {}
              leaf@1.5.0: {}
            """);

        // Transitive packages live ONLY in node_modules/.pnpm (not symlinked at top-level node_modules).
        var scopedStore = Path.Combine(dir, "node_modules", ".pnpm", "@acme+trans@2.0.0_react@18.2.0", "node_modules", "@acme", "trans");
        Directory.CreateDirectory(scopedStore);
        File.WriteAllText(Path.Combine(scopedStore, "package.json"), """
            {
              "name": "@acme/trans",
              "version": "2.0.0",
              "license": "Apache 2.0",
              "contributors": [{ "name": "Alice" }, { "name": "Bob" }]
            }
            """);
        File.WriteAllText(Path.Combine(scopedStore, "NOTICE"), "Acme Transitive Notice");

        var leafStore = Path.Combine(dir, "node_modules", ".pnpm", "leaf@1.5.0", "node_modules", "leaf");
        Directory.CreateDirectory(leafStore);
        File.WriteAllText(Path.Combine(leafStore, "package.json"), """
            {
              "name": "leaf",
              "version": "1.5.0",
              "license": "MIT/X11",
              "maintainers": [{ "name": "Leaf Team" }]
            }
            """);

        var r = await Run(null, "licenses", dir, "--format", "json", "--include-license-texts");
        Assert.Equal(0, r.ExitCode);
        using var doc = JsonDocument.Parse(r.Stdout);
        var pkgs = doc.RootElement.GetProperty("packages").EnumerateArray().ToDictionary(p => p.GetProperty("name").GetString()!);

        var trans = pkgs["@acme/trans"];
        Assert.Equal("Apache-2.0", trans.GetProperty("license").GetString());
        Assert.Equal("node_modules", trans.GetProperty("licenseSource").GetString());
        Assert.Equal("Alice, Bob", trans.GetProperty("authors").GetString());
        Assert.Equal("Acme Transitive Notice", trans.GetProperty("noticeText").GetString());

        var leaf = pkgs["leaf"];
        Assert.Equal("MIT", leaf.GetProperty("license").GetString());
        Assert.Equal("Leaf Team", leaf.GetProperty("authors").GetString());
    }

    [Fact]
    public async Task Yarn_berry_pnp_reads_metadata_and_license_files_from_yarn_cache_zip_offline()
    {
        var dir = TestSupport.NewTempDir();
        File.WriteAllText(Path.Combine(dir, "package.json"), """{"name":"berry-app","dependencies":{"@acme/widget":"^1.4.0"}}""");
        File.WriteAllText(Path.Combine(dir, "yarn.lock"), """
            __metadata:
              version: 8

            "@acme/widget@npm:^1.4.0":
              version: 1.4.0
              resolution: "@acme/widget@npm:1.4.0"
            """);

        var cacheDir = Path.Combine(dir, ".yarn", "cache");
        Directory.CreateDirectory(cacheDir);
        var zipPath = Path.Combine(cacheDir, "@acme-widget-npm-1.4.0-abcdef1234-10c0.zip");
        using (var zip = ZipFile.Open(zipPath, ZipArchiveMode.Create))
        {
            static void AddText(ZipArchive z, string path, string text)
            {
                var entry = z.CreateEntry(path);
                using var w = new StreamWriter(entry.Open());
                w.Write(text);
            }

            AddText(zip, "node_modules/@acme/widget/package.json", """
                {
                  "name": "@acme/widget",
                  "version": "1.4.0",
                  "license": "BSD 3-Clause",
                  "author": { "name": "Widget Labs" },
                  "homepage": "https://widget.example"
                }
                """);
            AddText(zip, "node_modules/@acme/widget/LICENSE", MitText);
            AddText(zip, "node_modules/@acme/widget/NOTICE.txt", "Widget Labs Attribution Notice");
        }

        var r = await Run(null, "licenses", dir, "--format", "json", "--include-license-texts");
        Assert.Equal(0, r.ExitCode);
        using var doc = JsonDocument.Parse(r.Stdout);
        var pkg = Assert.Single(doc.RootElement.GetProperty("packages").EnumerateArray());
        Assert.Equal("@acme/widget", pkg.GetProperty("name").GetString());
        Assert.Equal("BSD-3-Clause", pkg.GetProperty("license").GetString());
        Assert.Equal("yarn-cache", pkg.GetProperty("licenseSource").GetString());
        Assert.Equal("Widget Labs", pkg.GetProperty("authors").GetString());
        Assert.Equal("https://widget.example", pkg.GetProperty("projectUrl").GetString());
        Assert.Equal("Widget Labs Attribution Notice", pkg.GetProperty("noticeText").GetString());
    }

    [Fact]
    public async Task Yarn_classic_nested_node_modules_matches_exact_version()
    {
        var dir = TestSupport.NewTempDir();
        File.WriteAllText(Path.Combine(dir, "package.json"), """{"name":"yarn-app","dependencies":{"parent":"1.0.0","debug":"4.3.1"}}""");
        File.WriteAllText(Path.Combine(dir, "yarn.lock"), """
            # yarn lockfile v1

            parent@1.0.0:
              version "1.0.0"
              dependencies:
                debug "3.2.7"

            debug@4.3.1:
              version "4.3.1"

            debug@3.2.7:
              version "3.2.7"
            """);

        // Top-level has debug@4.3.1 (MIT); parent's nested node_modules has debug@3.2.7 (ISC).
        var topDebug = Path.Combine(dir, "node_modules", "debug");
        Directory.CreateDirectory(topDebug);
        File.WriteAllText(Path.Combine(topDebug, "package.json"), """{"name":"debug","version":"4.3.1","license":"MIT"}""");

        var nestedDebug = Path.Combine(dir, "node_modules", "parent", "node_modules", "debug");
        Directory.CreateDirectory(nestedDebug);
        File.WriteAllText(Path.Combine(nestedDebug, "package.json"), """{"name":"debug","version":"3.2.7","license":"ISC","author":"Nested Author"}""");

        var r = await Run(null, "licenses", dir, "--format", "json");
        Assert.Equal(0, r.ExitCode);
        using var doc = JsonDocument.Parse(r.Stdout);
        var byVer = doc.RootElement.GetProperty("packages").EnumerateArray()
            .Where(p => p.GetProperty("name").GetString() == "debug")
            .ToDictionary(p => p.GetProperty("resolvedVersion").GetString()!);

        Assert.Equal("MIT", byVer["4.3.1"].GetProperty("license").GetString());
        Assert.Equal("ISC", byVer["3.2.7"].GetProperty("license").GetString());
        Assert.Equal("Nested Author", byVer["3.2.7"].GetProperty("authors").GetString());
    }

    [Fact]
    public async Task Fetch_metadata_uses_lightweight_npm_version_endpoint_and_emits_spdx_reference_appendix()
    {
        var dir = TestSupport.NewTempDir();
        File.WriteAllText(Path.Combine(dir, "package.json"), """{"name":"app","dependencies":{"@babel/core":"7.22.0"}}""");
        File.WriteAllText(Path.Combine(dir, "pnpm-lock.yaml"), """
            lockfileVersion: '9.0'
            importers:
              .:
                dependencies:
                  '@babel/core': { specifier: 7.22.0, version: 7.22.0 }
            packages:
              '@babel/core@7.22.0': {}
            snapshots:
              '@babel/core@7.22.0': {}
            """);

        var requestedPaths = new List<string>();
        var mock = new MockHttpHandler(req =>
        {
            requestedPaths.Add(req.Uri.AbsolutePath);
            if (req.Uri.AbsolutePath == "/@babel/core/7.22.0")
            {
                return MockHttpHandler.Json("""
                    {
                      "name": "@babel/core",
                      "version": "7.22.0",
                      "license": "MIT",
                      "maintainers": [{ "name": "Babel Team" }],
                      "homepage": "https://babel.dev"
                    }
                    """);
            }

            throw new InvalidOperationException("unexpected path " + req.Uri.AbsolutePath);
        });

        var r = await Run(mock, "licenses", dir, "--fetch-metadata", "--format", "notices");
        Assert.Equal(0, r.ExitCode);
        Assert.Equal(["/@babel/core/7.22.0"], requestedPaths);
        Assert.Contains("Author(s):  Babel Team", r.Stdout, StringComparison.Ordinal);
        Assert.Contains("APPENDIX: STANDARD LICENSE REFERENCES", r.Stdout, StringComparison.Ordinal);
        Assert.Contains("https://spdx.org/licenses/MIT.html", r.Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Interactive_licenses_filter_inventory_and_keep_csv_unchanged()
    {
        var repo = TestSupport.CopyToTemp(TestSupport.Mixed);
        var path = Path.Combine(TestSupport.NewTempDir(), "licenses.html");
        var csv = await Run(null, "licenses", repo, "--format", "csv", "--deny-license", "MIT");
        var result = await Run(null, "licenses", repo, "--format", "csv", "--deny-license", "MIT", "--html-interactive", "--emit", "html=" + path);
        Assert.Equal(csv.Stdout, result.Stdout);
        Assert.Equal(csv.ExitCode, result.ExitCode);
        var html = File.ReadAllText(path);
        foreach (var field in new[] { "<script>", "data-license='MIT'", "data-tier='unknown'", "data-status='violation'", "data-environment=", "data-relationship=", "data-project=", "data-mirror=" })
            Assert.Contains(field, html, StringComparison.Ordinal);
        var direct = await Run(null, "licenses", repo, "--format", "html", "--html-interactive");
        Assert.Contains("data-status='informational'", direct.Stdout, StringComparison.Ordinal);
        var invalid = await Run(null, "licenses", repo, "--html-interactive=false");
        Assert.Contains("does not take a value", invalid.Stderr, StringComparison.Ordinal);
    }
}
