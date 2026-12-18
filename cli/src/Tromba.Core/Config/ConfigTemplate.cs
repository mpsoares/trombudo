using System.Globalization;

namespace Tromba.Config;

/// <summary>Commented starter config for <c>tromba init</c>.</summary>
public static class ConfigTemplate
{
    public static string Render(string ecosystem, DateTimeOffset now)
    {
        var sampleExpiry = now.UtcDateTime.AddMonths(1).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        return $$"""
            {{RepoConfig.SchemaHeader}}
            # tromba repository configuration
            # CLI flags always override settings defined here; exclusion lists are combined with CLI values.

            ecosystem: {{ecosystem}}
            sources:
              - osv
              # - ghsa
              # - local:./advisories
            enrich:
              - none
              # - kev
              # - epss

            # exclude_paths:
            #   - "**/samples/**"
            #   - "**/fixtures/**"

            # exclude_packages:
            #   - "npm:example-pkg"

            # Optional siblings: licenses.yaml, suppressions.yaml, baseline.json.
            # Custom paths are relative to this file.
            # baseline: approved.json
            # suppressions_file: reviewed.yaml

            # filters:
            #   min_severity: high
            #   prod_only: true
            #   exclude_test_projects: true
            #   group_by: package

            policy:
              fail_on: high
              fail_on_unknown: false
              fail_on_fixable_only: false
              fail_on_kev: false
              ignore_dev_in_policy: false

            # licenses:
            #   overrides_file: catalog.yaml
            #   enabled: false
            #   fail_on:
            #     - strong-copyleft
            #   deny_licenses:
            #     - AGPL-3.0-only
            #     - SSPL-1.0
            #   allow_licenses:
            #     - LGPL-2.1-only
            #   allow:
            #     - package: "npm:example-tool"
            #       reason: "Internal CLI build tool only"
            #       expires: "{{sampleExpiry}}"

            # reachability:                  # static: NuGet IL of built assemblies (build first), npm source imports
            #   enabled: false
            #   symbols: reachability-symbols.json   # advisory id -> ["Ns.Type.Method", ...]
            #   hide_unreachable: false
            #   ignore_unreachable_in_policy: false   # --fail-on-kev still fails on unreachable KEV findings

            """;
    }

    /// <summary>nuget, npm or all, from a quick walk for *.csproj / package.json (skips build and dependency folders).</summary>
    public static string DetectEcosystem(string rootDir)
    {
        var skip = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { ".git", "node_modules", "bin", "obj", ".vs", ".idea" };
        bool nuget = false, npm = false;
        var stack = new Stack<string>();
        stack.Push(rootDir);
        while (stack.Count > 0 && !(nuget && npm))
        {
            var dir = stack.Pop();
            try
            {
                foreach (var f in Directory.EnumerateFiles(dir))
                {
                    var name = Path.GetFileName(f);
                    nuget |= name.EndsWith(".csproj", StringComparison.OrdinalIgnoreCase);
                    npm |= string.Equals(name, "package.json", StringComparison.OrdinalIgnoreCase);
                }

                foreach (var d in Directory.EnumerateDirectories(dir))
                {
                    var info = new DirectoryInfo(d);
                    if (!skip.Contains(info.Name) && !info.Attributes.HasFlag(FileAttributes.ReparsePoint))
                    {
                        stack.Push(d);
                    }
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
            }
        }

        return nuget == npm ? "all" : nuget ? "nuget" : "npm";
    }
}
