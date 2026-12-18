using Tromba.Render;

namespace Tromba.Org;

/// <summary>Resolves the repositories of an org run from a directory of checkouts or a list file.</summary>
public static class OrgRepos
{
    private static readonly HashSet<string> SkipDirs = new(StringComparer.OrdinalIgnoreCase) { "node_modules", "bin", "obj", "packages" };

    /// <summary>
    /// A directory: every immediate, non-hidden subdirectory is a repository (named after the folder). A file: one repository
    /// per line, <c>path</c> or <c>name=path</c>, relative paths resolved against the file's folder, <c>#</c> comments and
    /// blank lines ignored. Names must be unique (case-insensitive); slugs are derived from names.
    /// </summary>
    public static List<OrgRepo> Resolve(string input, string? outputDir = null)
    {
        var full = Path.GetFullPath(input);
        var entries = new List<(string Name, string Path)>();
        if (Directory.Exists(full))
        {
            var outFull = outputDir is null ? null : Path.TrimEndingDirectorySeparator(Path.GetFullPath(outputDir));
            foreach (var d in Directory.GetDirectories(full).Order(StringComparer.OrdinalIgnoreCase))
            {
                var name = Path.GetFileName(d);
                if (name.StartsWith('.') || SkipDirs.Contains(name) || string.Equals(Path.TrimEndingDirectorySeparator(d), outFull, OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal))
                {
                    continue;
                }

                entries.Add((name, d));
            }
        }
        else if (File.Exists(full))
        {
            var baseDir = Path.GetDirectoryName(full)!;
            var n = 0;
            foreach (var raw in File.ReadAllLines(full))
            {
                n++;
                var line = raw.Trim();
                if (line.Length == 0 || line.StartsWith('#'))
                {
                    continue;
                }

                var eq = line.IndexOf('=', StringComparison.Ordinal);
                var path = (eq > 0 ? line[(eq + 1)..] : line).Trim();
                var abs = Path.GetFullPath(Path.Combine(baseDir, path));
                var name = eq > 0 ? line[..eq].Trim() : Path.GetFileName(Path.TrimEndingDirectorySeparator(abs));
                if (!Directory.Exists(abs))
                {
                    throw new OrgInputException($"{input}:{n}: \"{path}\" is not a directory");
                }

                entries.Add((name, abs));
            }
        }
        else
        {
            throw new OrgInputException($"\"{input}\" is neither a directory of repositories nor a repository list file");
        }

        if (entries.Count == 0)
        {
            throw new OrgInputException($"no repositories found in \"{input}\"");
        }

        var dup = entries.GroupBy(e => e.Name, StringComparer.OrdinalIgnoreCase).FirstOrDefault(g => g.Count() > 1);
        if (dup is not null)
        {
            throw new OrgInputException($"repository name \"{dup.Key}\" is used more than once (use name=path lines to disambiguate)");
        }

        var used = new HashSet<string>(StringComparer.Ordinal);
        var repos = new List<OrgRepo>();
        foreach (var (name, path) in entries)
        {
            var baseSlug = SplitReports.SafeFileSlug(name);
            if (baseSlug.Length == 0)
            {
                baseSlug = "repo";
            }

            var slug = baseSlug;
            for (var i = 2; !used.Add(slug); i++)
            {
                slug = $"{baseSlug}-{i}";
            }

            repos.Add(new OrgRepo(name, slug, path));
        }

        return repos;
    }
}

public sealed class OrgInputException(string message) : Exception(message);
