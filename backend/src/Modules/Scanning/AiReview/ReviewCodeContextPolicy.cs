namespace TrombaPortal.Modules.Scanning.Reviews;

public static class ReviewCodeContextPolicy
{
    private static readonly string[] ExcludedDirectories =
    [
        ".git", "docs", "doc", "documentation", "node_modules", "bin", "obj", "dist", "coverage"
    ];

    private static readonly string[] HelperExcludedDirectories =
    [
        "test", "tests", "__tests__", "spec", "specs", "fixtures", "mocks", "tools"
    ];

    private static readonly string[] ExcludedFileNames =
    [
        "pnpm-lock.yaml", "package-lock.json", "npm-shrinkwrap.json", "bun.lockb", "readme", "license", ".npmrc"
    ];

    private static readonly string[] ExcludedSuffixes =
    [
        ".min.js", ".min.css", ".designer.cs", ".g.cs", ".g.i.cs", ".generated.cs", ".generated.ts",
        ".generated.js", "modelsnapshot.cs", ".lock", ".lock.json", ".map", ".md", ".mdx", ".rst", ".adoc",
        ".txt", ".pdf", ".doc", ".docx", ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".svg", ".webp",
        ".avif", ".tif", ".tiff", ".woff", ".woff2", ".ttf", ".dll", ".exe", ".zip", ".jar", ".pdb",
        ".pfx", ".p12", ".pem", ".key", ".snk"
    ];

    public static bool IsAllowedPath(string path, string kind)
    {
        if (string.IsNullOrWhiteSpace(path) || path.Contains('\\') || path.Contains(':') ||
            path.StartsWith('/') || path.EndsWith('/'))
            return false;

        var segments = path.Split('/');
        foreach (var segment in segments)
        {
            if (segment.Length == 0 || segment is "." or "..") return false;
            var lowerSeg = segment.ToLowerInvariant();
            if (ExcludedDirectories.Contains(lowerSeg, StringComparer.Ordinal)) return false;
            if (kind == "SecurityHelper" && HelperExcludedDirectories.Contains(lowerSeg, StringComparer.Ordinal))
                return false;
        }

        var lower = path.ToLowerInvariant();
        var fileName = segments[^1].ToLowerInvariant();
        if (fileName == ".env" || fileName.StartsWith(".env.", StringComparison.Ordinal) ||
            ExcludedFileNames.Contains(fileName, StringComparer.Ordinal) ||
            ExcludedSuffixes.Any(s => lower.EndsWith(s, StringComparison.Ordinal)))
            return false;

        if (kind == "SecurityHelper" &&
            (fileName.Contains(".spec.", StringComparison.Ordinal) ||
             fileName.Contains(".test.", StringComparison.Ordinal) ||
             fileName.EndsWith("tests.cs", StringComparison.Ordinal) ||
             fileName.EndsWith("test.cs", StringComparison.Ordinal)))
            return false;

        return true;
    }
}
