using System.Text;
using System.Text.RegularExpressions;

namespace Tromba.Portal;

internal static class ReviewFilter
{
    private static readonly string[] IgnoredSuffixes =
    [
        ".min.js", ".min.css", ".designer.cs", ".g.cs", ".g.i.cs", ".generated.cs", ".generated.ts",
        ".generated.js", "modelsnapshot.cs", ".lock", ".lock.json", ".map", ".md", ".mdx", ".rst", ".adoc",
        ".txt", ".pdf", ".doc", ".docx", ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".svg", ".webp",
        ".avif", ".tif", ".tiff", ".woff", ".woff2", ".ttf", ".dll", ".exe", ".zip", ".jar", ".pdb",
        ".pfx", ".p12", ".pem", ".key", ".snk"
    ];

    internal static bool Exclude(string path)
    {
        var lower = path.ToLowerInvariant();
        var name = Path.GetFileName(lower);
        return lower.Split('/').Any(s => s is "docs" or "doc" or "documentation" or "node_modules" or "bin" or "obj" or "dist" or "coverage") ||
            name is "pnpm-lock.yaml" or "package-lock.json" or "npm-shrinkwrap.json" or "bun.lockb" or "readme" or "license" or ".npmrc" ||
            name == ".env" || name.StartsWith(".env.", StringComparison.Ordinal) ||
            IgnoredSuffixes.Any(s => lower.EndsWith(s, StringComparison.Ordinal));
    }

    private const RegexOptions Options = RegexOptions.CultureInvariant | RegexOptions.IgnoreCase | RegexOptions.NonBacktracking;

    // Git may append an earlier source line to a hunk header, outside the five context lines.
    private static readonly Regex HunkLabel = new(@"^(@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@)[^\n]*",
        RegexOptions.Multiline | RegexOptions.NonBacktracking);

    internal static string CleanHunks(string hunks) => Scrub(HunkLabel.Replace(hunks, "$1"));

    // Keep in sync with the portal's independent second pass. Run before measuring UTF-8 bytes.
    private static readonly Regex Secrets = new(
        @"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\z)" +
        @"|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|(?:gh[pousr]_|github_pat_)[a-z0-9_]{20,}" +
        @"|eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+" +
        @"|\bBearer\s+[A-Za-z0-9._~+/\-=]+|[A-Za-z0-9]{75}AZDO[A-Za-z0-9]{5}" +
        @"|(?:accountkey|sharedaccesskey|password|pwd|client[_-]?secret|aws_secret_access_key|api[_-]?key|access[_-]?token|sig)[""']?\s*[:=]\s*[""']?[^;""'\s&,]+" +
        @"|://[^/\s:]+:[^/\s@]+@", Options);

    private static readonly Regex Hotspots = new(
        @"auth\b|authenticat|authoriz|allowanonymous|identity|permissions?|claims?|roles?|jwt|rbac|oauth|password|secret|credential|token|api[-_]?key|" +
        @"crypt|cipher|hashalgorithm|sha\d+|md5|randomnumbergenerator|sql|dbcommand|execute(raw|query|nonquery)|select\s+.+\s+from|" +
        @"httpclient|webrequest|https?://|fetch\(|axios|url|uri\b|deserializ|binaryformatter|json\.parse|process\.start|exec\(|spawn\(|eval\(|" +
        @"path\.(combine|join|getfullpath)|file\.(open|read|write)|innerhtml|html\.raw|template|dangerouslysetinnerhtml|\[REDACTED_SECRET\]", Options);

    internal static string Scrub(string value) => Secrets.Replace(value, "[REDACTED_SECRET]");

    private static bool Hotspot(string path, string hunks)
    {
        var lower = path.ToLowerInvariant();
        return lower.StartsWith(".github/workflows/", StringComparison.Ordinal) ||
            lower.Contains("azure-pipelines", StringComparison.Ordinal) || lower.Contains("dockerfile", StringComparison.Ordinal) ||
            Path.GetExtension(lower) is ".tf" or ".bicep" or ".yaml" or ".yml" or ".sql" ||
            Hotspots.IsMatch(hunks);
    }

    internal static ReviewChanges Select(string head, PrReviewConfig config,
        List<(string Path, string? Kind, string Hunks)> candidates, HashSet<PrReviewPackage> added,
        HashSet<string> changed, HashSet<string> manifests, int unavailable, int filtered, int nonProduction)
    {
        changed.UnionWith(config.VulnerablePackages.Select(p => p.Name));
        var ranked = candidates.Select(c =>
        {
            var linked = manifests.Contains(c.Path) || changed.Any(name => c.Hunks.Contains(name, StringComparison.OrdinalIgnoreCase));
            var priority = linked ? 0 : Hotspot(c.Path, c.Hunks) ? 1 : 2;
            return (c.Path, c.Kind, c.Hunks, Priority: priority);
        }).Where(c => c.Priority != 2 || config.ScopeMode == "AllProdChanges")
            .OrderBy(c => c.Priority).ThenBy(c => c.Path, StringComparer.Ordinal);

        var remaining = config.MaxDiffBytes;
        var files = new List<PrReviewFile>();
        var skipped = 0;
        foreach (var file in ranked)
        {
            var bytes = Encoding.UTF8.GetByteCount(file.Hunks);
            if (files.Count == config.MaxFilesPerReview || bytes > remaining)
            {
                skipped++;
                continue;
            }

            var bucket = file.Priority switch { 0 => "ScaLinked", 1 => "SecurityHotspot", _ => "General" };
            files.Add(new(file.Path, file.Kind, bucket, file.Hunks));
            remaining -= bytes;
        }

        var packages = added.OrderBy(p => p.Ecosystem, StringComparer.Ordinal).ThenBy(p => p.Name, StringComparer.Ordinal)
            .ThenBy(p => p.Version, StringComparer.Ordinal).Take(500).ToArray();
        var eligible = files.Count + skipped;
        var coverage = new PrReviewCoverage(candidates.Count + unavailable + filtered + nonProduction,
            unavailable, filtered, nonProduction, candidates.Count - eligible, eligible, added.Count - packages.Length);
        return new(head, skipped, packages, files.ToArray(), coverage, []);
    }
}
