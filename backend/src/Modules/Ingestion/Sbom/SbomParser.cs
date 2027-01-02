using System.Security.Cryptography;
using System.Text.Json;
using TrombaPortal.Infrastructure.Packages;
using TrombaPortal.Modules.Ingestion.Contracts;
using TrombaPortal.Modules.Ingestion.Services;

namespace TrombaPortal.Modules.Ingestion.Sbom;

public sealed record SbomParseError(string Code, string Detail, int StatusCode);

public sealed record ParsedSbom(
    string Format,
    string SpecVersion,
    string Sha256,
    string? Generator,
    string? DocumentTimestamp,
    int TotalComponents,
    int ImportedCount,
    int DirectCount,
    int TransitiveCount,
    int DuplicateCount,
    IReadOnlyDictionary<string, int> Skipped,
    IReadOnlyList<ScanPackageInput> Packages,
    IReadOnlyList<string> Warnings);

public sealed record SbomParseResult(ParsedSbom? Sbom, SbomParseError? Error)
{
    public static SbomParseResult Ok(ParsedSbom sbom) => new(sbom, null);
    public static SbomParseResult Fail(string code, string detail, int statusCode) => new(null, new SbomParseError(code, detail, statusCode));
}

/// <summary>
/// Content-detecting, bounded parser for CycloneDX (1.4–1.6) and SPDX (2.2, 2.3 and 3.0) JSON SBOMs
/// (plan/specs/sbom-import.md §3.1–3.3). Never performs network I/O or XML parsing.
/// </summary>
public static class SbomParser
{
    private const int MaxJsonDepth = 128;
    private const int MaxEcosystemLength = 50;
    private const int MaxNameLength = 300;
    private const int MaxVersionLength = 150;
    private const int MaxLicenseLength = 200;
    private const int MaxGeneratorLength = 200;
    private const int MaxSkipExamples = 5;

    private static readonly HashSet<string> SupportedCycloneDxVersions = new(StringComparer.Ordinal)
    {
        "1.4", "1.5", "1.6"
    };

    private static readonly HashSet<string> SupportedSpdxVersions = new(StringComparer.Ordinal)
    {
        "SPDX-2.2", "SPDX-2.3"
    };

    public static SbomParseResult Parse(ReadOnlyMemory<byte> payload, int maxComponents = 50_000)
    {
        var span = payload.Span;
        var sha256 = Convert.ToHexString(SHA256.HashData(span)).ToLowerInvariant();

        var firstByte = FindFirstNonWhitespaceByte(span);
        if (firstByte is null)
        {
            return SbomParseResult.Fail("sbom_unsupported_format", "Unsupported SBOM format: empty file (not JSON).", 400);
        }

        if (firstByte == (byte)'<')
        {
            return SbomParseResult.Fail("sbom_unsupported_format", "Unsupported SBOM format: XML is not supported; upload CycloneDX 1.4–1.6 or SPDX 2.2, 2.3 or 3.0 JSON.", 400);
        }

        if (firstByte != (byte)'{')
        {
            return SbomParseResult.Fail("sbom_unsupported_format", "Unsupported SBOM format: not a JSON object (expected CycloneDX 1.4–1.6 or SPDX 2.2, 2.3 or 3.0 JSON).", 400);
        }

        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(HasByteOrderMark(span) ? payload[3..] : payload, new JsonDocumentOptions
            {
                MaxDepth = MaxJsonDepth,
                CommentHandling = JsonCommentHandling.Disallow,
                AllowTrailingCommas = false
            });
        }
        catch (JsonException ex)
        {
            var location = ex.LineNumber.HasValue
                ? $" at line {ex.LineNumber.Value + 1}, byte {ex.BytePositionInLine ?? 0}"
                : string.Empty;
            return SbomParseResult.Fail("sbom_invalid", $"Invalid JSON{location}: {ex.Message}", 400);
        }

        using (doc)
        {
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return SbomParseResult.Fail("sbom_unsupported_format", "Unsupported SBOM format: JSON root must be an object.", 400);
            }

            if (TryGetString(root, "bomFormat", out var bomFormat)
                && string.Equals(bomFormat, "CycloneDX", StringComparison.OrdinalIgnoreCase))
            {
                var specVersion = TryGetString(root, "specVersion", out var sv) ? sv.Trim() : string.Empty;
                if (!SupportedCycloneDxVersions.Contains(specVersion))
                {
                    var found = specVersion.Length > 0 ? $"CycloneDX {specVersion}" : "CycloneDX (missing specVersion)";
                    return SbomParseResult.Fail(
                        "sbom_unsupported_format",
                        $"Unsupported SBOM format: found {found}; supported versions are CycloneDX 1.4, 1.5, and 1.6 JSON.",
                        400);
                }

                return ParseCycloneDx(root, specVersion, sha256, maxComponents);
            }

            if (TryGetString(root, "spdxVersion", out var spdxVersion))
            {
                var trimmedSpdx = spdxVersion.Trim();
                if (!SupportedSpdxVersions.Contains(trimmedSpdx))
                {
                    return SbomParseResult.Fail(
                        "sbom_unsupported_format",
                        $"Unsupported SBOM format: found {trimmedSpdx}; supported versions are SPDX-2.2, SPDX-2.3, and 3.0 JSON.",
                        400);
                }

                return ParseSpdx(root, trimmedSpdx, sha256, maxComponents);
            }

            if (Spdx3Reader.SpecVersion(root) is { } spdx3Version)
            {
                if (spdx3Version != "3.0" && !spdx3Version.StartsWith("3.0.", StringComparison.Ordinal))
                {
                    return SbomParseResult.Fail(
                        "sbom_unsupported_format",
                        $"Unsupported SBOM format: found SPDX {Truncate(spdx3Version, 50)}; supported versions are SPDX-2.2, SPDX-2.3, and 3.0 JSON.",
                        400);
                }

                if (Spdx3Reader.Read(root, maxComponents) is not { } spdx3)
                {
                    return SbomParseResult.Fail(
                        "sbom_too_many_components",
                        $"SBOM contains more than the maximum allowed {maxComponents} components, or too many links between them.",
                        400);
                }

                return ParseSpdx(spdx3.Document, spdx3.SpecVersion, sha256, maxComponents, spdx3.IsDev);
            }

            return SbomParseResult.Fail(
                "sbom_unsupported_format",
                "Unsupported SBOM format: unrecognized JSON document (missing bomFormat='CycloneDX', spdxVersion, or an SPDX 3 @graph).",
                400);
        }
    }

    private static SbomParseResult ParseCycloneDx(JsonElement root, string specVersion, string sha256, int maxComponents)
    {
        var warnings = new List<string>();
        string? subjectBomRef = null;
        string? subjectLabel = null;
        string? generator = null;
        string? documentTimestamp = null;

        if (root.TryGetProperty("metadata", out var metadata) && metadata.ValueKind == JsonValueKind.Object)
        {
            if (metadata.TryGetProperty("component", out var subject) && subject.ValueKind == JsonValueKind.Object
                && TryGetString(subject, "bom-ref", out var bomRef))
            {
                subjectBomRef = bomRef.Trim();
                subjectLabel = FormatComponentLabel(subject, "name", "version") ?? subjectBomRef;
            }

            if (TryGetString(metadata, "timestamp", out var ts))
            {
                documentTimestamp = ts.Trim();
            }

            generator = ExtractCycloneDxGenerator(metadata);
        }

        if (root.TryGetProperty("vulnerabilities", out var vulns)
            && vulns.ValueKind == JsonValueKind.Array
            && vulns.GetArrayLength() > 0)
        {
            warnings.Add("The SBOM's vulnerabilities section was ignored.");
        }

        // Flatten components[] recursively, excluding metadata.component.
        var flattened = new List<JsonElement>();
        if (root.TryGetProperty("components", out var comps) && comps.ValueKind == JsonValueKind.Array)
        {
            FlattenCycloneDxComponents(comps, subjectBomRef, flattened, maxComponents);
            if (flattened.Count > maxComponents)
            {
                return SbomParseResult.Fail(
                    "sbom_too_many_components",
                    $"SBOM contains more than the maximum allowed {maxComponents} components.",
                    400);
            }
        }

        // Directness & full dependency graph from dependencies[].
        HashSet<string>? directRefs = null;
        var adjacency = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        if (!string.IsNullOrEmpty(subjectBomRef)
            && root.TryGetProperty("dependencies", out var deps)
            && deps.ValueKind == JsonValueKind.Array)
        {
            foreach (var dep in deps.EnumerateArray())
            {
                if (dep.ValueKind != JsonValueKind.Object) continue;
                if (!TryGetString(dep, "ref", out var rawRef) || string.IsNullOrWhiteSpace(rawRef)) continue;
                var depRef = rawRef.Trim();
                var targets = new List<string>();
                if (dep.TryGetProperty("dependsOn", out var dependsOn) && dependsOn.ValueKind == JsonValueKind.Array)
                {
                    foreach (var target in dependsOn.EnumerateArray())
                    {
                        if (target.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(target.GetString()))
                        {
                            targets.Add(target.GetString()!.Trim());
                        }
                    }
                }
                if (targets.Count > 0)
                {
                    if (!adjacency.TryGetValue(depRef, out var existingTargets))
                    {
                        adjacency[depRef] = targets;
                    }
                    else
                    {
                        existingTargets.AddRange(targets);
                    }
                }
                if (string.Equals(depRef, subjectBomRef, StringComparison.Ordinal))
                {
                    directRefs ??= new HashSet<string>(StringComparer.Ordinal);
                    foreach (var t in targets) directRefs.Add(t);
                }
            }
        }

        var hasGraph = directRefs is not null;
        if (!hasGraph)
        {
            warnings.Add("The SBOM has no dependency graph for its subject; all packages are shown as direct.");
        }

        var labelsByRef = new Dictionary<string, string>(StringComparer.Ordinal);
        if (!string.IsNullOrEmpty(subjectBomRef))
        {
            labelsByRef[subjectBomRef] = subjectLabel ?? subjectBomRef;
        }
        foreach (var comp in flattened)
        {
            if (TryGetString(comp, "bom-ref", out var r) && !string.IsNullOrWhiteSpace(r))
            {
                var trimmedRef = r.Trim();
                labelsByRef.TryAdd(trimmedRef, FormatComponentLabel(comp, "name", "version") ?? trimmedRef);
            }
        }
        var pathsByRef = hasGraph && !string.IsNullOrEmpty(subjectBomRef)
            ? ComputeShortestPaths([subjectBomRef], adjacency, labelsByRef)
            : new Dictionary<string, string[]>(StringComparer.Ordinal);

        var skips = new SkipTracker();
        var nonSpdxLicenseCount = 0;
        var licenseTooLongCount = 0;
        var rawPackages = new List<ScanPackageInput>();

        foreach (var comp in flattened)
        {
            var exampleLabel = DescribeComponent(comp, "name", "version");
            if (!TryGetString(comp, "purl", out var purlStr) || string.IsNullOrWhiteSpace(purlStr))
            {
                skips.Record("noPurl", exampleLabel);
                continue;
            }

            if (!TryParseAndBoundPurl(purlStr, exampleLabel, skips, out var parsed))
            {
                continue;
            }

            var bomRef = TryGetString(comp, "bom-ref", out var r) ? r.Trim() : null;
            var isDirect = !hasGraph || (bomRef is not null && directRefs!.Contains(bomRef));

            bool? isDev = TryGetString(comp, "scope", out var scopeVal)
                && string.Equals(scopeVal.Trim(), "excluded", StringComparison.OrdinalIgnoreCase)
                ? true
                : null;

            var license = ExtractCycloneDxLicense(comp, ref nonSpdxLicenseCount, ref licenseTooLongCount);
            var hashes = ExtractCycloneDxHashes(comp);

            string[]? dependencyPath = !isDirect && bomRef is not null && pathsByRef.TryGetValue(bomRef, out var p) ? p : null;

            rawPackages.Add(new ScanPackageInput(
                Ecosystem: parsed!.Ecosystem,
                Name: parsed.Name,
                Version: parsed.Version,
                IsTransitive: !isDirect,
                License: license,
                LicenseSource: license is not null ? "sbom" : null,
                IsDev: isDev,
                IsTestProject: false,
                Excluded: false,
                Hashes: hashes.Count > 0 ? hashes : null,
                DependencyPath: dependencyPath));
        }

        if (nonSpdxLicenseCount > 0)
        {
            warnings.Add($"{nonSpdxLicenseCount} package(s) declare a license that is not an SPDX ID; shown as unknown.");
        }
        if (licenseTooLongCount > 0)
        {
            warnings.Add($"{licenseTooLongCount} package(s) declare a license longer than {MaxLicenseLength} characters; shown as unknown.");
        }

        return FinalizeParsedSbom("CycloneDX", specVersion, sha256, generator, documentTimestamp, flattened.Count, rawPackages, skips, warnings);
    }

    private static SbomParseResult ParseSpdx(JsonElement root, string specVersion, string sha256, int maxComponents,
        IReadOnlyDictionary<string, bool>? isDev = null)
    {
        var warnings = new List<string>();
        string? generator = null;
        string? documentTimestamp = null;

        if (root.TryGetProperty("creationInfo", out var creationInfo) && creationInfo.ValueKind == JsonValueKind.Object)
        {
            if (TryGetString(creationInfo, "created", out var created))
            {
                documentTimestamp = created.Trim();
            }

            if (creationInfo.TryGetProperty("creators", out var creators) && creators.ValueKind == JsonValueKind.Array)
            {
                foreach (var c in creators.EnumerateArray())
                {
                    if (c.ValueKind != JsonValueKind.String) continue;
                    var text = c.GetString()?.Trim();
                    if (text is not null && text.StartsWith("Tool:", StringComparison.OrdinalIgnoreCase))
                    {
                        var tool = text[5..].Trim();
                        if (tool.Length > 0)
                        {
                            generator = Truncate(tool, MaxGeneratorLength);
                            break;
                        }
                    }
                }
            }
        }

        // Identify described subjects.
        var subjectIds = new HashSet<string>(StringComparer.Ordinal);
        if (root.TryGetProperty("documentDescribes", out var describes) && describes.ValueKind == JsonValueKind.Array)
        {
            foreach (var el in describes.EnumerateArray())
            {
                if (el.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(el.GetString()))
                {
                    subjectIds.Add(el.GetString()!.Trim());
                }
            }
        }

        var docSpdxId = TryGetString(root, "SPDXID", out var docId) ? docId.Trim() : "SPDXRef-DOCUMENT";

        var relationships = new List<(string From, string Type, string To)>();
        if (root.TryGetProperty("relationships", out var rels) && rels.ValueKind == JsonValueKind.Array)
        {
            foreach (var rel in rels.EnumerateArray())
            {
                if (rel.ValueKind != JsonValueKind.Object) continue;
                if (!TryGetString(rel, "spdxElementId", out var from)
                    || !TryGetString(rel, "relationshipType", out var type)
                    || !TryGetString(rel, "relatedSpdxElement", out var to))
                {
                    continue;
                }

                var f = from.Trim();
                var ty = type.Trim().ToUpperInvariant();
                var t = to.Trim();
                // Says that something is not known, and not that there is a package of this name.
                if (f is "NOASSERTION" or "NONE" || t is "NOASSERTION" or "NONE") continue;
                relationships.Add((f, ty, t));

                if (ty == "DESCRIBES" && string.Equals(f, docSpdxId, StringComparison.Ordinal))
                {
                    subjectIds.Add(t);
                }
                else if (ty == "DESCRIBED_BY" && string.Equals(t, docSpdxId, StringComparison.Ordinal))
                {
                    subjectIds.Add(f);
                }
            }
        }

        // Collect non-subject packages and labels for all packages (including subjects for BFS root labels).
        var candidates = new List<JsonElement>();
        var spdxLabels = new Dictionary<string, string>(StringComparer.Ordinal);
        if (root.TryGetProperty("packages", out var pkgs) && pkgs.ValueKind == JsonValueKind.Array)
        {
            foreach (var pkg in pkgs.EnumerateArray())
            {
                if (pkg.ValueKind != JsonValueKind.Object) continue;
                var spdxId = TryGetString(pkg, "SPDXID", out var rawId) ? rawId.Trim() : null;
                if (!string.IsNullOrEmpty(spdxId))
                {
                    spdxLabels.TryAdd(spdxId, FormatComponentLabel(pkg, "name", "versionInfo") ?? spdxId);
                }
                if (spdxId is not null && subjectIds.Contains(spdxId))
                {
                    continue;
                }

                candidates.Add(pkg);
                if (candidates.Count > maxComponents)
                {
                    return SbomParseResult.Fail(
                        "sbom_too_many_components",
                        $"SBOM contains more than the maximum allowed {maxComponents} components.",
                        400);
                }
            }
        }

        // Directness & full dependency graph from relationships (DEPENDS_ON / DEPENDENCY_OF, else CONTAINS when no DEPENDS_ON at all).
        HashSet<string>? directIds = null;
        var spdxAdjacency = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        if (subjectIds.Count > 0 && relationships.Count > 0)
        {
            var hasAnyDependsOn = relationships.Any(r => r.Type is "DEPENDS_ON" or "DEPENDENCY_OF");
            var matched = new HashSet<string>(StringComparer.Ordinal);
            static void AddEdge(Dictionary<string, List<string>> graph, string from, string to)
            {
                if (!graph.TryGetValue(from, out var list))
                {
                    list = [];
                    graph[from] = list;
                }
                list.Add(to);
            }

            if (hasAnyDependsOn)
            {
                foreach (var (from, type, to) in relationships)
                {
                    if (type == "DEPENDS_ON")
                    {
                        AddEdge(spdxAdjacency, from, to);
                        if (subjectIds.Contains(from)) matched.Add(to);
                    }
                    else if (type == "DEPENDENCY_OF")
                    {
                        AddEdge(spdxAdjacency, to, from);
                        if (subjectIds.Contains(to)) matched.Add(from);
                    }
                }
                if (matched.Count > 0) directIds = matched;
            }
            else
            {
                foreach (var (from, type, to) in relationships)
                {
                    if (type == "CONTAINS")
                    {
                        AddEdge(spdxAdjacency, from, to);
                        if (subjectIds.Contains(from)) matched.Add(to);
                    }
                    else if (type == "CONTAINED_BY")
                    {
                        AddEdge(spdxAdjacency, to, from);
                        if (subjectIds.Contains(to)) matched.Add(from);
                    }
                }
                if (matched.Count > 0) directIds = matched;
            }
        }

        var hasGraph = directIds is not null;
        if (!hasGraph)
        {
            warnings.Add("The SBOM has no dependency graph for its subject; all packages are shown as direct.");
        }

        var spdxPaths = hasGraph
            ? ComputeShortestPaths(subjectIds, spdxAdjacency, spdxLabels)
            : new Dictionary<string, string[]>(StringComparer.Ordinal);

        var skips = new SkipTracker();
        var licenseTooLongCount = 0;
        var rawPackages = new List<ScanPackageInput>();

        foreach (var pkg in candidates)
        {
            var exampleLabel = DescribeComponent(pkg, "name", "versionInfo");
            var purlStr = ExtractSpdxPurl(pkg);
            if (string.IsNullOrWhiteSpace(purlStr))
            {
                skips.Record("noPurl", exampleLabel);
                continue;
            }

            if (!TryParseAndBoundPurl(purlStr, exampleLabel, skips, out var parsed))
            {
                continue;
            }

            var spdxId = TryGetString(pkg, "SPDXID", out var sid) ? sid.Trim() : null;
            var isDirect = !hasGraph || (spdxId is not null && directIds!.Contains(spdxId));

            var license = ExtractSpdxLicense(pkg, ref licenseTooLongCount);
            var hashes = ExtractSpdxChecksums(pkg);

            string[]? dependencyPath = !isDirect && spdxId is not null && spdxPaths.TryGetValue(spdxId, out var p) ? p : null;

            rawPackages.Add(new ScanPackageInput(
                Ecosystem: parsed!.Ecosystem,
                Name: parsed.Name,
                Version: parsed.Version,
                IsTransitive: !isDirect,
                License: license,
                LicenseSource: license is not null ? "sbom" : null,
                IsDev: spdxId is not null && isDev?.TryGetValue(spdxId, out var dev) == true ? dev : null,
                IsTestProject: false,
                Excluded: false,
                Hashes: hashes.Count > 0 ? hashes : null,
                DependencyPath: dependencyPath));
        }

        if (licenseTooLongCount > 0)
        {
            warnings.Add($"{licenseTooLongCount} package(s) declare a license longer than {MaxLicenseLength} characters; shown as unknown.");
        }

        return FinalizeParsedSbom("SPDX", specVersion, sha256, generator, documentTimestamp, candidates.Count, rawPackages, skips, warnings);
    }

    private static SbomParseResult FinalizeParsedSbom(
        string format,
        string specVersion,
        string sha256,
        string? generator,
        string? documentTimestamp,
        int totalComponents,
        List<ScanPackageInput> rawPackages,
        SkipTracker skips,
        List<string> warnings)
    {
        warnings.AddRange(skips.BuildWarnings());

        if (rawPackages.Count == 0)
        {
            return SbomParseResult.Fail(
                "sbom_empty",
                "The SBOM contains no importable packages with a supported package URL (nuget, npm, pypi, maven, golang, cargo).",
                422);
        }

        // Collapse duplicates by PackageKey; direct wins over transitive.
        var deduped = new Dictionary<PackageKey, ScanPackageInput>();
        var duplicates = 0;

        foreach (var pkg in rawPackages)
        {
            var key = PackageKey.Normalize(pkg.Ecosystem, pkg.Name, pkg.Version);
            if (deduped.TryGetValue(key, out var existing))
            {
                duplicates++;
                var isTransitive = existing.IsTransitive && pkg.IsTransitive;
                var license = existing.License ?? pkg.License;
                var licenseSource = existing.LicenseSource ?? pkg.LicenseSource;
                bool? isDev = (existing.IsDev, pkg.IsDev) switch
                {
                    (true, true) => true,
                    (false, _) or (_, false) => false,
                    _ => null
                };
                var hashes = MergeHashes(existing.Hashes, pkg.Hashes);
                var depPath = isTransitive
                    ? ComponentIngestion.PickShorterPath(
                        existing.DependencyPath as string[] ?? existing.DependencyPath?.ToArray(),
                        pkg.DependencyPath as string[] ?? pkg.DependencyPath?.ToArray())
                    : null;

                deduped[key] = existing with
                {
                    IsTransitive = isTransitive,
                    License = license,
                    LicenseSource = license is not null ? (licenseSource ?? "sbom") : null,
                    IsDev = isDev,
                    Hashes = hashes,
                    DependencyPath = depPath
                };
            }
            else
            {
                deduped[key] = pkg with
                {
                    Ecosystem = key.Ecosystem,
                    Name = key.Name,
                    Version = key.Version
                };
            }
        }

        var packages = deduped.Values.ToList();
        var direct = packages.Count(p => !p.IsTransitive);
        var transitive = packages.Count - direct;

        return SbomParseResult.Ok(new ParsedSbom(
            Format: format,
            SpecVersion: specVersion,
            Sha256: sha256,
            Generator: generator,
            DocumentTimestamp: documentTimestamp,
            TotalComponents: totalComponents,
            ImportedCount: packages.Count,
            DirectCount: direct,
            TransitiveCount: transitive,
            DuplicateCount: duplicates,
            Skipped: skips.ToCounts(),
            Packages: packages,
            Warnings: warnings));
    }

    private static string? FormatComponentLabel(JsonElement element, string nameField, string versionField)
    {
        if (!TryGetString(element, nameField, out var name) || string.IsNullOrWhiteSpace(name))
            return null;
        var cleanName = name.Trim();
        if (TryGetString(element, versionField, out var version) && !string.IsNullOrWhiteSpace(version))
            return Truncate($"{cleanName}@{version.Trim()}", ComponentIngestion.MaxDependencyPathHopLength);
        return Truncate(cleanName, ComponentIngestion.MaxDependencyPathHopLength);
    }

    /// <summary>
    /// BFS from described subject roots over the SBOM dependency graph to compute shortest introduction chains
    /// for transitive components (depth >= 2, capped at <see cref="ComponentIngestion.MaxDependencyPathHops"/>).
    /// Cycles are safely ignored via visited tracking.
    /// </summary>
    private static Dictionary<string, string[]> ComputeShortestPaths(
        IEnumerable<string> roots,
        Dictionary<string, List<string>> adjacency,
        Dictionary<string, string> labels)
    {
        var parent = new Dictionary<string, string?>(StringComparer.Ordinal);
        var depth = new Dictionary<string, int>(StringComparer.Ordinal);
        var queue = new Queue<string>();

        foreach (var root in roots)
        {
            if (parent.TryAdd(root, null))
            {
                depth[root] = 0;
                queue.Enqueue(root);
            }
        }

        while (queue.Count > 0)
        {
            var current = queue.Dequeue();
            var currentDepth = depth[current];
            if (currentDepth >= ComponentIngestion.MaxDependencyPathHops - 1) continue;
            if (!adjacency.TryGetValue(current, out var nextNodes)) continue;

            foreach (var next in nextNodes)
            {
                if (!parent.TryAdd(next, current)) continue;
                depth[next] = currentDepth + 1;
                queue.Enqueue(next);
            }
        }

        var result = new Dictionary<string, string[]>(StringComparer.Ordinal);
        foreach (var (node, d) in depth)
        {
            // Only emit chains for transitive nodes (depth >= 2: root -> direct -> ... -> node).
            if (d < 2) continue;
            var stack = new Stack<string>();
            string? cursor = node;
            while (cursor is not null && stack.Count < ComponentIngestion.MaxDependencyPathHops)
            {
                stack.Push(labels.TryGetValue(cursor, out var label) ? label : Truncate(cursor, ComponentIngestion.MaxDependencyPathHopLength));
                cursor = parent.GetValueOrDefault(cursor);
            }
            var normalized = ComponentIngestion.NormalizeDependencyPath([.. stack]);
            if (normalized is { Length: >= 2 })
            {
                result[node] = normalized;
            }
        }

        return result;
    }

    private static void FlattenCycloneDxComponents(
        JsonElement array,
        string? subjectBomRef,
        List<JsonElement> output,
        int maxComponents)
    {
        foreach (var item in array.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object) continue;

            var isSubject = !string.IsNullOrEmpty(subjectBomRef)
                && TryGetString(item, "bom-ref", out var bomRef)
                && string.Equals(bomRef.Trim(), subjectBomRef, StringComparison.Ordinal);

            if (!isSubject)
            {
                output.Add(item);
                if (output.Count > maxComponents)
                {
                    return;
                }
            }

            if (item.TryGetProperty("components", out var nested) && nested.ValueKind == JsonValueKind.Array)
            {
                FlattenCycloneDxComponents(nested, subjectBomRef, output, maxComponents);
                if (output.Count > maxComponents)
                {
                    return;
                }
            }
        }
    }

    private static bool TryParseAndBoundPurl(
        string purlStr,
        string exampleLabel,
        SkipTracker skips,
        out ParsedPackageUrl? parsed)
    {
        if (!PackageUrl.TryParse(purlStr, out parsed, out var error, out var unsupportedType))
        {
            var reasonKey = error switch
            {
                PackageUrlError.UnsupportedType => $"unsupportedType:{unsupportedType}",
                PackageUrlError.MissingVersion => "noVersion",
                _ => "invalidPurl"
            };
            skips.Record(reasonKey, purlStr.Length <= 120 ? purlStr : exampleLabel);
            return false;
        }

        if (parsed!.Ecosystem.Length > MaxEcosystemLength
            || parsed.Name.Length > MaxNameLength
            || parsed.Version.Length > MaxVersionLength)
        {
            skips.Record("tooLong", exampleLabel);
            parsed = null;
            return false;
        }

        return true;
    }

    private static string? ExtractCycloneDxLicense(
        JsonElement comp,
        ref int nonSpdxLicenseCount,
        ref int licenseTooLongCount)
    {
        if (!comp.TryGetProperty("licenses", out var licenses) || licenses.ValueKind != JsonValueKind.Array)
        {
            return null;
        }

        string? expression = null;
        var ids = new List<string>();
        var sawNameOnly = false;

        // A declared and a concluded license for one package are two opinions, not two licenses that both apply. Take the concluded.
        var entries = licenses.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.Object).ToList();
        var concluded = entries.Where(IsConcluded).ToList();

        foreach (var entry in concluded.Count > 0 ? concluded : entries)
        {
            if (TryGetString(entry, "expression", out var expr) && !string.IsNullOrWhiteSpace(expr))
            {
                expression ??= expr.Trim();
                continue;
            }

            if (entry.TryGetProperty("license", out var licObj) && licObj.ValueKind == JsonValueKind.Object)
            {
                if (TryGetString(licObj, "id", out var id) && !string.IsNullOrWhiteSpace(id))
                {
                    ids.Add(id.Trim());
                }
                else if (TryGetString(licObj, "name", out var name) && !string.IsNullOrWhiteSpace(name))
                {
                    sawNameOnly = true;
                }
            }
        }

        string? resolved;
        if (expression is not null)
        {
            resolved = expression;
        }
        else if (ids.Count == 1)
        {
            resolved = ids[0];
        }
        else if (ids.Count > 1)
        {
            resolved = string.Join(" AND ", ids);
        }
        else
        {
            if (sawNameOnly) nonSpdxLicenseCount++;
            return null;
        }

        if (resolved.Length > MaxLicenseLength)
        {
            licenseTooLongCount++;
            return null;
        }

        return resolved;
    }

    /// <summary>CycloneDX 1.6: an expression carries the mark itself, an ID or name carries it inside <c>license</c>.</summary>
    private static bool IsConcluded(JsonElement entry)
    {
        var holder = entry.TryGetProperty("license", out var license) && license.ValueKind == JsonValueKind.Object ? license : entry;
        return TryGetString(holder, "acknowledgement", out var mark)
            && string.Equals(mark.Trim(), "concluded", StringComparison.OrdinalIgnoreCase)
            && new[] { "expression", "id", "name" }.Any(key => TryGetString(holder, key, out var value) && !string.IsNullOrWhiteSpace(value));
    }

    private static string? ExtractSpdxLicense(JsonElement pkg, ref int licenseTooLongCount)
    {
        var candidate = ReadSpdxLicenseField(pkg, "licenseConcluded")
            ?? ReadSpdxLicenseField(pkg, "licenseDeclared");
        if (candidate is null) return null;

        if (candidate.Length > MaxLicenseLength)
        {
            licenseTooLongCount++;
            return null;
        }

        return candidate;
    }

    private static string? ReadSpdxLicenseField(JsonElement pkg, string property)
    {
        if (!TryGetString(pkg, property, out var raw)) return null;
        var trimmed = raw.Trim();
        if (trimmed.Length == 0
            || trimmed.Equals("NOASSERTION", StringComparison.OrdinalIgnoreCase)
            || trimmed.Equals("NONE", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        return trimmed;
    }

    private static string? ExtractSpdxPurl(JsonElement pkg)
    {
        if (!pkg.TryGetProperty("externalRefs", out var refs) || refs.ValueKind != JsonValueKind.Array)
        {
            return null;
        }

        foreach (var r in refs.EnumerateArray())
        {
            if (r.ValueKind != JsonValueKind.Object) continue;
            if (!TryGetString(r, "referenceType", out var refType)
                || !refType.Trim().Equals("purl", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (TryGetString(r, "referenceCategory", out var cat))
            {
                var normCat = cat.Trim().ToUpperInvariant();
                if (normCat is not ("PACKAGE-MANAGER" or "PACKAGE_MANAGER"))
                {
                    continue;
                }
            }

            if (TryGetString(r, "referenceLocator", out var locator) && !string.IsNullOrWhiteSpace(locator))
            {
                return locator.Trim();
            }
        }

        return null;
    }

    private static List<PackageHashInput> ExtractCycloneDxHashes(JsonElement comp)
    {
        var hashes = new List<PackageHashInput>();
        if (!comp.TryGetProperty("hashes", out var arr) || arr.ValueKind != JsonValueKind.Array)
        {
            return hashes;
        }

        foreach (var h in arr.EnumerateArray())
        {
            if (h.ValueKind != JsonValueKind.Object) continue;
            if (TryGetString(h, "alg", out var alg)
                && TryGetString(h, "content", out var content)
                && TryNormalizeHashAlgorithm(alg, out var normalizedAlg)
                && !string.IsNullOrWhiteSpace(content))
            {
                hashes.Add(new PackageHashInput(normalizedAlg, content.Trim()));
            }
        }

        return hashes;
    }

    private static List<PackageHashInput> ExtractSpdxChecksums(JsonElement pkg)
    {
        var hashes = new List<PackageHashInput>();
        if (!pkg.TryGetProperty("checksums", out var arr) || arr.ValueKind != JsonValueKind.Array)
        {
            return hashes;
        }

        foreach (var c in arr.EnumerateArray())
        {
            if (c.ValueKind != JsonValueKind.Object) continue;
            if (TryGetString(c, "algorithm", out var alg)
                && TryGetString(c, "checksumValue", out var content)
                && TryNormalizeHashAlgorithm(alg, out var normalizedAlg)
                && !string.IsNullOrWhiteSpace(content))
            {
                hashes.Add(new PackageHashInput(normalizedAlg, content.Trim()));
            }
        }

        return hashes;
    }

    private static bool TryNormalizeHashAlgorithm(string raw, out string normalized)
    {
        normalized = raw.Trim().ToUpperInvariant().Replace("_", "-", StringComparison.Ordinal) switch
        {
            "SHA-512" or "SHA512" => "SHA-512",
            "SHA-384" or "SHA384" => "SHA-384",
            "SHA-256" or "SHA256" => "SHA-256",
            "SHA-1" or "SHA1" => "SHA-1",
            _ => string.Empty
        };
        return normalized.Length > 0;
    }

    private static IReadOnlyList<PackageHashInput>? MergeHashes(
        IReadOnlyList<PackageHashInput>? first,
        IReadOnlyList<PackageHashInput>? second)
    {
        if (first is null or { Count: 0 }) return second;
        if (second is null or { Count: 0 }) return first;

        var merged = new List<PackageHashInput>(first);
        var seen = first.Select(h => (h.Algorithm, h.Content.ToLowerInvariant())).ToHashSet();
        foreach (var h in second)
        {
            if (seen.Add((h.Algorithm, h.Content.ToLowerInvariant())))
            {
                merged.Add(h);
            }
        }
        return merged;
    }

    private static string? ExtractCycloneDxGenerator(JsonElement metadata)
    {
        if (!metadata.TryGetProperty("tools", out var tools)) return null;

        if (tools.ValueKind == JsonValueKind.Array)
        {
            return FormatFirstTool(tools);
        }

        if (tools.ValueKind == JsonValueKind.Object)
        {
            if (tools.TryGetProperty("components", out var components) && components.ValueKind == JsonValueKind.Array)
            {
                var found = FormatFirstTool(components);
                if (found is not null) return found;
            }
            if (tools.TryGetProperty("services", out var services) && services.ValueKind == JsonValueKind.Array)
            {
                return FormatFirstTool(services);
            }
        }

        return null;
    }

    private static string? FormatFirstTool(JsonElement array)
    {
        foreach (var item in array.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object) continue;
            var name = TryGetString(item, "name", out var n) ? n.Trim() : string.Empty;
            var version = TryGetString(item, "version", out var v) ? v.Trim() : string.Empty;
            if (name.Length == 0) continue;

            var combined = version.Length > 0 ? $"{name} {version}" : name;
            return Truncate(combined, MaxGeneratorLength);
        }

        return null;
    }

    private static bool HasByteOrderMark(ReadOnlySpan<byte> bytes) => bytes.StartsWith("\uFEFF"u8);

    private static byte? FindFirstNonWhitespaceByte(ReadOnlySpan<byte> bytes)
    {
        for (var i = HasByteOrderMark(bytes) ? 3 : 0; i < bytes.Length; i++)
        {
            var b = bytes[i];
            if (b is not ((byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n'))
            {
                return b;
            }
        }

        return null;
    }

    private static string DescribeComponent(JsonElement obj, string nameProp, string versionProp)
    {
        var name = TryGetString(obj, nameProp, out var n) ? n.Trim() : "<unnamed>";
        var version = TryGetString(obj, versionProp, out var v) ? v.Trim() : string.Empty;
        return version.Length > 0 ? $"{name}@{version}" : name;
    }

    private static bool TryGetString(JsonElement obj, string property, out string value)
    {
        if (obj.TryGetProperty(property, out var prop) && prop.ValueKind == JsonValueKind.String)
        {
            value = prop.GetString() ?? string.Empty;
            return true;
        }

        value = string.Empty;
        return false;
    }

    private static string Truncate(string value, int maxLength) =>
        value.Length <= maxLength ? value : value[..maxLength];

    private sealed class SkipTracker
    {
        private readonly Dictionary<string, (int Count, List<string> Examples)> _entries = new(StringComparer.Ordinal);

        public void Record(string reasonKey, string example)
        {
            if (!_entries.TryGetValue(reasonKey, out var entry))
            {
                entry = (0, []);
            }

            if (entry.Examples.Count < MaxSkipExamples && !string.IsNullOrWhiteSpace(example))
            {
                entry.Examples.Add(example);
            }

            _entries[reasonKey] = (entry.Count + 1, entry.Examples);
        }

        public Dictionary<string, int> ToCounts() =>
            _entries.OrderBy(kvp => kvp.Key, StringComparer.Ordinal)
                .ToDictionary(kvp => kvp.Key, kvp => kvp.Value.Count, StringComparer.Ordinal);

        public IEnumerable<string> BuildWarnings()
        {
            foreach (var (key, (count, examples)) in _entries.OrderBy(kvp => kvp.Key, StringComparer.Ordinal))
            {
                var label = key switch
                {
                    "noPurl" => "missing package URL (purl)",
                    "invalidPurl" => "unparseable package URL (purl)",
                    "noVersion" => "missing package version in purl",
                    "tooLong" => "package identifier exceeds portal length limits",
                    _ when key.StartsWith("unsupportedType:", StringComparison.Ordinal) => $"unsupported purl type '{key[16..]}'",
                    _ => key
                };
                var suffix = examples.Count > 0 ? $" (e.g. {string.Join(", ", examples)})" : string.Empty;
                yield return $"Skipped {count} component(s): {label}{suffix}.";
            }
        }
    }
}
