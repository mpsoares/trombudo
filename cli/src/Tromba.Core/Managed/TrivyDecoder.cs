using System.Globalization;
using System.Text.Json;
using Tromba.Inventory;
using Tromba.Model;

namespace Tromba.Managed;

/// <summary>Result of decoding bounded Trivy JSON output into normalized Tromba findings.</summary>
public sealed record TrivyDecodeResult(
    bool Ok,
    IReadOnlyList<ManagedFinding> Findings,
    string? CoverageNote,
    int? EvaluatedChecks = null,
    int? EvaluatedPackages = null,
    string? ResolvedTarget = null,
    string? Platform = null,
    string? Os = null,
    string? ProblemCode = null,
    string? ProblemMessage = null);

/// <summary>
/// Strict allowlist decoder for Trivy JSON (SchemaVersion 2).
/// Disposes the JSON document immediately and never retains raw payloads, secret material, code snippets, or raw error streams.
/// </summary>
public static class TrivyDecoder
{
    public const int SupportedSchemaVersion = 2;

    /// <summary>
    /// Decodes a Trivy <c>fs --scanners secret</c> JSON envelope.
    /// Allowlists only <c>RuleID</c>, <c>Category</c>, <c>Severity</c>, <c>StartLine</c>, <c>EndLine</c>, and normalized relative target path.
    /// Generates a safe label from rule metadata and ignores <c>Match</c>, <c>Code</c>, <c>Title</c>, <c>Description</c>, and <c>Layer</c>.
    /// </summary>
    public static TrivyDecodeResult DecodeSecrets(byte[] stdout, string runId)
    {
        if (stdout.Length == 0)
        {
            return Fail("TRIVY_OUTPUT_MALFORMED", "trivy returned empty JSON output");
        }

        try
        {
            using var doc = JsonDocument.Parse(stdout, JsonUtil.DocOptions);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return Fail("TRIVY_OUTPUT_MALFORMED", "trivy JSON root must be an object");
            }

            if (!ValidateSchemaAndArtifact(root, FolderArtifactTypes, out var errCode, out var errMsg))
            {
                return Fail(errCode!, errMsg!);
            }

            if (!root.TryGetProperty("Results", out var results) || results.ValueKind == JsonValueKind.Null)
            {
                return new TrivyDecodeResult(
                    Ok: true,
                    Findings: [],
                    CoverageNote: "no secrets reported; scanned file count not reported by engine");
            }

            if (results.ValueKind != JsonValueKind.Array)
            {
                return Fail("TRIVY_OUTPUT_MALFORMED", "trivy JSON Results must be an array");
            }

            var dedup = new Dictionary<string, ManagedFinding>(StringComparer.Ordinal);
            foreach (var res in results.EnumerateArray())
            {
                if (res.ValueKind != JsonValueKind.Object)
                {
                    return Fail("TRIVY_OUTPUT_MALFORMED", "trivy JSON Results entry must be an object");
                }

                if (!res.TryGetProperty("Secrets", out var secrets) || secrets.ValueKind == JsonValueKind.Null)
                {
                    continue;
                }

                if (secrets.ValueKind != JsonValueKind.Array)
                {
                    return Fail("TRIVY_OUTPUT_MALFORMED", "trivy JSON Secrets field must be an array");
                }

                var rawTarget = JsonUtil.Str(res, "Target");
                var target = NormalizeRelativeTarget(rawTarget);

                foreach (var s in secrets.EnumerateArray())
                {
                    if (s.ValueKind != JsonValueKind.Object)
                    {
                        return Fail("TRIVY_OUTPUT_MALFORMED", "trivy JSON secret entry must be an object");
                    }

                    var ruleId = SanitizeToken(JsonUtil.Str(s, "RuleID"), 128);
                    if (ruleId.Length == 0)
                    {
                        return Fail("TRIVY_OUTPUT_MALFORMED", "trivy secret entry is missing RuleID");
                    }

                    var detectorCategory = SanitizeToken(JsonUtil.Str(s, "Category"), 64);
                    var origSev = SanitizeToken(JsonUtil.Str(s, "Severity"), 32);
                    var normSev = NormalizeSeverity(origSev);
                    var startLine = ReadPositiveInt(s, "StartLine");
                    var endLine = ReadPositiveInt(s, "EndLine") ?? startLine;

                    var id = BuildSecretId(target, ruleId, startLine, endLine);
                    if (dedup.ContainsKey(id))
                    {
                        continue;
                    }

                    var safeTitle = detectorCategory.Length > 0
                        ? $"{detectorCategory} secret detected ({ruleId})"
                        : $"Secret detected ({ruleId})";

                    dedup[id] = new ManagedFinding
                    {
                        RunId = runId,
                        Engine = ManagedEngines.Trivy,
                        Category = ManagedCategories.Secrets,
                        Id = id,
                        RuleId = ruleId,
                        Severity = normSev,
                        OriginalSeverity = origSev.Length > 0 ? origSev : null,
                        Title = safeTitle,
                        Target = target,
                        Guidance = "Verify whether this is a real credential; if so, rotate it immediately and remove it from source control.",
                        StartLine = startLine,
                        EndLine = endLine,
                        DetectorCategory = detectorCategory.Length > 0 ? detectorCategory : null,
                    };
                }
            }

            var ordered = SortFindings(dedup.Values);
            var note = ordered.Count == 0
                ? "no secrets reported; scanned file count not reported by engine"
                : $"{ordered.Count.ToString(CultureInfo.InvariantCulture)} secret finding(s) reported; scanned file count not reported by engine";
            return new TrivyDecodeResult(Ok: true, Findings: ordered, CoverageNote: note);
        }
        catch (JsonException)
        {
            return Fail("TRIVY_OUTPUT_MALFORMED", "trivy returned malformed JSON");
        }
    }

    /// <summary>
    /// Decodes a Trivy <c>fs --scanners misconfig --include-non-failures</c> JSON envelope.
    /// Emits only failing checks (<c>Status == "FAIL"</c>), counts evaluated checks (successes + failures; exceptions/skipped never count as passes),
    /// and never retains raw source code snippets or rendered causes.
    /// </summary>
    public static TrivyDecodeResult DecodeIac(byte[] stdout, string runId, bool hasCandidateFiles)
    {
        if (stdout.Length == 0)
        {
            return Fail("TRIVY_OUTPUT_MALFORMED", "trivy returned empty JSON output");
        }

        try
        {
            using var doc = JsonDocument.Parse(stdout, JsonUtil.DocOptions);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return Fail("TRIVY_OUTPUT_MALFORMED", "trivy JSON root must be an object");
            }

            if (!ValidateSchemaAndArtifact(root, FolderArtifactTypes, out var errCode, out var errMsg))
            {
                return Fail(errCode!, errMsg!);
            }

            if (!root.TryGetProperty("Results", out var results) || results.ValueKind == JsonValueKind.Null)
            {
                if (hasCandidateFiles)
                {
                    return Fail("TRIVY_IAC_NO_EVALUATION",
                        "candidate Dockerfile, Kubernetes, or Helm files were found, but Trivy reported no evaluated IaC checks");
                }

                return new TrivyDecodeResult(
                    Ok: true,
                    Findings: [],
                    CoverageNote: "no Dockerfile, Kubernetes, or Helm files detected in target",
                    EvaluatedChecks: 0);
            }

            if (results.ValueKind != JsonValueKind.Array)
            {
                return Fail("TRIVY_OUTPUT_MALFORMED", "trivy JSON Results must be an array");
            }

            var dedup = new Dictionary<string, ManagedFinding>(StringComparer.Ordinal);
            var totalSuccesses = 0;
            var totalFailures = 0;
            var totalExceptions = 0;
            var evaluatedTargets = 0;

            foreach (var res in results.EnumerateArray())
            {
                if (res.ValueKind != JsonValueKind.Object)
                {
                    return Fail("TRIVY_OUTPUT_MALFORMED", "trivy JSON Results entry must be an object");
                }

                var rawTarget = JsonUtil.Str(res, "Target");
                var target = NormalizeRelativeTarget(rawTarget);
                var rawType = JsonUtil.Str(res, "Type").Trim().ToLowerInvariant();
                var artifactType = ClassifyIacArtifactType(rawType, target);

                var resSuccess = 0;
                var resFail = 0;
                if (JsonUtil.TryObject(res, "MisconfSummary", out var summary))
                {
                    resSuccess = ReadNonNegativeInt(summary, "Successes");
                    resFail = ReadNonNegativeInt(summary, "Failures");
                    totalExceptions += ReadNonNegativeInt(summary, "Exceptions");
                    if (resSuccess > 0 || resFail > 0)
                    {
                        evaluatedTargets++;
                    }
                }

                if (res.TryGetProperty("Misconfigurations", out var misconfigs) && misconfigs.ValueKind != JsonValueKind.Null)
                {
                    if (misconfigs.ValueKind != JsonValueKind.Array)
                    {
                        return Fail("TRIVY_OUTPUT_MALFORMED", "trivy JSON Misconfigurations field must be an array");
                    }

                    var countedFromList = resSuccess == 0 && resFail == 0;
                    foreach (var mc in misconfigs.EnumerateArray())
                    {
                        if (mc.ValueKind != JsonValueKind.Object)
                        {
                            return Fail("TRIVY_OUTPUT_MALFORMED", "trivy misconfiguration entry must be an object");
                        }

                        var status = JsonUtil.Str(mc, "Status").Trim().ToUpperInvariant();
                        if (countedFromList)
                        {
                            if (status == "PASS") resSuccess++;
                            else if (status == "FAIL") resFail++;
                            else if (status == "EXCEPTION") totalExceptions++;
                        }

                        if (status != "FAIL")
                        {
                            continue;
                        }

                        var ruleId = SanitizeToken(JsonUtil.Str(mc, "ID"), 128);
                        if (ruleId.Length == 0)
                        {
                            ruleId = SanitizeToken(JsonUtil.Str(mc, "AVDID"), 128);
                        }

                        if (ruleId.Length == 0)
                        {
                            return Fail("TRIVY_OUTPUT_MALFORMED", "trivy failing misconfiguration entry is missing ID");
                        }

                        var origSev = SanitizeToken(JsonUtil.Str(mc, "Severity"), 32);
                        var normSev = NormalizeSeverity(origSev);
                        var title = SanitizeToken(JsonUtil.Str(mc, "Title"), 200);
                        if (title.Length == 0)
                        {
                            title = $"IaC misconfiguration ({ruleId})";
                        }

                        var guidance = SanitizeToken(JsonUtil.Str(mc, "Resolution"), 300);
                        int? startLine = null;
                        int? endLine = null;
                        string? resource = null;
                        if (JsonUtil.TryObject(mc, "CauseMetadata", out var cause))
                        {
                            startLine = ReadPositiveInt(cause, "StartLine");
                            endLine = ReadPositiveInt(cause, "EndLine") ?? startLine;
                            var rawRes = SanitizeToken(JsonUtil.Str(cause, "Resource"), 128);
                            if (rawRes.Length > 0)
                            {
                                resource = rawRes;
                            }
                        }

                        var id = BuildIacId(target, ruleId, resource, startLine, endLine);
                        if (dedup.ContainsKey(id))
                        {
                            continue;
                        }

                        dedup[id] = new ManagedFinding
                        {
                            RunId = runId,
                            Engine = ManagedEngines.Trivy,
                            Category = ManagedCategories.Iac,
                            Id = id,
                            RuleId = ruleId,
                            Severity = normSev,
                            OriginalSeverity = origSev.Length > 0 ? origSev : null,
                            Title = title,
                            Target = target,
                            Guidance = guidance.Length > 0 ? guidance : null,
                            StartLine = startLine,
                            EndLine = endLine,
                            Resource = resource,
                            ArtifactType = artifactType,
                        };
                    }

                    if (countedFromList && (resSuccess > 0 || resFail > 0))
                    {
                        evaluatedTargets++;
                    }
                }

                totalSuccesses += resSuccess;
                totalFailures += resFail;
            }

            var evaluated = totalSuccesses + totalFailures;
            if (evaluated == 0 && hasCandidateFiles)
            {
                return Fail("TRIVY_IAC_NO_EVALUATION",
                    "candidate Dockerfile, Kubernetes, or Helm files were found, but Trivy reported zero evaluated checks");
            }

            var ordered = SortFindings(dedup.Values);
            var note = evaluated == 0
                ? "no Dockerfile, Kubernetes, or Helm files detected in target"
                : $"{evaluated.ToString(CultureInfo.InvariantCulture)} IaC check(s) evaluated across {evaluatedTargets.ToString(CultureInfo.InvariantCulture)} target(s) ({totalSuccesses.ToString(CultureInfo.InvariantCulture)} passed, {totalFailures.ToString(CultureInfo.InvariantCulture)} failed"
                  + (totalExceptions > 0 ? $", {totalExceptions.ToString(CultureInfo.InvariantCulture)} skipped/exception" : "") + ")";
            return new TrivyDecodeResult(Ok: true, Findings: ordered, CoverageNote: note, EvaluatedChecks: evaluated);
        }
        catch (JsonException)
        {
            return Fail("TRIVY_OUTPUT_MALFORMED", "trivy returned malformed JSON");
        }
    }

    /// <summary>
    /// Decodes a Trivy <c>image --scanners vuln --pkg-types os,library --list-all-pkgs</c> JSON envelope.
    /// Captures OS, platform, resolved digest, and package counts; fails honestly when no package evidence is reported.
    /// </summary>
    public static TrivyDecodeResult DecodeImage(byte[] stdout, string runId, string requestedReference)
    {
        if (stdout.Length == 0)
        {
            return Fail("TRIVY_OUTPUT_MALFORMED", "trivy returned empty JSON output");
        }

        try
        {
            using var doc = JsonDocument.Parse(stdout, JsonUtil.DocOptions);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return Fail("TRIVY_OUTPUT_MALFORMED", "trivy JSON root must be an object");
            }

            if (!ValidateSchemaAndArtifact(root, ["container_image"], out var errCode, out var errMsg))
            {
                return Fail(errCode!, errMsg!);
            }

            string? os = null;
            string? platform = null;
            string? resolvedTarget = null;
            string? resolvedDigest = null;
            if (JsonUtil.TryObject(root, "Metadata", out var meta))
            {
                if (JsonUtil.TryObject(meta, "OS", out var osObj))
                {
                    var fam = SanitizeToken(JsonUtil.Str(osObj, "Family"), 64);
                    var name = SanitizeToken(JsonUtil.Str(osObj, "Name"), 64);
                    os = fam.Length > 0 && name.Length > 0 ? $"{fam} {name}" : fam.Length > 0 ? fam : name.Length > 0 ? name : null;
                }

                if (JsonUtil.TryObject(meta, "ImageConfig", out var cfg))
                {
                    var pOs = SanitizeToken(JsonUtil.Str(cfg, "os"), 32);
                    var arch = SanitizeToken(JsonUtil.Str(cfg, "architecture"), 32);
                    if (pOs.Length > 0 && arch.Length > 0)
                    {
                        platform = $"{pOs}/{arch}";
                    }
                }

                var repoDigests = JsonUtil.StringArray(meta, "RepoDigests").Select(d => SanitizeToken(d, 256)).Where(d => d.Length > 0).ToList();
                if (repoDigests.Count > 0)
                {
                    resolvedTarget = repoDigests[0];
                    var at = resolvedTarget.IndexOf('@', StringComparison.Ordinal);
                    resolvedDigest = at >= 0 ? resolvedTarget[(at + 1)..] : null;
                }
                else
                {
                    var imgId = SanitizeToken(JsonUtil.Str(meta, "ImageID"), 128);
                    if (imgId.Length > 0)
                    {
                        resolvedDigest = imgId;
                    }
                }
            }

            if (!root.TryGetProperty("Results", out var results) || results.ValueKind == JsonValueKind.Null)
            {
                return Fail("TRIVY_IMAGE_NO_PACKAGES",
                    "no OS or library package inventory was reported for this image (unsupported OS or empty image evidence)");
            }

            if (results.ValueKind != JsonValueKind.Array)
            {
                return Fail("TRIVY_OUTPUT_MALFORMED", "trivy JSON Results must be an array");
            }

            var dedup = new Dictionary<string, ManagedFinding>(StringComparer.Ordinal);
            var pkgCount = 0;

            foreach (var res in results.EnumerateArray())
            {
                if (res.ValueKind != JsonValueKind.Object)
                {
                    return Fail("TRIVY_OUTPUT_MALFORMED", "trivy JSON Results entry must be an object");
                }

                var pkgType = SanitizeToken(JsonUtil.Str(res, "Type"), 64);
                if (pkgType.Length == 0)
                {
                    pkgType = SanitizeToken(JsonUtil.Str(res, "Class"), 64);
                }

                if (res.TryGetProperty("Packages", out var pkgs) && pkgs.ValueKind == JsonValueKind.Array)
                {
                    pkgCount += pkgs.GetArrayLength();
                }

                if (!res.TryGetProperty("Vulnerabilities", out var vulns) || vulns.ValueKind == JsonValueKind.Null)
                {
                    continue;
                }

                if (vulns.ValueKind != JsonValueKind.Array)
                {
                    return Fail("TRIVY_OUTPUT_MALFORMED", "trivy JSON Vulnerabilities field must be an array");
                }

                foreach (var v in vulns.EnumerateArray())
                {
                    if (v.ValueKind != JsonValueKind.Object)
                    {
                        return Fail("TRIVY_OUTPUT_MALFORMED", "trivy vulnerability entry must be an object");
                    }

                    var ruleId = SanitizeToken(JsonUtil.Str(v, "VulnerabilityID"), 128);
                    var pkgName = SanitizeToken(JsonUtil.Str(v, "PkgName"), 200);
                    var installed = SanitizeToken(JsonUtil.Str(v, "InstalledVersion"), 128);
                    if (ruleId.Length == 0 || pkgName.Length == 0 || installed.Length == 0)
                    {
                        return Fail("TRIVY_OUTPUT_MALFORMED", "trivy vulnerability entry is missing VulnerabilityID, PkgName, or InstalledVersion");
                    }

                    var fixedVer = SanitizeToken(JsonUtil.Str(v, "FixedVersion"), 128);
                    var origSev = SanitizeToken(JsonUtil.Str(v, "Severity"), 32);
                    var normSev = NormalizeSeverity(origSev);
                    var title = SanitizeToken(JsonUtil.Str(v, "Title"), 200);
                    if (title.Length == 0)
                    {
                        title = $"{ruleId} in {pkgName}@{installed}";
                    }

                    var id = BuildImageId(requestedReference, pkgType, pkgName, installed, ruleId);
                    if (dedup.ContainsKey(id))
                    {
                        continue;
                    }

                    var guidance = fixedVer.Length > 0
                        ? $"Rebuild image with {pkgName} >= {fixedVer} ({pkgType})."
                        : $"No fixed version published for {pkgName}@{installed} ({pkgType}).";

                    dedup[id] = new ManagedFinding
                    {
                        RunId = runId,
                        Engine = ManagedEngines.Trivy,
                        Category = ManagedCategories.Containers,
                        Id = id,
                        RuleId = ruleId,
                        Severity = normSev,
                        OriginalSeverity = origSev.Length > 0 ? origSev : null,
                        Title = title,
                        Target = requestedReference,
                        Guidance = guidance,
                        ImageReference = requestedReference,
                        ResolvedDigest = resolvedDigest,
                        PackageType = pkgType.Length > 0 ? pkgType : null,
                        PackageName = pkgName,
                        InstalledVersion = installed,
                        FixedVersion = fixedVer.Length > 0 ? fixedVer : null,
                        Os = os,
                        Platform = platform,
                    };
                }
            }

            if (pkgCount == 0 && dedup.Count == 0)
            {
                return Fail("TRIVY_IMAGE_NO_PACKAGES",
                    "no OS or library package inventory was reported for this image (unsupported OS or empty image evidence)");
            }

            var ordered = SortFindings(dedup.Values);
            var digestNote = resolvedDigest is not null ? $" (digest {resolvedDigest})" : " (mutable tag; no digest reported)";
            var note = $"{pkgCount.ToString(CultureInfo.InvariantCulture)} OS/library package(s) scanned{digestNote}";
            return new TrivyDecodeResult(
                Ok: true,
                Findings: ordered,
                CoverageNote: note,
                EvaluatedPackages: pkgCount,
                ResolvedTarget: resolvedTarget ?? requestedReference,
                Platform: platform,
                Os: os);
        }
        catch (JsonException)
        {
            return Fail("TRIVY_OUTPUT_MALFORMED", "trivy returned malformed JSON");
        }
    }

    private static string ClassifyIacArtifactType(string trivyType, string target) => trivyType switch
    {
        "dockerfile" => "dockerfile",
        "helm" => target.Contains("/templates/", StringComparison.OrdinalIgnoreCase) || target.EndsWith(".tpl", StringComparison.OrdinalIgnoreCase)
            ? "helm-template"
            : "helm-rendered",
        "kubernetes" => "kubernetes",
        _ => trivyType.Length > 0 ? trivyType : "iac",
    };

    private static int ReadNonNegativeInt(JsonElement obj, string property) =>
        obj.TryGetProperty(property, out var el) && el.ValueKind == JsonValueKind.Number && el.TryGetInt32(out var v) && v >= 0 ? v : 0;

    internal static string BuildIacId(string target, string ruleId, string? resource, int? startLine, int? endLine) =>
        $"trivy:iac:{target}:{ruleId}:{resource ?? ""}:{(startLine ?? 0).ToString(CultureInfo.InvariantCulture)}:{(endLine ?? 0).ToString(CultureInfo.InvariantCulture)}";

    internal static string BuildImageId(string imageRef, string pkgType, string pkgName, string installedVersion, string ruleId) =>
        $"trivy:containers:{imageRef}:{pkgType}:{pkgName}@{installedVersion}:{ruleId}";

    // `trivy fs` reports "repository" when the folder is the root of a git repository.
    private static readonly string[] FolderArtifactTypes = ["filesystem", "repository"];

    internal static bool ValidateSchemaAndArtifact(JsonElement root, string[] expectedArtifactTypes, out string? code, out string? message)
    {
        if (!root.TryGetProperty("SchemaVersion", out var sv) || sv.ValueKind != JsonValueKind.Number || !sv.TryGetInt32(out var schemaVersion))
        {
            code = "TRIVY_OUTPUT_MALFORMED";
            message = "trivy JSON is missing numeric SchemaVersion";
            return false;
        }

        if (schemaVersion != SupportedSchemaVersion)
        {
            code = "TRIVY_UNSUPPORTED_SCHEMA";
            message = $"trivy JSON SchemaVersion {schemaVersion.ToString(CultureInfo.InvariantCulture)} is not supported (expected {SupportedSchemaVersion.ToString(CultureInfo.InvariantCulture)})";
            return false;
        }

        var artifactType = JsonUtil.Str(root, "ArtifactType").Trim();
        if (!expectedArtifactTypes.Contains(artifactType, StringComparer.OrdinalIgnoreCase))
        {
            code = "TRIVY_UNEXPECTED_ARTIFACT";
            message = $"trivy JSON ArtifactType \"{(artifactType.Length == 0 ? "(missing)" : SanitizeToken(artifactType, 48))}\" did not match expected \"{string.Join("\" or \"", expectedArtifactTypes)}\"";
            return false;
        }

        code = null;
        message = null;
        return true;
    }

    internal static string NormalizeSeverity(string? raw) => (raw ?? "").Trim().ToUpperInvariant() switch
    {
        "CRITICAL" => Severities.Critical,
        "HIGH" => Severities.High,
        "MEDIUM" => Severities.Medium,
        "LOW" => Severities.Low,
        _ => Severities.Unknown,
    };

    internal static string NormalizeRelativeTarget(string? raw)
    {
        var s = (raw ?? "").Trim().Replace('\\', '/');
        while (s.StartsWith("./", StringComparison.Ordinal))
        {
            s = s[2..];
        }

        s = s.TrimStart('/');
        return s.Length == 0 ? "." : SanitizeToken(s, 512);
    }

    internal static string SanitizeToken(string? raw, int maxLen)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return "";
        }

        var trimmed = raw.Trim();
        var chars = new char[Math.Min(trimmed.Length, maxLen)];
        var len = 0;
        foreach (var ch in trimmed)
        {
            if (len >= maxLen)
            {
                break;
            }

            if (!char.IsControl(ch))
            {
                chars[len++] = ch;
            }
        }

        return new string(chars, 0, len).Trim();
    }

    internal static int? ReadPositiveInt(JsonElement obj, string property)
    {
        if (obj.TryGetProperty(property, out var el) && el.ValueKind == JsonValueKind.Number && el.TryGetInt32(out var v) && v > 0)
        {
            return v;
        }

        return null;
    }

    internal static string BuildSecretId(string target, string ruleId, int? startLine, int? endLine) =>
        $"trivy:secrets:{target}:{ruleId}:{(startLine ?? 0).ToString(CultureInfo.InvariantCulture)}:{(endLine ?? 0).ToString(CultureInfo.InvariantCulture)}";

    internal static List<ManagedFinding> SortFindings(IEnumerable<ManagedFinding> findings) =>
        findings
            .OrderByDescending(f => Severities.Rank(f.Severity))
            .ThenBy(f => f.Category, StringComparer.Ordinal)
            .ThenBy(f => f.Target, StringComparer.Ordinal)
            .ThenBy(f => f.StartLine ?? int.MaxValue)
            .ThenBy(f => f.RuleId, StringComparer.Ordinal)
            .ThenBy(f => f.Id, StringComparer.Ordinal)
            .ToList();

    private static TrivyDecodeResult Fail(string code, string message) =>
        new(Ok: false, Findings: [], CoverageNote: null, ProblemCode: code, ProblemMessage: message);
}
