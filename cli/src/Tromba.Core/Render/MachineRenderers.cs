using System.Globalization;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Tromba.Engine;
using Tromba.Model;

namespace Tromba.Render;

internal static class JsonOut
{
    public static string Write(Action<Utf8JsonWriter> body)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms, new JsonWriterOptions { Indented = true, NewLine = "\n", Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping }))
        {
            body(w);
        }

        return Encoding.UTF8.GetString(ms.ToArray()) + "\n";
    }

    public static void Strings(this Utf8JsonWriter w, string name, IEnumerable<string> values)
    {
        w.WriteStartArray(name);
        foreach (var v in values) w.WriteStringValue(v);
        w.WriteEndArray();
    }
}

/// <summary>SARIF 2.1.0 for GitHub Code Scanning, Azure DevOps Advanced Security and IDE viewers.</summary>
public static class SarifRenderer
{
    /// <summary>
    /// Result location: the line a developer edits when manifests are readable (csproj PackageReference, or the
    /// Directory.Packages.props PackageVersion under Central Package Management, or the package.json dependency), then the
    /// committed lock-file entry for transitives, then the project file; without a locator, the inventory as before.
    /// </summary>
    internal static (string Uri, int Line) Where(Finding f, FindingLocation l, IManifestLocator? m)
    {
        var fallback = l.InventoryPath.Length > 0 ? l.InventoryPath : l.ProjectPath;
        if (m is null)
        {
            return (fallback, 0);
        }

        var eco = f.Package.Ecosystem;
        var name = l.LocalAlias is { Length: > 0 } alias && eco == Ecosystems.Npm ? alias : f.Package.Name;
        if (m.Declaration(l.ProjectPath, eco, name) is { } decl)
        {
            if (eco == Ecosystems.NuGet && !m.DeclaresVersion(l.ProjectPath, name) && m.CentralVersion(l.ProjectPath, name) is { } central)
            {
                return (central.Path, central.Line);
            }

            return (decl.Path, decl.Line);
        }

        if (l.InventoryPath.Length > 0 && m.LockEntry(l.InventoryPath, eco, f.Package.Name) is { } lockHit)
        {
            return (lockHit.Path, lockHit.Line);
        }

        return (l.ProjectPath.Length > 0 ? l.ProjectPath : fallback, 0);
    }

    internal static string LicenseRuleId(string rule) => $"{ToolInfo.Name}/license/{rule}";

    internal static string HealthRuleId(string kind) => $"{ToolInfo.Name}/health/{kind}";

    internal static string ManagedRuleId(string engine, string category, string ruleId) => $"{engine}/{category}/{ruleId}";

    private static string HealthRuleText(string kind) => kind switch
    {
        HealthKinds.Deprecated => "Package version is deprecated by its publisher",
        HealthKinds.Unlisted => "Package version is unlisted or unpublished from its registry",
        HealthKinds.Abandoned => "Package has had no release for longer than the abandonment threshold",
        HealthKinds.Typosquat => "Package name closely imitates a popular package (possible typosquat)",
        _ => "Package health signal",
    };

    public static string Level(string severity) => severity switch
    {
        Severities.Critical or Severities.High => "error",
        Severities.Medium => "warning",
        _ => "note",
    };

    public static string DefaultSecuritySeverity(string severity) => severity switch
    {
        Severities.Critical => "9.0",
        Severities.High => "7.5",
        Severities.Medium => "5.0",
        Severities.Low => "2.5",
        _ => "0.0",
    };

    public static string Render(AssessmentReport r, IManifestLocator? manifests = null) => JsonOut.Write(w =>
    {
        var rules = new SortedDictionary<string, Finding>(StringComparer.Ordinal);
        foreach (var f in r.Findings)
        {
            rules.TryAdd(f.Advisory.Id, f);
        }

        var ruleIndex = rules.Keys.Select((id, i) => (id, i)).ToDictionary(x => x.id, x => x.i, StringComparer.Ordinal);
        // License policy violations: one rule per policy rule kind, indexed after the advisory rules.
        var licViolations = r.Licenses?.PolicyViolations ?? [];
        var licRules = licViolations.Select(v => v.Rule).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
        var licRuleIndex = licRules.Select((id, i) => (id, i)).ToDictionary(x => x.id, x => rules.Count + x.i, StringComparer.Ordinal);
        // Health signals (malicious ones are already advisory findings): one rule per kind, after the license rules.
        var healthSignals = (r.Health?.Signals ?? []).Where(h => h.Kind != HealthKinds.Malicious).ToList();
        var healthRules = HealthKinds.All.Where(k => healthSignals.Any(h => h.Kind == k)).ToList();
        var healthRuleIndex = healthRules.Select((id, i) => (id, i)).ToDictionary(x => x.id, x => rules.Count + licRules.Count + x.i, StringComparer.Ordinal);
        // Managed scanner rules: namespaced as "<engine>/<category>/<ruleId>", indexed after health rules.
        var managedFindings = r.Managed?.Findings ?? [];
        var managedRules = new SortedDictionary<string, ManagedFinding>(StringComparer.Ordinal);
        foreach (var mf in managedFindings)
        {
            managedRules.TryAdd(ManagedRuleId(mf.Engine, mf.Category, mf.RuleId), mf);
        }

        var managedRuleIndex = managedRules.Keys
            .Select((id, i) => (id, i))
            .ToDictionary(x => x.id, x => rules.Count + licRules.Count + healthRules.Count + x.i, StringComparer.Ordinal);
        w.WriteStartObject();
        w.WriteString("$schema", "https://json.schemastore.org/sarif-2.1.0.json");
        w.WriteString("version", "2.1.0");
        w.WriteStartArray("runs");
        w.WriteStartObject();

        w.WriteStartObject("tool");
        w.WriteStartObject("driver");
        w.WriteString("name", ToolInfo.Name);
        w.WriteString("version", r.Metadata.ToolVersion);
        w.WriteString("semanticVersion", r.Metadata.ToolVersion);
        w.WriteString("informationUri", "https://github.com/mpsoares/tromba");
        w.WriteStartArray("rules");
        foreach (var (id, f) in rules)
        {
            w.WriteStartObject();
            w.WriteString("id", id);
            w.WriteString("name", id);
            w.WriteStartObject("shortDescription");
            w.WriteString("text", TerminalText.Sanitize(f.Advisory.Summary) is { Length: > 0 } s ? s : "Vulnerability advisory " + id);
            w.WriteEndObject();
            if (ActionPlan.BestAdvisoryUrl(f.Advisory) is { } help) w.WriteString("helpUri", help);
            w.WriteStartObject("properties");
            w.Strings("tags", new[] { "security", f.Package.Ecosystem }.Concat(f.Advisory.Aliases));
            w.WriteString("precision", "high");
            w.WriteString("security-severity", f.Severity.RawScore is { } rs ? ReportText.F1(rs) : DefaultSecuritySeverity(f.Severity.Normalized));
            w.WriteString("normalized-severity", f.Severity.Normalized);
            w.WriteEndObject();
            w.WriteEndObject();
        }

        foreach (var lr in licRules)
        {
            w.WriteStartObject();
            w.WriteString("id", LicenseRuleId(lr));
            w.WriteString("name", lr switch
            {
                LicensePolicy.RuleDenyLicense => "DeniedLicense",
                LicensePolicy.RuleDenyPackage => "DeniedPackage",
                _ => "LicenseTierNotAllowed",
            });
            w.WriteStartObject("shortDescription");
            w.WriteString("text", lr switch
            {
                LicensePolicy.RuleDenyLicense => "Package license is listed in the license policy deny list",
                LicensePolicy.RuleDenyPackage => "Package is denied in the Tromba Portal",
                _ => "Package license tier is not allowed by the license policy (fail_on)",
            });
            w.WriteEndObject();
            w.WriteStartObject("defaultConfiguration");
            w.WriteString("level", "error");
            w.WriteEndObject();
            w.WriteStartObject("properties");
            w.Strings("tags", ["license", "compliance"]);
            w.WriteString("precision", "high");
            w.WriteEndObject();
            w.WriteEndObject();
        }

        foreach (var hr in healthRules)
        {
            w.WriteStartObject();
            w.WriteString("id", HealthRuleId(hr));
            w.WriteString("name", "PackageHealth" + char.ToUpperInvariant(hr[0]) + hr[1..]);
            w.WriteStartObject("shortDescription");
            w.WriteString("text", HealthRuleText(hr));
            w.WriteEndObject();
            w.WriteStartObject("defaultConfiguration");
            w.WriteString("level", hr is HealthKinds.Abandoned ? "note" : "warning");
            w.WriteEndObject();
            w.WriteStartObject("properties");
            w.Strings("tags", ["supply-chain", "package-health"]);
            w.WriteString("precision", hr == HealthKinds.Typosquat ? "medium" : "high");
            w.WriteEndObject();
            w.WriteEndObject();
        }

        foreach (var (mRuleId, mf) in managedRules)
        {
            w.WriteStartObject();
            w.WriteString("id", mRuleId);
            w.WriteString("name", mf.RuleId);
            w.WriteStartObject("shortDescription");
            w.WriteString("text", TerminalText.Sanitize(mf.Title) is { Length: > 0 } mt ? mt : $"Managed {mf.Category} finding {mf.RuleId}");
            w.WriteEndObject();
            w.WriteStartObject("defaultConfiguration");
            w.WriteString("level", Level(mf.Severity));
            w.WriteEndObject();
            w.WriteStartObject("properties");
            w.Strings("tags", ["security", "managed", mf.Engine, mf.Category]);
            w.WriteString("precision", "high");
            w.WriteString("security-severity", DefaultSecuritySeverity(mf.Severity));
            w.WriteString("normalized-severity", mf.Severity);
            w.WriteEndObject();
            w.WriteEndObject();
        }

        w.WriteEndArray();
        w.WriteEndObject();
        w.WriteEndObject();

        // Inventories as SARIF artifacts with their SHA-256 (evidence for what was assessed).
        w.WriteStartArray("artifacts");
        foreach (var a in r.Metadata.AssessedFiles)
        {
            w.WriteStartObject();
            w.WriteStartObject("location");
            w.WriteString("uri", a.Path);
            w.WriteEndObject();
            w.WriteStartObject("hashes");
            w.WriteString("sha-256", a.Sha256);
            w.WriteEndObject();
            w.WriteEndObject();
        }

        w.WriteEndArray();

        w.WriteStartArray("results");
        foreach (var f in r.Findings)
        {
            w.WriteStartObject();
            w.WriteString("ruleId", f.Advisory.Id);
            w.WriteNumber("ruleIndex", ruleIndex[f.Advisory.Id]);
            w.WriteString("level", Level(f.Severity.Normalized));
            var msg = $"{f.Package.Ecosystem} package {f.Package.Name}@{f.Package.ResolvedVersion} matches advisory {f.Advisory.Id} ({ReportText.Upper(f.Severity.Normalized)})";
            if (f.SuggestedVersion is { } fix) msg += $". Recommended upgrade: >= {fix}.";
            if (TerminalText.Sanitize(f.Advisory.Summary) is { Length: > 0 } sum) msg += " " + sum;
            w.WriteStartObject("message");
            w.WriteString("text", msg);
            w.WriteEndObject();
            w.WriteStartArray("locations");
            var hits = f.Locations.Select(l => Where(f, l, manifests)).Distinct().ToList();
            if (hits.Any(h => h.Line > 0))
            {
                // A line-accurate location makes file-level fallbacks (e.g. a project that only inherits the package) noise.
                hits = hits.Where(h => h.Line > 0).ToList();
            }

            foreach (var (uri, line) in hits)
            {
                w.WriteStartObject();
                w.WriteStartObject("physicalLocation");
                w.WriteStartObject("artifactLocation");
                w.WriteString("uri", uri);
                w.WriteEndObject();
                if (line > 0)
                {
                    w.WriteStartObject("region");
                    w.WriteNumber("startLine", line);
                    w.WriteEndObject();
                }

                w.WriteEndObject();
                w.WriteEndObject();
            }

            w.WriteEndArray();
            w.WriteStartObject("partialFingerprints");
            w.WriteString("trombaFinding/v1", $"{f.Advisory.Id}|{f.Package.Ecosystem}|{f.Package.Name}|{f.Package.ResolvedVersion}");
            w.WriteEndObject();
            w.WriteStartObject("properties");
            w.WriteString("ecosystem", f.Package.Ecosystem);
            w.WriteString("package", f.Package.Name);
            w.WriteString("resolvedVersion", f.Package.ResolvedVersion);
            w.WriteString("relationship", f.DependencyContext.Relationship);
            w.WriteBoolean("isFixable", f.IsFixable);
            if (f.SuggestedVersion is { } rf) w.WriteString("recommendedFix", rf);
            if (f.DependencyContext.IsDev is { } dev) w.WriteBoolean("isDev", dev);
            if (f.ThreatIntel is { } ti)
            {
                w.WriteBoolean("knownExploited", ti.KnownExploited);
                if (ti.EpssScore is { } es) w.WriteNumber("epssScore", es);
                if (ti.EpssPercentile is { } ep) w.WriteNumber("epssPercentile", ep);
            }

            if (f.BaselineStatus is { } bs) w.WriteString("baselineStatus", bs);
            if (f.BelowSeverityFilter) w.WriteBoolean("belowSeverityFilter", true);
            if (f.Reachability is { } ra)
            {
                w.WriteString("reachability", ra.Status);
                if (ra.Level is { } lvl) w.WriteString("reachabilityLevel", lvl);
                if (ra.Evidence is { Count: > 0 } ev) w.WriteString("reachabilityEvidence", ev[0]);
            }

            w.WriteEndObject();
            w.WriteEndObject();
        }

        foreach (var v in licViolations)
        {
            w.WriteStartObject();
            w.WriteString("ruleId", LicenseRuleId(v.Rule));
            w.WriteNumber("ruleIndex", licRuleIndex[v.Rule]);
            w.WriteString("level", "error");
            w.WriteStartObject("message");
            w.WriteString("text", TerminalText.Sanitize($"{v.Ecosystem} package {v.Package}@{v.ResolvedVersion} is licensed {v.License} ({v.Tier}): {v.Reason}"));
            w.WriteEndObject();
            w.WriteStartArray("locations");
            // The project's own declaration line when the package is direct; otherwise the project file.
            var hits = (v.Projects ?? []).Select(p => manifests?.Declaration(p, v.Ecosystem, v.Package) is { } d ? (d.Path, d.Line) : (p, 0)).Distinct().ToList();
            if (hits.Any(h => h.Item2 > 0)) hits = hits.Where(h => h.Item2 > 0).ToList();
            foreach (var (uri, line) in hits)
            {
                w.WriteStartObject();
                w.WriteStartObject("physicalLocation");
                w.WriteStartObject("artifactLocation");
                w.WriteString("uri", uri);
                w.WriteEndObject();
                if (line > 0)
                {
                    w.WriteStartObject("region");
                    w.WriteNumber("startLine", line);
                    w.WriteEndObject();
                }

                w.WriteEndObject();
                w.WriteEndObject();
            }

            w.WriteEndArray();
            w.WriteStartObject("partialFingerprints");
            w.WriteString("trombaLicense/v1", $"{v.Rule}|{v.Ecosystem}|{v.Package}|{v.ResolvedVersion}");
            w.WriteEndObject();
            w.WriteStartObject("properties");
            w.WriteString("ecosystem", v.Ecosystem);
            w.WriteString("package", v.Package);
            w.WriteString("resolvedVersion", v.ResolvedVersion);
            w.WriteString("license", v.License);
            w.WriteString("licenseTier", v.Tier);
            if (v.MatchedLicense is { } ml) w.WriteString("matchedLicense", ml);
            w.WriteEndObject();
            w.WriteEndObject();
        }

        foreach (var h in healthSignals)
        {
            w.WriteStartObject();
            w.WriteString("ruleId", HealthRuleId(h.Kind));
            w.WriteNumber("ruleIndex", healthRuleIndex[h.Kind]);
            w.WriteString("level", h.Severity is Severities.Critical or Severities.High ? "error" : h.Severity == Severities.Medium ? "warning" : "note");
            w.WriteStartObject("message");
            w.WriteString("text", TerminalText.Sanitize($"{h.Ecosystem} package {h.Package}@{h.ResolvedVersion}: {h.Message}"));
            w.WriteEndObject();
            w.WriteStartArray("locations");
            var hits = h.Projects.Select(p => manifests?.Declaration(p, h.Ecosystem, h.Package) is { } d ? (d.Path, d.Line) : (p, 0)).Distinct().ToList();
            if (hits.Any(x => x.Item2 > 0)) hits = hits.Where(x => x.Item2 > 0).ToList();
            foreach (var (uri, line) in hits)
            {
                w.WriteStartObject();
                w.WriteStartObject("physicalLocation");
                w.WriteStartObject("artifactLocation");
                w.WriteString("uri", uri);
                w.WriteEndObject();
                if (line > 0)
                {
                    w.WriteStartObject("region");
                    w.WriteNumber("startLine", line);
                    w.WriteEndObject();
                }

                w.WriteEndObject();
                w.WriteEndObject();
            }

            w.WriteEndArray();
            w.WriteStartObject("partialFingerprints");
            w.WriteString("trombaHealth/v1", $"{h.Kind}|{h.Ecosystem}|{h.Package}|{h.ResolvedVersion}");
            w.WriteEndObject();
            w.WriteStartObject("properties");
            w.WriteString("ecosystem", h.Ecosystem);
            w.WriteString("package", h.Package);
            w.WriteString("resolvedVersion", h.ResolvedVersion);
            if (h.Alternative is { } alt) w.WriteString("alternative", alt);
            if (h.SimilarTo is { } sim) w.WriteString("similarTo", sim);
            w.WriteEndObject();
            w.WriteEndObject();
        }

        foreach (var mf in managedFindings)
        {
            var mRuleId = ManagedRuleId(mf.Engine, mf.Category, mf.RuleId);
            w.WriteStartObject();
            w.WriteString("ruleId", mRuleId);
            w.WriteNumber("ruleIndex", managedRuleIndex[mRuleId]);
            w.WriteString("level", Level(mf.Severity));
            var msg = mf.Category == ManagedCategories.Containers && mf.PackageName is not null
                ? $"{mf.Target} ({mf.PackageType}:{mf.PackageName}@{mf.InstalledVersion}) matches {mf.RuleId} ({ReportText.Upper(mf.Severity)}): {mf.Title}"
                : $"{mf.Title} ({mf.RuleId}, {ReportText.Upper(mf.Severity)})";
            if (!string.IsNullOrEmpty(mf.Guidance)) msg += ". " + mf.Guidance;
            w.WriteStartObject("message");
            w.WriteString("text", TerminalText.Sanitize(msg));
            w.WriteEndObject();
            w.WriteStartArray("locations");
            if (mf.Category == ManagedCategories.Containers)
            {
                w.WriteStartObject();
                w.WriteStartArray("logicalLocations");
                w.WriteStartObject();
                w.WriteString("name", mf.PackageName is not null ? $"{mf.PackageName}@{mf.InstalledVersion}" : mf.Target);
                w.WriteString("fullyQualifiedName", mf.PackageName is not null ? $"{mf.Target} ({mf.PackageType}:{mf.PackageName}@{mf.InstalledVersion})" : mf.Target);
                w.WriteString("kind", "package");
                w.WriteEndObject();
                w.WriteEndArray();
                w.WriteEndObject();
            }
            else
            {
                w.WriteStartObject();
                w.WriteStartObject("physicalLocation");
                w.WriteStartObject("artifactLocation");
                w.WriteString("uri", mf.Target);
                w.WriteEndObject();
                if (mf.StartLine is { } sl and > 0)
                {
                    w.WriteStartObject("region");
                    w.WriteNumber("startLine", sl);
                    if (mf.EndLine is { } el && el >= sl) w.WriteNumber("endLine", el);
                    w.WriteEndObject();
                }

                w.WriteEndObject();
                w.WriteEndObject();
            }

            w.WriteEndArray();
            w.WriteStartObject("partialFingerprints");
            w.WriteString("trombaManaged/v1", mf.Id);
            w.WriteEndObject();
            w.WriteStartObject("properties");
            w.WriteString("engine", mf.Engine);
            w.WriteString("category", mf.Category);
            w.WriteString("ruleId", mf.RuleId);
            w.WriteString("target", mf.Target);
            if (mf.BaselineStatus is { } mbs) w.WriteString("baselineStatus", mbs);
            if (mf.Resource is { } res) w.WriteString("resource", res);
            if (mf.ArtifactType is { } at) w.WriteString("artifactType", at);
            if (mf.PackageType is { } pt) w.WriteString("packageType", pt);
            if (mf.PackageName is { } pn) w.WriteString("packageName", pn);
            if (mf.InstalledVersion is { } iv) w.WriteString("installedVersion", iv);
            if (mf.FixedVersion is { } fv) w.WriteString("fixedVersion", fv);
            if (mf.ResolvedDigest is { } rd) w.WriteString("resolvedDigest", rd);
            w.WriteEndObject();
            w.WriteEndObject();
        }

        w.WriteEndArray();

        w.WriteStartObject("properties");
        w.WriteString("assessmentStatus", r.AssessmentStatus);
        w.WriteString("policyStatus", r.PolicyStatus);
        if (r.Metadata.AssessmentId is { } assessmentId) w.WriteString("assessmentId", assessmentId);
        if (r.Metadata.SourceRevision is { } revision) w.WriteString("sourceRevision", revision);
        if (r.Metadata.ReportView is { } view)
        {
            w.WriteString("reportKind", view.Kind);
            w.WriteNumber("totalFindings", view.Total);
            w.WriteNumber("visibleFindings", view.Visible);
            w.WriteStartArray("filters");
            foreach (var filter in view.Filters) w.WriteStringValue(filter);
            w.WriteEndArray();
        }
        if (r.Metadata.PolicyDecision is { } gate) w.WriteString("policyScope", gate.Scope);
        w.WriteString("scanTimestamp", r.Metadata.ScanTimestamp);
        w.WriteString("targetPath", r.Metadata.TargetPath);
        w.WriteString("advisorySource", r.Metadata.AdvisorySource);
        w.WriteNumber("coveragePercent", r.Coverage.CoveragePercent);
        w.WriteNumber("operationalErrors", r.OperationalErrors.Count);
        if (r.Managed is { } mSec)
        {
            w.WriteNumber("managedRuns", mSec.Runs.Count);
            w.WriteNumber("managedFindings", mSec.Findings.Count);
        }

        w.WriteEndObject();

        w.WriteEndObject();
        w.WriteEndArray();
        w.WriteEndObject();
    });
}

/// <summary>Deterministic RFC 4180 CSV (CRLF records, quoted when needed) with spreadsheet formula-injection neutralization.</summary>
public static class CsvRenderer
{
    public static string Render(AssessmentReport r)
    {
        var withLicenses = r.Licenses is not null;
        var withReach = r.Metrics.Reachability is not null;
        var withManaged = r.Managed is not null;
        var header = new List<string>
        {
            "severity", "cvss_score", "ecosystem", "package", "version", "local_alias", "relationship", "is_dev", "is_optional",
            "advisory_id", "aliases", "recommended_fix", "is_fixable", "known_exploited", "epss_score", "epss_percentile", "locations", "summary",
        };
        if (withLicenses) header.AddRange(["license", "license_tier"]);
        if (withReach) header.AddRange(["reachability", "reachability_evidence"]);
        if (withManaged) header.AddRange(["category", "target"]);
        var sb = new StringBuilder();
        Row(sb, header);
        static string B(bool? v) => v is null ? "" : v.Value ? "true" : "false";
        static string P5(double? v) => v?.ToString("0.00000", CultureInfo.InvariantCulture) ?? "";
        foreach (var f in r.Findings)
        {
            var row = new List<string>
            {
                f.Severity.Normalized,
                f.Severity.RawScore is { } rs ? ReportText.F1(rs) : "",
                f.Package.Ecosystem,
                f.Package.Name,
                f.Package.ResolvedVersion,
                f.Package.LocalAlias ?? "",
                f.DependencyContext.Relationship,
                B(f.DependencyContext.IsDev),
                B(f.DependencyContext.IsOptional),
                f.Advisory.Id,
                string.Join(';', f.Advisory.Aliases),
                f.RecommendedFix ?? "",
                B(f.IsFixable),
                B(f.ThreatIntel?.KnownExploited ?? false),
                P5(f.ThreatIntel?.EpssScore),
                P5(f.ThreatIntel?.EpssPercentile),
                string.Join("; ", f.Locations.Select(l => $"{l.ProjectPath} [{l.Context}]")),
                TerminalText.Sanitize(f.Advisory.Summary),
            };
            if (withLicenses) row.AddRange([f.Package.License ?? "", f.Package.LicenseTier ?? ""]);
            if (withReach) row.AddRange([f.Reachability?.Status ?? "", TerminalText.Sanitize(string.Join(" | ", f.Reachability?.Evidence ?? []))]);
            if (withManaged) row.AddRange(["dependencies", ""]);
            Row(sb, row);
        }

        if (r.Managed is { } managedCsv)
        {
            foreach (var mf in managedCsv.Findings)
            {
                var loc = mf.StartLine is { } sl
                    ? mf.EndLine is { } el && el != sl ? $"{mf.Target}:{sl}-{el}" : $"{mf.Target}:{sl}"
                    : mf.Target;
                var row = new List<string>
                {
                    mf.Severity,
                    "",
                    mf.Engine,
                    mf.PackageName ?? "",
                    mf.InstalledVersion ?? "",
                    "",
                    "",
                    "",
                    "",
                    mf.RuleId,
                    "",
                    mf.FixedVersion ?? "",
                    B(mf.FixedVersion is not null),
                    "",
                    "",
                    "",
                    TerminalText.Sanitize(loc),
                    TerminalText.Sanitize(mf.Title),
                };
                if (withLicenses) row.AddRange(["", ""]);
                if (withReach) row.AddRange(["", ""]);
                row.AddRange([mf.Category, TerminalText.Sanitize(mf.Target)]);
                Row(sb, row);
            }
        }

        return sb.ToString();
    }

    private static void Row(StringBuilder sb, IReadOnlyList<string> fields)
    {
        for (var i = 0; i < fields.Count; i++)
        {
            if (i > 0) sb.Append(',');
            sb.Append(Field(fields[i]));
        }

        sb.Append("\r\n");
    }

    /// <summary>
    /// Cells starting with = + - @ (or tab/CR) are prefixed with an apostrophe so spreadsheets never evaluate them.
    /// Exceptions: plain numbers, and npm scoped names (<c>@scope/name</c>), which cannot form a formula call.
    /// </summary>
    public static string Field(string value)
    {
        var v = value;
        if (v.Length > 0 && v[0] is '=' or '+' or '-' or '@' or '\t' or '\r' && !IsNumber(v) && !IsNpmScopedName(v))
        {
            v = "'" + v;
        }

        return v.AsSpan().IndexOfAny(",\"\r\n") >= 0 || v.StartsWith(' ') || v.EndsWith(' ')
            ? "\"" + v.Replace("\"", "\"\"", StringComparison.Ordinal) + "\""
            : v;
    }

    private static bool IsNpmScopedName(string v)
    {
        var slash = v.IndexOf('/', StringComparison.Ordinal);
        return v[0] == '@' && slash > 1 && slash < v.Length - 1 && v.IndexOf('/', slash + 1) < 0
            && v.AsSpan(1).IndexOfAnyExcept("abcdefghijklmnopqrstuvwxyz0123456789-._~/") < 0;
    }

    private static bool IsNumber(string v) => double.TryParse(v, NumberStyles.Float, CultureInfo.InvariantCulture, out _);
}

/// <summary>Deterministic CycloneDX 1.5 JSON SBOM of every resolved component (direct and transitive) with dependency edges.</summary>
public static class CycloneDxRenderer
{
    /// <summary>
    /// Name-based UUID URN from the SHA-256 of <paramref name="content"/>: deterministic and unique per BOM content. Version bits are
    /// set to 5 because the CycloneDX 1.5 schema only accepts versions 1-5 in <c>serialNumber</c> (hash is SHA-256, not SHA-1).
    /// </summary>
    internal static string ContentSerial(string content)
    {
        var h = System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(content));
        h[6] = (byte)((h[6] & 0x0F) | 0x50); // version 5
        h[8] = (byte)((h[8] & 0x3F) | 0x80); // RFC 4122 variant
        var x = Convert.ToHexStringLower(h, 0, 16);
        return $"urn:uuid:{x[..8]}-{x[8..12]}-{x[12..16]}-{x[16..20]}-{x[20..32]}";
    }

    /// <summary>purl per the package-url spec: npm scopes as <c>%40scope</c> namespace; name/version percent-encoded.</summary>
    public static string Purl(string ecosystem, string name, string version)
    {
        static string E(string s) => Uri.EscapeDataString(s.Trim());
        var ver = E(version);
        var n = name.Trim();
        if (ecosystem == Ecosystems.NuGet)
        {
            return $"pkg:nuget/{E(n)}@{ver}";
        }

        if (ecosystem == Ecosystems.Npm)
        {
            var slash = n.IndexOf('/', StringComparison.Ordinal);
            if (n.StartsWith('@') && slash > 1 && slash < n.Length - 1)
            {
                return $"pkg:npm/%40{E(n[1..slash])}/{E(n[(slash + 1)..])}@{ver}";
            }

            return $"pkg:npm/{E(n)}@{ver}";
        }

        return $"pkg:generic/{E(n)}@{ver}";
    }

    private sealed class Agg
    {
        public required string Eco { get; init; }
        public required string Name { get; init; }
        public required string Version { get; init; }
        public bool Direct { get; set; }
        public bool AllOptional { get; set; } = true;
        public bool HasOptional { get; set; }
        public bool AllDev { get; set; } = true;
        public bool HasDev { get; set; }
        public LicenseInventoryItem? Inventory { get; init; }
        public string? License { get; set; }
        public string? Tier { get; set; }
        public HashSet<ComponentHash> Hashes { get; } = [];
        public SortedSet<string> Children { get; } = new(StringComparer.Ordinal);
    }

    private sealed record VexAnalysis(string State, string? Justification, IReadOnlyList<string>? Response, string? Detail);

    private sealed record VulnEntry(
        Finding Representative,
        SuppressedFinding? Suppressed,
        VexAnalysis? Analysis,
        List<(string Purl, string Version)> Affects);

    public static string Render(AssessmentReport r, IReadOnlyList<PackageOccurrence> occurrences)
    {
        // Preserve the inventory's display casing for every reference to the same component.
        var inventory = (r.Licenses?.Packages ?? []).ToDictionary(p => LicenseInventory.Identity(p.Ecosystem, p.Name, p.ResolvedVersion));
        string ComponentRef(string eco, string name, string version) =>
            Purl(eco, inventory.GetValueOrDefault(LicenseInventory.Identity(eco, name, version))?.Name ?? name, version);

        var byRef = new SortedDictionary<string, Agg>(StringComparer.Ordinal);
        var lookup = new Dictionary<string, string>(StringComparer.Ordinal);
        string Key(string eco, string name, string ver) => eco + "|" + (eco == Ecosystems.NuGet ? name.ToLowerInvariant() : name) + "@" + ver.ToLowerInvariant();
        foreach (var o in occurrences)
        {
            var item = inventory.GetValueOrDefault(LicenseInventory.Identity(o.Ecosystem, o.Name, o.ResolvedVersion));
            var name = item?.Name ?? o.Name;
            var purl = Purl(o.Ecosystem, name, o.ResolvedVersion);
            if (!byRef.TryGetValue(purl, out var a))
            {
                byRef[purl] = a = new Agg
                {
                    Eco = o.Ecosystem, Name = name, Version = o.ResolvedVersion,
                    Inventory = item, License = item?.License, Tier = item?.Tier,
                };
            }

            a.Direct |= o.DependencyContext == DependencyRelationships.Direct;
            if (o.IsOptional is { } opt) { a.HasOptional = true; a.AllOptional &= opt; } else a.AllOptional = false;
            if (o.IsDev is { } dev) { a.HasDev = true; a.AllDev &= dev; } else a.AllDev = false;
            var lic = (o.License ?? o.RawLicense)?.Trim();
            if (a.License is null && !string.IsNullOrEmpty(lic)) a.License = lic;
            if (a.Tier is null && !string.IsNullOrEmpty(o.LicenseTier)) a.Tier = o.LicenseTier;
            lookup[Key(o.Ecosystem, o.Name, o.ResolvedVersion)] = purl;
            foreach (var h in o.Hashes ?? []) a.Hashes.Add(h);
            foreach (var d in o.Dependencies ?? []) a.Children.Add(d);
        }

        // License policy status per component, only when a license gate ran (fail_on tiers or deny list).
        var eff = r.Metadata.EffectiveOptions;
        var policyRan = r.Licenses is not null && (eff?.FailOnLicense is { Count: > 0 } || eff?.DenyLicenses is { Count: > 0 }
            || r.Licenses.PolicyViolations is { Count: > 0 });
        var violationRule = new Dictionary<string, string>(StringComparer.Ordinal);
        if (policyRan)
        {
            foreach (var v in r.Licenses!.PolicyViolations ?? []) violationRule.TryAdd(ComponentRef(v.Ecosystem, v.Package, v.ResolvedVersion), v.Rule);
        }

        var healthByPurl = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
        foreach (var h in r.Health?.Signals ?? [])
        {
            var hp = ComponentRef(h.Ecosystem, h.Package, h.ResolvedVersion);
            if (!healthByPurl.TryGetValue(hp, out var set)) healthByPurl[hp] = set = new HashSet<string>(StringComparer.Ordinal);
            set.Add(h.Kind);
        }

        var root = ReportText.ScopeTitle(r.Metadata.TargetPath) is { Length: > 0 } t ? t : "project";
        var vulnerabilities = BuildVulnerabilities(r, byRef, ComponentRef);

        // serialNumber is optional in CycloneDX but required by SBOM consumers such as actions/attest. It is derived from the
        // BOM's own content (UUID-formatted SHA-256 of the serial-less document), so identical inputs keep byte-identical output.
        var unsigned = Write(null);
        return Write(ContentSerial(unsigned));

        string Write(string? serial) => JsonOut.Write(w =>
        {
            w.WriteStartObject();
            w.WriteString("$schema", "http://cyclonedx.org/schema/bom-1.5.schema.json");
            w.WriteString("bomFormat", "CycloneDX");
            w.WriteString("specVersion", "1.5");
            if (serial is not null) w.WriteString("serialNumber", serial);
            w.WriteNumber("version", 1);
            w.WriteStartObject("metadata");
            w.WriteString("timestamp", r.Metadata.ScanTimestamp);
            if (r.Metadata.ReportView is { } view || r.Managed is not null)
            {
                w.WriteStartArray("properties");
                if (r.Metadata.ReportView is { } rv)
                {
                    if (r.Metadata.AssessmentId is { } id) Prop(w, "tromba:assessment-id", id);
                    if (r.Metadata.SourceRevision is { } revision) Prop(w, "tromba:source-revision", revision);
                    Prop(w, "tromba:report-kind", rv.Kind);
                    Prop(w, "tromba:total-findings", rv.Total.ToString(CultureInfo.InvariantCulture));
                    Prop(w, "tromba:visible-findings", rv.Visible.ToString(CultureInfo.InvariantCulture));
                    foreach (var filter in rv.Filters) Prop(w, "tromba:filter", filter);
                    if (r.Metadata.PolicyDecision is { } gate) Prop(w, "tromba:policy-scope", gate.Scope);
                }

                if (r.Managed is { } managedBom)
                {
                    Prop(w, "tromba:managed-categories", string.Join(",", managedBom.Runs.Select(x => x.Category).Distinct(StringComparer.Ordinal)));
                    Prop(w, "tromba:managed-scope-note", "CycloneDX SBOM covers native source dependency inventories only; managed scanner findings are reported in JSON, SARIF, HTML, Markdown, CSV, and table outputs.");
                }

                w.WriteEndArray();
            }
            w.WriteStartObject("tools");
            w.WriteStartArray("components");
            w.WriteStartObject();
            w.WriteString("type", "application");
            w.WriteString("name", ToolInfo.Name);
            w.WriteString("version", r.Metadata.ToolVersion);
            w.WriteEndObject();
            w.WriteEndArray();
            w.WriteEndObject();
            w.WriteStartObject("component");
            w.WriteString("type", "application");
            w.WriteString("bom-ref", "root");
            w.WriteString("name", root);
            w.WriteEndObject();
            w.WriteEndObject();

            w.WriteStartArray("components");
            foreach (var (purl, a) in byRef)
            {
                w.WriteStartObject();
                w.WriteString("type", "library");
                w.WriteString("bom-ref", purl);
                w.WriteString("name", a.Name);
                w.WriteString("version", a.Version);
                w.WriteString("purl", purl);
                w.WriteString("scope", a.HasOptional && a.AllOptional ? "optional" : "required");
                if (a.Hashes.Count > 0)
                {
                    w.WriteStartArray("hashes");
                    foreach (var h in a.Hashes.OrderBy(x => x.Algorithm, StringComparer.Ordinal).ThenBy(x => x.Content, StringComparer.Ordinal))
                    {
                        w.WriteStartObject();
                        w.WriteString("alg", h.Algorithm);
                        w.WriteString("content", h.Content);
                        w.WriteEndObject();
                    }

                    w.WriteEndArray();
                }

                WriteLicense(w, a.License);
                w.WriteStartArray("properties");
                Prop(w, ToolInfo.Name + ":ecosystem", a.Eco);
                Prop(w, ToolInfo.Name + ":relationship", a.Direct ? "direct" : "transitive");
                if (a.HasDev) Prop(w, ToolInfo.Name + ":dev", a.AllDev ? "true" : "false");
                var item = a.Inventory;
                if (item?.Curation is { } decision)
                {
                    Prop(w, ToolInfo.Name + ":license-source", item.LicenseSource ?? "unresolved");
                    Prop(w, ToolInfo.Name + ":license-detected", decision.DetectedLicense);
                    Prop(w, ToolInfo.Name + ":license-curation", decision.Status);
                }
                if (a.Tier is not null) Prop(w, ToolInfo.Name + ":license-tier", a.Tier);
                if (healthByPurl.TryGetValue(purl, out var hk)) Prop(w, ToolInfo.Name + ":health", string.Join(",", HealthKinds.All.Where(hk.Contains)));
                if (policyRan)
                {
                    var hasRule = violationRule.TryGetValue(purl, out var rule);
                    Prop(w, ToolInfo.Name + ":license-policy", hasRule ? "violation" : item?.Allowed == true ? "excepted" : item?.PolicyExcluded == true ? "excluded" : "compliant");
                    if (hasRule) Prop(w, ToolInfo.Name + ":license-policy-rule", rule!);
                }
                w.WriteEndArray();
                w.WriteEndObject();
            }

            w.WriteEndArray();

            w.WriteStartArray("dependencies");
            w.WriteStartObject();
            w.WriteString("ref", "root");
            w.Strings("dependsOn", byRef.Where(kv => kv.Value.Direct).Select(kv => kv.Key));
            w.WriteEndObject();
            foreach (var (purl, a) in byRef)
            {
                var deps = new SortedSet<string>(StringComparer.Ordinal);
                foreach (var child in a.Children)
                {
                    var at = child.LastIndexOf('@');
                    if (at <= 0 || at == child.Length - 1) continue;
                    if (lookup.TryGetValue(Key(a.Eco, child[..at], child[(at + 1)..]), out var cref) && cref != purl) deps.Add(cref);
                }

                w.WriteStartObject();
                w.WriteString("ref", purl);
                w.Strings("dependsOn", deps);
                w.WriteEndObject();
            }

            w.WriteEndArray();
            if (vulnerabilities.Count > 0)
            {
                w.WriteStartArray("vulnerabilities");
                foreach (var v in vulnerabilities)
                {
                    WriteVulnerability(w, v);
                }

                w.WriteEndArray();
            }

            w.WriteEndObject();
        });
    }

    private static List<VulnEntry> BuildVulnerabilities(AssessmentReport r, SortedDictionary<string, Agg> components, Func<string, string, string, string> componentRef)
    {
        var items = new List<(Finding Finding, SuppressedFinding? Suppressed, string Purl, VexAnalysis? Analysis)>();

        void Add(Finding f, SuppressedFinding? sup)
        {
            var purl = componentRef(f.Package.Ecosystem, f.Package.Name, f.Package.ResolvedVersion);
            if (!components.ContainsKey(purl))
            {
                return;
            }

            items.Add((f, sup, purl, ComputeVex(f, sup)));
        }

        foreach (var f in r.Findings) Add(f, null);
        foreach (var sup in r.SuppressedFindings ?? []) Add(sup.Finding, sup);

        if (items.Count == 0)
        {
            return [];
        }

        // Group by advisory id + VEX disposition + suppression metadata so distinct per-component VEX states stay exact
        // while identical advisory/VEX entries merge cleanly across components.
        var grouped = items
            .GroupBy(x => (
                Id: x.Finding.Advisory.Id,
                Suppressed: x.Suppressed is not null,
                Kind: x.Suppressed?.Kind ?? "",
                Expires: x.Suppressed?.Expires ?? "",
                Author: x.Suppressed?.Author ?? "",
                State: x.Analysis?.State ?? "",
                Justification: x.Analysis?.Justification ?? "",
                Response: x.Analysis?.Response is { Count: > 0 } resp ? string.Join(",", resp) : "",
                Detail: x.Analysis?.Detail ?? ""))
            .Select(g =>
            {
                var ordered = g.OrderBy(x => x.Purl, StringComparer.Ordinal).ToList();
                var rep = ordered[0];
                var affects = ordered
                    .Select(x => (x.Purl, x.Finding.Package.ResolvedVersion))
                    .Distinct()
                    .OrderBy(a => a.Purl, StringComparer.Ordinal)
                    .ToList();
                return new VulnEntry(rep.Finding, rep.Suppressed, rep.Analysis, affects);
            })
            .OrderBy(v => v.Representative.Advisory.Id, StringComparer.Ordinal)
            .ThenBy(v => v.Suppressed is not null ? 1 : 0)
            .ThenBy(v => v.Analysis?.State ?? "", StringComparer.Ordinal)
            .ThenBy(v => v.Affects[0].Purl, StringComparer.Ordinal)
            .ToList();

        return grouped;
    }

    private static VexAnalysis? ComputeVex(Finding f, SuppressedFinding? sup)
    {
        if (sup is not null)
        {
            var kind = (sup.Kind ?? "risk-accepted").Trim().ToLowerInvariant();
            var author = string.IsNullOrWhiteSpace(sup.Author) ? "" : $" (author: {TerminalText.Sanitize(sup.Author)})";
            var detail = $"Suppressed ({kind}) in tromba config until {TerminalText.Sanitize(sup.Expires)}{author}: {TerminalText.Sanitize(sup.Reason)}";
            return kind switch
            {
                "false-positive" => new VexAnalysis("false_positive", null, null, detail),
                "mitigated" => new VexAnalysis("not_affected", "protected_by_mitigating_control", ["workaround_available"], detail),
                "not-affected" => new VexAnalysis("not_affected", "code_not_reachable", null, detail),
                // Plain risk acceptance does not assert technical non-impact unless static reachability also proved unreachable (non-KEV).
                _ when f.Reachability?.Status == ReachabilityStatuses.Unreachable && f.ThreatIntel?.KnownExploited != true =>
                    new VexAnalysis("not_affected", "code_not_reachable", null, detail),
                _ => new VexAnalysis("in_triage", null, ["will_not_fix"], detail),
            };
        }

        if (f.Reachability is not { } ra)
        {
            return null;
        }

        var ev = ra.Evidence is { Count: > 0 } ? TerminalText.Sanitize(ra.Evidence[0]) : null;
        var reason = !string.IsNullOrWhiteSpace(ra.Reason) ? TerminalText.Sanitize(ra.Reason) : null;
        return ra.Status switch
        {
            ReachabilityStatuses.Unreachable when f.ThreatIntel?.KnownExploited == true =>
                new VexAnalysis("in_triage", null, null, "Known exploited (CISA KEV); static reachability found no path, manual review required" + (ev is not null ? $": {ev}" : "")),
            ReachabilityStatuses.Unreachable =>
                new VexAnalysis("not_affected", "code_not_reachable", null, ev ?? reason ?? "No static path found from first-party code"),
            ReachabilityStatuses.Reachable =>
                new VexAnalysis("exploitable", null, null, "Vulnerable symbol statically reachable" + (ev is not null ? $": {ev}" : "")),
            ReachabilityStatuses.PackageReachable =>
                new VexAnalysis("in_triage", null, null, "Package code statically reachable (no vulnerable symbol data to narrow further)" + (ev is not null ? $": {ev}" : "")),
            _ => null,
        };
    }

    private static void WriteVulnerability(Utf8JsonWriter w, VulnEntry entry)
    {
        var f = entry.Representative;
        w.WriteStartObject();
        w.WriteString("id", f.Advisory.Id);

        var srcName = SourceNameForId(f.Advisory.Id, f.Advisory.Sources.FirstOrDefault());
        var helpUrl = ActionPlan.BestAdvisoryUrl(f.Advisory);
        if (srcName is not null || helpUrl is not null)
        {
            w.WriteStartObject("source");
            if (srcName is not null) w.WriteString("name", srcName);
            if (helpUrl is not null) w.WriteString("url", helpUrl);
            w.WriteEndObject();
        }

        var aliases = f.Advisory.Aliases.Where(a => !string.IsNullOrWhiteSpace(a)).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
        if (aliases.Count > 0)
        {
            w.WriteStartArray("references");
            foreach (var alias in aliases)
            {
                w.WriteStartObject();
                w.WriteString("id", alias);
                w.WriteStartObject("source");
                w.WriteString("name", SourceNameForId(alias, null) ?? "OSV");
                w.WriteEndObject();
                w.WriteEndObject();
            }

            w.WriteEndArray();
        }

        w.WriteStartArray("ratings");
        w.WriteStartObject();
        if (!string.IsNullOrWhiteSpace(f.Severity.Source))
        {
            w.WriteStartObject("source");
            w.WriteString("name", f.Severity.Source);
            w.WriteEndObject();
        }

        if (f.Severity.RawScore is { } score) w.WriteNumber("score", Math.Round(score, 1, MidpointRounding.AwayFromZero));
        w.WriteString("severity", f.Severity.Normalized);
        if (CvssMethod(f.Severity.Vector, f.Severity.RawScore) is { } method) w.WriteString("method", method);
        if (!string.IsNullOrWhiteSpace(f.Severity.Vector)) w.WriteString("vector", f.Severity.Vector);
        w.WriteEndObject();
        w.WriteEndArray();

        if (TerminalText.Sanitize(f.Advisory.Summary) is { Length: > 0 } desc)
        {
            w.WriteString("description", desc);
        }

        if (!string.IsNullOrWhiteSpace(f.SuggestedVersion))
        {
            w.WriteString("recommendation", $"Upgrade to >= {TerminalText.Sanitize(f.SuggestedVersion)}");
        }

        var safeRefs = f.Advisory.References
            .Select(r => (Type: r.Type?.Trim(), Url: ReportText.SafeUrl(r.Url)))
            .Where(r => r.Url is not null)
            .DistinctBy(r => r.Url, StringComparer.Ordinal)
            .OrderBy(r => r.Url, StringComparer.Ordinal)
            .ToList();
        if (safeRefs.Count > 0)
        {
            w.WriteStartArray("advisories");
            foreach (var (type, url) in safeRefs)
            {
                w.WriteStartObject();
                if (!string.IsNullOrEmpty(type)) w.WriteString("title", type);
                w.WriteString("url", url!);
                w.WriteEndObject();
            }

            w.WriteEndArray();
        }

        if (!string.IsNullOrWhiteSpace(f.Advisory.Published)) w.WriteString("published", f.Advisory.Published);
        if (!string.IsNullOrWhiteSpace(f.Advisory.Modified)) w.WriteString("updated", f.Advisory.Modified);

        if (entry.Analysis is { } vex)
        {
            w.WriteStartObject("analysis");
            w.WriteString("state", vex.State);
            if (vex.Justification is not null) w.WriteString("justification", vex.Justification);
            if (vex.Response is { Count: > 0 } resp) w.Strings("response", resp);
            if (vex.Detail is not null) w.WriteString("detail", vex.Detail);
            w.WriteEndObject();
        }

        w.WriteStartArray("affects");
        foreach (var (purl, ver) in entry.Affects)
        {
            w.WriteStartObject();
            w.WriteString("ref", purl);
            w.WriteStartArray("versions");
            w.WriteStartObject();
            w.WriteString("version", ver);
            w.WriteString("status", "affected");
            w.WriteEndObject();
            w.WriteEndArray();
            w.WriteEndObject();
        }

        w.WriteEndArray();

        var props = new List<(string Name, string Value)>();
        if (f.ThreatIntel?.KnownExploited == true) props.Add((ToolInfo.Name + ":kev", "true"));
        if (f.ThreatIntel?.EpssScore is { } epss) props.Add((ToolInfo.Name + ":epss", epss.ToString("0.#####", CultureInfo.InvariantCulture)));
        if (f.Reachability is { } ra) props.Add((ToolInfo.Name + ":reachability", ra.Status));
        if (entry.Suppressed is { } sup)
        {
            props.Add((ToolInfo.Name + ":suppressed", "true"));
            props.Add((ToolInfo.Name + ":suppression-kind", sup.Kind ?? "risk-accepted"));
            if (!string.IsNullOrWhiteSpace(sup.Expires)) props.Add((ToolInfo.Name + ":suppression-expires", sup.Expires));
            if (!string.IsNullOrWhiteSpace(sup.Author)) props.Add((ToolInfo.Name + ":suppression-author", sup.Author));
        }

        if (props.Count > 0)
        {
            w.WriteStartArray("properties");
            foreach (var (name, value) in props) Prop(w, name, value);
            w.WriteEndArray();
        }

        w.WriteEndObject();
    }

    private static string? SourceNameForId(string id, string? fallback)
    {
        if (id.StartsWith("GHSA-", StringComparison.OrdinalIgnoreCase)) return "GitHub Advisories";
        if (id.StartsWith("CVE-", StringComparison.OrdinalIgnoreCase)) return "NVD";
        if (id.StartsWith("MAL-", StringComparison.OrdinalIgnoreCase)) return "OpenSSF Malicious Packages";
        return !string.IsNullOrWhiteSpace(fallback) ? fallback : "OSV";
    }

    private static string? CvssMethod(string? vector, double? score)
    {
        if (!string.IsNullOrWhiteSpace(vector))
        {
            var v = vector.Trim();
            if (v.StartsWith("CVSS:4", StringComparison.OrdinalIgnoreCase)) return "CVSSv4";
            if (v.StartsWith("CVSS:3.1", StringComparison.OrdinalIgnoreCase)) return "CVSSv31";
            if (v.StartsWith("CVSS:3", StringComparison.OrdinalIgnoreCase)) return "CVSSv3";
            if (v.StartsWith("CVSS:2", StringComparison.OrdinalIgnoreCase) || v.StartsWith("AV:", StringComparison.OrdinalIgnoreCase)) return "CVSSv2";
        }

        return score is not null ? "other" : null;
    }

    private static void Prop(Utf8JsonWriter w, string name, string value)
    {
        w.WriteStartObject();
        w.WriteString("name", name);
        w.WriteString("value", value);
        w.WriteEndObject();
    }

    /// <summary>Known SPDX ids as <c>license.id</c>, SPDX expressions as <c>expression</c>, anything else as <c>license.name</c>; unknown omitted.</summary>
    private static void WriteLicense(Utf8JsonWriter w, string? license)
    {
        if (string.IsNullOrWhiteSpace(license) || license.Equals("UNKNOWN", StringComparison.OrdinalIgnoreCase)) return;
        w.WriteStartArray("licenses");
        w.WriteStartObject();
        var isExpr = license.Contains(" OR ", StringComparison.OrdinalIgnoreCase) || license.Contains(" AND ", StringComparison.OrdinalIgnoreCase)
                     || license.Contains(" WITH ", StringComparison.OrdinalIgnoreCase) || license.StartsWith('(');
        if (isExpr)
        {
            w.WriteString("expression", license);
        }
        else
        {
            w.WriteStartObject("license");
            if (LicenseTiers.IsKnownSpdxId(license) || license.StartsWith("LicenseRef-", StringComparison.Ordinal) && !license.Contains(' ', StringComparison.Ordinal))
            {
                w.WriteString(license.StartsWith("LicenseRef-", StringComparison.Ordinal) ? "name" : "id", license);
            }
            else
            {
                w.WriteString("name", license);
            }

            w.WriteEndObject();
        }

        w.WriteEndObject();
        w.WriteEndArray();
    }
}
