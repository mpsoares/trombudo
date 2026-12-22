using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using TrombaPortal.Infrastructure.Assessments;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;
using TrombaPortal.Modules.Ingestion.Contracts;

namespace TrombaPortal.Modules.Ingestion.Services;

public sealed record SbomExportRow(
    string Ecosystem,
    string Name,
    string Version,
    string? License,
    bool IsTransitive,
    IReadOnlyList<string>? Obligations = null,
    LicenseCurationStatus? CurationStatus = null,
    DateOnly? CurationReviewBy = null,
    DateOnly? CurationExpires = null,
    string? LicenseTextSha256 = null,
    string? NoticeTextSha256 = null,
    bool? IsDev = null,
    bool IsTestProject = false,
    bool IsExcluded = false,
    IReadOnlyList<string>? Hashes = null);

public sealed record SuppressionRegisterRow(
    Guid Id,
    string Scope,
    SuppressionTargetType TargetType,
    string TargetValue,
    SuppressionReasonType ReasonType,
    string Justification,
    SuppressionStatus Status,
    string RequestedBy,
    string? ReviewedBy,
    DateTimeOffset? ReviewedAt,
    string? ReviewComment,
    DateTimeOffset ExpiresAt,
    SuppressionEvaluation? Evaluation = null)
{
    /// <summary>The Tromba CLI VEX kind for the rule's reason.</summary>
    public string VexKind => SuppressionTaxonomy.ToVexKind(ReasonType);
}

public static class ComplianceReportBuilder
{
    private static readonly JsonSerializerOptions PrettyJson = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter() }
    };

    public static string BuildPurl(string ecosystem, string name, string version)
    {
        var purlType = ecosystem.Trim().ToLowerInvariant() switch
        {
            "nuget" => "nuget",
            "npm" => "npm",
            "pypi" => "pypi",
            "maven" => "maven",
            "cargo" => "cargo",
            "go" or "golang" => "golang",
            _ => ecosystem.Trim().ToLowerInvariant()
        };

        var encodedName = string.Join("/", name.Trim().Split('/').Select(Uri.EscapeDataString));
        var encodedVer = Uri.EscapeDataString(version.Trim());
        return $"pkg:{purlType}/{encodedName}@{encodedVer}";
    }

    public static string BuildCycloneDxJson(Project project, IReadOnlyList<SbomExportRow> deps, DateTimeOffset generatedAt, Scan? baselineScan = null)
    {
        var rootRef = $"project:{project.Slug}";
        var components = deps.Select(d =>
        {
            var purl = BuildPurl(d.Ecosystem, d.Name, d.Version);
            var depScope = AssessmentRules.Classify(d.IsDev, d.IsTestProject);
            var properties = new List<object>
            {
                new { name = "tromba:ecosystem", value = d.Ecosystem },
                new { name = "tromba:relationship", value = d.IsTransitive ? "transitive" : "direct" },
                new { name = "tromba:dependency-scope", value = depScope.ToString().ToLowerInvariant() },
            };
            if (d.IsExcluded)
            {
                properties.Add(new { name = "tromba:excluded", value = "true" });
            }

            // Lockfile integrity digests. CycloneDX names the algorithms exactly as the portal stores them.
            var hashes = (d.Hashes ?? []).Select(h =>
            {
                var (algorithm, content) = AssessmentRules.SplitHash(h);
                return new { alg = algorithm, content };
            }).ToList();
            return new
            {
                type = "library",
                bom_ref = purl,
                name = d.Name,
                version = d.Version,
                purl,
                // Build-time and test-only packages are not part of what ships, so they are "optional". An unclassified package
                // stays "required".
                scope = depScope == DependencyScope.Production ? "required" : "optional",
                hashes = hashes.Count == 0 ? null : hashes,
                licenses = string.IsNullOrWhiteSpace(d.License)
                    ? null
                    : new[] { new { license = new { id = d.License } } },
                properties
            };
        }).ToList();

        var directRefs = deps.Where(d => !d.IsTransitive).Select(d => BuildPurl(d.Ecosystem, d.Name, d.Version)).ToList();

        // Dictionary values are written even when null, and CycloneDX does not allow a null array, so optional arrays are only added
        // when there is something to say.
        var metadata = new Dictionary<string, object?>
        {
            ["timestamp"] = generatedAt.ToString("O"),
            ["tools"] = new[]
            {
                new { vendor = "Tromba", name = "Tromba Portal", version = "1.0" }
            }
        };
        if (AssessmentProperties(project, baselineScan) is { } assessmentProperties)
        {
            metadata["properties"] = assessmentProperties;
        }

        metadata["component"] = new Dictionary<string, object?>
        {
            ["type"] = "application",
            ["bom-ref"] = rootRef,
            ["name"] = project.Name,
            ["version"] = project.DefaultBranch,
            ["externalReferences"] = string.IsNullOrWhiteSpace(project.RepositoryUrl)
                ? null
                : new[] { new { type = "vcs", url = project.RepositoryUrl } }
        };

        var doc = new Dictionary<string, object?>
        {
            ["bomFormat"] = "CycloneDX",
            ["specVersion"] = "1.5",
            ["serialNumber"] = $"urn:uuid:{Guid.NewGuid()}",
            ["version"] = 1,
            ["metadata"] = metadata,
            ["components"] = components.Select(c =>
            {
                var component = new Dictionary<string, object?>
                {
                    ["type"] = c.type,
                    ["bom-ref"] = c.bom_ref,
                    ["name"] = c.name,
                    ["version"] = c.version,
                    ["purl"] = c.purl,
                    ["scope"] = c.scope
                };
                if (c.hashes is not null)
                {
                    component["hashes"] = c.hashes;
                }

                component["licenses"] = c.licenses;
                component["properties"] = c.properties;
                return component;
            }).ToList(),
            ["dependencies"] = new[]
            {
                new Dictionary<string, object?>
                {
                    ["ref"] = rootRef,
                    ["dependsOn"] = directRefs
                }
            }
        };

        return JsonSerializer.Serialize(doc, PrettyJson);
    }

    /// <summary>
    /// What the assessment behind this inventory said about itself. A BOM built on a partial or failed assessment says so, so
    /// nobody mistakes a missing component for an absent one.
    /// </summary>
    private static List<object>? AssessmentProperties(Project project, Scan? baselineScan)
    {
        var props = new List<object>();
        if (project.BaselineAssessmentStatus is { } status)
        {
            props.Add(new { name = "tromba:assessment-status", value = status.ToString().ToLowerInvariant() });
        }

        if (project.BaselineReportView is { } view)
        {
            props.Add(new { name = "tromba:report-view", value = view });
        }

        if (baselineScan?.AssessmentId is { } assessmentId)
        {
            props.Add(new { name = "tromba:assessment-id", value = assessmentId });
        }

        if (baselineScan?.SourceRevision is { } revision)
        {
            props.Add(new { name = "tromba:source-revision", value = revision });
        }

        if (AssessmentRules.IsIncomplete(project.BaselineAssessmentStatus, project.BaselineReportView))
        {
            props.Add(new { name = "tromba:inventory-incomplete", value = "true" });
        }

        return props.Count == 0 ? null : props;
    }

    public static string BuildSpdxJson(Project project, IReadOnlyList<SbomExportRow> deps, DateTimeOffset generatedAt)
    {
        static string SafeSpdxId(string raw)
        {
            var sb = new StringBuilder(raw.Length);
            foreach (var ch in raw)
            {
                sb.Append(char.IsAsciiLetterOrDigit(ch) || ch is '-' or '.' ? ch : '-');
            }
            return sb.ToString();
        }

        var rootSpdxId = $"SPDXRef-Project-{SafeSpdxId(project.Slug)}";
        var packages = new List<Dictionary<string, object?>>
        {
            new()
            {
                ["SPDXID"] = rootSpdxId,
                ["name"] = project.Name,
                ["versionInfo"] = project.DefaultBranch,
                ["downloadLocation"] = project.RepositoryUrl ?? "NOASSERTION",
                ["filesAnalyzed"] = false,
                ["primaryPackagePurpose"] = "APPLICATION"
            }
        };

        var relationships = new List<Dictionary<string, object?>>
        {
            new()
            {
                ["spdxElementId"] = "SPDXRef-DOCUMENT",
                ["relationshipType"] = "DESCRIBES",
                ["relatedSpdxElement"] = rootSpdxId
            }
        };

        for (var i = 0; i < deps.Count; i++)
        {
            var d = deps[i];
            var pkgSpdxId = $"SPDXRef-Package-{i + 1}-{SafeSpdxId(d.Name)}";
            var license = string.IsNullOrWhiteSpace(d.License) ? "NOASSERTION" : d.License;

            packages.Add(new Dictionary<string, object?>
            {
                ["SPDXID"] = pkgSpdxId,
                ["name"] = d.Name,
                ["versionInfo"] = d.Version,
                ["downloadLocation"] = "NOASSERTION",
                ["filesAnalyzed"] = false,
                ["licenseConcluded"] = license,
                ["licenseDeclared"] = license,
                ["copyrightText"] = "NOASSERTION",
                ["externalRefs"] = new[]
                {
                    new
                    {
                        referenceCategory = "PACKAGE-MANAGER",
                        referenceType = "purl",
                        referenceLocator = BuildPurl(d.Ecosystem, d.Name, d.Version)
                    }
                }
            });

            relationships.Add(new Dictionary<string, object?>
            {
                ["spdxElementId"] = rootSpdxId,
                ["relationshipType"] = d.IsTransitive ? "DYNAMIC_LINK" : "DEPENDS_ON",
                ["relatedSpdxElement"] = pkgSpdxId
            });
        }

        var doc = new Dictionary<string, object?>
        {
            ["spdxVersion"] = "SPDX-2.3",
            ["dataLicense"] = "CC0-1.0",
            ["SPDXID"] = "SPDXRef-DOCUMENT",
            ["name"] = $"{project.Name} SBOM",
            ["documentNamespace"] = $"https://tromba-portal.local/spdx/{project.Slug}/{Guid.NewGuid()}",
            ["creationInfo"] = new Dictionary<string, object?>
            {
                ["created"] = generatedAt.ToString("O"),
                ["creators"] = new[] { "Tool: Tromba-Portal-1.0" }
            },
            ["packages"] = packages,
            ["relationships"] = relationships
        };

        return JsonSerializer.Serialize(doc, PrettyJson);
    }

    public static string BuildSbomCsv(IReadOnlyList<SbomExportRow> deps)
    {
        var sb = new StringBuilder();
        sb.AppendLine("Ecosystem,Name,Version,Relationship,License,Purl");
        foreach (var d in deps)
        {
            sb.AppendLine(string.Join(",",
                Csv(d.Ecosystem),
                Csv(d.Name),
                Csv(d.Version),
                Csv(d.IsTransitive ? "Transitive" : "Direct"),
                Csv(d.License ?? "UNKNOWN"),
                Csv(BuildPurl(d.Ecosystem, d.Name, d.Version))));
        }
        return sb.ToString();
    }

    public static string BuildThirdPartyNoticesMarkdown(
        Project project,
        IReadOnlyList<SbomExportRow> deps,
        IReadOnlyDictionary<string, LicenseDecision> effectivePolicies,
        DateTimeOffset generatedAt,
        IReadOnlyDictionary<string, string>? texts = null)
    {
        var evidence = NoticeEvidence.From(deps, texts, DateOnly.FromDateTime(generatedAt.UtcDateTime));
        var sb = new StringBuilder();
        sb.AppendLine($"# Third-Party Software Notices — {project.Name}");
        sb.AppendLine();
        sb.AppendLine($"- **Project Slug:** `{project.Slug}`");
        sb.AppendLine($"- **Default Branch:** `{project.DefaultBranch}`");
        sb.AppendLine($"- **Generated At (UTC):** {generatedAt:yyyy-MM-dd HH:mm:ss}Z");
        sb.AppendLine($"- **Total Third-Party Packages:** {deps.Count}");
        if (!string.IsNullOrWhiteSpace(project.RepositoryUrl))
        {
            sb.AppendLine($"- **Repository:** {project.RepositoryUrl}");
        }
        sb.AppendLine();

        var groups = deps
            .GroupBy(d => string.IsNullOrWhiteSpace(d.License) ? "UNKNOWN" : d.License.Trim(), StringComparer.OrdinalIgnoreCase)
            .OrderByDescending(g => g.Count())
            .ThenBy(g => g.Key, StringComparer.OrdinalIgnoreCase)
            .ToList();

        sb.AppendLine("## License Summary");
        sb.AppendLine();
        sb.AppendLine("| SPDX License | Package Count | Policy Decision |");
        sb.AppendLine("|---|---:|---|");
        foreach (var g in groups)
        {
            var policy = effectivePolicies.TryGetValue(g.Key, out var dec) ? dec.ToString() : "Default";
            sb.AppendLine($"| {Reference(g.Key, FindingType.License, markdown: true)} | {g.Count()} | {policy} |");
        }
        sb.AppendLine();

        if (evidence.Obligations.Count > 0)
        {
            sb.AppendLine("## Compliance Obligations");
            sb.AppendLine();
            sb.AppendLine("| Obligation | Packages | What it means |");
            sb.AppendLine("|---|---:|---|");
            foreach (var o in evidence.Obligations)
            {
                sb.AppendLine($"| `{o.Id}` | {o.Packages} | {o.Meaning} |");
            }
            sb.AppendLine();
        }

        if (evidence.OpenReviews.Count > 0)
        {
            sb.AppendLine("## Open License Reviews");
            sb.AppendLine();
            sb.AppendLine("Resolve these before relying on the license shown for the package. Status and dates only; reviewer notes stay in the portal.");
            sb.AppendLine();
            sb.AppendLine("| Package | License | Open item |");
            sb.AppendLine("|---|---|---|");
            foreach (var r in evidence.OpenReviews)
            {
                sb.AppendLine($"| `{r.Dep.Ecosystem}:{r.Dep.Name}@{r.Dep.Version}` | {r.Dep.License ?? "UNKNOWN"} | {r.Item} |");
            }
            sb.AppendLine();
        }

        sb.AppendLine("## Component Attribution");
        sb.AppendLine();
        foreach (var g in groups)
        {
            sb.AppendLine($"### {Reference(g.Key, FindingType.License, markdown: true)} ({g.Count()})");
            sb.AppendLine();
            if (evidence.HasObligations)
            {
                sb.AppendLine("| Ecosystem | Package | Version | Relationship | PURL | Obligations |");
                sb.AppendLine("|---|---|---|---|---|---|");
            }
            else
            {
                sb.AppendLine("| Ecosystem | Package | Version | Relationship | PURL |");
                sb.AppendLine("|---|---|---|---|---|");
            }

            foreach (var d in g.OrderBy(x => x.Ecosystem).ThenBy(x => x.Name).ThenBy(x => x.Version))
            {
                var row = $"| {d.Ecosystem} | `{d.Name}` | `{d.Version}` | {(d.IsTransitive ? "Transitive" : "Direct")} | `{BuildPurl(d.Ecosystem, d.Name, d.Version)}` |";
                sb.AppendLine(evidence.HasObligations
                    ? $"{row} {(d.Obligations is { Count: > 0 } o ? string.Join(", ", o) : "—")} |"
                    : row);
            }
            sb.AppendLine();
        }

        AppendMarkdownTexts(sb, "Upstream NOTICE Text", evidence.NoticeTexts);
        AppendMarkdownTexts(sb, "License Text Appendix", evidence.LicenseTexts);

        return sb.ToString();
    }

    private static void AppendMarkdownTexts(StringBuilder sb, string heading, IReadOnlyList<NoticeTextGroup> groups)
    {
        if (groups.Count == 0)
        {
            return;
        }

        sb.AppendLine($"## {heading}");
        sb.AppendLine();
        sb.AppendLine("Each distinct text appears once, identified by its SHA-256, with the packages it applies to.");
        sb.AppendLine();
        foreach (var g in groups)
        {
            sb.AppendLine($"### SHA-256 `{g.Sha256[..16]}…`");
            sb.AppendLine();
            sb.AppendLine($"Applies to: {g.UsedBy}");
            sb.AppendLine();
            var longestRun = Regex.Matches(g.Content, "`+").Select(m => m.Length).DefaultIfEmpty(0).Max();
            var fence = new string('`', Math.Max(3, longestRun + 1));
            sb.AppendLine(fence);
            sb.AppendLine(g.Content);
            sb.AppendLine(fence);
            sb.AppendLine();
        }
    }

    public static string BuildThirdPartyNoticesHtml(
        Project project,
        IReadOnlyList<SbomExportRow> deps,
        IReadOnlyDictionary<string, LicenseDecision> effectivePolicies,
        DateTimeOffset generatedAt,
        IReadOnlyDictionary<string, string>? texts = null)
    {
        var evidence = NoticeEvidence.From(deps, texts, DateOnly.FromDateTime(generatedAt.UtcDateTime));
        var groups = deps
            .GroupBy(d => string.IsNullOrWhiteSpace(d.License) ? "UNKNOWN" : d.License.Trim(), StringComparer.OrdinalIgnoreCase)
            .OrderByDescending(g => g.Count())
            .ThenBy(g => g.Key, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var body = new StringBuilder();
        body.AppendLine($"<h1>Third-Party Software Notices &mdash; {H(project.Name)}</h1>");
        body.AppendLine($"<p class=\"meta\">Project: <code>{H(project.Slug)}</code> &middot; Branch: <code>{H(project.DefaultBranch)}</code> &middot; Packages: <strong>{deps.Count}</strong> &middot; Generated: {generatedAt:yyyy-MM-dd HH:mm} UTC</p>");

        body.AppendLine("<h2>License Summary</h2>");
        body.AppendLine("<table><thead><tr><th>SPDX License</th><th>Packages</th><th>Policy</th></tr></thead><tbody>");
        foreach (var g in groups)
        {
            var policy = effectivePolicies.TryGetValue(g.Key, out var dec) ? dec.ToString() : "Default";
            body.AppendLine($"<tr><td><code>{Reference(g.Key, FindingType.License)}</code></td><td>{g.Count()}</td><td>{H(policy)}</td></tr>");
        }
        body.AppendLine("</tbody></table>");

        if (evidence.Obligations.Count > 0)
        {
            body.AppendLine("<h2>Compliance Obligations</h2>");
            body.AppendLine("<table><thead><tr><th>Obligation</th><th>Packages</th><th>What it means</th></tr></thead><tbody>");
            foreach (var o in evidence.Obligations)
            {
                body.AppendLine($"<tr><td><code>{H(o.Id)}</code></td><td>{o.Packages}</td><td>{H(o.Meaning)}</td></tr>");
            }
            body.AppendLine("</tbody></table>");
        }

        if (evidence.OpenReviews.Count > 0)
        {
            body.AppendLine("<h2>Open License Reviews</h2>");
            body.AppendLine("<p class=\"small\">Resolve these before relying on the license shown for the package. Status and dates only; reviewer notes stay in the portal.</p>");
            body.AppendLine("<table><thead><tr><th>Package</th><th>License</th><th>Open item</th></tr></thead><tbody>");
            foreach (var r in evidence.OpenReviews)
            {
                body.AppendLine($"<tr><td><code>{H($"{r.Dep.Ecosystem}:{r.Dep.Name}@{r.Dep.Version}")}</code></td><td>{H(r.Dep.License ?? "UNKNOWN")}</td><td>{H(r.Item)}</td></tr>");
            }
            body.AppendLine("</tbody></table>");
        }

        body.AppendLine("<h2>Component Attribution</h2>");
        foreach (var g in groups)
        {
            body.AppendLine($"<h3>{Reference(g.Key, FindingType.License)} ({g.Count()})</h3>");
            body.AppendLine($"<table><thead><tr><th>Ecosystem</th><th>Package</th><th>Version</th><th>Relationship</th>{(evidence.HasObligations ? "<th>Obligations</th>" : "")}</tr></thead><tbody>");
            foreach (var d in g.OrderBy(x => x.Ecosystem).ThenBy(x => x.Name).ThenBy(x => x.Version))
            {
                var obligations = evidence.HasObligations
                    ? $"<td>{(d.Obligations is { Count: > 0 } o ? H(string.Join(", ", o)) : "&mdash;")}</td>"
                    : "";
                body.AppendLine($"<tr><td>{H(d.Ecosystem)}</td><td><code>{H(d.Name)}</code></td><td><code>{H(d.Version)}</code></td><td>{(d.IsTransitive ? "Transitive" : "Direct")}</td>{obligations}</tr>");
            }
            body.AppendLine("</tbody></table>");
        }

        AppendHtmlTexts(body, "Upstream NOTICE Text", evidence.NoticeTexts);
        AppendHtmlTexts(body, "License Text Appendix", evidence.LicenseTexts);

        return WrapPrintableHtml($"Third-Party Notices — {project.Name}", body.ToString());
    }

    private static void AppendHtmlTexts(StringBuilder body, string heading, IReadOnlyList<NoticeTextGroup> groups)
    {
        if (groups.Count == 0)
        {
            return;
        }

        body.AppendLine($"<h2>{H(heading)}</h2>");
        body.AppendLine("<p class=\"small\">Each distinct text appears once, identified by its SHA-256, with the packages it applies to.</p>");
        foreach (var g in groups)
        {
            body.AppendLine($"<h3>SHA-256 <code>{H(g.Sha256[..16])}&hellip;</code></h3>");
            body.AppendLine($"<p class=\"small\">Applies to: {H(g.UsedBy)}</p>");
            body.AppendLine($"<pre style=\"white-space:pre-wrap;word-break:break-word;font-size:11px;background:#f8fafc;border:1px solid #e2e8f0;padding:8px;border-radius:4px\">{H(g.Content)}</pre>");
        }
    }

    public static string BuildExecutiveMarkdown(DashboardOverviewResponse overview, string scopeLabel)
    {
        var sb = new StringBuilder();
        sb.AppendLine("# Tromba Portal — Executive Security & Compliance Report");
        sb.AppendLine();
        sb.AppendLine($"- **Scope:** {scopeLabel}");
        sb.AppendLine($"- **Generated At (UTC):** {overview.GeneratedAt:yyyy-MM-dd HH:mm:ss}Z");
        sb.AppendLine($"- **Analysis Window:** Last {overview.WindowDays} days");
        sb.AppendLine();
        sb.AppendLine("## Executive Summary");
        sb.AppendLine();
        sb.AppendLine("| Metric | Value |");
        sb.AppendLine("|---|---|");
        sb.AppendLine($"| Security Health Grade | **{PostureCalculator.FormatHealth(overview.HealthGrade, overview.HealthScore)}** |");
        sb.AppendLine($"| Active Projects | {overview.ActiveProjectsCount} |");
        sb.AppendLine($"| Tracked Dependencies | {overview.TotalDependenciesCount} |");
        sb.AppendLine($"| Open Findings | {overview.OpenFindings.Total} (Critical: {overview.OpenFindings.Critical}, High: {overview.OpenFindings.High}, Medium: {overview.OpenFindings.Medium}, Low: {overview.OpenFindings.Low}) |");
        sb.AppendLine($"| Active CISA KEV Findings | {overview.KevOpenCount} |");
        sb.AppendLine($"| Overdue SLA Findings | {overview.OverdueSlaCount} |");
        sb.AppendLine($"| Overall MTTR ({overview.WindowDays}d) | {FormatHours(overview.SlaMetrics.OverallMttrHours)} ({overview.SlaMetrics.ResolvedInWindowCount} resolved) |");
        sb.AppendLine($"| Pending / Expiring Suppressions | {overview.PendingSuppressionsCount} pending / {overview.ExpiringSuppressionsCount} expiring (≤14d) |");
        sb.AppendLine($"| Stale / Unscanned Projects (>{overview.StaleDaysThreshold}d) | {overview.StaleProjects.Count} |");
        sb.AppendLine();

        if (overview.QuickWins.Count > 0)
        {
            sb.AppendLine("## Top Quick-Win Remediations");
            sb.AppendLine();
            sb.AppendLine("| Package | Target Version | Projects | Findings Resolved | Crit / High / KEV |");
            sb.AppendLine("|---|---|---:|---:|---|");
            foreach (var q in overview.QuickWins)
            {
                sb.AppendLine($"| `{q.Ecosystem}:{q.PackageName}` | `{q.RecommendedVersion}` | {q.AffectedProjectsCount} | {q.TotalFindingsResolved} | {q.CriticalResolved}C / {q.HighResolved}H / {q.KevResolved} KEV |");
            }
            sb.AppendLine();
        }

        if (overview.BlastRadiusHotspots.Count > 0)
        {
            sb.AppendLine("## Blast-Radius Hotspots");
            sb.AppendLine();
            sb.AppendLine("| Advisory | Severity | KEV | Projects | Open Findings |");
            sb.AppendLine("|---|---|---|---:|---:|");
            foreach (var b in overview.BlastRadiusHotspots)
            {
                sb.AppendLine($"| {Reference(b.ExternalId, b.Type, markdown: true)} | {b.Severity} | {(b.IsKev ? "Yes" : "No")} | {b.AffectedProjectsCount} | {b.OpenFindingCount} |");
            }
            sb.AppendLine();
        }

        if (overview.ByGroup.Count > 0)
        {
            sb.AppendLine("## Posture by Product Group");
            sb.AppendLine();
            sb.AppendLine("| Product Group | Projects | Grade | Score | Open (C/H) | Overdue SLA |");
            sb.AppendLine("|---|---:|---|---:|---:|---:|");
            foreach (var g in overview.ByGroup)
            {
                sb.AppendLine($"| {g.Name} | {g.ProjectCount} | **{g.HealthGrade ?? "No data"}** | {g.HealthScore?.ToString(CultureInfo.InvariantCulture) ?? "-"} | {g.OpenFindings.Total} ({g.OpenFindings.Critical}/{g.OpenFindings.High}) | {g.OverdueSlaCount} |");
            }
            sb.AppendLine();
        }

        if (overview.StaleProjects.Count > 0)
        {
            sb.AppendLine($"## Stale & Unscanned Projects (>{overview.StaleDaysThreshold}d)");
            sb.AppendLine();
            sb.AppendLine("| Project | Tier | Owner Team | Days Since Last Scan |");
            sb.AppendLine("|---|---|---|---:|");
            foreach (var s in overview.StaleProjects)
            {
                sb.AppendLine($"| {s.Name} (`{s.Slug}`) | {s.CriticalityTier} | {s.OwnerTeam ?? "Unassigned"} | {(s.DaysSinceLastScan.HasValue ? $"{s.DaysSinceLastScan}d" : "Never scanned")} |");
            }
            sb.AppendLine();
        }

        return sb.ToString();
    }

    public static string BuildExecutiveHtml(DashboardOverviewResponse overview, string scopeLabel)
    {
        var body = new StringBuilder();
        body.AppendLine("<h1>Executive Security &amp; Compliance Report</h1>");
        body.AppendLine($"<p class=\"meta\">Scope: <strong>{H(scopeLabel)}</strong> &middot; Window: Last {overview.WindowDays} days &middot; Generated: {overview.GeneratedAt:yyyy-MM-dd HH:mm} UTC</p>");

        body.AppendLine("<div class=\"kpi-grid\">");
        body.AppendLine($"<div class=\"kpi\"><div class=\"kpi-label\">Health Grade</div><div class=\"kpi-value grade-{H(overview.HealthGrade?.ToLowerInvariant() ?? "none")}\">{H(PostureCalculator.FormatHealth(overview.HealthGrade, overview.HealthScore))}</div><div class=\"kpi-sub\">{overview.ActiveProjectsCount} active projects</div></div>");
        body.AppendLine($"<div class=\"kpi\"><div class=\"kpi-label\">Open Findings</div><div class=\"kpi-value\">{overview.OpenFindings.Total}</div><div class=\"kpi-sub\">{overview.OpenFindings.Critical} Crit &middot; {overview.OpenFindings.High} High &middot; {overview.KevOpenCount} KEV</div></div>");
        body.AppendLine($"<div class=\"kpi\"><div class=\"kpi-label\">SLA Overdue</div><div class=\"kpi-value\">{overview.OverdueSlaCount}</div><div class=\"kpi-sub\">MTTR: {H(FormatHours(overview.SlaMetrics.OverallMttrHours))} ({overview.SlaMetrics.ResolvedInWindowCount} resolved)</div></div>");
        body.AppendLine($"<div class=\"kpi\"><div class=\"kpi-label\">Governance</div><div class=\"kpi-value\">{overview.TotalDependenciesCount:N0}</div><div class=\"kpi-sub\">Deps &middot; {overview.PendingSuppressionsCount} pending sup. &middot; {overview.StaleProjects.Count} stale</div></div>");
        body.AppendLine("</div>");

        if (overview.QuickWins.Count > 0)
        {
            body.AppendLine("<h2>Quick-Win Remediation Leaderboard</h2>");
            body.AppendLine("<table><thead><tr><th>Package</th><th>Target Version</th><th>Projects</th><th>Findings Resolved</th><th>Severity Mix</th></tr></thead><tbody>");
            foreach (var q in overview.QuickWins)
            {
                body.AppendLine($"<tr><td><code>{H(q.Ecosystem)}:{H(q.PackageName)}</code></td><td><code>{H(q.RecommendedVersion)}</code></td><td>{q.AffectedProjectsCount}</td><td>{q.TotalFindingsResolved}</td><td>{q.CriticalResolved}C / {q.HighResolved}H / {q.KevResolved} KEV</td></tr>");
            }
            body.AppendLine("</tbody></table>");
        }

        if (overview.BlastRadiusHotspots.Count > 0)
        {
            body.AppendLine("<h2>Blast-Radius Hotspots</h2>");
            body.AppendLine("<table><thead><tr><th>Advisory</th><th>Severity</th><th>KEV</th><th>Projects</th><th>Open</th></tr></thead><tbody>");
            foreach (var b in overview.BlastRadiusHotspots)
            {
                body.AppendLine($"<tr><td><code>{Reference(b.ExternalId, b.Type)}</code></td><td>{H(b.Severity.ToString())}</td><td>{(b.IsKev ? "<strong>YES</strong>" : "No")}</td><td>{b.AffectedProjectsCount}</td><td>{b.OpenFindingCount}</td></tr>");
            }
            body.AppendLine("</tbody></table>");
        }

        if (overview.AtRiskProjects.Count > 0)
        {
            body.AppendLine("<h2>Highest-Risk Projects</h2>");
            body.AppendLine("<table><thead><tr><th>Project</th><th>Tier</th><th>Owner</th><th>Open (C/H)</th><th>Overdue SLA</th><th>Grade</th></tr></thead><tbody>");
            foreach (var p in overview.AtRiskProjects)
            {
                body.AppendLine($"<tr><td><strong>{H(p.Name)}</strong> <code>{H(p.Slug)}</code></td><td>{H(p.CriticalityTier.ToString())}</td><td>{H(p.OwnerTeam ?? "Unassigned")}</td><td>{p.OpenFindings.Total} ({p.OpenFindings.Critical}/{p.OpenFindings.High})</td><td>{p.OverdueSlaCount}</td><td><strong>{H(p.HealthGrade)}</strong> ({p.HealthScore})</td></tr>");
            }
            body.AppendLine("</tbody></table>");
        }

        if (overview.TopLicenses.Count > 0)
        {
            body.AppendLine("<h2>Top Organization Licenses</h2>");
            body.AppendLine("<table><thead><tr><th>SPDX License</th><th>Packages</th><th>Projects</th><th>Open Violations</th><th>Global Policy</th></tr></thead><tbody>");
            foreach (var l in overview.TopLicenses)
            {
                body.AppendLine($"<tr><td><code>{Reference(l.SpdxId, FindingType.License)}</code></td><td>{l.PackageCount}</td><td>{l.ProjectCount}</td><td>{l.OpenViolations}</td><td>{H(l.GlobalPolicyDecision?.ToString() ?? "Default")}</td></tr>");
            }
            body.AppendLine("</tbody></table>");
        }

        return WrapPrintableHtml("Tromba Portal — Executive Security & Compliance Report", body.ToString());
    }

    public static string BuildFindingsCsv(IReadOnlyList<GlobalFindingListItem> findings)
    {
        var sb = new StringBuilder();
        sb.AppendLine("ProjectSlug,ProjectName,Tier,Group,OwnerTeam,ExternalId,Type,Severity,Status,IsKev,EpssScore,Ecosystem,Package,Version,FixedVersion,OverdueSLA,AgeDays,WorkItemId,FirstSeenAt,LastSeenAt");
        foreach (var f in findings)
        {
            sb.AppendLine(string.Join(",",
                Csv(f.ProjectSlug),
                Csv(f.ProjectName),
                Csv(f.ProjectCriticalityTier.ToString()),
                Csv(f.ProjectGroupName ?? ""),
                Csv(f.ProjectOwnerTeam ?? ""),
                Csv(f.ExternalId),
                Csv(f.Type.ToString()),
                Csv(f.Severity.ToString()),
                Csv(f.Status.ToString()),
                Csv(f.IsKev.ToString()),
                Csv(f.EpssScore?.ToString(CultureInfo.InvariantCulture) ?? ""),
                Csv(f.Ecosystem),
                Csv(f.PackageName),
                Csv(f.PackageVersion),
                Csv(f.FixedVersion ?? ""),
                Csv(f.IsOverdueSla.ToString()),
                Csv(f.AgeDays.ToString(CultureInfo.InvariantCulture)),
                Csv(f.WorkItemId ?? ""),
                Csv(f.FirstSeenAt.ToString("O")),
                Csv(f.LastSeenAt.ToString("O"))));
        }
        return sb.ToString();
    }

    public static string BuildFindingsSarif(IReadOnlyList<GlobalFindingListItem> findings)
    {
        var rules = findings
            .GroupBy(f => f.ExternalId, StringComparer.OrdinalIgnoreCase)
            .Select(g =>
            {
                var first = g.First();
                return new Dictionary<string, object?>
                {
                    ["id"] = first.ExternalId,
                    ["name"] = first.ExternalId,
                    ["shortDescription"] = new { text = $"{first.Type} finding {first.ExternalId} ({first.Severity})" },
                    ["properties"] = new Dictionary<string, object?>
                    {
                        ["tags"] = first.IsKev
                            ? new[] { "security", "kev", first.Type.ToString().ToLowerInvariant() }
                            : new[] { "security", first.Type.ToString().ToLowerInvariant() },
                        ["security-severity"] = first.Severity switch
                        {
                            FindingSeverity.Critical => "9.5",
                            FindingSeverity.High => "7.5",
                            FindingSeverity.Medium => "5.0",
                            FindingSeverity.Low => "2.5",
                            _ => "1.0"
                        }
                    }
                };
            }).ToList();

        var results = findings.Select(f =>
        {
            var level = f.Severity is FindingSeverity.Critical or FindingSeverity.High
                ? "error"
                : f.Severity == FindingSeverity.Medium ? "warning" : "note";
            var fixNote = string.IsNullOrWhiteSpace(f.FixedVersion)
                ? "No fixed version recorded."
                : $"Upgrade to {f.FixedVersion}.";

            return new Dictionary<string, object?>
            {
                ["ruleId"] = f.ExternalId,
                ["level"] = level,
                ["message"] = new
                {
                    text = $"[{f.ProjectSlug}] {f.Ecosystem}:{f.PackageName}@{f.PackageVersion} has {f.Severity} {f.Type} {f.ExternalId} ({f.Status}). {fixNote}"
                },
                ["locations"] = new[]
                {
                    new
                    {
                        physicalLocation = new
                        {
                            artifactLocation = new
                            {
                                uri = $"{f.ProjectSlug}/{f.Ecosystem}/{f.PackageName}@{f.PackageVersion}"
                            }
                        }
                    }
                },
                ["properties"] = new Dictionary<string, object?>
                {
                    ["projectSlug"] = f.ProjectSlug,
                    ["criticalityTier"] = f.ProjectCriticalityTier.ToString(),
                    ["status"] = f.Status.ToString(),
                    ["isKev"] = f.IsKev,
                    ["epssScore"] = f.EpssScore,
                    ["fixedVersion"] = f.FixedVersion,
                    ["isOverdueSla"] = f.IsOverdueSla,
                    ["workItemId"] = f.WorkItemId
                }
            };
        }).ToList();

        var sarif = new Dictionary<string, object?>
        {
            ["$schema"] = "https://json.schemastore.org/sarif-2.1.0.json",
            ["version"] = "2.1.0",
            ["runs"] = new[]
            {
                new Dictionary<string, object?>
                {
                    ["tool"] = new Dictionary<string, object?>
                    {
                        ["driver"] = new Dictionary<string, object?>
                        {
                            ["name"] = "Tromba Portal",
                            ["version"] = "1.0",
                            ["rules"] = rules
                        }
                    },
                    ["results"] = results
                }
            }
        };

        return JsonSerializer.Serialize(sarif, PrettyJson);
    }

    public static string BuildSuppressionsRegisterCsv(IReadOnlyList<SuppressionRegisterRow> rows)
    {
        var sb = new StringBuilder();
        sb.AppendLine("Id,Scope,TargetType,TargetValue,ReasonType,Status,Justification,RequestedBy,ReviewedBy,ReviewedAt,ReviewComment,ExpiresAt,VexKind,Expired,Match,MatchedFindings,OverridesPolicyGate");
        foreach (var r in rows)
        {
            sb.AppendLine(string.Join(",",
                Csv(r.Id.ToString()),
                Csv(r.Scope),
                Csv(r.TargetType.ToString()),
                Csv(r.TargetValue),
                Csv(r.ReasonType.ToString()),
                Csv(r.Status.ToString()),
                Csv(r.Justification),
                Csv(r.RequestedBy),
                Csv(r.ReviewedBy ?? ""),
                Csv(r.ReviewedAt?.ToString("O") ?? ""),
                Csv(r.ReviewComment ?? ""),
                Csv(r.ExpiresAt.ToString("O")),
                Csv(r.VexKind),
                Csv(r.Evaluation is { } ev ? (ev.IsExpired ? "true" : "false") : ""),
                Csv(r.Evaluation?.Match.ToString() ?? ""),
                Csv(r.Evaluation is { } ev2 ? ev2.MatchedFindings.ToString(CultureInfo.InvariantCulture) : ""),
                Csv(r.Evaluation is { } ev3 ? (ev3.OverridesPolicyGate ? "true" : "false") : "")));
        }
        return sb.ToString();
    }

    public static string BuildSuppressionsRegisterHtml(IReadOnlyList<SuppressionRegisterRow> rows, DateTimeOffset generatedAt)
    {
        var body = new StringBuilder();
        body.AppendLine("<h1>Risk-Acceptance &amp; Suppression Register (ISO 27001 / SOC 2)</h1>");
        body.AppendLine($"<p class=\"meta\">Total Entries: <strong>{rows.Count}</strong> &middot; Active Approved: <strong>{rows.Count(r => r.Status == SuppressionStatus.Approved && r.ExpiresAt > generatedAt)}</strong> &middot; Pending Review: <strong>{rows.Count(r => r.Status == SuppressionStatus.Pending)}</strong> &middot; Generated: {generatedAt:yyyy-MM-dd HH:mm} UTC</p>");

        body.AppendLine("<p class=\"small\">Reasons are shown with the Tromba CLI VEX kind they sync as. <em>Unmatched</em> means no current finding the portal holds matches the rule (default-branch scans, one id per finding). It does not prove the rule is safe to remove. <em>Overrides policy gate</em> means the rule covers a Critical or High finding, or a CISA KEV finding.</p>");
        body.AppendLine("<table><thead><tr><th>Scope</th><th>Target</th><th>Reason &amp; Justification</th><th>Status</th><th>Requested By</th><th>Reviewed By</th><th>Expires (UTC)</th></tr></thead><tbody>");
        foreach (var r in rows)
        {
            var reviewInfo = string.IsNullOrWhiteSpace(r.ReviewedBy)
                ? "&mdash;"
                : $"{H(r.ReviewedBy)}{(r.ReviewedAt.HasValue ? $"<br/><span class=\"small\">{r.ReviewedAt:yyyy-MM-dd}</span>" : "")}{(string.IsNullOrWhiteSpace(r.ReviewComment) ? "" : $"<br/><span class=\"small\">{H(r.ReviewComment)}</span>")}";
            body.AppendLine($"<tr><td>{H(r.Scope)}</td><td><code>{H(r.TargetType.ToString())}: {(r.TargetType == SuppressionTargetType.Package ? H(r.TargetValue) : Reference(r.TargetValue, r.TargetType == SuppressionTargetType.License ? FindingType.License : FindingType.Vulnerability))}</code></td><td><strong>{H(r.ReasonType.ToString())}</strong> <span class=\"small\">VEX: {H(r.VexKind)}</span><br/>{H(r.Justification)}</td><td>{H(r.Status.ToString())}{RuleFlags(r)}</td><td>{H(r.RequestedBy)}</td><td>{reviewInfo}</td><td>{r.ExpiresAt:yyyy-MM-dd}</td></tr>");
        }
        body.AppendLine("</tbody></table>");

        return WrapPrintableHtml("Tromba Portal — Risk-Acceptance & Suppression Register", body.ToString());
    }

    private static string RuleFlags(SuppressionRegisterRow r)
    {
        if (r.Evaluation is not { } ev)
        {
            return "";
        }

        var flags = new List<string>();
        if (ev.IsExpired && r.Status != SuppressionStatus.Rejected) flags.Add("Expired");
        if (ev.Match == SuppressionMatchState.Unmatched) flags.Add("Unmatched");
        if (ev.OverridesPolicyGate) flags.Add("Overrides policy gate");
        return flags.Count == 0 ? "" : $"<br/><span class=\"small\">{H(string.Join(" · ", flags))}</span>";
    }

    private static string FormatHours(double? hours)
    {
        if (!hours.HasValue) return "N/A";
        return hours.Value < 24
            ? $"{hours.Value:F1}h"
            : $"{hours.Value / 24.0:F1}d";
    }

    // Keep uploaded identifiers as plain text unless the entire ID has a supported shape.
    private static string Reference(string id, FindingType type, bool markdown = false)
    {
        const RegexOptions options = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
        string Link(string label, string url) => markdown
            ? $"[`{label}`]({url})"
            : $"<a href=\"{H(url)}\" target=\"_blank\" rel=\"noopener noreferrer\">{H(label)}</a>";
        string Osv(string label, string key) => Link(label, $"https://osv.dev/vulnerability/{key}");

        if (type == FindingType.License)
        {
            if (Regex.IsMatch(id, @"\A[A-Za-z0-9][A-Za-z0-9.-]*\z")
                && !Regex.IsMatch(id, @"\A(?:LicenseRef-|DocumentRef-|(?:UNKNOWN|UNLICENSED|NOASSERTION|NONE|PROPRIETARY|OTHER)\z)", options))
                return Link(id, $"https://spdx.org/licenses/{id}.html");
        }
        else if (Regex.IsMatch(id, @"\ACVE-[0-9]{4}-[0-9]{4,}\z", options))
        {
            var key = id.ToUpperInvariant();
            return Link(id, $"https://nvd.nist.gov/vuln/detail/{key}") + " · " + Osv("OSV", key);
        }
        else if (Regex.IsMatch(id, @"\AGHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}\z", options))
        {
            var key = "GHSA-" + id[5..].ToLowerInvariant();
            return Link(id, $"https://github.com/advisories/{key}") + " · " + Osv("OSV", key);
        }
        else if (Regex.IsMatch(id, @"\A(?:OSV|MAL|PYSEC|RUSTSEC)-[a-z0-9]+(?:-[a-z0-9]+)*\z", options))
        {
            return Osv(id, id);
        }

        return markdown
            ? "`" + id.Replace("`", " ").Replace("|", @"\|").ReplaceLineEndings(" ") + "`"
            : H(id);
    }

    private static string H(string? value) => WebUtility.HtmlEncode(value ?? string.Empty);

    private static string Csv(string value)
    {
        if (value.Contains('"') || value.Contains(',') || value.Contains('\n') || value.Contains('\r'))
        {
            return $"\"{value.Replace("\"", "\"\"")}\"";
        }
        return value;
    }

    private static string WrapPrintableHtml(string title, string innerBody) => $$"""
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{{H(title)}}</title>
  <style>
    :root { color-scheme: light; }
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; background: #ffffff; margin: 0; padding: 32px; line-height: 1.45; }
    .container { max-width: 1040px; margin: 0 auto; }
    .toolbar { display: flex; justify-content: flex-end; gap: 8px; margin-bottom: 16px; }
    a { color: #155e75; text-underline-offset: 2px; }
    .print-btn { background: #0f172a; color: #fff; border: 0; border-radius: 6px; padding: 8px 14px; font-size: 13px; font-weight: 600; cursor: pointer; }
    h1 { font-size: 24px; margin: 0 0 6px; letter-spacing: -0.02em; }
    h2 { font-size: 16px; margin: 28px 0 10px; padding-bottom: 6px; border-bottom: 1px solid #e2e8f0; }
    h3 { font-size: 14px; margin: 18px 0 6px; }
    .meta { font-size: 12px; color: #475569; margin: 0 0 20px; }
    .small { font-size: 11px; color: #64748b; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; background: #f1f5f9; padding: 1px 4px; border-radius: 3px; }
    .kpi-grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; margin-bottom: 24px; }
    .kpi { border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px 14px; background: #f8fafc; }
    .kpi-label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; color: #64748b; font-weight: 600; }
    .kpi-value { font-size: 22px; font-weight: 700; margin: 4px 0; }
    .kpi-sub { font-size: 11px; color: #475569; }
    .grade-a { color: #047857; } .grade-b { color: #0f766e; } .grade-c { color: #b45309; } .grade-d { color: #c2410c; } .grade-f { color: #b91c1c; }
    table { width: 100%; border-collapse: collapse; font-size: 12px; margin-bottom: 16px; }
    th, td { text-align: left; padding: 7px 10px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
    th { background: #f8fafc; font-weight: 600; color: #334155; }
    @media print {
      body { padding: 0; }
      .toolbar { display: none; }
      h2 { page-break-after: avoid; }
      tr { page-break-inside: avoid; }
    }
  </style>
</head>
<body>
  <div class="container">
    <div class="toolbar">
      <button class="print-btn" onclick="window.print()">Print / Save as PDF</button>
    </div>
    {{innerBody}}
  </div>
</body>
</html>
""";
}

/// <summary>One distinct upstream text and the packages it applies to.</summary>
internal sealed record NoticeTextGroup(string Sha256, string Content, string UsedBy);

internal sealed record OpenLicenseReview(SbomExportRow Dep, string Item);

/// <summary>
/// The license compliance evidence shown in the third-party notices report. Reviewer notes (reason, author, reference) are
/// not part of this on purpose: the report can be handed to people outside the team, and the notes may be internal.
/// </summary>
internal sealed class NoticeEvidence
{
    private const int MaxNamedPackages = 25;

    public required IReadOnlyList<LicenseObligationCount> Obligations { get; init; }
    public required IReadOnlyList<OpenLicenseReview> OpenReviews { get; init; }
    public required IReadOnlyList<NoticeTextGroup> NoticeTexts { get; init; }
    public required IReadOnlyList<NoticeTextGroup> LicenseTexts { get; init; }
    public bool HasObligations => Obligations.Count > 0;

    public static NoticeEvidence From(
        IReadOnlyList<SbomExportRow> deps,
        IReadOnlyDictionary<string, string>? texts,
        DateOnly today)
    {
        var obligations = LicenseObligations.All
            .Select(o => new LicenseObligationCount(o.Id, o.Meaning, deps.Count(d => d.Obligations?.Contains(o.Id) == true)))
            .Where(o => o.Packages > 0)
            .ToList();

        var reviews = new List<OpenLicenseReview>();
        foreach (var d in deps.OrderBy(x => x.Ecosystem).ThenBy(x => x.Name).ThenBy(x => x.Version))
        {
            var items = new List<string>();
            if (d.CurationStatus == LicenseCurationStatus.Conflict) items.Add("Curation conflict");
            if (d.CurationReviewBy is { } review && review < today) items.Add($"Review overdue since {review:yyyy-MM-dd}");
            if (d.CurationStatus == LicenseCurationStatus.Expired || (d.CurationExpires is { } expires && expires < today))
            {
                items.Add($"Rule expired{(d.CurationExpires is { } e ? $" {e:yyyy-MM-dd}" : "")}");
            }

            if (items.Count > 0)
            {
                reviews.Add(new OpenLicenseReview(d, string.Join("; ", items)));
            }
        }

        return new NoticeEvidence
        {
            Obligations = obligations,
            OpenReviews = reviews,
            NoticeTexts = Group(deps, texts, d => d.NoticeTextSha256),
            LicenseTexts = Group(deps, texts, d => d.LicenseTextSha256)
        };
    }

    private static IReadOnlyList<NoticeTextGroup> Group(
        IReadOnlyList<SbomExportRow> deps,
        IReadOnlyDictionary<string, string>? texts,
        Func<SbomExportRow, string?> hashOf)
    {
        if (texts is null || texts.Count == 0)
        {
            return [];
        }

        return deps
            .Select(d => (Dep: d, Hash: hashOf(d)?.Trim().ToLowerInvariant()))
            .Where(x => x.Hash is not null && texts.ContainsKey(x.Hash))
            .GroupBy(x => x.Hash!, StringComparer.Ordinal)
            .Select(g =>
            {
                var names = g.Select(x => $"{x.Dep.Name}@{x.Dep.Version}")
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .Order(StringComparer.OrdinalIgnoreCase)
                    .ToList();
                var shown = string.Join(", ", names.Take(MaxNamedPackages));
                var used = names.Count > MaxNamedPackages ? $"{shown} and {names.Count - MaxNamedPackages} more" : shown;
                return new NoticeTextGroup(g.Key, texts[g.Key], used);
            })
            .OrderBy(g => g.UsedBy, StringComparer.OrdinalIgnoreCase)
            .ThenBy(g => g.Sha256, StringComparer.Ordinal)
            .ToList();
    }
}
