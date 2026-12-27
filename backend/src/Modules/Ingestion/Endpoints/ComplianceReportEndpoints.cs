using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Modules.Ingestion.Contracts;
using TrombaPortal.Modules.Ingestion.Services;
using TrombaPortal.Modules.Ingestion.Reporting;

namespace TrombaPortal.Modules.Ingestion.Endpoints;

public static class ComplianceReportEndpoints
{
    public static IEndpointRouteBuilder MapComplianceReportEndpoints(this IEndpointRouteBuilder endpoints)
    {
        var group = endpoints.MapGroup("/api/v1/reports")
            .WithTags("Compliance Reports")
            .RequireAuthorization("RequireDev");

        group.MapGet("/sbom/{projectId:guid}", ExportProjectSbomAsync)
            .WithName("ExportProjectSbom")
            .WithSummary("Export a project's current default-branch SBOM in CycloneDX 1.5 JSON, SPDX 2.3 JSON, SPDX 3.0.1 JSON, or CSV.");

        group.MapGet("/third-party-notices/{projectId:guid}", ExportThirdPartyNoticesAsync)
            .WithName("ExportThirdPartyNotices")
            .WithSummary("Generate a legal third-party license attribution notice for a project in Markdown or printable HTML.");

        group.MapGet("/executive", ExportExecutiveReportAsync)
            .WithName("ExportExecutiveReport")
            .WithSummary("Generate an executive security & compliance pack in printable HTML, Markdown, or JSON.");

        group.MapGet("/findings/export", ExportFindingsAsync)
            .WithName("ExportFindings")
            .WithSummary("Export filtered cross-project findings in CSV, JSON, or SARIF 2.1.0.");

        group.MapGet("/suppressions/register", ExportSuppressionsRegisterAsync)
            .WithName("ExportSuppressionsRegister")
            .WithSummary("Export the ISO 27001 / SOC 2 risk-acceptance and suppression register in CSV or printable HTML.");

        return endpoints;
    }

    private static async Task<IResult> ExportProjectSbomAsync(
        Guid projectId,
        [FromQuery] string? format,
        TrombaDbContext db,
        CancellationToken ct)
    {
        var project = await db.Projects
            .AsNoTracking()
            .FirstOrDefaultAsync(p => p.Id == projectId, ct);

        if (project is null)
        {
            return TypedResults.Problem(
                title: "Project not found",
                detail: $"No project exists with id '{projectId}'.",
                statusCode: StatusCodes.Status404NotFound);
        }

        var deps = await db.ProjectDependencies
            .AsNoTracking()
            .Where(d => d.ProjectId == projectId)
            .OrderBy(d => d.Package.Ecosystem)
            .ThenBy(d => d.Package.Name)
            .ThenBy(d => d.Package.Version)
            .Select(d => new SbomExportRow(
                d.Package.Ecosystem,
                d.Package.Name,
                d.Package.Version,
                EffectiveLicense.Resolve(d.License, d.Package.License, d.Package.IdentifiedLicense),
                d.IsTransitive,
                null, null, null, null, null, null,
                d.IsDev,
                d.IsTestProject,
                d.IsExcluded,
                d.Hashes))
            .ToListAsync(ct);

        var baselineScan = project.BaselineScanId is { } baselineScanId
            ? await db.Scans.AsNoTracking().FirstOrDefaultAsync(s => s.Id == baselineScanId, ct)
            : null;

        var now = DateTimeOffset.UtcNow;
        var fmt = (format ?? "cyclonedx-json").Trim().ToLowerInvariant();
        var dateStamp = now.ToString("yyyy-MM-dd");

        return fmt switch
        {
            "cyclonedx-json" or "cyclonedx" => Results.File(
                Encoding.UTF8.GetBytes(ComplianceReportBuilder.BuildCycloneDxJson(project, deps, now, baselineScan)),
                contentType: "application/vnd.cyclonedx+json; charset=utf-8",
                fileDownloadName: $"{project.Slug}-sbom-cyclonedx-{dateStamp}.json"),

            "spdx-json" or "spdx" => Results.File(
                Encoding.UTF8.GetBytes(ComplianceReportBuilder.BuildSpdxJson(project, deps, now)),
                contentType: "application/spdx+json; charset=utf-8",
                fileDownloadName: $"{project.Slug}-sbom-spdx-{dateStamp}.json"),

            "spdx3-json" or "spdx3" => Results.File(
                Encoding.UTF8.GetBytes(Spdx3Builder.Build((await Spdx3Source.LoadAsync(db, projectId, true, true, true, ct))!, now)),
                contentType: "application/spdx+json; charset=utf-8",
                fileDownloadName: $"{project.Slug}-sbom-spdx3-{dateStamp}.json"),

            "csv" => Results.File(
                Encoding.UTF8.GetBytes(ComplianceReportBuilder.BuildSbomCsv(deps)),
                contentType: "text/csv; charset=utf-8",
                fileDownloadName: $"{project.Slug}-sbom-{dateStamp}.csv"),

            _ => TypedResults.ValidationProblem(new Dictionary<string, string[]>
            {
                ["format"] = ["Unsupported format. Expected: cyclonedx-json, spdx-json, spdx3-json, or csv."]
            })
        };
    }

    private static async Task<IResult> ExportThirdPartyNoticesAsync(
        Guid projectId,
        [FromQuery] string? format,
        TrombaDbContext db,
        CancellationToken ct)
    {
        var project = await db.Projects
            .AsNoTracking()
            .FirstOrDefaultAsync(p => p.Id == projectId, ct);

        if (project is null)
        {
            return TypedResults.Problem(
                title: "Project not found",
                detail: $"No project exists with id '{projectId}'.",
                statusCode: StatusCodes.Status404NotFound);
        }

        var deps = await db.ProjectDependencies
            .AsNoTracking()
            .Where(d => d.ProjectId == projectId)
            .Select(d => new SbomExportRow(
                d.Package.Ecosystem,
                d.Package.Name,
                d.Package.Version,
                EffectiveLicense.Resolve(d.License, d.Package.License, d.Package.IdentifiedLicense),
                d.IsTransitive,
                d.Obligations,
                d.CurationStatus,
                d.CurationReviewBy,
                d.CurationExpires,
                d.LicenseTextSha256,
                d.NoticeTextSha256))
            .ToListAsync(ct);

        deps = deps.ConvertAll(d => d with { Obligations = d.Obligations ?? LicenseObligations.For(d.License) });

        var hashes = deps
            .SelectMany(d => new[] { d.LicenseTextSha256, d.NoticeTextSha256 })
            .Where(h => h is not null)
            .Select(h => h!.Trim().ToLowerInvariant())
            .Distinct()
            .ToList();
        var texts = hashes.Count == 0
            ? new Dictionary<string, string>()
            : await db.LicenseTexts.AsNoTracking()
                .Where(t => hashes.Contains(t.Sha256))
                .ToDictionaryAsync(t => t.Sha256.Trim(), t => t.Content, ct);

        var policies = await db.LicensePolicies
            .AsNoTracking()
            .Where(lp => lp.ProjectId == null || lp.ProjectId == projectId)
            .ToListAsync(ct);

        var effectivePolicies = new Dictionary<string, LicenseDecision>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in policies.Where(x => x.ProjectId == null))
        {
            effectivePolicies[p.SpdxId] = p.Decision;
        }
        foreach (var p in policies.Where(x => x.ProjectId == projectId))
        {
            effectivePolicies[p.SpdxId] = p.Decision;
        }

        var now = DateTimeOffset.UtcNow;
        var fmt = (format ?? "html").Trim().ToLowerInvariant();
        var dateStamp = now.ToString("yyyy-MM-dd");

        return fmt switch
        {
            "markdown" or "md" => Results.File(
                Encoding.UTF8.GetBytes(ComplianceReportBuilder.BuildThirdPartyNoticesMarkdown(project, deps, effectivePolicies, now, texts)),
                contentType: "text/markdown; charset=utf-8",
                fileDownloadName: $"{project.Slug}-THIRD-PARTY-NOTICES-{dateStamp}.md"),

            "html" => Results.Content(
                ComplianceReportBuilder.BuildThirdPartyNoticesHtml(project, deps, effectivePolicies, now, texts),
                contentType: "text/html; charset=utf-8"),

            _ => TypedResults.ValidationProblem(new Dictionary<string, string[]>
            {
                ["format"] = ["Unsupported format. Expected: html or markdown."]
            })
        };
    }

    private static async Task<IResult> ExportExecutiveReportAsync(
        [FromQuery] int? days,
        [FromQuery] int? staleDays,
        [FromQuery] Guid? groupId,
        [FromQuery] string? team,
        [FromQuery] ProjectCriticalityTier? tier,
        [FromQuery] string? format,
        TrombaDbContext db,
        CancellationToken ct)
    {
        var overview = await DashboardAndTriageEndpoints.BuildOverviewAsync(days, staleDays, groupId, team, tier, db, ct, complete: true);

        var scopeParts = new List<string>();
        if (groupId.HasValue)
        {
            var groupName = await db.ProjectGroups.AsNoTracking()
                .Where(g => g.Id == groupId.Value)
                .Select(g => g.Name)
                .FirstOrDefaultAsync(ct);
            scopeParts.Add($"Group: {groupName ?? groupId.Value.ToString()}");
        }
        if (tier.HasValue) scopeParts.Add($"Tier: {tier.Value}");
        if (!string.IsNullOrWhiteSpace(team)) scopeParts.Add($"Team: {team.Trim()}");
        var scopeLabel = scopeParts.Count == 0 ? "Entire Organization" : string.Join(" · ", scopeParts);

        var fmt = (format ?? "html").Trim().ToLowerInvariant();
        var dateStamp = overview.GeneratedAt.ToString("yyyy-MM-dd");

        return fmt switch
        {
            "html" => Results.Content(
                ComplianceReportBuilder.BuildExecutiveHtml(overview, scopeLabel),
                contentType: "text/html; charset=utf-8"),

            "markdown" or "md" => Results.File(
                Encoding.UTF8.GetBytes(ComplianceReportBuilder.BuildExecutiveMarkdown(overview, scopeLabel)),
                contentType: "text/markdown; charset=utf-8",
                fileDownloadName: $"tromba-executive-report-{dateStamp}.md"),

            "json" => TypedResults.Ok(overview),

            _ => TypedResults.ValidationProblem(new Dictionary<string, string[]>
            {
                ["format"] = ["Unsupported format. Expected: html, markdown, or json."]
            })
        };
    }

    private static async Task<IResult> ExportFindingsAsync(
        [FromQuery] FindingStatus? status,
        [FromQuery] FindingSeverity? severity,
        [FromQuery] bool? isKev,
        [FromQuery] Guid? groupId,
        [FromQuery] string? team,
        [FromQuery] ProjectCriticalityTier? tier,
        [FromQuery] Guid? projectId,
        [FromQuery] string? format,
        TrombaDbContext db,
        CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        var query = db.Findings
            .AsNoTracking()
            .Where(f => !f.Project.IsArchived);

        if (status.HasValue) query = query.Where(f => f.Status == status.Value);
        if (severity.HasValue) query = query.Where(f => f.Severity == severity.Value);
        if (isKev.HasValue) query = query.Where(f => f.IsKev == isKev.Value);
        if (groupId.HasValue) query = query.Where(f => f.Project.GroupId == groupId.Value);
        if (tier.HasValue) query = query.Where(f => f.Project.CriticalityTier == tier.Value);
        if (projectId.HasValue) query = query.Where(f => f.ProjectId == projectId.Value);
        if (!string.IsNullOrWhiteSpace(team))
        {
            var pattern = $"%{team.Trim()}%";
            query = query.Where(f => f.Project.OwnerTeam != null && EF.Functions.ILike(f.Project.OwnerTeam, pattern));
        }

        var rows = await query
            .OrderByDescending(f => f.IsKev)
            .ThenByDescending(f =>
                f.Severity == FindingSeverity.Critical ? 5 :
                f.Severity == FindingSeverity.High ? 4 :
                f.Severity == FindingSeverity.Medium ? 3 :
                f.Severity == FindingSeverity.Low ? 2 : 1)
            .ThenBy(f => f.FirstSeenAt)
            .Select(f => new
            {
                f.Id,
                f.ProjectId,
                ProjectSlug = f.Project.Slug,
                ProjectName = f.Project.Name,
                ProjectCriticalityTier = f.Project.CriticalityTier,
                ProjectGroupName = f.Project.Group != null ? f.Project.Group.Name : null,
                ProjectOwnerTeam = f.Project.OwnerTeam,
                f.PackageId,
                f.Package.Ecosystem,
                PackageName = f.Package.Name,
                PackageVersion = f.Package.Version,
                PackageLicense = EffectiveLicense.Resolve(null, f.Package.License, f.Package.IdentifiedLicense),
                f.Type,
                f.ExternalId,
                f.Severity,
                f.FixedVersion,
                f.EpssScore,
                f.IsKev,
                f.Status,
                f.Reachability,
                f.FirstSeenAt,
                f.LastSeenAt,
                f.WorkItemId,
            })
            .ToListAsync(ct);

        var policies = await SlaHistory.LoadAsync(db, ct, rows.Select(f => f.Id).ToArray());
        var items = rows.Select(r =>
        {
            var sla = policies.Evaluate(r.Id, r.ProjectId, r.ProjectCriticalityTier, r.Severity, r.IsKev,
                r.Reachability, r.Status, r.FirstSeenAt, now);
            return new GlobalFindingListItem(
                Id: r.Id,
                ProjectId: r.ProjectId,
                ProjectSlug: r.ProjectSlug,
                ProjectName: r.ProjectName,
                ProjectCriticalityTier: r.ProjectCriticalityTier,
                ProjectGroupName: r.ProjectGroupName,
                ProjectOwnerTeam: r.ProjectOwnerTeam,
                PackageId: r.PackageId,
                Ecosystem: r.Ecosystem,
                PackageName: r.PackageName,
                PackageVersion: r.PackageVersion,
                PackageLicense: r.PackageLicense,
                Type: r.Type,
                ExternalId: r.ExternalId,
                Severity: r.Severity,
                FixedVersion: r.FixedVersion,
                EpssScore: r.EpssScore,
                IsKev: r.IsKev,
                Status: r.Status,
                FirstSeenAt: r.FirstSeenAt,
                LastSeenAt: r.LastSeenAt,
                WorkItemId: r.WorkItemId,
                SlaDueAt: sla?.DueAt,
                IsOverdueSla: sla?.Status == SlaStatus.Breached,
                AgeDays: Math.Max(0, (int)Math.Floor((now - r.FirstSeenAt).TotalDays)),
                Sla: sla);
        }).ToList();

        var fmt = (format ?? "csv").Trim().ToLowerInvariant();
        var dateStamp = now.ToString("yyyy-MM-dd");

        return fmt switch
        {
            "csv" => Results.File(
                Encoding.UTF8.GetBytes(ComplianceReportBuilder.BuildFindingsCsv(items)),
                contentType: "text/csv; charset=utf-8",
                fileDownloadName: $"tromba-findings-{dateStamp}.csv"),

            "sarif" => Results.File(
                Encoding.UTF8.GetBytes(ComplianceReportBuilder.BuildFindingsSarif(items,
                    await SarifParts.LoadPathsAsync(db, items.Select(i => i.Id).ToArray(), ct))),
                contentType: "application/sarif+json; charset=utf-8",
                fileDownloadName: $"tromba-findings-{dateStamp}.sarif"),

            "json" => TypedResults.Ok(items),

            _ => TypedResults.ValidationProblem(new Dictionary<string, string[]>
            {
                ["format"] = ["Unsupported format. Expected: csv, sarif, or json."]
            })
        };
    }

    private static async Task<IResult> ExportSuppressionsRegisterAsync(
        [FromQuery] Guid? projectId,
        [FromQuery] SuppressionStatus? status,
        [FromQuery] string? format,
        TrombaDbContext db,
        CancellationToken ct)
    {
        var query = db.Suppressions
            .AsNoTracking()
            .Include(s => s.Project)
            .AsQueryable();

        if (projectId.HasValue)
        {
            query = query.Where(s => s.ProjectId == projectId.Value || s.ProjectId == null);
        }

        if (status.HasValue)
        {
            query = query.Where(s => s.Status == status.Value);
        }

        var suppressions = await query
            .OrderByDescending(s => s.ExpiresAt)
            .ToListAsync(ct);

        var now = DateTimeOffset.UtcNow;
        var evaluations = await SuppressionRuleEvaluator.EvaluateAsync(db, suppressions, now, ct);
        var rows = suppressions
            .Select(s => new SuppressionRegisterRow(
                s.Id,
                s.Project != null ? s.Project.Slug : "Global",
                s.TargetType,
                s.TargetValue,
                s.ReasonType,
                s.Justification,
                s.Status,
                s.Requester,
                s.ReviewedBy,
                s.ReviewedAt,
                s.ReviewComment,
                s.ExpiresAt,
                evaluations.GetValueOrDefault(s.Id)))
            .ToList();

        var fmt = (format ?? "html").Trim().ToLowerInvariant();
        var dateStamp = now.ToString("yyyy-MM-dd");

        return fmt switch
        {
            "csv" => Results.File(
                Encoding.UTF8.GetBytes(ComplianceReportBuilder.BuildSuppressionsRegisterCsv(rows)),
                contentType: "text/csv; charset=utf-8",
                fileDownloadName: $"tromba-risk-acceptance-register-{dateStamp}.csv"),

            "html" => Results.Content(
                ComplianceReportBuilder.BuildSuppressionsRegisterHtml(rows, now),
                contentType: "text/html; charset=utf-8"),

            _ => TypedResults.ValidationProblem(new Dictionary<string, string[]>
            {
                ["format"] = ["Unsupported format. Expected: html or csv."]
            })
        };
    }
}
