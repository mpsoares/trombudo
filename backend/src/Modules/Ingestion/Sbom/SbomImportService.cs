using System.Diagnostics;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;
using TrombaPortal.Infrastructure.Observability;
using TrombaPortal.Modules.Ingestion.Contracts;
using TrombaPortal.Modules.Ingestion.Services;

namespace TrombaPortal.Modules.Ingestion.Sbom;

public sealed record SbomImportCommand(
    ReadOnlyMemory<byte> FileBytes,
    string? RawFileName,
    Guid? TargetProjectId,
    string? ProjectSlug,
    string? ProjectName,
    string? DefaultBranch,
    string? RepositoryUrl,
    string? Branch,
    string? CommitSha,
    DateTimeOffset? ScannedAt,
    bool CreateProject,
    Guid? ScopedProjectId,
    Guid? ApiKeyId,
    string Actor,
    string? ProductVersion = null);

public sealed class SbomImportResult
{
    public SbomImportResponse? Response { get; private init; }
    public Dictionary<string, string[]>? ValidationErrors { get; private init; }
    public string? ErrorCode { get; private init; }
    public string? ErrorTitle { get; private init; }
    public string? ErrorDetail { get; private init; }
    public int StatusCode { get; private init; }
    public string? MissingProjectSlug { get; private init; }

    public static SbomImportResult Succeeded(SbomImportResponse response) =>
        new() { Response = response, StatusCode = 201 };

    public static SbomImportResult ValidationFailed(Dictionary<string, string[]> errors) =>
        new() { ValidationErrors = errors, StatusCode = 400 };

    public static SbomImportResult Problem(int statusCode, string title, string detail, string? code = null, string? missingProjectSlug = null) =>
        new()
        {
            StatusCode = statusCode,
            ErrorTitle = title,
            ErrorDetail = detail,
            ErrorCode = code,
            MissingProjectSlug = missingProjectSlug
        };
}

public sealed class SbomImportService(
    ScanIngestionService ingestionService,
    IOptions<SbomImportOptions> options,
    ILogger<SbomImportService> logger,
    IActiveScanNotifier? activeScanNotifier = null,
    ILicenseEvaluationNotifier? licenseEvaluationNotifier = null)
{
    public async Task<SbomImportResult> ImportAsync(SbomImportCommand command, CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        var maxComponents = Math.Max(1, options.Value.MaxComponents);

        var parsedResult = SbomParser.Parse(command.FileBytes, maxComponents);
        if (parsedResult.Error is { } parseError)
        {
            TrombaTelemetry.RecordIngestFailure(parseError.Code, "sbom");
            TrombaTelemetry.RecordIngestDuration(sw.Elapsed.TotalMilliseconds, "validation_error", "sbom");
            logger.LogInformation("SBOM import rejected ({Code})", parseError.Code);
            return SbomImportResult.Problem(
                parseError.StatusCode,
                MapErrorTitle(parseError.Code),
                parseError.Detail,
                parseError.Code);
        }

        var sbom = parsedResult.Sbom!;
        var fileName = SanitizeFileName(command.RawFileName);
        var commitSha = string.IsNullOrWhiteSpace(command.CommitSha)
            ? $"sbom-{sbom.Sha256[..12]}"
            : command.CommitSha.Trim();

        var request = new CreateScanRequest(
            ProjectSlug: command.ProjectSlug ?? string.Empty,
            ProjectName: command.ProjectName,
            DefaultBranch: command.DefaultBranch,
            RepositoryUrl: command.RepositoryUrl,
            Branch: command.Branch ?? string.Empty,
            CommitSha: commitSha,
            Source: ScanSource.SbomImport,
            ScannedAt: command.ScannedAt,
            Packages: sbom.Packages,
            Findings: [],
            CreateProject: command.CreateProject);

        var metadata = new SbomScanMetadata(
            Format: sbom.Format,
            SpecVersion: sbom.SpecVersion,
            Sha256: sbom.Sha256,
            FileName: fileName,
            Generator: sbom.Generator,
            DocumentTimestamp: sbom.DocumentTimestamp,
            Components: sbom.TotalComponents,
            Imported: sbom.ImportedCount,
            Skipped: sbom.Skipped,
            ProductVersion: command.ProductVersion);

        var ingestResult = await ingestionService.IngestAsync(
            request: request,
            scopedProjectId: command.ScopedProjectId,
            apiKeyId: command.ApiKeyId,
            actor: command.Actor,
            ct: ct,
            readNotes: null,
            findingsMode: FindingsMode.InventoryOnly,
            sbomMetadata: metadata,
            allowImplicitProjectCreation: false,
            projectCreatedSource: "sbom-import",
            targetProjectId: command.TargetProjectId);

        if (ingestResult.ValidationErrors is not null)
        {
            TrombaTelemetry.RecordIngestFailure("validation", "sbom");
            TrombaTelemetry.RecordIngestDuration(sw.Elapsed.TotalMilliseconds, "validation_error", "sbom");
            return SbomImportResult.ValidationFailed(ingestResult.ValidationErrors);
        }

        if (ingestResult.ForbiddenDetail is not null)
        {
            TrombaTelemetry.RecordIngestDuration(sw.Elapsed.TotalMilliseconds, "failed", "sbom");
            return SbomImportResult.Problem(403, "Forbidden", ingestResult.ForbiddenDetail);
        }

        if (ingestResult.MissingProjectId is { } missingId)
        {
            TrombaTelemetry.RecordIngestFailure("project_not_found", "sbom");
            TrombaTelemetry.RecordIngestDuration(sw.Elapsed.TotalMilliseconds, "validation_error", "sbom");
            return SbomImportResult.Problem(404, "Project not found", $"Project '{missingId}' was not found.", "project_not_found");
        }

        if (ingestResult.MissingProjectSlug is { } missingSlug)
        {
            TrombaTelemetry.RecordIngestFailure("project_not_found", "sbom");
            TrombaTelemetry.RecordIngestDuration(sw.Elapsed.TotalMilliseconds, "validation_error", "sbom");
            return SbomImportResult.Problem(
                404,
                "Project not found",
                $"Project '{missingSlug}' does not exist. Create it in the portal (Admin > Projects, or POST /api/v1/projects) or upload with createProject=true (tromba --portal-create-project) using a global API key.",
                "project_not_found",
                missingSlug);
        }

        if (ingestResult.ArchivedProject)
        {
            TrombaTelemetry.RecordIngestDuration(sw.Elapsed.TotalMilliseconds, "failed", "sbom");
            return SbomImportResult.Problem(409, "Project archived", "Archived projects cannot accept SBOM imports.");
        }

        if (ingestResult.ComponentTracked)
        {
            TrombaTelemetry.RecordIngestDuration(sw.Elapsed.TotalMilliseconds, "failed", "sbom");
            return SbomImportResult.Problem(
                409,
                "Component-tracked project",
                "This project is tracked by component from Tromba CLI scans. An SBOM import would not move its baseline; import into a separate project or remove the components first.",
                "component_tracked_project");
        }

        if (ingestResult.ProjectConflict)
        {
            TrombaTelemetry.RecordIngestDuration(sw.Elapsed.TotalMilliseconds, "failed", "sbom");
            return SbomImportResult.Problem(409, "Duplicate project", "A project with this slug was created concurrently; retry the request.");
        }

        var scanResponse = ingestResult.Response!;
        var warnings = new List<string>(sbom.Warnings);
        if (scanResponse.Warnings is { Count: > 0 })
        {
            warnings.AddRange(scanResponse.Warnings);
        }

        var vulnerabilityMatchQueued = false;
        if (scanResponse.DefaultBranchUpdated)
        {
            vulnerabilityMatchQueued = activeScanNotifier?.Requested("SbomImport") ?? false;
            licenseEvaluationNotifier?.Requested("SbomImport");
            if (!vulnerabilityMatchQueued)
            {
                warnings.Add("The vulnerability match was not queued (ActiveScan disabled or busy); findings appear after the next scheduled ActiveScan run.");
            }
        }

        TrombaTelemetry.RecordIngestDuration(sw.Elapsed.TotalMilliseconds, "succeeded", "sbom");
        if (warnings.Count > 0)
        {
            TrombaTelemetry.RecordIngestWarnings(warnings.Count, "sbom");
        }

        logger.LogInformation(
            "SBOM import {ScanId} for {Slug}: {Format} {SpecVersion}, {Imported}/{Components} imported, baseline moved {BaselineMoved}",
            scanResponse.ScanId,
            scanResponse.ProjectSlug,
            sbom.Format,
            sbom.SpecVersion,
            sbom.ImportedCount,
            sbom.TotalComponents,
            scanResponse.DefaultBranchUpdated);

        var response = new SbomImportResponse(
            ScanId: scanResponse.ScanId,
            ProjectId: scanResponse.ProjectId,
            ProjectSlug: scanResponse.ProjectSlug,
            ProjectCreated: scanResponse.ProjectCreated,
            Branch: scanResponse.Branch,
            CommitSha: scanResponse.CommitSha,
            ScannedAt: scanResponse.ScannedAt,
            BaselineMoved: scanResponse.DefaultBranchUpdated,
            Format: new SbomImportFormatInfo(
                sbom.Format,
                sbom.SpecVersion,
                sbom.Sha256,
                fileName,
                sbom.Generator),
            Counts: new SbomImportCounts(
                sbom.TotalComponents,
                sbom.ImportedCount,
                sbom.DirectCount,
                sbom.TransitiveCount,
                sbom.DuplicateCount,
                sbom.Skipped),
            ResolvedFindings: scanResponse.Summary.ResolvedFindings,
            VulnerabilityMatchQueued: vulnerabilityMatchQueued,
            Warnings: warnings);

        return SbomImportResult.Succeeded(response);
    }

    public static string? SanitizeFileName(string? rawFileName)
    {
        if (string.IsNullOrWhiteSpace(rawFileName))
        {
            return null;
        }

        var lastSep = rawFileName.LastIndexOfAny(['/', '\\']);
        var segment = lastSep >= 0 ? rawFileName[(lastSep + 1)..] : rawFileName;

        var cleaned = new string(segment.Where(c => !char.IsControl(c)).ToArray()).Trim();
        if (cleaned.Length == 0)
        {
            return null;
        }

        return cleaned.Length <= 255 ? cleaned : cleaned[..255];
    }

    private static string MapErrorTitle(string code) => code switch
    {
        "sbom_unsupported_format" => "Unsupported SBOM format",
        "sbom_invalid" => "Invalid SBOM JSON",
        "sbom_too_large" => "SBOM file too large",
        "sbom_too_many_components" => "Too many SBOM components",
        "sbom_empty" => "No importable packages",
        _ => "SBOM import error"
    };
}
