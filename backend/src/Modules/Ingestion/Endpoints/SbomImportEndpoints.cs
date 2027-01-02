using System.Globalization;
using System.Security.Claims;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Options;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Observability;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Ingestion.Contracts;
using TrombaPortal.Modules.Ingestion.Sbom;

namespace TrombaPortal.Modules.Ingestion.Endpoints;

internal static class SbomImportEndpoints
{
    private const long MultipartOverheadBytes = 65_536;

    // OpenAPI multipart schema descriptors (form is read manually via HttpRequest.ReadFormAsync).
    private sealed class ProjectSbomImportForm
    {
        public IFormFile File { get; init; } = null!;
        public string? Branch { get; init; }
        public string? CommitSha { get; init; }
        public DateTimeOffset? ScannedAt { get; init; }
    }

    private sealed class PipelineSbomImportForm
    {
        public IFormFile File { get; init; } = null!;
        public string ProjectSlug { get; init; } = string.Empty;
        public string Branch { get; init; } = string.Empty;
        public string CommitSha { get; init; } = string.Empty;
        public DateTimeOffset? ScannedAt { get; init; }
        public bool? CreateProject { get; init; }
        public string? ProjectName { get; init; }
        public string? DefaultBranch { get; init; }
        public string? RepositoryUrl { get; init; }
        public string? ProductVersion { get; init; }
    }

    public static IEndpointRouteBuilder MapSbomImportEndpoints(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapPost("/api/v1/projects/{id:guid}/sbom-imports", HandleAdminProjectImportAsync)
            .RequireAuthorization(AuthPolicies.RequireAdmin)
            .DisableAntiforgery()
            .WithName("ImportProjectSbom")
            .WithTags("Ingestion")
            .Accepts<ProjectSbomImportForm>("multipart/form-data")
            .Produces<SbomImportResponse>(StatusCodes.Status201Created)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .ProducesProblem(StatusCodes.Status404NotFound)
            .ProducesProblem(StatusCodes.Status409Conflict)
            .ProducesProblem(StatusCodes.Status413PayloadTooLarge)
            .ProducesProblem(StatusCodes.Status422UnprocessableEntity);

        endpoints.MapPost("/api/v1/sbom-imports", HandlePipelineImportAsync)
            .RequireAuthorization(AuthPolicies.RequireSbomIngest)
            .DisableAntiforgery()
            .WithName("ImportPipelineSbom")
            .WithTags("Ingestion")
            .Accepts<PipelineSbomImportForm>("multipart/form-data")
            .Produces<SbomImportResponse>(StatusCodes.Status201Created)
            .ProducesValidationProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .ProducesProblem(StatusCodes.Status404NotFound)
            .ProducesProblem(StatusCodes.Status409Conflict)
            .ProducesProblem(StatusCodes.Status413PayloadTooLarge)
            .ProducesProblem(StatusCodes.Status422UnprocessableEntity);

        return endpoints;
    }

    private static async Task<IResult> HandleAdminProjectImportAsync(
        Guid id,
        HttpRequest httpRequest,
        ClaimsPrincipal user,
        SbomImportService service,
        IOptions<SbomImportOptions> options,
        CancellationToken ct)
    {
        var maxFileBytes = Math.Max(1, options.Value.MaxFileBytes);
        var (form, fileBytes, fileName, earlyError) = await ReadMultipartAsync(httpRequest, maxFileBytes, ct);
        if (earlyError is not null)
        {
            return earlyError;
        }

        var errors = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        var branch = ReadOptionalField(form!, "branch");
        if (branch is not null && branch.Length > 200)
        {
            AddError(errors, "branch", "Branch must be 200 characters or fewer.");
        }

        var commitSha = ReadOptionalField(form!, "commitSha");
        if (commitSha is not null && commitSha.Length > 64)
        {
            AddError(errors, "commitSha", "CommitSha must be 64 characters or fewer.");
        }

        var scannedAt = ParseOptionalDateTimeOffset(form!, "scannedAt", errors);
        if (errors.Count > 0)
        {
            TrombaTelemetry.RecordIngestFailure("validation", "sbom");
            return Results.ValidationProblem(ToErrorDict(errors));
        }

        var actor = user.Identity?.Name ?? user.FindFirstValue(ClaimTypes.NameIdentifier) ?? "unknown";
        var result = await service.ImportAsync(new SbomImportCommand(
            FileBytes: fileBytes!,
            RawFileName: fileName,
            TargetProjectId: id,
            ProjectSlug: null,
            ProjectName: null,
            DefaultBranch: null,
            RepositoryUrl: null,
            Branch: branch,
            CommitSha: commitSha,
            ScannedAt: scannedAt,
            CreateProject: false,
            ScopedProjectId: null,
            ApiKeyId: null,
            Actor: actor), ct);

        return ToHttpResult(result);
    }

    private static async Task<IResult> HandlePipelineImportAsync(
        HttpRequest httpRequest,
        ClaimsPrincipal user,
        TrombaDbContext db,
        SbomImportService service,
        IOptions<SbomImportOptions> options,
        CancellationToken ct)
    {
        var maxFileBytes = Math.Max(1, options.Value.MaxFileBytes);
        var (form, fileBytes, fileName, earlyError) = await ReadMultipartAsync(httpRequest, maxFileBytes, ct);
        if (earlyError is not null)
        {
            return earlyError;
        }

        var errors = new Dictionary<string, List<string>>(StringComparer.Ordinal);

        var projectSlug = ReadOptionalField(form!, "projectSlug");
        if (string.IsNullOrWhiteSpace(projectSlug))
        {
            AddError(errors, "projectSlug", "projectSlug is required.");
        }
        else if (projectSlug.Length > 150)
        {
            AddError(errors, "projectSlug", "projectSlug must be 150 characters or fewer.");
        }

        var branch = ReadOptionalField(form!, "branch");
        if (string.IsNullOrWhiteSpace(branch))
        {
            AddError(errors, "branch", "branch is required.");
        }
        else if (branch.Length > 200)
        {
            AddError(errors, "branch", "branch must be 200 characters or fewer.");
        }

        var commitSha = ReadOptionalField(form!, "commitSha");
        if (string.IsNullOrWhiteSpace(commitSha))
        {
            AddError(errors, "commitSha", "commitSha is required.");
        }
        else if (commitSha.Length > 64)
        {
            AddError(errors, "commitSha", "commitSha must be 64 characters or fewer.");
        }

        var scannedAt = ParseOptionalDateTimeOffset(form!, "scannedAt", errors);

        var createProject = false;
        var rawCreate = ReadOptionalField(form!, "createProject");
        if (rawCreate is not null)
        {
            if (!bool.TryParse(rawCreate, out createProject))
            {
                AddError(errors, "createProject", "createProject must be true or false.");
            }
        }

        var projectName = ReadOptionalField(form!, "projectName");
        if (projectName is not null && projectName.Length > 200)
        {
            AddError(errors, "projectName", "projectName must be 200 characters or fewer.");
        }

        var defaultBranch = ReadOptionalField(form!, "defaultBranch");
        if (defaultBranch is not null && defaultBranch.Length > 200)
        {
            AddError(errors, "defaultBranch", "defaultBranch must be 200 characters or fewer.");
        }

        var repositoryUrl = ReadOptionalField(form!, "repositoryUrl");
        if (repositoryUrl is not null && repositoryUrl.Length > 500)
        {
            AddError(errors, "repositoryUrl", "repositoryUrl must be 500 characters or fewer.");
        }

        var productVersion = ReadOptionalField(form!, "productVersion");
        if (productVersion is not null && (productVersion.Length > 128 || productVersion.Any(char.IsControl)))
        {
            AddError(errors, "productVersion", "productVersion must be 128 characters or fewer, without control characters.");
        }

        if (errors.Count > 0)
        {
            TrombaTelemetry.RecordIngestFailure("validation", "sbom");
            return Results.ValidationProblem(ToErrorDict(errors));
        }

        Guid? scopedProjectId = null;
        var scopedClaim = user.FindFirstValue(AuthClaimTypes.ScopedProjectId);
        if (!string.IsNullOrWhiteSpace(scopedClaim) && Guid.TryParse(scopedClaim, out var parsedProjectId))
        {
            scopedProjectId = parsedProjectId;
        }

        if (user.IsInRole(AuthRoles.VendorIngest))
        {
            // The same answer whether another project exists or not, so that a vendor cannot look for names.
            if (createProject || !await db.Projects.AnyAsync(p =>
                    p.Id == scopedProjectId && p.Origin == ProjectOrigin.ThirdParty && p.Slug == projectSlug!.ToLower(), ct))
            {
                return Results.Problem(statusCode: StatusCodes.Status403Forbidden, title: "Forbidden",
                    detail: "This API key may only send SBOMs to its own vendor project.");
            }

            // A vendor supplies the packages. What the project is called and where it is belongs to its owner.
            (projectName, defaultBranch, repositoryUrl) = (null, null, null);
        }

        var apiKeyId = Guid.Parse(user.FindFirstValue(AuthClaimTypes.ApiKeyId)!);
        var actor = user.Identity?.Name ?? $"apikey:{apiKeyId}";

        var result = await service.ImportAsync(new SbomImportCommand(
            FileBytes: fileBytes!,
            RawFileName: fileName,
            TargetProjectId: null,
            ProjectSlug: projectSlug,
            ProjectName: projectName,
            DefaultBranch: defaultBranch,
            RepositoryUrl: repositoryUrl,
            Branch: branch,
            CommitSha: commitSha,
            ScannedAt: scannedAt,
            CreateProject: createProject,
            ScopedProjectId: scopedProjectId,
            ApiKeyId: apiKeyId,
            Actor: actor,
            ProductVersion: productVersion), ct);

        return ToHttpResult(result);
    }

    /// <summary>Reads a form whose files have at most <paramref name="maxFileBytes"/> together. The form is null when there is an error.</summary>
    internal static async Task<(IFormCollection? Form, IResult? Error)> ReadFormAsync(HttpRequest request, long maxFileBytes, int maxValueLength, CancellationToken ct)
    {
        if (!request.HasFormContentType)
        {
            TrombaTelemetry.RecordIngestFailure("validation", "sbom");
            return (null, Results.Problem(
                title: "Invalid content type",
                detail: "SBOM imports must be sent as multipart/form-data.",
                statusCode: StatusCodes.Status400BadRequest));
        }

        var multipartLimit = maxFileBytes + MultipartOverheadBytes;
        if (request.ContentLength is { } contentLen && contentLen > multipartLimit)
        {
            TrombaTelemetry.RecordIngestFailure("sbom_too_large", "sbom");
            return (null, TooLargeProblem(maxFileBytes));
        }

        // Allow request body size up to multipartLimit (and keep Kestrel cap consistent if lower).
        var maxBodyFeature = request.HttpContext.Features.Get<IHttpMaxRequestBodySizeFeature>();
        if (maxBodyFeature is { IsReadOnly: false })
        {
            maxBodyFeature.MaxRequestBodySize = multipartLimit;
        }

        try
        {
            return (await request.ReadFormAsync(new FormOptions
            {
                MultipartBodyLengthLimit = multipartLimit,
                ValueLengthLimit = maxValueLength,
                ValueCountLimit = 64
            }, ct), null);
        }
        catch (InvalidDataException ex) when (ex.Message.Contains("length limit", StringComparison.OrdinalIgnoreCase))
        {
            TrombaTelemetry.RecordIngestFailure("sbom_too_large", "sbom");
            return (null, TooLargeProblem(maxFileBytes));
        }
        catch (BadHttpRequestException ex) when (ex.StatusCode == StatusCodes.Status413PayloadTooLarge)
        {
            TrombaTelemetry.RecordIngestFailure("sbom_too_large", "sbom");
            return (null, TooLargeProblem(maxFileBytes));
        }
        catch (InvalidDataException ex)
        {
            TrombaTelemetry.RecordIngestFailure("validation", "sbom");
            return (null, Results.Problem(
                title: "Invalid multipart form",
                detail: ex.Message,
                statusCode: StatusCodes.Status400BadRequest));
        }
    }

    private static async Task<(IFormCollection? Form, byte[]? Bytes, string? FileName, IResult? Error)> ReadMultipartAsync(
        HttpRequest request,
        long maxFileBytes,
        CancellationToken ct)
    {
        var (form, error) = await ReadFormAsync(request, maxFileBytes, 4096, ct);
        if (form is null)
        {
            return (null, null, null, error);
        }

        var matchingFiles = form.Files
            .Where(f => string.Equals(f.Name, "file", StringComparison.OrdinalIgnoreCase))
            .ToList();

        if (matchingFiles.Count != 1 || form.Files.Count != 1)
        {
            TrombaTelemetry.RecordIngestFailure("validation", "sbom");
            return (null, null, null, Results.ValidationProblem(new Dictionary<string, string[]>
            {
                ["file"] = ["Exactly one 'file' part is required."]
            }));
        }

        var file = matchingFiles[0];
        if (file.Length > maxFileBytes)
        {
            TrombaTelemetry.RecordIngestFailure("sbom_too_large", "sbom");
            return (null, null, null, TooLargeProblem(maxFileBytes));
        }

        await using var stream = file.OpenReadStream();
        using var ms = new MemoryStream(file.Length > 0 ? (int)Math.Min(file.Length, maxFileBytes) : 4096);
        var buffer = new byte[81920];
        long totalRead = 0;
        while (true)
        {
            var read = await stream.ReadAsync(buffer, ct);
            if (read == 0) break;
            totalRead += read;
            if (totalRead > maxFileBytes)
            {
                TrombaTelemetry.RecordIngestFailure("sbom_too_large", "sbom");
                return (null, null, null, TooLargeProblem(maxFileBytes));
            }
            ms.Write(buffer, 0, read);
        }

        return (form, ms.ToArray(), file.FileName, null);
    }

    internal static IResult TooLargeProblem(long maxFileBytes) =>
        Results.Problem(
            title: "SBOM file too large",
            detail: $"The upload exceeds the maximum allowed size of {maxFileBytes} bytes.",
            statusCode: StatusCodes.Status413PayloadTooLarge,
            extensions: new Dictionary<string, object?> { ["code"] = "sbom_too_large" });

    private static IResult ToHttpResult(SbomImportResult result)
    {
        if (result.Response is not null)
        {
            return Results.Created($"/api/v1/projects/{result.Response.ProjectId}/scans", result.Response);
        }

        if (result.ValidationErrors is not null)
        {
            return Results.ValidationProblem(result.ValidationErrors);
        }

        var extensions = new Dictionary<string, object?>();
        if (result.ErrorCode is not null)
        {
            extensions["code"] = result.ErrorCode;
        }
        if (result.MissingProjectSlug is not null)
        {
            extensions["projectSlug"] = result.MissingProjectSlug;
        }

        return Results.Problem(
            title: result.ErrorTitle ?? "SBOM import failed",
            detail: result.ErrorDetail,
            statusCode: result.StatusCode,
            extensions: extensions.Count > 0 ? extensions : null);
    }

    private static string? ReadOptionalField(IFormCollection form, string key)
    {
        if (!form.TryGetValue(key, out var values) || values.Count == 0)
        {
            return null;
        }

        var raw = values[0]?.Trim();
        return string.IsNullOrEmpty(raw) ? null : raw;
    }

    private static DateTimeOffset? ParseOptionalDateTimeOffset(
        IFormCollection form,
        string key,
        Dictionary<string, List<string>> errors)
    {
        var raw = ReadOptionalField(form, key);
        if (raw is null) return null;

        if (!DateTimeOffset.TryParse(raw, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var parsed))
        {
            AddError(errors, key, $"{key} must be a valid ISO 8601 timestamp.");
            return null;
        }

        return parsed;
    }

    private static void AddError(Dictionary<string, List<string>> errors, string key, string message)
    {
        if (!errors.TryGetValue(key, out var list))
        {
            list = [];
            errors[key] = list;
        }
        list.Add(message);
    }

    private static Dictionary<string, string[]> ToErrorDict(Dictionary<string, List<string>> errors) =>
        errors.ToDictionary(kvp => kvp.Key, kvp => kvp.Value.ToArray(), StringComparer.Ordinal);
}
