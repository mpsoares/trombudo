using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Integrations.Services;

namespace TrombaPortal.Modules.Scanning.Reviews;

internal static partial class ReviewEndpoints
{
    internal static void MapAiReviews(this IEndpointRouteBuilder endpoints)
    {
        var pipeline = endpoints.MapGroup("/api/v1/projects/{slug}/pr-reviews").WithTags("AI reviews").RequireAuthorization(AuthPolicies.RequirePipeline);
        pipeline.MapGet("/config", (string slug, ClaimsPrincipal user, ReviewAdmission service, CancellationToken ct) =>
                service.HandleAsync(slug, user, null, ct))
            .WithName("GetPrReviewConfig").Produces<ReviewConfig>().ProducesProblem(403).ProducesProblem(404);
        pipeline.MapPost("", (string slug, ClaimsPrincipal user, SubmitPrReviewRequest body, ReviewAdmission service, CancellationToken ct) =>
                service.HandleAsync(slug, user, body, ct))
            .WithName("SubmitPrReview").Produces<SubmitPrReviewResponse>(202).Produces<SubmitPrReviewResponse>()
            .ProducesValidationProblem().ProducesProblem(403).ProducesProblem(404).ProducesProblem(429);

        var admin = endpoints.MapGroup("/api/v1/admin/ai-review").WithTags("AI reviews").RequireAuthorization(AuthPolicies.RequireAdmin);
        admin.MapGet("/usage", ReviewUsage.GetAsync).WithName("GetAiReviewUsage");
        admin.MapGet("/settings", async (TrombaDbContext db, CancellationToken ct) =>
            AiReviewSettingsResponse.From(await Global(db, ct))).WithName("GetAiReviewSettings");
        admin.MapPut("/settings", SaveGlobal).Produces<AiReviewSettingsResponse>().ProducesValidationProblem().WithName("UpdateAiReviewSettings");
        admin.MapPost("/test-connection", Probe).Produces<ConnectionResult>().ProducesValidationProblem().WithName("TestAiReviewConnection");
        admin.MapPost("/purge-snippets", Purge).WithName("PurgeAiReviewSnippets");

        var projects = endpoints.MapGroup("/api/v1/projects/{id:guid}").WithTags("AI reviews");
        var guidance = projects.MapGroup("/ai-review/guidance").RequireAuthorization(AuthPolicies.RequireAiReviewTriage);
        guidance.MapGet("", GetGuidance).Produces<ReviewGuidanceState>().ProducesProblem(404).WithName("GetReviewGuidance");
        guidance.MapPost("", ProposeGuidance).Produces<ProjectAiReviewGuidance>().ProducesValidationProblem()
            .ProducesProblem(404).ProducesProblem(409).WithName("ProposeReviewGuidance");
        guidance.MapPost("/{version:int}/decision", DecideGuidance).RequireAuthorization(AuthPolicies.RequireAppSecAuditor)
            .Produces<ProjectAiReviewGuidance>().ProducesValidationProblem().ProducesProblem(403)
            .ProducesProblem(404).ProducesProblem(409).WithName("DecideReviewGuidance");
        projects.MapGet("/ai-review/settings", GetProject).RequireAuthorization(AuthPolicies.RequireDev)
            .Produces<ProjectAiReviewSettingsResponse>().ProducesProblem(404).WithName("GetProjectAiReviewSettings");
        projects.MapPut("/ai-review/settings", SaveProject).RequireAuthorization(AuthPolicies.RequireAdmin)
            .Produces<ProjectAiReviewSettingsResponse>().ProducesValidationProblem().ProducesProblem(404).WithName("UpdateProjectAiReviewSettings");
        projects.MapGet("/ai-reviews", List).RequireAuthorization(AuthPolicies.RequireDev)
            .Produces<ReviewPage>().ProducesProblem(404).WithName("ListProjectAiReviews");
        endpoints.MapGet("/api/v1/ai-reviews/{reviewId:guid}", Detail).WithTags("AI reviews")
            .RequireAuthorization(AuthPolicies.RequireDev).Produces<ReviewDetail>().ProducesProblem(404).WithName("GetAiReview");

        endpoints.MapGet("/api/v1/ai-reviews/{reviewId:guid}/guidance", GetAppliedGuidance).WithTags("AI reviews")
            .RequireAuthorization(AuthPolicies.RequireAiReviewTriage).Produces<AppliedReviewGuidance>()
            .ProducesProblem(404).WithName("GetAppliedReviewGuidance");
        var triage = endpoints.MapGroup("/api/v1/ai-reviews/findings").WithTags("AI reviews")
            .RequireAuthorization(AuthPolicies.RequireAiReviewTriage);
        triage.MapGet("", ReviewTriage.ListQueueAsync)
            .Produces<AiReviewFindingsQueueResponse>().WithName("ListAiReviewFindings");
        triage.MapPatch("/{findingId:guid}", ReviewTriage.TriageAsync)
            .Produces<AiReviewFindingQueueItem>().ProducesValidationProblem().ProducesProblem(403).ProducesProblem(404).WithName("TriageAiReviewFinding");
        triage.MapPost("/{findingId:guid}/work-item", ReviewTriage.QueueWorkItemAsync)
            .Produces<QueueAiReviewWorkItemResponse>(202).ProducesProblem(400).ProducesProblem(404).ProducesProblem(409)
            .WithName("QueueAiReviewFindingWorkItem");
        endpoints.MapAiReviewBenchmarks();
    }

    private static async Task<AiReviewSettings> Global(TrombaDbContext db, CancellationToken ct) =>
        await db.Set<AiReviewSettings>().FindAsync([1], ct) ?? new();

    private static IResult Invalid(string field, string reason = "Invalid value or limit exceeded.") =>
        Results.ValidationProblem(new Dictionary<string, string[]> { [field] = [reason] });

    private static bool ValidKey(string? key) => key == null ||
        key.Length is > 0 and <= 4096 && key.All(c => c is >= '!' and <= '~');

    private static bool ValidProvider(string? model, string? header, string? version, string? parameter, decimal? temperature) =>
        model is { Length: <= 120 } && !string.IsNullOrWhiteSpace(model) && !model.Any(char.IsControl) &&
        AiReviewOptions.ValidHeader(header) && version is not { Length: > 40 } && version?.Any(char.IsControl) != true &&
        parameter is "max_tokens" or "max_completion_tokens" && temperature is not (< 0 or > 2);

    private static string Actor(ClaimsPrincipal user) =>
        ReviewText.Cap(user.Identity?.Name ?? user.FindFirstValue(ClaimTypes.NameIdentifier) ?? "unknown", 200);

    private static void Audit(TrombaDbContext db, ClaimsPrincipal user, string action, string id, object details) =>
        db.Add(new AuditLog
        {
            Id = Guid.NewGuid(), Actor = Actor(user), Action = action, EntityType = action.Split('.')[0],
            EntityId = id, Timestamp = DateTimeOffset.UtcNow, DetailsJson = JsonSerializer.Serialize(details)
        });

    private static string[] Changes(TrombaDbContext db, object settings) =>
        db.Entry(settings).Properties.Where(p => p.Metadata.Name is not ("ApiKeyProtected" or "UpdatedAt" or "UpdatedBy")
            && (p.IsModified || p.EntityEntry.State == EntityState.Added)).Select(p => p.Metadata.Name).ToArray();

    private static async Task<IResult> SaveGlobal(UpdateAiReviewSettings body, ClaimsPrincipal user, TrombaDbContext db,
        ReviewQueue queue, AiReviewOptions options, ProviderCredentials keys, CancellationToken ct)
    {
        using var lease = await queue.EnterAsync(ct);
        var settings = await Global(db, ct);
        var url = options.Normalize(body.BaseUrl);
        if (url == null && (body.BaseUrl != null || body.Enabled || body.ApiKey != null)) return Invalid("baseUrl");
        if (!ValidProvider(body.Model ?? (body.Enabled ? null : "disabled"), body.AuthHeaderName,
                body.ApiVersionQuery, body.OutputTokenParameter, body.Temperature)) return Invalid("provider");
        if (body.SnippetRetentionMode is not ("MetadataOnly" or "FlaggedSnippets") || body.SnippetRetentionDays is < 1 or > 365)
            return Invalid("snippetRetention");
        if (body.MonthlyTokenLimit < 1 || body.MaxDiffBytes is < 1 or > 1048576 ||
            body.MaxFilesPerReview is < 1 or > 500 || body.MaxOutputTokens is < 1 or > 128000 ||
            body.MaxContextBytes is < 1 or > 262144 || body.MaxContextEntries is < 1 or > 50 ||
            body.InputCostPerMillionUsd is < 0 or > 999999.9999m || body.OutputCostPerMillionUsd is < 0 or > 999999.9999m ||
            body.CustomOrgGuidance is { Length: > 2000 } || body.CustomOrgGuidance?.Contains('\0') == true)
            return Invalid("limits");
        var aiFixModel = string.IsNullOrWhiteSpace(body.AiFixModel) ? null : body.AiFixModel.Trim();
        if (aiFixModel is { Length: > 120 } || aiFixModel?.Any(char.IsControl) == true ||
            body.AiFixMonthlyTokenLimit is < 0 ||
            body.AiFixMaxOutputTokens is < 256 or > 32000 ||
            body.AiFixMaxPatchFiles is < 1 or > 25 ||
            body.AiFixMaxPayloadBytes is < 4096 or > 262144)
            return Invalid("aiFix");
        if (!ValidKey(body.ApiKey) || body.ClearApiKey && body.ApiKey != null) return Invalid("apiKey");
        if (settings.BaseUrl != null && settings.BaseUrl != url && body.ApiKey == null && !body.ClearApiKey)
            return Invalid("apiKey", "Supply a new key or explicitly clear the previous key when changing the base URL.");
        if (db.Entry(settings).State == EntityState.Detached) db.Add(settings);
        if (settings.CustomOrgGuidance != body.CustomOrgGuidance) settings.OrgGuidanceVersion++;
        settings.Enabled = body.Enabled;
        settings.BaseUrl = url;
        settings.AuthHeaderName = body.AuthHeaderName;
        settings.ApiVersionQuery = body.ApiVersionQuery;
        settings.Model = body.Model;
        settings.SnippetRetentionMode = body.SnippetRetentionMode;
        settings.SnippetRetentionDays = body.SnippetRetentionDays;
        settings.MonthlyTokenLimit = body.MonthlyTokenLimit;
        settings.InputCostPerMillionUsd = body.InputCostPerMillionUsd;
        settings.OutputCostPerMillionUsd = body.OutputCostPerMillionUsd;
        settings.MaxDiffBytes = body.MaxDiffBytes;
        settings.MaxFilesPerReview = body.MaxFilesPerReview;
        settings.MaxOutputTokens = body.MaxOutputTokens;
        settings.OutputTokenParameter = body.OutputTokenParameter;
        settings.Temperature = body.Temperature;
        settings.CustomOrgGuidance = body.CustomOrgGuidance;
        settings.AllowCodeContext = body.AllowCodeContext;
        settings.MaxContextBytes = body.MaxContextBytes;
        settings.MaxContextEntries = body.MaxContextEntries;
        if (body.AiFixMonthlyTokenLimit.HasValue) settings.AiFixMonthlyTokenLimit = body.AiFixMonthlyTokenLimit.Value;
        if (body.AiFixModel is not null) settings.AiFixModel = aiFixModel;
        if (body.AiFixMaxOutputTokens.HasValue) settings.AiFixMaxOutputTokens = body.AiFixMaxOutputTokens.Value;
        if (body.AiFixMaxPatchFiles.HasValue) settings.AiFixMaxPatchFiles = body.AiFixMaxPatchFiles.Value;
        if (body.AiFixMaxPayloadBytes.HasValue) settings.AiFixMaxPayloadBytes = body.AiFixMaxPayloadBytes.Value;
        if (body.ClearApiKey) settings.ApiKeyProtected = null;
        if (body.ApiKey != null) settings.ApiKeyProtected = keys.Protect(url!, body.ApiKey);
        settings.UpdatedBy = Actor(user);
        settings.UpdatedAt = DateTimeOffset.UtcNow;
        Audit(db, user, "AiReviewSettings.Updated", "1", new { changed = Changes(db, settings), credentialChanged = body.ClearApiKey || body.ApiKey != null });
        await db.SaveChangesAsync(ct);
        return Results.Ok(AiReviewSettingsResponse.From(settings));
    }

    private static async Task<IResult> Probe(ConnectionRequest? body, TrombaDbContext db, ProviderCredentials keys,
        AiReviewOptions options, ReviewProvider provider, CancellationToken ct)
    {
        body ??= new();
        var settings = await db.Set<AiReviewSettings>().AsNoTracking().SingleOrDefaultAsync(x => x.Id == 1, ct) ?? new();
        var url = options.Normalize(body.BaseUrl ?? settings.BaseUrl);
        if (url == null) return Invalid("baseUrl");
        if (!ValidKey(body.ApiKey) || url != settings.BaseUrl && body.ApiKey == null)
            return Invalid("apiKey", "A different base URL needs its own key.");
        settings.BaseUrl = url;
        if (body.ApiKey != null) settings.ApiKeyProtected = keys.Protect(url, body.ApiKey);
        settings.Model = body.Model ?? settings.Model;
        settings.AuthHeaderName = body.AuthHeaderName ?? settings.AuthHeaderName;
        settings.ApiVersionQuery = body.ApiVersionQuery ?? settings.ApiVersionQuery;
        settings.OutputTokenParameter = body.OutputTokenParameter ?? settings.OutputTokenParameter;
        if (body.BaseUrl != null || body.Temperature != null) settings.Temperature = body.Temperature;
        if (!ValidProvider(settings.Model, settings.AuthHeaderName, settings.ApiVersionQuery, settings.OutputTokenParameter, settings.Temperature))
            return Invalid("provider");
        var result = await provider.SendAsync(settings, "Respond with a JSON object.", "Return {}.", true, ct);
        db.Add(result.Usage(settings));
        await db.SaveChangesAsync(ct);
        return Results.Ok(new ConnectionResult(result.Error == null, result.Duration, settings.Model, result.Error));
    }

    private static async Task<PurgeResponse> Purge(TrombaDbContext db, ClaimsPrincipal user, ReviewFindings findings,
        ReviewQueue queue, BenchmarkPreviews previews, CancellationToken ct)
    {
        using var lease = await queue.EnterAsync(ct);
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        previews.Clear();
        var result = new PurgeResponse(await findings.PurgeAsync(true, ct));
        Audit(db, user, "AiReviewSettings.ContentPurged", "1", result);
        await db.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);
        return result;
    }

    private static async Task<IResult> GetProject(Guid id, TrombaDbContext db, CancellationToken ct)
    {
        if (!await db.Projects.AnyAsync(p => p.Id == id, ct)) return Results.Problem(statusCode: 404);
        var settings = await db.Set<ProjectAiReviewSettings>().FindAsync([id], ct) ?? new() { ProjectId = id };
        var provider = (await IntegrationRouting.CurrentAsync(db, ct)).Provider;
        var binding = await db.GitHubProjectBindings.AsNoTracking().SingleOrDefaultAsync(b => b.ProjectId == id, ct);
        return Results.Ok(ProjectAiReviewSettingsResponse.From(settings, await Global(db, ct), provider, binding));
    }

    private static async Task<IResult> SaveProject(Guid id, UpdateProjectAiReviewSettings body, ClaimsPrincipal user,
        TrombaDbContext db, ReviewQueue queue, CancellationToken ct)
    {
        using var lease = await queue.EnterAsync(ct);
        if (!await db.Projects.AnyAsync(p => p.Id == id, ct)) return Results.Problem(statusCode: 404);
        var provider = (await IntegrationRouting.CurrentAsync(db, ct)).Provider;
        if (body.ScopeMode is not ("AllProdChanges" or "HotspotsAndDepsOnly")) return Invalid("scopeMode");
        if (body.MonthlyTokenLimit < 1 || body.DailyReviewLimit < 1 || body.MaxInlineComments is < 0 or > 100 ||
            body.MinInlineCommentSeverity is not ("Critical" or "High" or "Medium" or "Low" or "Info")) return Invalid("limits");
        if (body.AzureRepositoryId is { Length: > 200 } || body.AzureRepositoryProject is { Length: > 200 } ||
            body.AzureRepositoryId?.Any(char.IsControl) == true || body.AzureRepositoryProject?.Any(char.IsControl) == true ||
            provider == IntegrationProviders.AzureDevOps && body.PostPrComments
                && (string.IsNullOrWhiteSpace(body.AzureRepositoryId) || string.IsNullOrWhiteSpace(body.AzureRepositoryProject)))
            return Invalid("azureRepositoryId");
        if (provider == IntegrationProviders.None && body.PostPrComments)
            return Invalid("postPrComments", "Select a provider in Integrations first.");
        var binding = await db.GitHubProjectBindings.SingleOrDefaultAsync(b => b.ProjectId == id, ct);
        if (provider == IntegrationProviders.GitHub && body.PostPrComments != (binding?.PostPrComments == true))
        {
            if (IntegrationRouting.SourceTarget(binding) is not { } target)
                return Invalid("postPrComments", "Bind a GitHub repository to this project in Integrations first.");
            binding!.PostPrComments = body.PostPrComments;
            binding.Revision++;
            binding.UpdatedBy = Actor(user);
            binding.UpdatedAt = DateTimeOffset.UtcNow;
            Audit(db, user, "GitHub.BindingChanged", id.ToString(), new { projectId = id, target.RepositoryId, binding.PostPrComments });
        }
        var settings = await db.Set<ProjectAiReviewSettings>().FindAsync([id], ct);
        if (settings == null) db.Add(settings = new() { ProjectId = id });
        var azurePosting = settings.PostPrComments;
        db.Entry(settings).CurrentValues.SetValues(body);
        // The switch in the request belongs to the selected provider. The one of Azure DevOps survives for switching back.
        if (provider != IntegrationProviders.AzureDevOps) settings.PostPrComments = azurePosting;
        settings.AzureRepositoryProject = string.IsNullOrWhiteSpace(body.AzureRepositoryProject) ? null : body.AzureRepositoryProject.Trim();
        settings.AzureRepositoryId = string.IsNullOrWhiteSpace(body.AzureRepositoryId) ? null : body.AzureRepositoryId.Trim();
        settings.UpdatedBy = Actor(user);
        settings.UpdatedAt = DateTimeOffset.UtcNow;
        Audit(db, user, "ProjectAiReviewSettings.Updated", id.ToString(), new { changed = Changes(db, settings) });
        await db.SaveChangesAsync(ct);
        return Results.Ok(ProjectAiReviewSettingsResponse.From(settings, await Global(db, ct), provider, binding));
    }

    private static async Task<IResult> List(Guid id, int? page, int? pageSize, TrombaDbContext db, CancellationToken ct)
    {
        if (!await db.Projects.AnyAsync(p => p.Id == id, ct)) return Results.Problem(statusCode: 404);
        var size = Math.Clamp(pageSize ?? 20, 1, 100);
        var number = Math.Clamp(page ?? 1, 1, int.MaxValue / size);
        var reviews = db.Set<AiReview>().AsNoTracking().Where(r => r.ProjectId == id);
        var items = await reviews.OrderByDescending(r => r.RequestedAt).ThenBy(r => r.Id)
            .Skip((number - 1) * size).Take(size).ToArrayAsync(ct);
        await ReviewPrComments.PopulateStatusesAsync(db, items, ct);
        return Results.Ok(new ReviewPage(number, size, await reviews.CountAsync(ct), items));
    }

    private static async Task<IResult> Detail(Guid reviewId, ClaimsPrincipal user, IAuthorizationService auth,
        TrombaDbContext db, ReviewFindings findings, CancellationToken ct)
    {
        var review = await db.Set<AiReview>().FindAsync([reviewId], ct);
        if (review == null) return Results.Problem(statusCode: 404);
        await ReviewPrComments.PopulateStatusesAsync(db, [review], ct);
        var canReadContent = (await auth.AuthorizeAsync(user, AuthPolicies.RequireAiReviewTriage)).Succeeded;
        var allowed = (await Global(db, ct)).SnippetRetentionMode == "FlaggedSnippets" &&
            await db.Set<ProjectAiReviewSettings>().AnyAsync(p => p.ProjectId == review.ProjectId && p.StoreFlaggedSnippets, ct);
        var latest = await db.Set<AiReview>().Where(r => r.ProjectId == review.ProjectId && r.PullRequestKey == review.PullRequestKey &&
            (r.Status == "Completed" || r.Status == "CachedHit")).OrderByDescending(r => r.RequestedAt).Select(r => r.Id).FirstOrDefaultAsync(ct);
        var reported = await findings.ReportedAsync(reviewId, ct);
        var workItemStatuses = await ReviewTriage.LoadWorkItemStatusesAsync(db, reported, ct);
        return Results.Ok(new ReviewDetail(review, reported.Select(f =>
        {
            var hasContent = allowed && f.ContentExpiresAt > DateTimeOffset.UtcNow;
            if (!canReadContent || !hasContent) ReviewFindings.Clear(f);
            return new ReviewFindingResponse(f, hasContent, f.LastReviewId == latest, workItemStatuses.GetValueOrDefault(f.Id, "None"));
        }).ToArray()));
    }
}
