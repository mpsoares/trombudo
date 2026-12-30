using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;

namespace TrombaPortal.Modules.Scanning.Reviews;

internal static class ReviewBenchmarkEndpoints
{
    internal static void MapAiReviewBenchmarks(this IEndpointRouteBuilder endpoints)
    {
        var group = endpoints.MapGroup("/api/v1/ai-reviews/benchmarks")
            .WithTags("AI review benchmarks")
            .RequireAuthorization(AuthPolicies.RequireAiReviewTriage);

        group.MapGet("/sets", ListSetsAsync)
            .Produces<BenchmarkSetSummary[]>()
            .WithName("ListAiBenchmarkSets");
        group.MapGet("/sets/{id:guid}", GetSetAsync)
            .Produces<BenchmarkSetDetail>()
            .ProducesProblem(404)
            .WithName("GetAiBenchmarkSet");
        group.MapPost("/sets", ProposeSetAsync)
            .Produces<BenchmarkSetDetail>(201)
            .ProducesValidationProblem()
            .ProducesProblem(409)
            .WithName("ProposeAiBenchmarkSet");
        group.MapPost("/sets/{id:guid}/decision", DecideSetAsync)
            .RequireAuthorization(AuthPolicies.RequireAppSecAuditor)
            .Produces<BenchmarkSetSummary>()
            .ProducesValidationProblem()
            .ProducesProblem(403)
            .ProducesProblem(404)
            .ProducesProblem(409)
            .WithName("DecideAiBenchmarkSet");

        group.MapGet("/runs", ListRunsAsync)
            .Produces<BenchmarkRunSummary[]>()
            .WithName("ListAiBenchmarkRuns");
        group.MapGet("/runs/{runId:guid}", GetRunAsync)
            .Produces<BenchmarkRunDetail>()
            .ProducesProblem(404)
            .WithName("GetAiBenchmarkRun");
        group.MapGet("/results/{id:guid}/preview", (Guid id, BenchmarkPreviews previews, HttpResponse response) =>
            {
                response.Headers.CacheControl = "no-store";
                return previews.Get(id) is { } preview ? Results.Ok(preview) : Results.Problem(statusCode: 404);
            })
            .RequireAuthorization(AuthPolicies.RequireAdmin)
            .Produces<BenchmarkPreview>()
            .ProducesProblem(404)
            .WithName("GetAiBenchmarkPreview");
        group.MapPost("/runs", StartRunAsync)
            .RequireAuthorization(AuthPolicies.RequireAdmin)
            .Produces<BenchmarkRunSummary>(202)
            .ProducesValidationProblem()
            .ProducesProblem(403)
            .ProducesProblem(404)
            .ProducesProblem(429)
            .WithName("StartAiBenchmarkRun");
    }

    private static string Actor(ClaimsPrincipal user) =>
        ReviewText.Cap(user.Identity?.Name ?? user.FindFirstValue(ClaimTypes.NameIdentifier) ?? "unknown", 200);

    private static void Audit(TrombaDbContext db, ClaimsPrincipal user, string action, string id, object details) =>
        db.Add(new AuditLog
        {
            Id = Guid.NewGuid(),
            Actor = Actor(user),
            Action = action,
            EntityType = "AiBenchmark",
            EntityId = id,
            Timestamp = DateTimeOffset.UtcNow,
            DetailsJson = JsonSerializer.Serialize(details)
        });

    private static IResult Invalid(string field, string message) =>
        Results.ValidationProblem(new Dictionary<string, string[]> { [field] = [message] });

    private static BenchmarkCase[] ParseCases(string json) =>
        JsonSerializer.Deserialize<BenchmarkCase[]>(json, JsonSerializerOptions.Web) ?? [];

    private static BenchmarkModelSpec[] ParseModels(string json) =>
        JsonSerializer.Deserialize<BenchmarkModelSpec[]>(json, JsonSerializerOptions.Web) ?? [];

    private static BenchmarkSetSummary ToSummary(AiBenchmarkSet set)
    {
        var cases = ParseCases(set.CasesJson);
        return new BenchmarkSetSummary(
            set.Id,
            set.Name,
            set.Version,
            set.Description,
            set.Status,
            cases.Length,
            cases.Sum(c => c.ExpectedFindings.Length),
            set.CasesSha256,
            set.ProposedBy,
            set.ProposedAt,
            set.DecidedBy,
            set.DecidedAt);
    }

    private static BenchmarkRunSummary ToRunSummary(AiBenchmarkRun run, IReadOnlyList<AiBenchmarkResult> results)
    {
        var models = ParseModels(run.ModelsJson);
        var byModel = results.GroupBy(r => r.Model, StringComparer.Ordinal).ToDictionary(g => g.Key, g => g.ToArray(), StringComparer.Ordinal);
        var scores = models.Select(m => BenchmarkScoring.AggregateModel(m.Model, byModel.GetValueOrDefault(m.Model, []))).ToArray();
        return new BenchmarkRunSummary(
            run.Id,
            run.BenchmarkSetId,
            run.SetName,
            run.SetVersion,
            run.CasesSha256,
            run.PromptVersion,
            run.Status,
            run.CreatedBy,
            run.CreatedAt,
            run.CompletedAt,
            run.ErrorMessage,
            models,
            scores);
    }

    private static async Task<BenchmarkSetSummary[]> ListSetsAsync(TrombaDbContext db, CancellationToken ct)
    {
        var sets = await db.Set<AiBenchmarkSet>().AsNoTracking()
            .OrderByDescending(s => s.ProposedAt)
            .ThenByDescending(s => s.Version)
            .Take(100)
            .ToListAsync(ct);
        return sets.Select(ToSummary).ToArray();
    }

    private static async Task<IResult> GetSetAsync(Guid id, TrombaDbContext db, CancellationToken ct)
    {
        var set = await db.Set<AiBenchmarkSet>().AsNoTracking().SingleOrDefaultAsync(s => s.Id == id, ct);
        if (set == null) return Results.Problem(statusCode: 404);
        return Results.Ok(new BenchmarkSetDetail(
            set.Id, set.Name, set.Version, set.Description, set.Status, set.CasesSha256,
            set.ProposedBy, set.ProposedAt, set.DecidedBy, set.DecidedAt, ParseCases(set.CasesJson)));
    }

    private static async Task<IResult> ProposeSetAsync(ProposeBenchmarkSetRequest body, ClaimsPrincipal user,
        TrombaDbContext db, BenchmarkQueue queue, CancellationToken ct)
    {
        var name = body.Name?.Trim() ?? "";
        if (name.Length is < 2 or > 120 || name.Any(char.IsControl) || ReviewText.Scrub(name) != name)
            return Invalid("name", "Provide a valid evaluation set name (2–120 characters, no secrets or control characters).");

        var description = string.IsNullOrWhiteSpace(body.Description) ? null : body.Description.Trim();
        if (description != null && (description.Length > 1000 ||
            description.Any(c => char.IsControl(c) && c is not ('\n' or '\r' or '\t')) ||
            ReviewText.Scrub(description) != description))
            return Invalid("description", "Description must be <= 1000 characters and free of secrets.");

        var (cases, errField, errMsg) = BenchmarkScoring.ValidateAndNormalizeCases(body.Cases);
        if (cases == null) return Invalid(errField!, errMsg!);

        var nameKey = name.ToLowerInvariant();
        var hash = BenchmarkScoring.HashCases(cases);
        var now = DateTimeOffset.UtcNow;

        using var lease = await queue.EnterAsync(ct);
        var existing = await db.Set<AiBenchmarkSet>().AsNoTracking()
            .Where(s => s.NameKey == nameKey)
            .OrderByDescending(s => s.Version)
            .FirstOrDefaultAsync(ct);

        if (existing?.Status == "Pending")
            return Results.Problem(statusCode: 409, title: "Pending version exists.",
                detail: "Approve or reject the pending evaluation set version before proposing another.");

        var set = new AiBenchmarkSet
        {
            Name = name,
            NameKey = nameKey,
            Version = (existing?.Version ?? 0) + 1,
            Description = description,
            Status = "Pending",
            CasesJson = JsonSerializer.Serialize(cases, JsonSerializerOptions.Web),
            CasesSha256 = hash,
            ProposedBy = Actor(user),
            ProposedAt = now
        };
        db.Add(set);
        Audit(db, user, "AiBenchmarkSet.Proposed", set.Id.ToString(),
            new { set.Name, set.Version, caseCount = cases.Length, set.CasesSha256 });
        await db.SaveChangesAsync(ct);

        var detail = new BenchmarkSetDetail(set.Id, set.Name, set.Version, set.Description, set.Status, set.CasesSha256,
            set.ProposedBy, set.ProposedAt, set.DecidedBy, set.DecidedAt, cases);
        return Results.Created($"/api/v1/ai-reviews/benchmarks/sets/{set.Id}", detail);
    }

    private static async Task<IResult> DecideSetAsync(Guid id, DecideBenchmarkSetRequest body, ClaimsPrincipal user,
        TrombaDbContext db, BenchmarkQueue queue, CancellationToken ct)
    {
        if (body.Decision is not ("Approve" or "Reject"))
            return Invalid("decision", "Decision must be 'Approve' or 'Reject'.");

        using var lease = await queue.EnterAsync(ct);
        var set = await db.Set<AiBenchmarkSet>().SingleOrDefaultAsync(s => s.Id == id, ct);
        if (set == null) return Results.Problem(statusCode: 404);
        if (set.Status != "Pending")
            return Results.Problem(statusCode: 409, title: "Evaluation set already decided.");

        var status = body.Decision == "Approve" ? "Approved" : "Rejected";
        set.Status = status;
        set.DecidedBy = Actor(user);
        set.DecidedAt = DateTimeOffset.UtcNow;
        Audit(db, user, $"AiBenchmarkSet.{status}", set.Id.ToString(),
            new { set.Name, set.Version, set.CasesSha256 });
        await db.SaveChangesAsync(ct);
        return Results.Ok(ToSummary(set));
    }

    private static async Task<BenchmarkRunSummary[]> ListRunsAsync(TrombaDbContext db, CancellationToken ct)
    {
        var runs = await db.Set<AiBenchmarkRun>().AsNoTracking()
            .OrderByDescending(r => r.CreatedAt)
            .Take(50)
            .ToListAsync(ct);
        if (runs.Count == 0) return [];
        var ids = runs.Select(r => r.Id).ToArray();
        var results = await db.Set<AiBenchmarkResult>().AsNoTracking()
            .Where(r => ids.Contains(r.RunId))
            .ToListAsync(ct);
        var byRun = results.GroupBy(r => r.RunId).ToDictionary(g => g.Key, g => g.ToArray());
        return runs.Select(r => ToRunSummary(r, byRun.GetValueOrDefault(r.Id, []))).ToArray();
    }

    private static async Task<IResult> GetRunAsync(Guid runId, BenchmarkPreviews previews, TrombaDbContext db, CancellationToken ct)
    {
        var run = await db.Set<AiBenchmarkRun>().AsNoTracking().SingleOrDefaultAsync(r => r.Id == runId, ct);
        if (run == null) return Results.Problem(statusCode: 404);
        var results = await db.Set<AiBenchmarkResult>().AsNoTracking()
            .Where(r => r.RunId == runId)
            .OrderBy(r => r.Model)
            .ThenBy(r => r.CaseId)
            .ToListAsync(ct);
        var cases = ParseCases(await db.Set<AiBenchmarkSet>().Where(s => s.Id == run.BenchmarkSetId)
            .Select(s => s.CasesJson).SingleAsync(ct)).ToDictionary(c => c.CaseId);
        var dtoResults = results.Select(r => new BenchmarkCaseResultDto(
            r.Model, r.CaseId, r.Outcome, r.ErrorReason, r.ExpectedCount, r.PredictedCount,
            // Older runs counted every expected finding as missed on a provider failure.
            r.TruePositives, r.FalsePositives, r.Outcome == "Succeeded" ? r.FalseNegatives : 0, r.LatencyMs,
            r.InputTokens, r.OutputTokens, r.EstimatedCostUsd, r.Id,
            cases[r.CaseId].ExpectedFindings,
            r.PredictionsJson == null ? null : JsonSerializer.Deserialize<BenchmarkExpectedFinding[]>(r.PredictionsJson),
            previews.Get(r.Id)?.ExpiresAt)).ToArray();
        return Results.Ok(new BenchmarkRunDetail(ToRunSummary(run, results), dtoResults));
    }

    private static async Task<IResult> StartRunAsync(StartBenchmarkRunRequest body, ClaimsPrincipal user,
        TrombaDbContext db, BenchmarkQueue queue, CancellationToken ct)
    {
        if (body.Models is null or { Length: 0 } or { Length: > 5 })
            return Invalid("models", "Provide between 1 and 5 models to compare.");

        var normalizedModels = new List<BenchmarkModelSpec>(body.Models.Length);
        var seenModels = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var m in body.Models)
        {
            var name = m?.Model?.Trim() ?? "";
            if (name.Length is 0 or > 120 || name.Any(char.IsControl) || !seenModels.Add(name))
                return Invalid("models", "Each model must have a unique name (1–120 characters).");
            if (m!.OutputTokenParameter is not ("max_tokens" or "max_completion_tokens") ||
                m.MaxOutputTokens is < 1 or > 128000 ||
                m.Temperature is < 0 or > 2 ||
                m.InputCostPerMillionUsd is < 0 or > 999999.9999m ||
                m.OutputCostPerMillionUsd is < 0 or > 999999.9999m)
                return Invalid("models", $"Model '{name}' has invalid parameters or pricing.");
            normalizedModels.Add(m with { Model = name });
        }

        using var lease = await queue.EnterAsync(ct);
        var set = await db.Set<AiBenchmarkSet>().AsNoTracking().SingleOrDefaultAsync(s => s.Id == body.BenchmarkSetId, ct);
        if (set == null) return Results.Problem(statusCode: 404, title: "Evaluation set not found.");
        if (set.Status != "Approved")
            return Invalid("benchmarkSetId", "Only an approved evaluation set can be benchmarked.");

        var providerSettings = await db.Set<AiReviewSettings>().AsNoTracking().SingleOrDefaultAsync(s => s.Id == 1, ct);
        if (providerSettings == null || string.IsNullOrWhiteSpace(providerSettings.BaseUrl))
            return Invalid("provider", "Configure an AI Review provider Base URL before running benchmarks.");

        if (queue.Full)
            return Results.Problem(statusCode: 429, title: "ai_benchmark_queue_full",
                extensions: new Dictionary<string, object?> { ["code"] = "ai_benchmark_queue_full" });

        var cases = ParseCases(set.CasesJson);
        var modelsArr = normalizedModels.ToArray();
        var run = new AiBenchmarkRun
        {
            BenchmarkSetId = set.Id,
            SetName = set.Name,
            SetVersion = set.Version,
            CasesSha256 = set.CasesSha256,
            PromptVersion = ReviewPrompt.Version,
            Status = "Queued",
            ModelsJson = JsonSerializer.Serialize(modelsArr, JsonSerializerOptions.Web),
            CreatedBy = Actor(user),
            CreatedAt = DateTimeOffset.UtcNow
        };
        db.Add(run);
        Audit(db, user, "AiBenchmarkRun.Started", run.Id.ToString(),
            new { setId = set.Id, set.Name, set.Version, body.CapturePreviews, models = modelsArr.Select(m => m.Model).ToArray() });
        await db.SaveChangesAsync(CancellationToken.None);

        var work = new AiBenchmarkWorkItem(run.Id, providerSettings, cases, modelsArr, body.CapturePreviews);
        if (!queue.TryEnqueue(work))
        {
            run.Status = "Failed";
            run.ErrorMessage = "benchmark_queue_full";
            run.CompletedAt = DateTimeOffset.UtcNow;
            await db.SaveChangesAsync(CancellationToken.None);
            return Results.Problem(statusCode: 429, title: "ai_benchmark_queue_full",
                extensions: new Dictionary<string, object?> { ["code"] = "ai_benchmark_queue_full" });
        }

        return Results.Accepted($"/api/v1/ai-reviews/benchmarks/runs/{run.Id}", ToRunSummary(run, []));
    }
}
