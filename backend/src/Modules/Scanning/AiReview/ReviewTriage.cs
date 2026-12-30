using System.Diagnostics;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Security;
using TrombaPortal.Modules.Integrations.Services;

namespace TrombaPortal.Modules.Scanning.Reviews;

internal static class ReviewTriage
{
    public static string WorkItemOutboxKey(Guid findingId) => $"ai-finding-ticket:{findingId:N}";

    private static readonly HashSet<string> ValidStatuses =
        new(["Open", "Confirmed", "FalsePositive", "RiskAccepted", "Fixed"], StringComparer.Ordinal);

    private sealed record OutboxStatusRow(string Key, string Status);

    public static async Task<Dictionary<Guid, string>> LoadWorkItemStatusesAsync(
        TrombaDbContext db,
        IReadOnlyCollection<AiReviewFinding> findings,
        CancellationToken ct)
    {
        var result = new Dictionary<Guid, string>(findings.Count);
        var pendingCheck = new List<AiReviewFinding>();
        foreach (var f in findings)
        {
            if (!string.IsNullOrWhiteSpace(f.WorkItemId))
                result[f.Id] = "Created";
            else
                pendingCheck.Add(f);
        }

        if (pendingCheck.Count == 0) return result;

        // A request for an earlier destination does not count, so that the ticket can be requested again for the new one.
        var suffix = await IntegrationRouting.KeySuffixesAsync(db, [.. pendingCheck.Select(f => f.ProjectId).Distinct()], ct);
        string Key(AiReviewFinding f) => WorkItemOutboxKey(f.Id) + suffix(f.ProjectId);
        var keys = pendingCheck.Select(Key).ToArray();
        var rows = await db.Database.SqlQuery<OutboxStatusRow>($"""
            SELECT "DeduplicationKey" AS "Key", "Status" AS "Status"
            FROM outbox_messages
            WHERE "DeduplicationKey" = ANY({keys})
            """).ToListAsync(ct);

        var byKey = rows.ToDictionary(r => r.Key, r => r.Status, StringComparer.Ordinal);
        foreach (var f in pendingCheck)
        {
            result[f.Id] = byKey.TryGetValue(Key(f), out var status)
                ? status switch
                {
                    "Pending" or "Processing" => "Queued",
                    "DeadLetter" => "Failed",
                    "Sent" => string.IsNullOrWhiteSpace(f.WorkItemId) ? "None" : "Created",
                    _ => "None"
                }
                : "None";
        }
        return result;
    }

    public static async Task<IResult> ListQueueAsync(
        Guid? projectId,
        string? status,
        string? severity,
        string? category,
        string? confidence,
        int? days,
        int? page,
        int? pageSize,
        TrombaDbContext db,
        CancellationToken ct)
    {
        var windowDays = Math.Clamp(days ?? 30, 1, 365);
        var size = Math.Clamp(pageSize ?? 25, 1, 100);
        var number = Math.Clamp(page ?? 1, 1, int.MaxValue / size);
        var now = DateTimeOffset.UtcNow;

        var query = db.Set<AiReviewFinding>().AsNoTracking();
        if (projectId.HasValue) query = query.Where(f => f.ProjectId == projectId.Value);
        if (!string.IsNullOrWhiteSpace(status)) query = query.Where(f => f.TriageStatus == status);
        if (!string.IsNullOrWhiteSpace(severity)) query = query.Where(f => f.Severity == severity);
        if (!string.IsNullOrWhiteSpace(category)) query = query.Where(f => f.Category == category);
        if (!string.IsNullOrWhiteSpace(confidence)) query = query.Where(f => f.Confidence == confidence);

        var total = await query.CountAsync(ct);

        var pageRows = await query
            .OrderByDescending(f => f.TriageStatus == "Open" ? 1 : 0)
            .ThenByDescending(f => f.Severity == "Critical" ? 5 : f.Severity == "High" ? 4 : f.Severity == "Medium" ? 3 : f.Severity == "Low" ? 2 : 1)
            .ThenByDescending(f => f.CreatedAt)
            .ThenBy(f => f.Id)
            .Skip((number - 1) * size)
            .Take(size)
            .ToListAsync(ct);

        var items = await BuildQueueItemsAsync(db, pageRows, now, ct);
        var precision = await BuildPrecisionAsync(db, projectId, windowDays, now, ct);

        return Results.Ok(new AiReviewFindingsQueueResponse(number, size, total, items, precision));
    }

    // Keep the permission check and write on the same row version, including when a stale
    // developer tab submits while an auditor is accepting risk.
    private static Task<AiReviewFinding?> LockFindingAsync(TrombaDbContext db, Guid id, CancellationToken ct) =>
        db.Set<AiReviewFinding>()
            .FromSql($"""SELECT * FROM ai_review_findings WHERE "Id" = {id} FOR UPDATE""")
            .SingleOrDefaultAsync(ct);

    public static async Task<IResult> TriageAsync(
        Guid findingId,
        TriageAiReviewFindingRequest body,
        ClaimsPrincipal user,
        TrombaDbContext db,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(body.TriageStatus) || !ValidStatuses.Contains(body.TriageStatus))
        {
            return Results.ValidationProblem(new Dictionary<string, string[]>
            {
                ["triageStatus"] = ["TriageStatus must be Open, Confirmed, FalsePositive, RiskAccepted or Fixed."]
            });
        }

        if (body.TriageNote is { Length: > 1000 } || body.TriageNote?.Contains('\0') == true)
        {
            return Results.ValidationProblem(new Dictionary<string, string[]>
            {
                ["triageNote"] = ["TriageNote must be 1000 characters or fewer."]
            });
        }

        await using var tx = await db.Database.BeginTransactionAsync(ct);
        var finding = await LockFindingAsync(db, findingId, ct);
        if (finding is null) return Results.Problem(statusCode: 404, title: "AI review finding not found");
        if (!user.CanDecideAppSec() && (finding.TriageStatus == "RiskAccepted" || body.TriageStatus == "RiskAccepted"))
            return Results.Problem(statusCode: 403, title: "Risk acceptance requires an AppSec Auditor, Auditor or Admin.",
                detail: "Your changes were not saved. Only an AppSec Auditor, Auditor or Admin can accept risk or edit an accepted finding.");

        var now = DateTimeOffset.UtcNow;
        var actor = ReviewText.Cap(user.Identity?.Name ?? "reviewer", 200);
        var previousStatus = finding.TriageStatus;
        var previousOutcome = finding.ValidationOutcome;
        // Status-only clients can record a verdict or change the workflow without losing a confirmation.
        var outcome = body.ValidationOutcome ?? body.TriageStatus switch
        {
            "Confirmed" or "FalsePositive" => body.TriageStatus,
            _ => previousOutcome == "Confirmed" ? "Confirmed" : "Unknown"
        };
        var validOutcome = body.TriageStatus is "Confirmed" or "FalsePositive"
            ? outcome == body.TriageStatus
            : outcome is "Confirmed" or "Unknown";
        if (!validOutcome)
            return Results.ValidationProblem(new Dictionary<string, string[]>
            {
                ["validationOutcome"] = ["Validation must match Confirmed or FalsePositive decisions. Other statuses allow Confirmed or Unknown."]
            });
        var note = string.IsNullOrWhiteSpace(body.TriageNote) ? null : body.TriageNote.Trim();

        finding.TriageStatus = body.TriageStatus;
        finding.ValidationOutcome = outcome;
        finding.TriageNote = note;
        finding.TriagedBy = actor;
        finding.TriagedAt = now;

        db.AuditLogs.Add(new AuditLog
        {
            Id = Guid.NewGuid(),
            Actor = actor,
            Action = "AiReviewFinding.Triaged",
            EntityType = "AiReviewFinding",
            EntityId = finding.Id.ToString(),
            DetailsJson = JsonSerializer.Serialize(new
            {
                finding.ProjectId,
                previousStatus,
                newStatus = finding.TriageStatus,
                previousOutcome,
                newOutcome = finding.ValidationOutcome,
                note = note == null ? null : ReviewText.Scrub(note)
            }),
            Timestamp = now
        });

        await db.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);

        var item = (await BuildQueueItemsAsync(db, [finding], now, ct)).Single();
        return Results.Ok(item);
    }

    public static async Task<IResult> QueueWorkItemAsync(
        Guid findingId,
        ClaimsPrincipal user,
        TrombaDbContext db,
        CancellationToken ct)
    {
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        var finding = await LockFindingAsync(db, findingId, ct);
        if (finding is null) return Results.Problem(statusCode: 404, title: "AI review finding not found");

        if (finding.TriageStatus != "Confirmed")
        {
            return Results.Problem(
                statusCode: 400,
                title: "finding_not_confirmed",
                detail: "Confirm the finding before creating a ticket.",
                extensions: new Dictionary<string, object?> { ["code"] = "finding_not_confirmed" });
        }

        var (route, blocked) = await IntegrationRouting.ManualRouteAsync(db, finding.ProjectId, ct);
        var key = WorkItemOutboxKey(finding.Id) + (route is null ? "" : IntegrationRouting.KeySuffix(route));
        if (!string.IsNullOrWhiteSpace(finding.WorkItemId)
            || await db.OutboxMessages.AnyAsync(m => m.DeduplicationKey == key, ct))
        {
            return Results.Problem(
                statusCode: 409,
                title: "work_item_already_exists",
                detail: "A work item is already linked or queued for this finding.",
                extensions: new Dictionary<string, object?> { ["code"] = "work_item_already_exists" });
        }

        if (route is null)
        {
            return Results.Problem(
                statusCode: 400,
                title: "ticket_destination_not_configured",
                detail: blocked,
                extensions: new Dictionary<string, object?> { ["code"] = "ticket_destination_not_configured" });
        }

        var now = DateTimeOffset.UtcNow;
        var actor = ReviewText.Cap(user.Identity?.Name ?? "reviewer", 200);
        var outboxId = Guid.NewGuid();

        db.OutboxMessages.Add(new OutboxMessage
        {
            Id = outboxId,
            EventType = DomainEventTypes.AiReviewFindingTicket,
            ProjectId = finding.ProjectId,
            DeduplicationKey = key,
            PayloadJson = JsonSerializer.Serialize(new
            {
                findingId = finding.Id, actor, destination = route.Provider, routingRevision = route.Revision, repositoryId = route.RepositoryId
            }),
            CreatedAt = now,
            NextAttemptAt = now,
            TraceParent = Activity.Current?.Id
        });

        db.AuditLogs.Add(new AuditLog
        {
            Id = Guid.NewGuid(),
            Actor = actor,
            Action = "AiReviewFinding.WorkItemQueued",
            EntityType = "AiReviewFinding",
            EntityId = finding.Id.ToString(),
            DetailsJson = JsonSerializer.Serialize(new
            {
                finding.ProjectId,
                outboxMessageId = outboxId
            }),
            Timestamp = now
        });

        try
        {
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateException)
        {
            return Results.Problem(
                statusCode: 409,
                title: "work_item_already_exists",
                detail: "A work item is already linked or queued for this finding.",
                extensions: new Dictionary<string, object?> { ["code"] = "work_item_already_exists" });
        }

        await tx.CommitAsync(ct);
        return Results.Accepted(value: new QueueAiReviewWorkItemResponse(finding.Id, outboxId, "Queued"));
    }

    private static async Task<AiReviewFindingQueueItem[]> BuildQueueItemsAsync(
        TrombaDbContext db,
        IReadOnlyCollection<AiReviewFinding> rows,
        DateTimeOffset now,
        CancellationToken ct)
    {
        if (rows.Count == 0) return [];

        var projectIds = rows.Select(r => r.ProjectId).Distinct().ToArray();
        var reviewIds = rows.SelectMany(r => new[] { r.FirstReviewId, r.LastReviewId }).Distinct().ToArray();
        var findingIds = rows.Select(r => r.Id).ToArray();
        var prKeys = rows.Select(r => r.PullRequestKey).Distinct().ToArray();

        var projects = await db.Projects.AsNoTracking()
            .Where(p => projectIds.Contains(p.Id))
            .Select(p => new { p.Id, p.Name, p.Slug })
            .ToDictionaryAsync(p => p.Id, ct);

        var reviews = await db.Set<AiReview>().AsNoTracking()
            .Where(r => reviewIds.Contains(r.Id))
            .Select(r => new { r.Id, r.Model, r.PullRequestId, r.SourceBranch })
            .ToDictionaryAsync(r => r.Id, ct);

        var sightings = await db.Set<AiReviewFindingSighting>().AsNoTracking()
            .Where(s => findingIds.Contains(s.FindingId))
            .GroupBy(s => s.FindingId)
            .Select(g => new { FindingId = g.Key, Count = g.Count() })
            .ToDictionaryAsync(x => x.FindingId, x => x.Count, ct);

        var latestByPr = await db.Set<AiReview>().AsNoTracking()
            .Where(r => projectIds.Contains(r.ProjectId) && prKeys.Contains(r.PullRequestKey)
                && (r.Status == "Completed" || r.Status == "CachedHit"))
            .GroupBy(r => new { r.ProjectId, r.PullRequestKey })
            .Select(g => new
            {
                g.Key.ProjectId,
                g.Key.PullRequestKey,
                LatestId = g.OrderByDescending(x => x.RequestedAt).ThenByDescending(x => x.Id).Select(x => x.Id).First()
            })
            .ToDictionaryAsync(x => (x.ProjectId, x.PullRequestKey), x => x.LatestId, ct);

        var global = await db.Set<AiReviewSettings>().AsNoTracking().SingleOrDefaultAsync(x => x.Id == 1, ct);
        var globalAllowsContent = global?.SnippetRetentionMode == "FlaggedSnippets";
        var projectAllowsContent = globalAllowsContent
            ? (await db.Set<ProjectAiReviewSettings>().AsNoTracking()
                .Where(p => projectIds.Contains(p.ProjectId) && p.StoreFlaggedSnippets)
                .Select(p => p.ProjectId)
                .ToListAsync(ct)).ToHashSet()
            : [];

        var workItemStatuses = await LoadWorkItemStatusesAsync(db, rows, ct);

        return rows.Select(f =>
        {
            projects.TryGetValue(f.ProjectId, out var proj);
            reviews.TryGetValue(f.FirstReviewId, out var firstRev);
            reviews.TryGetValue(f.LastReviewId, out var lastRev);
            var hasContent = projectAllowsContent.Contains(f.ProjectId) && f.ContentExpiresAt > now;
            var inLatest = latestByPr.TryGetValue((f.ProjectId, f.PullRequestKey), out var latestId) && latestId == f.LastReviewId;
            return new AiReviewFindingQueueItem(
                f.Id,
                f.ProjectId,
                proj?.Name ?? "Unknown",
                proj?.Slug ?? "",
                f.FirstReviewId,
                f.LastReviewId,
                f.PullRequestKey,
                lastRev?.PullRequestId ?? firstRev?.PullRequestId,
                lastRev?.SourceBranch ?? firstRev?.SourceBranch ?? "",
                firstRev?.Model ?? "",
                f.Category,
                f.Severity,
                f.Confidence,
                f.CweId,
                f.RelatedAdvisoryId,
                f.RelatedPackage,
                f.FilePath,
                f.StartLine,
                f.EndLine,
                f.Title,
                f.TriageStatus,
                f.ValidationOutcome,
                f.TriageNote,
                f.TriagedBy,
                f.TriagedAt,
                f.WorkItemId,
                f.WorkItemUrl,
                f.WorkItemProvider,
                workItemStatuses.GetValueOrDefault(f.Id, "None"),
                f.CreatedAt,
                sightings.GetValueOrDefault(f.Id, 1),
                inLatest,
                hasContent,
                hasContent ? f.Explanation : null,
                hasContent ? f.SuggestedFix : null,
                hasContent ? f.FlaggedSnippet : null,
                hasContent ? f.ContentExpiresAt : null);
        }).ToArray();
    }

    private static async Task<AiReviewPrecisionSummary> BuildPrecisionAsync(
        TrombaDbContext db,
        Guid? projectId,
        int windowDays,
        DateTimeOffset now,
        CancellationToken ct)
    {
        var cutoff = now.AddDays(-windowDays);

        var reviewsCount = await db.Set<AiReview>().AsNoTracking()
            .Where(r => r.RequestedAt >= cutoff
                && (r.Status == "Completed" || r.Status == "CachedHit")
                && (!projectId.HasValue || r.ProjectId == projectId.Value))
            .CountAsync(ct);

        // Each finding counts once regardless of push sightings, and belongs to its first review's model (spec §3.6.4).
        var raw = await (from f in db.Set<AiReviewFinding>().AsNoTracking()
                         join firstReview in db.Set<AiReview>().AsNoTracking() on f.FirstReviewId equals firstReview.Id
                         join proj in db.Projects.AsNoTracking() on f.ProjectId equals proj.Id
                         where f.CreatedAt >= cutoff && (!projectId.HasValue || f.ProjectId == projectId.Value)
                         select new
                         {
                             f.ProjectId,
                             ProjectName = proj.Name,
                             ProjectSlug = proj.Slug,
                             firstReview.Model,
                             f.TriageStatus,
                             f.ValidationOutcome,
                             f.Category,
                             Identifier = f.CweId ?? f.RelatedAdvisoryId,
                             PrKey = firstReview.PullRequestId == null ? null : f.PullRequestKey
                         }).ToListAsync(ct);

        var open = raw.Count(x => x.TriageStatus == "Open");
        var confirmed = raw.Count(x => x.ValidationOutcome == "Confirmed");
        var falsePositive = raw.Count(x => x.ValidationOutcome == "FalsePositive");
        var riskAccepted = raw.Count(x => x.TriageStatus == "RiskAccepted");
        var fixedCount = raw.Count(x => x.TriageStatus == "Fixed");

        static double? Rate(int c, int fp) => c + fp > 0 ? Math.Round((double)c / (c + fp), 4) : null;

        var byProject = raw
            .GroupBy(x => new { x.ProjectId, x.ProjectName, x.ProjectSlug })
            .Select(g =>
            {
                var c = g.Count(x => x.ValidationOutcome == "Confirmed");
                var fp = g.Count(x => x.ValidationOutcome == "FalsePositive");
                return new AiReviewPrecisionProjectBucket(g.Key.ProjectId, g.Key.ProjectName, g.Key.ProjectSlug, c, fp, Rate(c, fp));
            })
            .OrderByDescending(b => b.Confirmed + b.FalsePositive)
            .ThenBy(b => b.ProjectName, StringComparer.OrdinalIgnoreCase)
            .ToArray();

        var byModel = raw
            .GroupBy(x => x.Model)
            .Select(g =>
            {
                var c = g.Count(x => x.ValidationOutcome == "Confirmed");
                var fp = g.Count(x => x.ValidationOutcome == "FalsePositive");
                return new AiReviewPrecisionModelBucket(g.Key, c, fp, Rate(c, fp));
            })
            .OrderByDescending(b => b.Confirmed + b.FalsePositive)
            .ThenBy(b => b.Model, StringComparer.OrdinalIgnoreCase)
            .ToArray();

        var patterns = raw
            .Where(x => x.ValidationOutcome == "FalsePositive" && x.PrKey != null && !string.IsNullOrWhiteSpace(x.Identifier))
            .GroupBy(x => new { x.ProjectId, x.ProjectName, x.Category, x.Identifier })
            .Select(g => new AiReviewFalsePositivePattern(g.Key.ProjectId, g.Key.ProjectName, g.Key.Category,
                g.Key.Identifier!, g.Count(), g.Select(x => x.PrKey).Distinct().Count()))
            .Where(p => p.PullRequests >= 2)
            .OrderByDescending(p => p.PullRequests).ThenByDescending(p => p.Findings)
            .ThenBy(p => p.ProjectId).ThenBy(p => p.Category, StringComparer.Ordinal).ThenBy(p => p.Identifier, StringComparer.Ordinal)
            .Take(10).ToArray();

        return new AiReviewPrecisionSummary(
            windowDays,
            reviewsCount,
            raw.Count,
            open,
            confirmed,
            falsePositive,
            raw.Count - confirmed - falsePositive,
            riskAccepted,
            fixedCount,
            Rate(confirmed, falsePositive),
            byProject,
            byModel,
            patterns);
    }
}
