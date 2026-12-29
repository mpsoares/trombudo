using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;

namespace TrombaPortal.Modules.Scanning.Reviews;

public sealed record ReviewGuidanceFields(
    string? Purpose = null, string? TechnologyStack = null, string? Architecture = null,
    string? Authentication = null, string? DataSensitivity = null, string? Exposure = null,
    string? Instructions = null)
{
    internal static ReviewGuidanceFields From(ProjectAiReviewGuidance value) =>
        new(value.Purpose, value.TechnologyStack, value.Architecture, value.Authentication,
            value.DataSensitivity, value.Exposure, value.Instructions);

    internal ReviewGuidanceFields Normalize()
    {
        static string? Clean(string? text) => string.IsNullOrWhiteSpace(text) ? null : text.Trim();
        return new(Clean(Purpose), Clean(TechnologyStack), Clean(Architecture), Clean(Authentication),
            Clean(DataSensitivity), Clean(Exposure), Clean(Instructions));
    }

    internal bool IsValid()
    {
        static bool Valid(string? text, int limit) => text == null ||
            (text.Length <= limit && !text.Any(c => char.IsControl(c) && c is not ('\n' or '\r' or '\t'))
                && ReviewText.Scrub(text) == text);
        return Valid(Purpose, 500) && Valid(TechnologyStack, 500) && Valid(Architecture, 500)
            && Valid(Authentication, 500) && Valid(DataSensitivity, 500) && Valid(Exposure, 500)
            && Valid(Instructions, 2000);
    }
}

public sealed record ProposeReviewGuidance(int? BaseVersion, ReviewGuidanceFields? Fields, bool Clear = false);
public sealed record DecideReviewGuidance(string Decision);
public sealed record ReviewGuidanceState(ProjectAiReviewGuidance? Active, ProjectAiReviewGuidance? Pending,
    ProjectAiReviewGuidance[] Recent);

internal static partial class ReviewEndpoints
{
    private static IResult GuidanceConflict() => Results.Problem(statusCode: 409, title: "Guidance has changed.",
        detail: "Review the latest project guidance before submitting again.");

    private static async Task<IResult> GetGuidance(Guid id, TrombaDbContext db, CancellationToken ct)
    {
        if (!await db.Projects.AnyAsync(p => p.Id == id, ct)) return Results.Problem(statusCode: 404);
        var revisions = db.Set<ProjectAiReviewGuidance>().AsNoTracking().Where(g => g.ProjectId == id)
            .OrderByDescending(g => g.Version);
        const int historyLimit = 10;
        var recent = await revisions.Take(historyLimit).ToArrayAsync(ct);
        var active = recent.FirstOrDefault(g => g.Status == "Approved");
        if (active == null && recent.Length == historyLimit)
        {
            var oldest = recent[^1].Version;
            active = await revisions.FirstOrDefaultAsync(g => g.Status == "Approved" && g.Version < oldest, ct);
        }
        return Results.Ok(new ReviewGuidanceState(active, recent.FirstOrDefault(g => g.Status == "Pending"), recent));
    }

    private static async Task<IResult> ProposeGuidance(Guid id, ProposeReviewGuidance body, ClaimsPrincipal user,
        TrombaDbContext db, ReviewQueue queue, CancellationToken ct)
    {
        if (body.BaseVersion is null or < 0) return Invalid("baseVersion");
        if (body.Fields?.IsValid() == false)
            return Invalid("fields", "Remove credentials and control characters. Use up to 500 characters per field and 2,000 for instructions.");
        var fields = body.Fields?.Normalize() ?? new ReviewGuidanceFields();
        if (body.Clear != (fields == new ReviewGuidanceFields()))
            return Invalid("fields", "Supply project guidance or explicitly request removal.");

        using var lease = await queue.EnterAsync(ct);
        if (!await db.Projects.AnyAsync(p => p.Id == id, ct)) return Results.Problem(statusCode: 404);
        var revisions = db.Set<ProjectAiReviewGuidance>().AsNoTracking().Where(g => g.ProjectId == id)
            .OrderByDescending(g => g.Version);
        var last = await revisions.FirstOrDefaultAsync(ct);
        if (last?.Status == "Pending" || body.BaseVersion != (last?.Version ?? 0)) return GuidanceConflict();
        var active = await revisions.FirstOrDefaultAsync(g => g.Status == "Approved", ct);
        if (fields == (active == null ? new ReviewGuidanceFields() : ReviewGuidanceFields.From(active)))
            return Invalid("fields", "The proposal matches the active guidance.");

        var proposal = new ProjectAiReviewGuidance
        {
            ProjectId = id, Version = body.BaseVersion.Value + 1, ProposedBy = Actor(user), ProposedAt = DateTimeOffset.UtcNow
        };
        db.Add(proposal).CurrentValues.SetValues(fields);
        Audit(db, user, "ProjectAiReviewGuidance.Proposed", id.ToString(), new { proposal.Version, body.Clear });
        await db.SaveChangesAsync(ct);
        return Results.Ok(proposal);
    }

    private static async Task<IResult> DecideGuidance(Guid id, int version, DecideReviewGuidance body, ClaimsPrincipal user,
        TrombaDbContext db, ReviewQueue queue, CancellationToken ct)
    {
        if (body.Decision is not ("Approve" or "Reject")) return Invalid("decision", "Choose Approve or Reject.");
        using var lease = await queue.EnterAsync(ct);
        var proposal = await db.Set<ProjectAiReviewGuidance>().FindAsync([id, version], ct);
        if (proposal == null) return Results.Problem(statusCode: 404);
        if (proposal.Status != "Pending") return GuidanceConflict();
        proposal.Status = body.Decision == "Approve" ? "Approved" : "Rejected";
        proposal.DecidedAt = DateTimeOffset.UtcNow;
        proposal.DecidedBy = Actor(user);
        Audit(db, user, $"ProjectAiReviewGuidance.{proposal.Status}", id.ToString(), new { proposal.Version });
        await db.SaveChangesAsync(ct);
        return Results.Ok(proposal);
    }
}
