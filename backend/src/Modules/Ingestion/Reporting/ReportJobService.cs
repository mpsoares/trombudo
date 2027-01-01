using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;

namespace TrombaPortal.Modules.Ingestion.Reporting;

/// <summary>Optional hook so API endpoints can nudge the background ReportGenerator loop immediately.</summary>
public interface IReportGenerationNotifier
{
    void NotifyQueued();
}

public sealed class ReportJobService(
    TrombaDbContext db,
    ReportArtifactStorage storage,
    IOptions<ReportOptions> options,
    ILogger<ReportJobService> logger, TrombaPortal.Infrastructure.IRegionalSettings? settings = null)
{
    private static readonly JsonSerializerOptions ScopeJsonOptions = new(JsonSerializerDefaults.Web);

    public async Task<int> GetRetentionDaysAsync(CancellationToken ct)
    {
        var row = await db.ReportSettings.AsNoTracking().FirstOrDefaultAsync(ct);
        if (row is not null) return Math.Clamp(row.RetentionDays, 1, 365);
        return Math.Clamp(options.Value.DefaultRetentionDays, 1, 365);
    }

    /// <summary>Only one run at a time may call this. The job's lock sees to that.</summary>
    public async Task<int> GeneratePendingAsync(CancellationToken ct)
    {
        // No other run is active, so these belong to one that crashed. They fail instead of starting again, because the report may be what crashed it.
        await db.ReportArtifacts.Where(a => a.Status == ReportArtifactStatuses.Running)
            .ExecuteUpdateAsync(a => a.SetProperty(x => x.Status, ReportArtifactStatuses.Failed)
                .SetProperty(x => x.ErrorMessage, "Interrupted")
                .SetProperty(x => x.CompletedAtUtc, DateTimeOffset.UtcNow), ct);

        var pendingIds = await db.ReportArtifacts.AsNoTracking()
            .Where(a => a.Status == ReportArtifactStatuses.Pending)
            .OrderBy(a => a.CreatedAtUtc)
            .Select(a => a.Id)
            .Take(20)
            .ToListAsync(ct);

        var processed = 0;
        foreach (var id in pendingIds)
        {
            ct.ThrowIfCancellationRequested();
            var artifact = await db.ReportArtifacts.FirstOrDefaultAsync(
                a => a.Id == id && a.Status == ReportArtifactStatuses.Pending, ct);
            if (artifact is null) continue;

            artifact.Status = ReportArtifactStatuses.Running;
            artifact.ErrorMessage = null;
            await db.SaveChangesAsync(ct);

            try
            {
                var scope = string.IsNullOrWhiteSpace(artifact.ScopeJson)
                    ? new ReportScope(ProjectId: artifact.ProjectId)
                    : JsonSerializer.Deserialize<ReportScope>(artifact.ScopeJson, ScopeJsonOptions)
                      ?? new ReportScope(ProjectId: artifact.ProjectId);

                var model = await ReportModelBuilder.BuildAsync(
                    artifact.ReportType, scope, artifact.RequestedBy, db, ct, artifact.Format);
                var rendered = ReportRenderers.Render(model, artifact.Format, settings?.Locale);
                var storagePath = await storage.WriteAsync(artifact.Id, rendered.Extension, rendered.Bytes, ct);

                artifact.Status = ReportArtifactStatuses.Completed;
                artifact.StoragePath = storagePath;
                artifact.ContentType = rendered.ContentType;
                artifact.FileName = rendered.FileName;
                artifact.FileSizeBytes = rendered.Bytes.LongLength;
                artifact.SourceRevision = model.Metadata.SourceRevision;
                artifact.AssessmentId = model.Metadata.AssessmentId;
                artifact.CompletedAtUtc = DateTimeOffset.UtcNow;
                await db.SaveChangesAsync(ct);
                processed++;
            }
            catch when (ct.IsCancellationRequested)
            {
                // The portal is stopping. The next run starts this report again.
                await db.ReportArtifacts.Where(a => a.Id == id && a.Status == ReportArtifactStatuses.Running)
                    .ExecuteUpdateAsync(a => a.SetProperty(x => x.Status, ReportArtifactStatuses.Pending), CancellationToken.None);
                throw;
            }
            catch (Exception ex)
            {
                artifact.Status = ReportArtifactStatuses.Failed;
                artifact.ErrorMessage = ex.GetType().Name;
                artifact.CompletedAtUtc = DateTimeOffset.UtcNow;
                await db.SaveChangesAsync(ct);
                logger.LogWarning("ReportArtifact {ArtifactId} generation failed ({ExceptionType})", id, ex.GetType().Name);
            }
        }

        return processed;
    }

    /// <summary>
    /// Removes expired artifact files from storage FIRST (idempotently ignoring missing files),
    /// then marks the database rows Expired.
    /// </summary>
    public async Task<int> CleanupExpiredAsync(CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        var expired = await db.ReportArtifacts
            .Where(a => a.ExpiresAtUtc <= now
                && a.Status != ReportArtifactStatuses.Expired
                && a.Status != ReportArtifactStatuses.Running)
            .OrderBy(a => a.ExpiresAtUtc)
            .Take(200)
            .ToListAsync(ct);

        var cleaned = 0;
        foreach (var artifact in expired)
        {
            ct.ThrowIfCancellationRequested();
            // Delete file from storage first (idempotently ignoring NotFound), then mark DB row Expired.
            storage.DeleteIdempotent(artifact.StoragePath);
            artifact.Status = ReportArtifactStatuses.Expired;
            artifact.StoragePath = null;
            artifact.FileSizeBytes = null;
            cleaned++;
        }

        if (cleaned > 0)
        {
            await db.SaveChangesAsync(ct);
        }

        return cleaned;
    }
}
