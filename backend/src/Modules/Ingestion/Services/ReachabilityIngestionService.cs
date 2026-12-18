using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Modules.Ingestion.Contracts;

namespace TrombaPortal.Modules.Ingestion.Services;

/// <summary>
/// Stores the verdicts of the asynchronous reachability job. It only touches the verdict columns of findings the project already
/// has: no dependency, status or scan is created or changed, and a verdict never creates a finding. It validates, bounds and merges
/// with <see cref="ReachabilityRollup"/> and writes with <see cref="ReachabilityRollup.Store"/>, the same code a scan uses.
/// </summary>
public sealed class ReachabilityIngestionService(TrombaDbContext db)
{
    private const int MaxExamples = 3;

    public async Task<ReachabilityUploadResult> UploadAsync(
        string projectSlug,
        Guid? scopedProjectId,
        IReadOnlyList<ReachabilityUploadItem>? items,
        CancellationToken ct)
    {
        if (items is null)
        {
            return ReachabilityUploadResult.ValidationFailed(new Dictionary<string, string[]>
            {
                ["Items"] = ["The request body must be a JSON array of verdicts."]
            });
        }

        var errors = Validate(items);
        if (errors.Count > 0)
        {
            return ReachabilityUploadResult.ValidationFailed(errors);
        }

        var slug = projectSlug.Trim().ToLowerInvariant();
        var project = await db.Projects.AsNoTracking().FirstOrDefaultAsync(p => p.Slug == slug, ct);
        if (scopedProjectId is not null && (project is null || project.Id != scopedProjectId.Value))
        {
            return ReachabilityUploadResult.Forbidden("This API key is not authorized for the requested project.");
        }

        if (project is null)
        {
            return ReachabilityUploadResult.NotFound($"Project '{slug}' was not found.");
        }

        // One verdict per finding. Two for the same finding combine the way a scan's duplicates do, so the result is never safer
        // than the less certain of them. Validation has already made their revisions agree.
        var verdicts = new Dictionary<(PackageKey Package, string ExternalId), (NormalizedReachability Verdict, string Revision)>();
        foreach (var item in items)
        {
            var key = (Package: PackageKey.Normalize(item.Ecosystem, item.PackageName, item.Version), ExternalId: item.ExternalId.Trim());
            var verdict = ReachabilityRollup.Normalize(ToInput(item))!;
            verdicts[key] = verdicts.TryGetValue(key, out var existing)
                ? (ReachabilityRollup.Merge(existing.Verdict, verdict)!, existing.Revision)
                : (verdict, item.SourceRevision.Trim());
        }

        // The baseline commit is the code the project's findings describe. A verdict for another commit would show as current
        // when it is not, so it is refused. Without a recorded baseline there is nothing to compare with.
        var baselineCommit = project.BaselineScanId is { } baselineScanId
            ? await db.Scans.AsNoTracking().Where(s => s.Id == baselineScanId).Select(s => s.CommitSha).FirstOrDefaultAsync(ct)
            : null;

        var externalIds = verdicts.Keys.Select(k => k.ExternalId).Distinct().ToArray();
        var findings = (await db.Findings
                .Include(f => f.Package)
                .Where(f => f.ProjectId == project.Id && externalIds.Contains(f.ExternalId))
                .ToListAsync(ct))
            .ToDictionary(f => (new PackageKey(f.Package.Ecosystem, f.Package.Name, f.Package.Version), f.ExternalId));

        var now = DateTimeOffset.UtcNow;
        var unmatched = new List<string>();
        var staleRevisions = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var updated = 0;
        foreach (var (key, entry) in verdicts)
        {
            if (!findings.TryGetValue(key, out var finding))
            {
                unmatched.Add($"{key.ExternalId} on {key.Package.Ecosystem}:{key.Package.Name}@{key.Package.Version}");
            }
            else if (baselineCommit is not null && !ReachabilityRollup.SameRevision(entry.Revision, baselineCommit))
            {
                staleRevisions[entry.Revision] = staleRevisions.GetValueOrDefault(entry.Revision) + 1;
            }
            else
            {
                ReachabilityRollup.Store(finding, entry.Verdict, entry.Revision, now);
                updated++;
            }
        }

        // Tracked entities, saved with the SLA decisions: a verdict can change which deadline applies (never for a KEV finding).
        await SlaRecorder.SaveAsync(db, now, ct);

        var warnings = new List<string>();
        if (unmatched.Count > 0)
        {
            warnings.Add($"{unmatched.Count} verdict(s) matched no finding of this project and were ignored, for example: {string.Join("; ", unmatched.Take(MaxExamples))}.");
        }

        foreach (var (revision, count) in staleRevisions.OrderBy(r => r.Key, StringComparer.Ordinal))
        {
            warnings.Add($"{count} verdict(s) for revision '{revision}' were ignored: the project's current baseline is revision '{baselineCommit}'. Run the analysis on the current baseline.");
        }

        return ReachabilityUploadResult.Succeeded(new ReachabilityUploadResponse(
            Received: items.Count,
            Updated: updated,
            Unmatched: unmatched.Count,
            Stale: staleRevisions.Values.Sum(),
            Warnings: warnings));
    }

    private static ReachabilityInput ToInput(ReachabilityUploadItem item) =>
        new(item.Status, item.Level, item.Symbols, item.CallChain, item.Reason);

    private static Dictionary<string, string[]> Validate(IReadOnlyList<ReachabilityUploadItem> items)
    {
        var errors = new Dictionary<string, List<string>>(StringComparer.Ordinal);

        void AddError(string key, string message)
        {
            if (!errors.TryGetValue(key, out var list))
            {
                errors[key] = list = [];
            }
            list.Add(message);
        }

        var revisions = new Dictionary<(PackageKey Package, string ExternalId), string>();
        for (var i = 0; i < items.Count; i++)
        {
            var item = items[i];
            if (item is null)
            {
                AddError($"Items[{i}]", "A verdict is required.");
                continue;
            }

            if (string.IsNullOrWhiteSpace(item.ExternalId) || item.ExternalId.Trim().Length > 200)
                AddError($"Items[{i}].ExternalId", "ExternalId is required and must be 200 characters or fewer.");
            if (string.IsNullOrWhiteSpace(item.Ecosystem) || item.Ecosystem.Trim().Length > 50)
                AddError($"Items[{i}].Ecosystem", "Ecosystem is required and must be 50 characters or fewer.");
            if (string.IsNullOrWhiteSpace(item.PackageName) || item.PackageName.Trim().Length > 300)
                AddError($"Items[{i}].PackageName", "PackageName is required and must be 300 characters or fewer.");
            if (string.IsNullOrWhiteSpace(item.Version) || item.Version.Trim().Length > 150)
                AddError($"Items[{i}].Version", "Version is required and must be 150 characters or fewer.");
            if (string.IsNullOrWhiteSpace(item.SourceRevision) || item.SourceRevision.Trim().Length > 64)
                AddError($"Items[{i}].SourceRevision", "SourceRevision (the analysed commit) is required and must be 64 characters or fewer.");
            foreach (var (field, message) in ReachabilityRollup.Validate(ToInput(item)))
                AddError($"Items[{i}].{field}", message);

            if (string.IsNullOrWhiteSpace(item.ExternalId) || string.IsNullOrWhiteSpace(item.Ecosystem)
                || string.IsNullOrWhiteSpace(item.PackageName) || string.IsNullOrWhiteSpace(item.Version)
                || string.IsNullOrWhiteSpace(item.SourceRevision))
            {
                continue;
            }

            var key = (Package: PackageKey.Normalize(item.Ecosystem, item.PackageName, item.Version), ExternalId: item.ExternalId.Trim());
            if (revisions.TryGetValue(key, out var first) && !ReachabilityRollup.SameRevision(first, item.SourceRevision))
                AddError($"Items[{i}].SourceRevision", $"Another verdict for {key.ExternalId} on {key.Package.Name}@{key.Package.Version} names revision '{first}'. One upload analyses one revision.");
            else
                revisions[key] = item.SourceRevision.Trim();
        }

        return errors.ToDictionary(kvp => kvp.Key, kvp => kvp.Value.ToArray(), StringComparer.Ordinal);
    }
}

public sealed class ReachabilityUploadResult
{
    public ReachabilityUploadResponse? Response { get; private init; }
    public Dictionary<string, string[]>? ValidationErrors { get; private init; }
    public string? ForbiddenDetail { get; private init; }
    public string? NotFoundDetail { get; private init; }

    public static ReachabilityUploadResult Succeeded(ReachabilityUploadResponse response) => new() { Response = response };
    public static ReachabilityUploadResult ValidationFailed(Dictionary<string, string[]> errors) => new() { ValidationErrors = errors };
    public static ReachabilityUploadResult Forbidden(string detail) => new() { ForbiddenDetail = detail };
    public static ReachabilityUploadResult NotFound(string detail) => new() { NotFoundDetail = detail };
}
