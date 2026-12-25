using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;

namespace TrombaPortal.Infrastructure.Governance;

/// <summary>A rule from a repository's files. It hides nothing: it asks an auditor for a suppression.</summary>
/// <param name="Author">What the file says. Nobody has verified it.</param>
public sealed record RepositoryRule(
    SuppressionTargetType TargetType, string TargetValue, SuppressionReasonType Reason, string Justification, DateTimeOffset ExpiresAt, string? Author);

public enum RepositoryRuleState
{
    NotRequested,
    Pending,
    Approved,
    Rejected
}

/// <summary>The IDs that stand for each advisory. An ID that two advisories share names neither.</summary>
public sealed class AdvisoryIds
{
    private readonly List<(string Id, HashSet<string> Ids)> advisories;

    public AdvisoryIds(IEnumerable<(string ExternalId, IReadOnlyCollection<string> Aliases)> findings) =>
        advisories = findings.GroupBy(f => f.ExternalId, StringComparer.OrdinalIgnoreCase)
            // Findings of one advisory can list different IDs. Only the IDs they all have cover every one of them.
            .Select(g => (g.Key, g.Select(f => f.Aliases.Append(g.Key).ToHashSet(StringComparer.OrdinalIgnoreCase))
                .Aggregate((a, b) => { a.IntersectWith(b); return a; }))).ToList();

    public static async Task<AdvisoryIds> LoadAsync(TrombaDbContext db, Guid projectId, CancellationToken ct) =>
        new((await db.Findings.AsNoTracking().Where(f => f.ProjectId == projectId && f.Type == FindingType.Vulnerability)
            .Select(f => new { f.ExternalId, f.Aliases }).Distinct().ToListAsync(ct))
            .Select(f => (f.ExternalId, (IReadOnlyCollection<string>)f.Aliases)));

    /// <returns>The ID the findings are stored under and every ID of the advisory, or just the given one when it is not known.</returns>
    public (string Id, IReadOnlyCollection<string> Ids) Find(string id)
    {
        var found = advisories.Where(a => a.Ids.Contains(id)).Take(2).ToList();
        return found.Count == 1 ? found[0] : (id, [id]);
    }
}

/// <summary>Turns the rules of a repository into requests, for a scan and for the CLI's sync command.</summary>
public static class SuppressionRequests
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web) { Converters = { new JsonStringEnumConverter() } };

    private static bool IsSame(string justification, DateTimeOffset expires, string otherJustification, DateTimeOffset otherExpires) =>
        justification == otherJustification && (expires - otherExpires).Duration() < TimeSpan.FromSeconds(1);

    /// <summary>
    /// What the portal has decided on each rule, in the same order, and the ID a request should name. An advisory has several IDs,
    /// and the portal shows a request on a finding by the one ID it stores, so a rule for another ID of it names that one.
    /// </summary>
    public static async Task<List<(RepositoryRuleState State, RepositoryRule Rule)>> GetStatesAsync(
        TrombaDbContext db, Guid projectId, IReadOnlyList<RepositoryRule> rules, DateTimeOffset now, CancellationToken ct)
    {
        var decisions = await db.Suppressions.AsNoTracking().Where(s => s.ProjectId == projectId || s.ProjectId == null).ToListAsync(ct);
        var advisories = await AdvisoryIds.LoadAsync(db, projectId, ct);

        return rules.Select(rule =>
        {
            var target = rule.TargetValue.Trim();
            var (id, ids) = rule.TargetType == SuppressionTargetType.Cve ? advisories.Find(target) : (target, [target]);
            var package = SuppressionRuleEvaluator.ParsePackageTarget(target);
            bool Names(Suppression s) => s.TargetType == rule.TargetType && ids.Contains(s.TargetValue.Trim(), StringComparer.OrdinalIgnoreCase);
            bool Covers(Suppression s) => Names(s) || (rule.TargetType == SuppressionTargetType.Package && s.TargetType == rule.TargetType
                && SuppressionRuleEvaluator.MatchesPackage(SuppressionRuleEvaluator.ParsePackageTarget(s.TargetValue),
                    package.Ecosystem ?? "", package.Name, package.Version ?? ""));

            var state = decisions.Any(s => s.Status == SuppressionStatus.Approved && s.ExpiresAt > now && Covers(s)) ? RepositoryRuleState.Approved
                : decisions.Any(s => s.Status == SuppressionStatus.Pending && s.ExpiresAt > now && Covers(s)) ? RepositoryRuleState.Pending
                : decisions.Any(s => s.Status == SuppressionStatus.Rejected && Names(s) && IsSame(s.Justification, s.ExpiresAt, rule.Justification.Trim(), rule.ExpiresAt))
                    ? RepositoryRuleState.Rejected
                : RepositoryRuleState.NotRequested;
            return (state, rule with { TargetValue = id });
        }).ToList();
    }

    /// <returns>How many requests are new.</returns>
    public static async Task<int> AddAsync(
        TrombaDbContext db,
        Project project,
        IReadOnlyList<RepositoryRule> rules,
        AdvisoryIds advisories,
        string branch,
        string actor,
        DateTimeOffset now,
        CancellationToken ct)
    {
        var added = 0;
        var isProtectedBranch = project.IsProtectedBranch(branch);
        var existing = await db.Suppressions
            .AsNoTracking()
            .Where(s =>
                (s.ProjectId == project.Id || s.ProjectId == null)
                && (s.Status == SuppressionStatus.Pending || s.Status == SuppressionStatus.Approved)
                && s.ExpiresAt > now)
            .ToListAsync(ct);

        // The rule of a protected branch is the one that counts, so it takes the place of a request still waiting from another branch.
        bool CanReplace(Suppression s) => isProtectedBranch && s.Status == SuppressionStatus.Pending && s.ProjectId == project.Id
            && s.RequestedFromBranch is { } from && !project.IsProtectedBranch(from);

        var existingByKey = existing.ToLookup(s => (s.TargetType, s.TargetValue.Trim().ToUpperInvariant()));
        var handledKeys = new HashSet<(SuppressionTargetType, string)>();

        var rejected = await db.Suppressions
            .AsNoTracking()
            .Where(s => (s.ProjectId == project.Id || s.ProjectId == null) && s.Status == SuppressionStatus.Rejected)
            .Select(s => new { s.TargetType, s.TargetValue, s.Justification, s.ExpiresAt })
            .ToListAsync(ct);

        foreach (var rule in rules)
        {
            var target = rule.TargetValue.Trim();
            var justification = rule.Justification.Trim();
            if (target.Length > 300) target = target[..300];
            if (justification.Length > 2000) justification = justification[..2000];

            var ids = rule.TargetType == SuppressionTargetType.Cve ? advisories.Find(target).Ids : [target];

            // A rejected rule that has not changed is not a new request.
            if (rejected.Any(s => s.TargetType == rule.TargetType && ids.Contains(s.TargetValue.Trim(), StringComparer.OrdinalIgnoreCase)
                && IsSame(s.Justification, s.ExpiresAt, justification, rule.ExpiresAt)))
            {
                continue;
            }

            var dedupKey = (rule.TargetType, target.ToUpperInvariant());
            var waiting = ids.SelectMany(id => existingByKey[(rule.TargetType, id.ToUpperInvariant())]).ToList();
            if (!handledKeys.Add(dedupKey) || !waiting.All(CanReplace))
            {
                continue;
            }

            var requestedBy = string.IsNullOrWhiteSpace(rule.Author)
                ? "tromba-cli:local-config"
                : rule.Author.Trim();
            if (requestedBy.Length > 200) requestedBy = requestedBy[..200];

            var same = waiting.FirstOrDefault(s => s.ReasonType == rule.Reason && s.Justification == justification && s.RequestedBy == requestedBy
                && (s.ExpiresAt - rule.ExpiresAt).Duration() < TimeSpan.FromSeconds(1));
            if (same is not null)
            {
                await db.Suppressions.Where(s => s.Id == same.Id && s.Status == SuppressionStatus.Pending)
                    .ExecuteUpdateAsync(u => u.SetProperty(s => s.RequestedFromBranch, branch), ct);
                continue;
            }

            var id = Guid.NewGuid();
            var replacedAll = true;
            foreach (var old in waiting)
            {
                // A new request rather than a changed one, so nobody approves text they have not seen. Skip one being reviewed right now.
                var removed = await db.Database.ExecuteSqlAsync($"""
                    DELETE FROM suppressions WHERE "Id" IN (
                        SELECT "Id" FROM suppressions WHERE "Id" = {old.Id} AND "Status" = 'Pending' FOR UPDATE SKIP LOCKED)
                    """, ct);
                if (removed == 0)
                {
                    replacedAll = false;
                    continue;
                }

                db.AuditLogs.Add(new AuditLog
                {
                    Id = Guid.NewGuid(),
                    Actor = actor,
                    Action = "Suppression.Replaced",
                    EntityType = "Suppression",
                    EntityId = old.Id.ToString(),
                    DetailsJson = JsonSerializer.Serialize(new
                    {
                        old.ProjectId,
                        ProjectSlug = project.Slug,
                        old.TargetType,
                        old.TargetValue,
                        old.RequestedBy,
                        old.RequestedFromBranch,
                        old.ReasonType,
                        old.Justification,
                        old.ExpiresAt,
                        ReplacedBy = id,
                        Branch = branch
                    }, JsonOptions),
                    Timestamp = now
                });
            }

            if (!replacedAll)
            {
                continue;
            }

            var sup = new Suppression
            {
                Id = id,
                ProjectId = project.Id,
                TargetType = rule.TargetType,
                TargetValue = target,
                ReasonType = rule.Reason,
                Justification = justification,
                Status = SuppressionStatus.Pending,
                ExpiresAt = rule.ExpiresAt,
                RequestedBy = requestedBy,
                RequestedFromBranch = branch
            };

            db.Suppressions.Add(sup);
            added++;
            db.AuditLogs.Add(new AuditLog
            {
                Id = Guid.NewGuid(),
                Actor = actor, // The name in the file is only a claim.
                Action = "Suppression.ImportedFromCli",
                EntityType = "Suppression",
                EntityId = sup.Id.ToString(),
                DetailsJson = JsonSerializer.Serialize(new
                {
                    sup.ProjectId,
                    ProjectSlug = project.Slug,
                    Branch = branch,
                    sup.RequestedBy,
                    sup.TargetType,
                    sup.TargetValue,
                    sup.ReasonType,
                    sup.Justification,
                    sup.Status,
                    sup.ExpiresAt
                }, JsonOptions),
                Timestamp = now
            });
            db.OutboxMessages.Add(new OutboxMessage
            {
                Id = Guid.NewGuid(),
                EventType = DomainEventTypes.SuppressionRequested,
                ProjectId = project.Id,
                PayloadJson = JsonSerializer.Serialize(new
                {
                    SuppressionId = sup.Id,
                    sup.ProjectId,
                    ProjectSlug = project.Slug,
                    sup.TargetType,
                    sup.TargetValue,
                    sup.ReasonType,
                    sup.Justification,
                    sup.ExpiresAt,
                    sup.RequestedBy,
                    sup.RequestedFromBranch
                }, JsonOptions),
                CreatedAt = now,
                NextAttemptAt = now
            });
        }

        return added;
    }
}
