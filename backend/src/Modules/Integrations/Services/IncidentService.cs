using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Modules.Integrations.Contracts;

namespace TrombaPortal.Modules.Integrations.Services;

internal sealed class IncidentService(TrombaDbContext db, AdvisoryService advisories)
{
    internal async Task<(IncidentPreview Preview, List<OutboxMessage> Pending)> PrepareAsync(IncidentQuery query, CancellationToken ct)
    {
        var warnings = new List<string>();
        var subjects = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var affected = new List<AffectedPackage>();
        if (query.Package is null)
        {
            subjects.Add(query.Subject);
            try
            {
                var evidence = await advisories.EvidenceAsync(query.Subject, ct);
                subjects.UnionWith(evidence.Details.Aliases.Where(AdvisoryService.IsSupported));
                affected.AddRange(evidence.Packages);
                if (evidence.Details.UnavailableSources.Length > 0 || evidence.Incomplete)
                    warnings.Add("Advisory coverage is partial. Some aliases or package ranges may be missing.");
            }
            catch (CryptographicException)
            {
                warnings.Add("Advisory credentials unavailable. Check the key ring in Integrations.");
            }
            if (affected.Count == 0) warnings.Add("No usable provider package ranges. Showing recorded findings only.");
        }

        var aliases = subjects.Where(s => !s.Equals(query.Subject, StringComparison.OrdinalIgnoreCase)).Order().ToArray();
        var ids = subjects.Select(s => s.ToLowerInvariant()).ToArray();
        var names = affected.Select(p => p.Name).Distinct().ToList();
        if (query.Package is not null) names.Add(query.Package);

        var findings = await db.Findings.AsNoTracking()
            .Where(f => !f.Project.IsArchived && f.Type == FindingType.Vulnerability && f.Status != FindingStatus.Resolved)
            .Where(f => query.Package == null ? ids.Contains(f.ExternalId.ToLower()) : f.Package.Name.ToLower() == query.Package)
            .OrderBy(f => f.Id)
            .Select(f => new { f.ProjectId, f.PackageId, Finding = new IncidentFinding(f.Id, f.ExternalId, f.Status, f.WorkItemId, f.WorkItemUrl) })
            .ToListAsync(ct);
        var byPackage = findings.ToLookup(f => (f.ProjectId, f.PackageId), f => f.Finding);
        var recorded = findings.Select(f => f.PackageId).Distinct().ToArray();
        var inventory = await db.ProjectDependencies.AsNoTracking()
            .Where(d => !d.Project.IsArchived && (names.Contains(d.Package.Name.ToLower()) || recorded.Contains(d.PackageId)))
            .Where(d => query.Ecosystem == null || d.Package.Ecosystem.ToLower() == query.Ecosystem)
            .Select(d => new { d.ProjectId, d.Project.Slug, d.Project.OwnerTeam, d.Project.CriticalityTier,
                d.PackageId, d.Package.Name, d.Package.Ecosystem, d.Package.Version, d.IsTransitive })
            .ToListAsync(ct);
        // Tiers are stored as text. Order by criticality here, not alphabetically in the database.
        // Ordinal comparison keeps the preview ID identical between preview and respond.
        inventory = inventory.OrderBy(d => d.CriticalityTier).ThenBy(d => d.OwnerTeam, StringComparer.Ordinal)
            .ThenBy(d => d.Slug, StringComparer.Ordinal).ThenBy(d => d.PackageId).ToList();
        var groups = inventory.Where(d => query.Package is not null ? query.Matches!(d.Version) :
                byPackage.Contains((d.ProjectId, d.PackageId)) || affected.Any(a =>
                    a.Name.Equals(d.Name, StringComparison.OrdinalIgnoreCase) &&
                    a.Ecosystem.Equals(d.Ecosystem, StringComparison.OrdinalIgnoreCase) && a.Matches(d.Version)))
            .GroupBy(d => new { d.ProjectId, d.Slug, d.OwnerTeam, d.CriticalityTier }).ToList();

        var projectIds = groups.Select(g => g.Key.ProjectId).ToArray();
        var azure = await db.ProjectAzureDevOpsIntegrations.AsNoTracking()
            .Where(c => c.ProjectId == null || projectIds.Contains(c.ProjectId.Value))
            .Select(c => new Route(c.Id, c.ProjectId, c.Enabled, c.UpdatedAt, c.AzureProject)).ToListAsync(ct);
        var provider = await IntegrationRouting.CurrentAsync(db, ct);
        var bindings = await db.GitHubProjectBindings.AsNoTracking()
            .Where(b => projectIds.Contains(b.ProjectId)).ToDictionaryAsync(b => b.ProjectId, ct);
        var prior = await db.Database.SqlQuery<PreviousTicket>($"""
            SELECT "DeduplicationKey", "Status", "PayloadJson"::text AS "PayloadJson" FROM outbox_messages
            WHERE "ProjectId" = ANY({projectIds}) AND "DeduplicationKey" IS NOT NULL AND "EventType" = 'IncidentTicket'
            """).ToDictionaryAsync(m => m.DeduplicationKey, ct);

        var canonical = subjects.Select(s => s.ToUpperInvariant()).Order(StringComparer.Ordinal).FirstOrDefault() ?? query.Subject;
        var pending = new List<OutboxMessage>();
        var projects = new List<IncidentProject>();
        var now = DateTimeOffset.UtcNow;
        foreach (var group in groups)
        {
            var project = group.Key;
            var rows = group.Select(d => new IncidentPackage(d.PackageId, d.Ecosystem, d.Name, d.Version,
                d.IsTransitive, byPackage[(d.ProjectId, d.PackageId)].ToArray())).ToArray();
            // A range investigation is independent of unrelated advisory tickets on the same packages.
            var active = rows.Where(r => query.Package != null || r.Findings.Length == 0 ||
                r.Findings.Any(f => f.Status == FindingStatus.Open)).ToArray();
            var needsTicket = active.Where(r => query.Package != null ||
                !r.Findings.Any(f => !string.IsNullOrEmpty(f.WorkItemId))).ToArray();
            var scope = Hash(new { canonical, project.ProjectId, Packages = active.Select(p => p.PackageId).Order() });
            string? existingTicket = null, existingUrl = null, destination = null, blocked = null;
            var ticketStatus = PlanTicket(needsTicket);
            var alertStatus = active.Length == 0 ? "Suppressed" : "Not configured";
            projects.Add(new(project.ProjectId, project.Slug, project.OwnerTeam, project.CriticalityTier, rows,
                ticketStatus, existingTicket, alertStatus, existingUrl, destination, blocked));

            string PlanTicket(IncidentPackage[] targets)
            {
                if (active.Length == 0) return "Suppressed";
                var baseKey = DomainEventTypes.IncidentTicket + ":" + scope;
                // A ticket that exists wins, also one from an earlier provider or repository.
                var sent = prior.Values.FirstOrDefault(p => p.Status == "Sent" && (p.DeduplicationKey == baseKey
                    || p.DeduplicationKey.StartsWith(baseKey + ":", StringComparison.Ordinal)));
                if (sent is not null)
                {
                    var created = JsonSerializer.Deserialize<IncidentNotice>(sent.PayloadJson);
                    (existingTicket, existingUrl) = (created?.WorkItemId, created?.WorkItemUrl);
                    return "Sent";
                }

                var azureRoute = azure.FirstOrDefault(c => c.ProjectId == project.ProjectId) ?? azure.FirstOrDefault(c => c.ProjectId is null);
                GitHubTarget? target = null;
                switch (provider.Provider)
                {
                    case IntegrationProviders.GitHub:
                        (target, blocked) = IntegrationRouting.IssueTarget(provider, bindings.GetValueOrDefault(project.ProjectId));
                        destination = target?.RepositoryName;
                        break;
                    case IntegrationProviders.AzureDevOps when azureRoute is { Enabled: true }:
                        destination = azureRoute.AzureProject;
                        break;
                    case IntegrationProviders.AzureDevOps:
                        blocked = "Azure DevOps integration is not configured or enabled for this project.";
                        break;
                    default:
                        blocked = IntegrationRouting.NoProvider;
                        break;
                }
                var key = baseKey + IntegrationRouting.KeySuffix(new(provider.Provider, provider.Revision, target?.RepositoryId));
                if (prior.TryGetValue(key, out var previous))
                    return previous.Status == "DeadLetter" ? "Failed" : "Queued";
                if (targets.Length == 0) return "Already linked";
                if (destination is null) return "Not configured";
                var isGitHub = target is not null;
                var notice = new IncidentNotice(query.Subject, project.Slug, project.OwnerTeam ?? "Unassigned",
                    project.CriticalityTier.ToString(), targets.Select(p => $"{p.Ecosystem}:{p.Name}@{p.Version}").ToArray(),
                    targets.Select(p => p.PackageId).ToArray(), query.Package is null
                        ? targets.SelectMany(p => p.Findings).Where(f => f.Status == FindingStatus.Open).Select(f => f.Id).ToArray()
                        : [], isGitHub ? Guid.Empty : azureRoute!.Id, isGitHub ? default : azureRoute!.UpdatedAt,
                    Destination: provider.Provider, RoutingRevision: provider.Revision, RepositoryId: target?.RepositoryId);
                pending.Add(new OutboxMessage
                {
                    Id = Guid.NewGuid(), ProjectId = project.ProjectId, EventType = DomainEventTypes.IncidentTicket, DeduplicationKey = key,
                    PayloadJson = JsonSerializer.Serialize(notice), CreatedAt = now, NextAttemptAt = now
                });
                return "Ready";
            }
        }

        var previewId = Hash(new { query.Subject, aliases, projects, Messages = pending.Select(m => m.PayloadJson) });
        return (new IncidentPreview(query.Subject, previewId, aliases, warnings.ToArray(), projects.ToArray(),
            pending.Count, 0), pending);
    }

    internal static async Task<IncidentNotice> ReadCurrentNoticeAsync(TrombaDbContext db, OutboxMessage message, CancellationToken ct)
    {
        var notice = JsonSerializer.Deserialize<IncidentNotice>(message.PayloadJson)
            ?? throw new InvalidOperationException("Invalid incident payload.");
        var present = await db.ProjectDependencies.CountAsync(d => d.ProjectId == message.ProjectId &&
            !d.Project.IsArchived && notice.PackageIds.Contains(d.PackageId), ct);
        var open = await db.Findings.CountAsync(f => f.ProjectId == message.ProjectId &&
            f.Status == FindingStatus.Open && notice.FindingIds.Contains(f.Id), ct);
        if (present != notice.PackageIds.Length || open != notice.FindingIds.Length)
            throw new InvalidOperationException("The project inventory or findings changed after incident approval.");
        return notice;
    }

    private static string Hash(object data) => Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(data)));
    private sealed record PreviousTicket(string DeduplicationKey, string Status, string PayloadJson);
    private sealed record Route(Guid Id, Guid? ProjectId, bool Enabled, DateTimeOffset UpdatedAt, string AzureProject);
}
