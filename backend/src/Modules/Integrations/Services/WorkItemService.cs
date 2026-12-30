using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Modules.Integrations.Contracts;

namespace TrombaPortal.Modules.Integrations.Services;

/// <summary>Another delivery or a change of provider holds the lock. Trying again helps.</summary>
public sealed class DeliveryBusyException() : Exception("Another delivery is in progress. Try again in a moment.");

/// <summary>Tickets that a person asks for. It picks the selected provider, and a ticket that exists always wins.</summary>
public sealed class WorkItemService(TrombaDbContext db, AzureDevOpsConnector azure, GitHubIssueService github)
{
    private static readonly TimeSpan MaxWait = TimeSpan.FromSeconds(10);

    /// <summary>One lock for every write to a provider and for changing the provider, so that no write straddles a change.</summary>
    internal static async Task<SessionLock> AcquireAsync(TrombaDbContext db, TimeSpan wait, CancellationToken ct)
    {
        var until = DateTimeOffset.UtcNow + wait;
        while (true)
        {
            if (await SessionLock.TryAcquireAsync(db, AdvisoryLockKeys.AzureDevOpsWorkItem, ct) is { } gate) return gate;
            if (DateTimeOffset.UtcNow >= until) throw new DeliveryBusyException();
            await Task.Delay(250, ct);
        }
    }

    public async Task<WorkItemTriggerResult> CreateForFindingAsync(Guid findingId, string actor, CancellationToken ct)
    {
        await using var gate = await AcquireAsync(db, MaxWait, ct);
        var finding = await db.Findings.Include(f => f.Project).Include(f => f.Package).FirstOrDefaultAsync(f => f.Id == findingId, ct);
        if (finding is null) return WorkItemTriggerResult.NotFound($"Finding '{findingId}' was not found.");
        if (!string.IsNullOrWhiteSpace(finding.WorkItemId))
            return WorkItemTriggerResult.Succeeded(new(finding.Id, finding.WorkItemId, finding.WorkItemUrl, AlreadyExisted: true, finding.WorkItemProvider));

        var settings = await IntegrationRouting.CurrentAsync(db, ct);
        switch (settings.Provider)
        {
            case IntegrationProviders.AzureDevOps:
                return await azure.CreateWorkItemForFindingAsync(findingId, actor, ct);
            case IntegrationProviders.GitHub:
                var binding = await db.GitHubProjectBindings.AsNoTracking().SingleOrDefaultAsync(b => b.ProjectId == finding.ProjectId, ct);
                var (target, blocked) = IntegrationRouting.IssueTarget(settings, binding);
                if (target is null) return WorkItemTriggerResult.NotConfigured(blocked!);
                var (issue, _) = await github.CreateForFindingsAsync(settings, target, [finding], actor, ct);
                return WorkItemTriggerResult.Succeeded(new(finding.Id, issue.Number, issue.Url, AlreadyExisted: false, settings.Provider));
            default:
                return WorkItemTriggerResult.NotConfigured(IntegrationRouting.NoProvider);
        }
    }

    public async Task<AdvisoryWorkItemTriggerResult> CreateForAdvisoryAsync(Guid advisoryId, string actor, CancellationToken ct)
    {
        await using var gate = await AcquireAsync(db, MaxWait, ct);
        var advisory = await db.SystemAdvisories.FirstOrDefaultAsync(a => a.Id == advisoryId, ct);
        if (advisory is null) return AdvisoryWorkItemTriggerResult.NotFound($"System advisory '{advisoryId}' was not found.");
        if (!string.IsNullOrWhiteSpace(advisory.WorkItemId))
            return AdvisoryWorkItemTriggerResult.Succeeded(new(advisory.Id, advisory.WorkItemId, advisory.WorkItemUrl, AlreadyExisted: true, advisory.WorkItemProvider));

        var settings = await IntegrationRouting.CurrentAsync(db, ct);
        switch (settings.Provider)
        {
            case IntegrationProviders.AzureDevOps:
                return await azure.CreateWorkItemForAdvisoryAsync(advisoryId, actor, ct);
            case IntegrationProviders.GitHub:
                var (target, blocked) = IntegrationRouting.CentralTarget(settings);
                if (target is null) return AdvisoryWorkItemTriggerResult.NotConfigured(blocked!);
                var issue = await github.CreateForAdvisoryAsync(settings, target, advisory, actor, ct);
                return AdvisoryWorkItemTriggerResult.Succeeded(new(advisory.Id, issue.Number, issue.Url, AlreadyExisted: false, settings.Provider));
            default:
                return AdvisoryWorkItemTriggerResult.NotConfigured(IntegrationRouting.NoProvider);
        }
    }

    public async Task<SharedWorkItemResult> CreateSharedAsync(IReadOnlyCollection<Guid> findingIds, string actor, CancellationToken ct)
    {
        await using var gate = await AcquireAsync(db, MaxWait, ct);
        var settings = await IntegrationRouting.CurrentAsync(db, ct);
        if (settings.Provider == IntegrationProviders.AzureDevOps) return await azure.CreateSharedWorkItemAsync(findingIds, actor, ct);
        if (settings.Provider != IntegrationProviders.GitHub) return new(null, 400, IntegrationRouting.NoProvider);

        var findings = await db.Findings.Include(f => f.Project).Include(f => f.Package).Where(f => findingIds.Contains(f.Id)).ToListAsync(ct);
        if (findings.Count == 0) return new(null, 404, "None of these findings exist.");
        var projectIds = findings.Select(f => f.ProjectId).Distinct().ToArray();
        var bindings = await db.GitHubProjectBindings.AsNoTracking().Where(b => projectIds.Contains(b.ProjectId)).ToDictionaryAsync(b => b.ProjectId, ct);
        var routes = projectIds.Select(id => IntegrationRouting.IssueTarget(settings, bindings.GetValueOrDefault(id))).ToList();
        if (routes.Select(r => r.Target?.RepositoryId).Distinct().Count() > 1)
            return new(null, 409, "These findings go to different GitHub repositories. Send the findings of each project separately.");
        if (projectIds.Length > 1) return new(null, 400, "A work item covers one project. Send the findings of each project separately.");

        findings.RemoveAll(f => !string.IsNullOrWhiteSpace(f.WorkItemId));
        if (findings.Count == 0) return new(null, 409, "All of these findings already have a work item.");
        if (routes[0].Target is not { } target) return new(null, 400, routes[0].Blocked);
        var (issue, linked) = await github.CreateForFindingsAsync(settings, target, findings, actor, ct);
        return new(new CreateSharedWorkItemResponse(issue.Number, issue.Url, linked, settings.Provider), 201, null);
    }

    /// <summary>Says where work items for these findings would go, without contacting the provider or creating anything.</summary>
    public async Task<WorkItemPreviewResponse> PreviewAsync(IReadOnlyCollection<Guid> findingIds, CancellationToken ct)
    {
        var settings = await IntegrationRouting.CurrentAsync(db, ct);
        if (settings.Provider == IntegrationProviders.AzureDevOps) return await azure.PreviewWorkItemsAsync(findingIds, ct);

        var findings = await db.Findings.AsNoTracking().Where(f => findingIds.Contains(f.Id))
            .OrderBy(f => f.Project.Name).ThenBy(f => f.Id)
            .Select(f => new { f.Id, f.ProjectId, ProjectName = f.Project.Name, f.WorkItemId }).ToListAsync(ct);
        var open = findings.Where(f => string.IsNullOrWhiteSpace(f.WorkItemId)).ToList();
        var projectIds = open.Select(f => f.ProjectId).Distinct().ToArray();
        var bindings = await db.GitHubProjectBindings.AsNoTracking().Where(b => projectIds.Contains(b.ProjectId)).ToDictionaryAsync(b => b.ProjectId, ct);

        List<WorkItemDestination> destinations = [];
        List<WorkItemBlockedProject> blocked = [];
        var withoutDestination = 0;
        foreach (var project in open.GroupBy(f => (f.ProjectId, f.ProjectName)).OrderBy(g => g.Key.ProjectName, StringComparer.Ordinal))
        {
            var (target, reason) = settings.Provider == IntegrationProviders.GitHub
                ? IntegrationRouting.IssueTarget(settings, bindings.GetValueOrDefault(project.Key.ProjectId))
                : (null, IntegrationRouting.NoProvider);
            if (target is null)
            {
                blocked.Add(new(project.Key.ProjectName, reason!));
                withoutDestination += project.Count();
                continue;
            }
            destinations.Add(new(null, null, null, null, null, project.Key.ProjectName, [.. project.Select(f => f.Id)],
                settings.Provider, target.RepositoryName));
        }
        return new(destinations, [.. blocked.Select(b => b.ProjectName)], withoutDestination, findings.Count - open.Count, settings.Provider, blocked);
    }

    /// <summary>Where new tickets would go, for everyone who may create one. Holds names only, never settings or credentials.</summary>
    public async Task<WorkItemLinkBases> DestinationsAsync(CancellationToken ct)
    {
        var settings = await IntegrationRouting.CurrentAsync(db, ct);
        var bases = await azure.GetWorkItemLinkBasesAsync(ct);
        switch (settings.Provider)
        {
            case IntegrationProviders.GitHub:
                var bindings = await db.GitHubProjectBindings.AsNoTracking().ToListAsync(ct);
                return bases with
                {
                    Provider = settings.Provider,
                    DefaultDestination = Describe(IntegrationRouting.IssueTarget(settings, null)),
                    AdvisoryDestination = Describe(IntegrationRouting.CentralTarget(settings)),
                    ProjectDestinations = bindings.ToDictionary(b => b.ProjectId, b => Describe(IntegrationRouting.IssueTarget(settings, b)))
                };
            case IntegrationProviders.AzureDevOps:
                var configs = await db.ProjectAzureDevOpsIntegrations.AsNoTracking()
                    .Select(c => new { c.ProjectId, c.Enabled, c.AzureProject }).ToListAsync(ct);
                WorkItemDestinationSummary Azure(bool enabled, string? name) => enabled ? new(name, null)
                    : new(null, "Azure DevOps integration is not configured or enabled.");
                var shared = configs.FirstOrDefault(c => c.ProjectId == null);
                var summary = Azure(shared is { Enabled: true }, shared?.AzureProject);
                return bases with
                {
                    Provider = settings.Provider, DefaultDestination = summary, AdvisoryDestination = summary,
                    ProjectDestinations = configs.Where(c => c.ProjectId != null).ToDictionary(c => c.ProjectId!.Value, c => Azure(c.Enabled, c.AzureProject))
                };
            default:
                var none = new WorkItemDestinationSummary(null, IntegrationRouting.NoProvider);
                return bases with { Provider = settings.Provider, DefaultDestination = none, AdvisoryDestination = none };
        }
    }

    private static WorkItemDestinationSummary Describe((GitHubTarget? Target, string? Blocked) route) => new(route.Target?.RepositoryName, route.Blocked);
}
