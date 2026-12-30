using System.Globalization;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;

namespace TrombaPortal.Modules.Integrations.Services;

/// <summary>A GitHub repository that an Admin chose, with the owner it had then.</summary>
public sealed record GitHubTarget(long RepositoryId, long OwnerId, string RepositoryName);

/// <summary>Where a queued ticket goes. The outbox keeps it, so a later change of destination stops the ticket instead of redirecting it.</summary>
public sealed record WorkItemRoute(string Provider, long Revision, long? RepositoryId = null, string? AzureRoute = null);

/// <summary>
/// The only place that decides which provider and repository receive tickets and pull request comments.
/// Nothing here reads a destination from a scan, a git remote, a project slug or a pull request.
/// </summary>
public static class IntegrationRouting
{
    public const string DestinationChanged = "destination_changed";

    /// <summary>The outbox destinations that write to the company's provider.</summary>
    public static readonly string[] Destinations = ["AzureDevOps", "AzureDevOpsPrComment", "GitHubIssue", "GitHubPrComment"];

    public static async Task<IntegrationProviderSettings> CurrentAsync(TrombaDbContext db, CancellationToken ct) =>
        await db.IntegrationProvider.AsNoTracking().SingleAsync(ct);

    public static bool IsConnected(IntegrationProviderSettings settings) =>
        settings is { AppId: not null, InstallationId: not null, ProtectedPrivateKey: not null };

    /// <summary>The repository for new issues of a project, or why there is none.</summary>
    public static (GitHubTarget? Target, string? Blocked) IssueTarget(IntegrationProviderSettings settings, GitHubProjectBinding? binding)
    {
        if (!IsConnected(settings)) return (null, "The GitHub App connection is not complete.");
        return (binding?.IssueTarget ?? GitHubIssueTargets.Source) switch
        {
            GitHubIssueTargets.Disabled => (null, "GitHub issues are disabled for this project."),
            GitHubIssueTargets.Central => CentralTarget(settings),
            _ => SourceTarget(binding) is { } source ? (source, null) : (null, "No GitHub repository is bound to this project.")
        };
    }

    public static (GitHubTarget? Target, string? Blocked) CentralTarget(IntegrationProviderSettings settings)
    {
        if (!IsConnected(settings)) return (null, "The GitHub App connection is not complete.");
        return settings is { CentralRepositoryId: { } id, CentralOwnerId: { } owner, CentralRepositoryName: { } name }
            ? (new(id, owner, name), null)
            : (null, "No central GitHub repository is configured.");
    }

    /// <summary>Pull request comments only ever go here.</summary>
    public static GitHubTarget? SourceTarget(GitHubProjectBinding? binding) =>
        binding is { RepositoryId: { } id, OwnerId: { } owner, RepositoryName: { } name } ? new(id, owner, name) : null;

    /// <summary>The route of automatic tickets for each project. Null where the active provider does not create them.</summary>
    public static async Task<Dictionary<Guid, WorkItemRoute?>> AutomaticRoutesAsync(TrombaDbContext db, Guid[] projectIds, CancellationToken ct)
    {
        var settings = await CurrentAsync(db, ct);
        switch (settings.Provider)
        {
            case IntegrationProviders.AzureDevOps:
                return (await AzureDevOpsConnector.RoutesAsync(db, projectIds, ct)).ToDictionary(r => r.Key,
                    r => r.Value is null ? null : new WorkItemRoute(settings.Provider, settings.Revision, AzureRoute: r.Value));
            case IntegrationProviders.GitHub:
                var bindings = await db.GitHubProjectBindings.AsNoTracking()
                    .Where(b => projectIds.Contains(b.ProjectId) && b.AutoCreateEnabled).ToDictionaryAsync(b => b.ProjectId, ct);
                return projectIds.ToDictionary(id => id, id =>
                    bindings.TryGetValue(id, out var binding) && IssueTarget(settings, binding).Target is { } target
                        ? new WorkItemRoute(settings.Provider, settings.Revision, target.RepositoryId) : null);
            default:
                return projectIds.ToDictionary(id => id, _ => (WorkItemRoute?)null);
        }
    }

    /// <summary>The route of a ticket that a person asks for, or why the active provider cannot take it.</summary>
    public static async Task<(WorkItemRoute? Route, string? Blocked)> ManualRouteAsync(TrombaDbContext db, Guid projectId, CancellationToken ct)
    {
        var settings = await CurrentAsync(db, ct);
        if (settings.Provider == IntegrationProviders.GitHub)
        {
            var binding = await db.GitHubProjectBindings.AsNoTracking().SingleOrDefaultAsync(b => b.ProjectId == projectId, ct);
            var (target, blocked) = IssueTarget(settings, binding);
            return (target is null ? null : new(settings.Provider, settings.Revision, target.RepositoryId), blocked);
        }
        if (settings.Provider == IntegrationProviders.None) return (null, NoProvider);

        var configs = await db.ProjectAzureDevOpsIntegrations.AsNoTracking()
            .Where(c => c.ProjectId == null || c.ProjectId == projectId).Select(c => new { c.ProjectId, c.Enabled }).ToListAsync(ct);
        var config = configs.FirstOrDefault(c => c.ProjectId == projectId) ?? configs.FirstOrDefault(c => c.ProjectId == null);
        return config is { Enabled: true }
            ? (new(settings.Provider, settings.Revision), null)
            : (null, "Azure DevOps integration is not configured or enabled for this project.");
    }

    /// <summary>The route of automatic tickets for company watchlist advisories, which belong to no project.</summary>
    public static async Task<WorkItemRoute?> AutomaticAdvisoryRouteAsync(TrombaDbContext db, CancellationToken ct)
    {
        var settings = await CurrentAsync(db, ct);
        return settings.Provider switch
        {
            // Without a global configuration the delivery fails visibly, which tells the Admin what is missing.
            IntegrationProviders.AzureDevOps => new(settings.Provider, settings.Revision),
            IntegrationProviders.GitHub when settings.AutoCreateAdvisoryIssues && CentralTarget(settings).Target is { } target =>
                new(settings.Provider, settings.Revision, target.RepositoryId),
            _ => null
        };
    }

    public const string NoProvider = "No ticket provider is selected. An Admin selects one in Integrations.";

    /// <summary>
    /// Added to the deduplication key of a queued ticket, so that a new destination can be approved after the old one was parked.
    /// Empty for the first Azure DevOps revision, whose keys carry no route.
    /// </summary>
    public static string KeySuffix(WorkItemRoute route) =>
        route is { Provider: IntegrationProviders.AzureDevOps, Revision: 1 } ? ""
            : string.Create(CultureInfo.InvariantCulture, $":r{route.Revision}{(route.RepositoryId is { } id ? $":{id}" : "")}");

    /// <summary>The suffix that a ticket requested now would get, for each project. Work under another suffix belongs to an earlier destination.</summary>
    public static async Task<Func<Guid, string>> KeySuffixesAsync(TrombaDbContext db, Guid[] projectIds, CancellationToken ct)
    {
        var settings = await CurrentAsync(db, ct);
        if (settings.Provider != IntegrationProviders.GitHub) return _ => KeySuffix(new(settings.Provider, settings.Revision));
        var bindings = await db.GitHubProjectBindings.AsNoTracking().Where(b => projectIds.Contains(b.ProjectId)).ToDictionaryAsync(b => b.ProjectId, ct);
        return id => KeySuffix(new(settings.Provider, settings.Revision, IssueTarget(settings, bindings.GetValueOrDefault(id)).Target?.RepositoryId));
    }

    /// <summary>Whether queued work still belongs to the selected provider and revision. Work without a revision predates the selection.</summary>
    public static bool IsCurrent(IntegrationProviderSettings settings, string destination, string payloadJson)
    {
        var provider = destination.StartsWith("GitHub", StringComparison.Ordinal) ? IntegrationProviders.GitHub : IntegrationProviders.AzureDevOps;
        return settings.Provider == provider && settings.Revision == (ReadInt64(payloadJson, "routingRevision") ?? 1);
    }

    public static long? ReadInt64(string payloadJson, string name)
    {
        using var doc = JsonDocument.Parse(payloadJson);
        return doc.RootElement.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Number && value.TryGetInt64(out var number)
            ? number : null;
    }
}
