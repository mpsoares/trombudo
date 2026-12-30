using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Modules.Integrations.Contracts;

namespace TrombaPortal.Modules.Integrations.Services;

/// <summary>A refused settings change. With a field it is invalid input, otherwise the status says what is wrong.</summary>
public sealed class ProviderSettingsException(string message, string? field = null, int statusCode = StatusCodes.Status409Conflict) : Exception(message)
{
    public string? Field { get; } = field;
    public int StatusCode { get; } = statusCode;
}

/// <summary>
/// The Admin side of the provider selection. Every change holds the lock that every write to a provider holds,
/// so nothing is sent while the destination changes.
/// </summary>
public sealed class ProviderSettingsService(TrombaDbContext db, GitHubAppClient client, GitHubRepositoryAccess repositories, GitHubCredentials credentials)
{
    private static readonly TimeSpan MaxWait = TimeSpan.FromSeconds(3);
    private const string Stale = "The settings changed in the meantime. Reload them and try again.";

    private Task<IntegrationProviderSettings> TrackedAsync(CancellationToken ct) => db.IntegrationProvider.SingleAsync(ct);

    public async Task<IntegrationProviderResponse> ProviderAsync(CancellationToken ct)
    {
        var settings = await IntegrationRouting.CurrentAsync(db, ct);
        return new(settings.Provider, settings.Revision, IntegrationRouting.IsConnected(settings),
            await db.ProjectAzureDevOpsIntegrations.AnyAsync(c => c.Enabled, ct), settings.UpdatedBy, settings.UpdatedAt);
    }

    public async Task<ProviderSwitchPreview> PreviewAsync(string provider, CancellationToken ct)
    {
        if (!IntegrationProviders.IsValid(provider)) throw new ProviderSettingsException("Select None, AzureDevOps or GitHub.", "provider");
        var settings = await IntegrationRouting.CurrentAsync(db, ct);
        var projects = await db.Projects.AsNoTracking().Where(p => !p.IsArchived).OrderBy(p => p.Name).Select(p => new { p.Id, p.Name }).ToListAsync(ct);

        Func<Guid, string?> reason = _ => null;
        if (provider == IntegrationProviders.GitHub)
        {
            var bindings = await db.GitHubProjectBindings.AsNoTracking().ToDictionaryAsync(b => b.ProjectId, ct);
            reason = id => IntegrationRouting.IssueTarget(settings, bindings.GetValueOrDefault(id)).Blocked;
        }
        else if (provider == IntegrationProviders.AzureDevOps)
        {
            var configs = await db.ProjectAzureDevOpsIntegrations.AsNoTracking().Select(c => new { c.ProjectId, c.Enabled }).ToListAsync(ct);
            reason = id => (configs.FirstOrDefault(c => c.ProjectId == id) ?? configs.FirstOrDefault(c => c.ProjectId == null)) is { Enabled: true }
                ? null : "Azure DevOps integration is not configured or enabled for this project.";
        }

        var unresolved = await db.GitHubDeliveries.CountAsync(d => d.State == GitHubDeliveryStates.Claimed, ct);
        var tickets = await db.Findings.Where(f => f.WorkItemId != null).Select(f => f.WorkItemId + "|" + f.WorkItemProvider + "|" + f.WorkItemRepositoryId)
            .Concat(db.Set<AiReviewFinding>().Where(f => f.WorkItemId != null).Select(f => f.WorkItemId + "|" + f.WorkItemProvider + "|" + f.WorkItemRepositoryId))
            .Concat(db.SystemAdvisories.Where(f => f.WorkItemId != null).Select(f => f.WorkItemId + "|" + f.WorkItemProvider + "|" + f.WorkItemRepositoryId))
            .Distinct().CountAsync(ct);
        return new(settings.Provider, provider, settings.Revision, projects.Count,
            [.. projects.Select(p => new ProjectWithoutDestination(p.Id, p.Name, reason(p.Id) ?? "")).Where(p => p.Reason.Length > 0)],
            await PendingAsync(ct), unresolved, tickets, SwitchBlocked(settings, provider, unresolved));
    }

    private static string? SwitchBlocked(IntegrationProviderSettings settings, string provider, int unresolved) =>
        settings.Provider == provider ? "This provider is already selected."
        : provider == IntegrationProviders.GitHub && !IntegrationRouting.IsConnected(settings) ? "Complete the GitHub App connection first."
        : unresolved > 0 ? "Settle the GitHub deliveries with an unknown result first."
        : null;

    private Task<int> PendingAsync(CancellationToken ct) => db.Database.SqlQuery<int>($"""
        SELECT count(*)::int AS "Value" FROM outbox_messages
        WHERE "Status" IN ('Pending', 'Processing') AND "ProcessedAt" IS NULL AND "Destination" = ANY({IntegrationRouting.Destinations})
        """).SingleAsync(ct);

    public async Task<IntegrationProviderResponse> SwitchAsync(UpdateIntegrationProviderRequest request, string actor, CancellationToken ct)
    {
        if (!IntegrationProviders.IsValid(request.Provider)) throw new ProviderSettingsException("Select None, AzureDevOps or GitHub.", "provider");
        if (!request.Confirmed) throw new ProviderSettingsException("Confirm the change after reading its preview.", "confirmed");

        await using (await WorkItemService.AcquireAsync(db, MaxWait, ct))
        {
            await using var tx = await db.Database.BeginTransactionAsync(ct);
            var settings = await TrackedAsync(ct);
            if (settings.Revision != request.Revision) throw new ProviderSettingsException(Stale);
            var unresolved = await db.GitHubDeliveries.CountAsync(d => d.State == GitHubDeliveryStates.Claimed, ct);
            if (SwitchBlocked(settings, request.Provider, unresolved) is { } blocked)
                throw new ProviderSettingsException(blocked, request.Provider == IntegrationProviders.GitHub && !IntegrationRouting.IsConnected(settings) ? "provider" : null);

            // Parked where an Admin sees it. The old revision in the payload keeps it parked, also after switching back.
            var parked = await db.Database.ExecuteSqlAsync($"""
                UPDATE outbox_messages SET "Status" = 'DeadLetter', "LastError" = {IntegrationRouting.DestinationChanged}
                WHERE "Status" IN ('Pending', 'Processing') AND "ProcessedAt" IS NULL AND "Destination" = ANY({IntegrationRouting.Destinations})
                """, ct);
            var previous = settings.Provider;
            settings.Provider = request.Provider;
            settings.Revision++;
            settings.UpdatedBy = actor;
            settings.UpdatedAt = DateTimeOffset.UtcNow;
            Audit(actor, "Integration.ProviderChanged", "IntegrationProvider", "1",
                new { From = previous, To = settings.Provider, settings.Revision, ParkedDeliveries = parked });
            await db.SaveChangesAsync(ct);
            await tx.CommitAsync(ct);
        }
        return await ProviderAsync(ct);
    }

    public async Task<GitHubSettingsResponse> GitHubAsync(CancellationToken ct)
    {
        var settings = await IntegrationRouting.CurrentAsync(db, ct);
        var bindings = await db.GitHubProjectBindings.AsNoTracking().ToDictionaryAsync(b => b.ProjectId, ct);
        var projects = await db.Projects.AsNoTracking().Where(p => !p.IsArchived).OrderBy(p => p.Name).Select(p => new { p.Id, p.Name }).ToListAsync(ct);
        var claims = await db.GitHubDeliveries.AsNoTracking().Where(d => d.State == GitHubDeliveryStates.Claimed).OrderBy(d => d.UpdatedAt).ToListAsync(ct);
        var names = bindings.Values.Where(b => b.RepositoryId is not null).Select(b => (Id: b.RepositoryId!.Value, b.RepositoryName))
            .Append((Id: settings.CentralRepositoryId ?? 0, RepositoryName: settings.CentralRepositoryName)).DistinctBy(r => r.Id).ToDictionary(r => r.Id, r => r.RepositoryName);
        var central = IntegrationRouting.CentralTarget(settings);
        return new(settings.SettingsRevision, settings.AppId, settings.InstallationId, settings.ProtectedPrivateKey is not null,
            IntegrationRouting.IsConnected(settings), new(settings.CentralRepositoryId, settings.CentralRepositoryName, central.Blocked),
            await HasConsentAsync(settings.CentralRepositoryId, settings.CentralOwnerId, GitHubOperations.Issues, ct), settings.AutoCreateAdvisoryIssues,
            [.. projects.Select(p =>
            {
                var binding = bindings.GetValueOrDefault(p.Id);
                return new GitHubProjectSummary(p.Id, p.Name, binding?.RepositoryName, binding?.IssueTarget ?? GitHubIssueTargets.Source,
                    Destination(IntegrationRouting.IssueTarget(settings, binding)), binding?.PostPrComments == true, binding?.AutoCreateEnabled == true);
            })],
            [.. claims.Select(c => new UnresolvedGitHubDelivery(c.DeliveryKey,
                c.DeliveryKey.StartsWith("pr:", StringComparison.Ordinal) ? GitHubOperations.PrComments : GitHubOperations.Issues,
                c.RepositoryId, names.GetValueOrDefault(c.RepositoryId), c.UpdatedAt))],
            settings.UpdatedBy, settings.UpdatedAt);
    }

    public async Task<GitHubSettingsResponse> UpdateGitHubAsync(UpdateGitHubSettingsRequest request, string actor, CancellationToken ct)
    {
        var key = string.IsNullOrWhiteSpace(request.PrivateKey) ? null : request.PrivateKey.Trim();
        if (request.RemoveCredentials && (key is not null || request.AppId is not null || request.InstallationId is not null))
            throw new ProviderSettingsException("Either enter credentials or remove them.", "removeCredentials");
        if (request.AppId is <= 0) throw new ProviderSettingsException("Enter the numeric App ID.", "appId");
        if (request.InstallationId is <= 0) throw new ProviderSettingsException("Enter the numeric installation ID.", "installationId");
        if (key is not null && (key.Length > 16_384 || !GitHubCredentials.IsPrivateKey(key)))
            throw new ProviderSettingsException("Enter the RSA private key of the GitHub App in PEM format.", "privateKey");
        if (key is not null && request.AppId is null) throw new ProviderSettingsException("Enter the App ID that the key belongs to.", "appId");

        await using (await WorkItemService.AcquireAsync(db, MaxWait, ct))
        {
            var settings = await TrackedAsync(ct);
            if (settings.SettingsRevision != request.Revision) throw new ProviderSettingsException(Stale);
            // The saved key is encrypted for its App ID, and another app has another key.
            if (settings.ProtectedPrivateKey is not null && settings.AppId != request.AppId && key is null && !request.RemoveCredentials)
                throw new ProviderSettingsException("Enter the private key of the new app.", "privateKey");

            var installationChanged = settings.AppId != request.AppId || settings.InstallationId != request.InstallationId;
            var previousCentral = settings.CentralRepositoryId;
            settings.AppId = request.AppId;
            settings.InstallationId = request.InstallationId;
            if (request.RemoveCredentials) settings.ProtectedPrivateKey = null;
            else if (key is not null) settings.ProtectedPrivateKey = credentials.Protect(request.AppId!.Value, key);

            GitHubRepository? central = null;
            if (request.CentralRepositoryId is not { } centralId)
            {
                (settings.CentralRepositoryId, settings.CentralOwnerId, settings.CentralRepositoryName) = (null, null, null);
            }
            else if (previousCentral != centralId || installationChanged && IntegrationRouting.IsConnected(settings)
                || request.AutoCreateAdvisoryIssues || request.AllowPublicCentralIssues)
            {
                central = await VerifyAsync(settings, centralId, "centralRepositoryId", ct);
                if (!central.HasIssues) throw new ProviderSettingsException("Issues are disabled in this repository.", "centralRepositoryId");
                (settings.CentralRepositoryId, settings.CentralOwnerId, settings.CentralRepositoryName) = (central.Id, central.OwnerId, central.FullName);
            }
            if (request.AutoCreateAdvisoryIssues && (central is null || central.Visibility == "public" && !request.AllowPublicCentralIssues))
                throw new ProviderSettingsException(central is null ? "Choose a central repository before creating issues automatically."
                    : "Allow public issues for the central repository before creating them automatically.", "autoCreateAdvisoryIssues");
            settings.AutoCreateAdvisoryIssues = request.AutoCreateAdvisoryIssues;
            settings.SettingsRevision++;
            settings.UpdatedBy = actor;
            settings.UpdatedAt = DateTimeOffset.UtcNow;

            await using var tx = await db.Database.BeginTransactionAsync(ct);
            Audit(actor, "GitHub.ConnectionChanged", "IntegrationProvider", "1", new
            {
                settings.AppId, settings.InstallationId, settings.CentralRepositoryId, settings.AutoCreateAdvisoryIssues,
                KeyReplaced = key is not null, CredentialsRemoved = request.RemoveCredentials
            });
            await db.SaveChangesAsync(ct);
            if (installationChanged) await repositories.RevokeAsync(null, null, "installation_changed", actor, ct);
            await ReleaseConsentAsync(previousCentral, actor, ct);
            if (settings.CentralRepositoryId is { } id)
                await SetConsentAsync(central, id, GitHubOperations.Issues, request.AllowPublicCentralIssues, actor, ct);
            await db.SaveChangesAsync(ct);
            await tx.CommitAsync(ct);
        }
        return await GitHubAsync(ct);
    }

    /// <summary>Reads metadata only.</summary>
    public async Task<GitHubConnectionTest> TestAsync(CancellationToken ct)
    {
        var settings = await IntegrationRouting.CurrentAsync(db, ct);
        var installation = await client.ReadInstallationAsync(settings, ct);
        var (list, complete) = installation.Suspended ? ([], true) : await client.ListRepositoriesAsync(settings, ct);
        return new(installation.AppSlug, installation.Account, installation.Suspended, installation.CanReadMetadata, installation.CanWriteIssues,
            installation.CanWritePullRequests, WriteAccessVerified: false,
            [.. list.OrderBy(r => r.FullName, StringComparer.OrdinalIgnoreCase).Select(r => new GitHubRepositoryOption(r.Id, r.FullName, r.Visibility, r.HasIssues, Unusable(r)))],
            complete);
    }

    /// <summary>For an Admin who looked at GitHub and found nothing there. The next attempt sends again.</summary>
    public async Task<GitHubSettingsResponse> ReleaseAsync(string deliveryKey, string actor, CancellationToken ct)
    {
        await using (await WorkItemService.AcquireAsync(db, MaxWait, ct))
        {
            var claim = await db.GitHubDeliveries.SingleOrDefaultAsync(d => d.DeliveryKey == deliveryKey && d.State == GitHubDeliveryStates.Claimed, ct)
                ?? throw new ProviderSettingsException("This delivery is no longer unresolved.", statusCode: StatusCodes.Status404NotFound);
            db.Remove(claim);
            Audit(actor, "GitHub.DeliveryReleased", "GitHubDelivery", deliveryKey, new { claim.RepositoryId, claim.SubjectIds });
            await db.SaveChangesAsync(ct);
        }
        return await GitHubAsync(ct);
    }

    public async Task<GitHubProjectResponse> ProjectAsync(Guid projectId, CancellationToken ct)
    {
        await RequireProjectAsync(projectId, ct);
        var settings = await IntegrationRouting.CurrentAsync(db, ct);
        var saved = await db.GitHubProjectBindings.AsNoTracking().SingleOrDefaultAsync(b => b.ProjectId == projectId, ct);
        var binding = saved ?? new GitHubProjectBinding { ProjectId = projectId, Revision = 0 };
        return new(projectId, binding.Revision,
            new(binding.RepositoryId, binding.RepositoryName, binding.RepositoryId is null ? "No GitHub repository is bound to this project." : null),
            binding.IssueTarget, Destination(IntegrationRouting.IssueTarget(settings, binding)), binding.PostPrComments,
            binding.AutoCreateEnabled, binding.AutoCreateMinSeverity, binding.AutoCreateOnKev, binding.AutoCreateEpssThreshold,
            await HasConsentAsync(binding.RepositoryId, binding.OwnerId, GitHubOperations.Issues, ct),
            await HasConsentAsync(binding.RepositoryId, binding.OwnerId, GitHubOperations.PrComments, ct),
            saved?.UpdatedBy, saved?.UpdatedAt);
    }

    public async Task<GitHubProjectResponse> UpdateProjectAsync(Guid projectId, UpdateGitHubProjectRequest request, string actor, CancellationToken ct)
    {
        await RequireProjectAsync(projectId, ct);
        if (!GitHubIssueTargets.IsValid(request.IssueTarget)) throw new ProviderSettingsException("Select Source, Central or Disabled.", "issueTarget");
        if (request.AutoCreateEpssThreshold is < 0m or > 1m) throw new ProviderSettingsException("Enter a value between 0 and 1.", "autoCreateEpssThreshold");
        if (!Enum.IsDefined(request.AutoCreateMinSeverity)) throw new ProviderSettingsException("Select a severity.", "autoCreateMinSeverity");
        if (request.PostPrComments && request.RepositoryId is null)
            throw new ProviderSettingsException("Bind a repository before posting pull request comments.", "postPrComments");

        await using (await WorkItemService.AcquireAsync(db, MaxWait, ct))
        {
            var settings = await IntegrationRouting.CurrentAsync(db, ct);
            var binding = await db.GitHubProjectBindings.SingleOrDefaultAsync(b => b.ProjectId == projectId, ct);
            if ((binding?.Revision ?? 0) != request.Revision) throw new ProviderSettingsException(Stale);
            if (binding is null) db.Add(binding = new GitHubProjectBinding { ProjectId = projectId, Revision = 0 });

            var previous = binding.RepositoryId;
            GitHubRepository? source = null;
            if (request.RepositoryId is not { } repositoryId)
            {
                (binding.RepositoryId, binding.OwnerId, binding.RepositoryName) = (null, null, null);
            }
            else
            {
                var needed = previous != repositoryId || request.PostPrComments || request.AllowPublicIssues || request.AllowPublicPrComments
                    || request.AutoCreateEnabled && request.IssueTarget == GitHubIssueTargets.Source;
                try
                {
                    source = await VerifyAsync(settings, repositoryId, "repositoryId", ct);
                    // Saving again is how an Admin accepts a new owner or name.
                    (binding.RepositoryId, binding.OwnerId, binding.RepositoryName) = (source.Id, source.OwnerId, source.FullName);
                }
                catch (Exception ex) when (!needed && ex is (GitHubException or ProviderSettingsException or CryptographicException))
                {
                    // Switching features off must work while GitHub does not answer.
                }
            }
            binding.IssueTarget = request.IssueTarget;
            if (request.PostPrComments && source!.Visibility == "public" && !request.AllowPublicPrComments)
                throw new ProviderSettingsException("The repository is public. Allow public pull request comments first.", "postPrComments");
            if (request.AutoCreateEnabled) await RequireIssueDestinationAsync(settings, binding, source, request.AllowPublicIssues, ct);

            binding.PostPrComments = request.PostPrComments;
            binding.AutoCreateEnabled = request.AutoCreateEnabled;
            binding.AutoCreateMinSeverity = request.AutoCreateMinSeverity;
            binding.AutoCreateOnKev = request.AutoCreateOnKev;
            binding.AutoCreateEpssThreshold = request.AutoCreateEpssThreshold;
            binding.Revision++;
            binding.UpdatedBy = actor;
            binding.UpdatedAt = DateTimeOffset.UtcNow;

            await using var tx = await db.Database.BeginTransactionAsync(ct);
            Audit(actor, "GitHub.BindingChanged", "Project", projectId.ToString(), new
            {
                ProjectId = projectId, PreviousRepositoryId = previous, binding.RepositoryId, binding.IssueTarget, binding.PostPrComments, binding.AutoCreateEnabled
            });
            await db.SaveChangesAsync(ct);
            await ReleaseConsentAsync(previous, actor, ct);
            if (binding.RepositoryId is { } id)
            {
                await SetConsentAsync(source, id, GitHubOperations.Issues, request.AllowPublicIssues, actor, ct);
                await SetConsentAsync(source, id, GitHubOperations.PrComments, request.AllowPublicPrComments, actor, ct);
            }
            await db.SaveChangesAsync(ct);
            await tx.CommitAsync(ct);
        }
        return await ProjectAsync(projectId, ct);
    }

    private async Task RequireIssueDestinationAsync(
        IntegrationProviderSettings settings, GitHubProjectBinding binding, GitHubRepository? source, bool allowPublicSource, CancellationToken ct)
    {
        const string field = "autoCreateEnabled";
        var (target, blocked) = IntegrationRouting.IssueTarget(settings, binding);
        if (target is null) throw new ProviderSettingsException(blocked!, field);
        var fromSource = source?.Id == target.RepositoryId;
        var repository = fromSource ? source! : await VerifyAsync(settings, target.RepositoryId, field, ct);
        if (!repository.HasIssues) throw new ProviderSettingsException("Issues are disabled in the target repository.", field);
        if (repository.Visibility == "public" && !(fromSource ? allowPublicSource : await repositories.HasConsentAsync(repository, GitHubOperations.Issues, ct)))
            throw new ProviderSettingsException("The target repository is public. Allow public issues for it first.", field);
    }

    private async Task<GitHubRepository> VerifyAsync(IntegrationProviderSettings settings, long repositoryId, string field, CancellationToken ct)
    {
        if (!IntegrationRouting.IsConnected(settings)) throw new ProviderSettingsException("Complete the GitHub App connection first.", field);
        try
        {
            var repository = (await repositories.OpenForReadAsync(settings, repositoryId, null, ct)).Repository;
            return Unusable(repository) is { } reason ? throw new ProviderSettingsException(reason, field) : repository;
        }
        catch (GitHubException ex) when (ex.Failure == GitHubFailure.Blocked || ex.StatusCode == StatusCodes.Status422UnprocessableEntity)
        {
            throw new ProviderSettingsException("The GitHub App cannot access this repository.", field);
        }
    }

    private static string? Unusable(GitHubRepository repository) =>
        repository.Archived ? "The repository is archived."
        : repository.Visibility is not ("private" or "public") ? "Only private and public repositories are supported."
        : null;

    private Task<bool> HasConsentAsync(long? repositoryId, long? ownerId, string operation, CancellationToken ct) =>
        db.GitHubPublicConsents.AsNoTracking().AnyAsync(c => c.RepositoryId == repositoryId && c.OwnerId == ownerId && c.Operation == operation, ct);

    private async Task SetConsentAsync(GitHubRepository? repository, long repositoryId, string operation, bool allow, string actor, CancellationToken ct)
    {
        if (!allow)
        {
            await repositories.RevokeAsync(repositoryId, operation, "revoked", actor, ct);
        }
        else if (repository is { Visibility: "public" } && !await repositories.HasConsentAsync(repository, operation, ct))
        {
            // Consent for an earlier owner does not carry over.
            await repositories.RevokeAsync(repositoryId, operation, "repository_transferred", actor, ct);
            repositories.Grant(repository, operation, actor);
        }
    }

    /// <summary>Consent does not outlive the last use of a repository. Runs after the new binding is saved.</summary>
    private async Task ReleaseConsentAsync(long? repositoryId, string actor, CancellationToken ct)
    {
        if (repositoryId is not { } id || await db.GitHubProjectBindings.AnyAsync(b => b.RepositoryId == id, ct)
            || await db.IntegrationProvider.AnyAsync(s => s.CentralRepositoryId == id, ct)) return;
        await repositories.RevokeAsync(id, null, "repository_unbound", actor, ct);
    }

    private async Task RequireProjectAsync(Guid projectId, CancellationToken ct)
    {
        if (!await db.Projects.AnyAsync(p => p.Id == projectId, ct))
            throw new ProviderSettingsException("Project not found.", statusCode: StatusCodes.Status404NotFound);
    }

    private static GitHubDestination Destination((GitHubTarget? Target, string? Blocked) issue) =>
        new(issue.Target?.RepositoryId, issue.Target?.RepositoryName, issue.Blocked);

    private void Audit(string actor, string action, string type, string id, object details) => db.AuditLogs.Add(new AuditLog
    {
        Id = Guid.NewGuid(), Actor = actor, Action = action, EntityType = type, EntityId = id,
        DetailsJson = JsonSerializer.Serialize(details), Timestamp = DateTimeOffset.UtcNow
    });
}
