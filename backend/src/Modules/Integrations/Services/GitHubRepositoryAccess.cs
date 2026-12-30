using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;

namespace TrombaPortal.Modules.Integrations.Services;

/// <summary>An open door to one repository: a token for one operation, and the repository as it is now.</summary>
public sealed record GitHubAccess(string Token, GitHubRepository Repository, bool IsPublic);

/// <summary>Checks a repository immediately before a write: access, owner, visibility, consent and capability.</summary>
public sealed class GitHubRepositoryAccess(TrombaDbContext db, GitHubAppClient client)
{
    public async Task<GitHubAccess> OpenForWriteAsync(IntegrationProviderSettings settings, GitHubTarget target, string operation, CancellationToken ct)
    {
        string token;
        GitHubRepository repository;
        try
        {
            token = await client.RepositoryTokenAsync(settings, target.RepositoryId,
                operation == GitHubOperations.Issues ? "issues" : "pull_requests", "write", ct);
            repository = await client.ReadRepositoryAsync(token, target.RepositoryId, ct);
        }
        catch (GitHubException ex) when (ex.StatusCode == 422 || ex.Failure == GitHubFailure.Blocked && IntegrationRouting.IsConnected(settings))
        {
            // The repository was taken out of the installation, or the app lacks the permission.
            await RevokeAsync(target.RepositoryId, null, "repository_removed", "system:github", ct);
            throw Blocked("The GitHub App cannot access this repository, or lacks the permission it needs.");
        }
        if (repository.OwnerId != target.OwnerId)
        {
            await RevokeAsync(target.RepositoryId, null, "repository_transferred", "system:github", ct);
            throw Blocked("The GitHub repository changed owner. An Admin has to bind it again.");
        }
        if (repository.Archived) throw Blocked("The GitHub repository is archived.");
        if (operation == GitHubOperations.Issues && !repository.HasIssues) throw Blocked("Issues are disabled in the GitHub repository.");

        switch (repository.Visibility)
        {
            case "private":
                // Consent was given for the repository as it was. If it is made public again, an Admin decides again.
                await RevokeAsync(target.RepositoryId, null, "visibility_changed", "system:github", ct);
                return new(token, repository, IsPublic: false);
            case "public":
                if (!await HasConsentAsync(repository, operation, ct))
                    throw Blocked(operation == GitHubOperations.Issues
                        ? "The GitHub repository is public, and no Admin has allowed public issues for it."
                        : "The GitHub repository is public, and no Admin has allowed public pull request comments for it.");
                return new(token, repository, IsPublic: true);
            default:
                await RevokeAsync(target.RepositoryId, null, "visibility_changed", "system:github", ct);
                throw Blocked("Only private and public GitHub repositories are supported. This one is internal or of unknown visibility.");
        }
    }

    /// <summary>For looking up what the portal wrote earlier, and for showing a repository to an Admin. Writes nothing.</summary>
    public async Task<GitHubAccess> OpenForReadAsync(IntegrationProviderSettings settings, long repositoryId, string? permission, CancellationToken ct)
    {
        var token = await client.RepositoryTokenAsync(settings, repositoryId, permission, "read", ct);
        var repository = await client.ReadRepositoryAsync(token, repositoryId, ct);
        return new(token, repository, repository.Visibility != "private");
    }

    public Task<bool> HasConsentAsync(GitHubRepository repository, string operation, CancellationToken ct) =>
        db.GitHubPublicConsents.AsNoTracking().AnyAsync(c =>
            c.RepositoryId == repository.Id && c.Operation == operation && c.OwnerId == repository.OwnerId, ct);

    /// <summary>Removes consent, for all repositories or operations when null, and records it. Saved at once, whatever happens next.</summary>
    public async Task RevokeAsync(long? repositoryId, string? operation, string reason, string actor, CancellationToken ct)
    {
        var consents = await db.GitHubPublicConsents.AsNoTracking()
            .Where(c => (repositoryId == null || c.RepositoryId == repositoryId) && (operation == null || c.Operation == operation))
            .ToListAsync(ct);
        foreach (var consent in consents)
        {
            await db.Database.ExecuteSqlAsync($"""
                WITH removed AS (
                    DELETE FROM github_public_consents WHERE "RepositoryId" = {consent.RepositoryId} AND "Operation" = {consent.Operation} RETURNING 1)
                INSERT INTO audit_logs ("Id", "Actor", "Action", "EntityType", "EntityId", "DetailsJson", "Timestamp")
                SELECT {Guid.NewGuid()}, {actor}, 'GitHub.PublicConsentChanged', 'GitHubRepository', {GitHubAppClient.Text(consent.RepositoryId)},
                       {JsonSerializer.Serialize(new { consent.RepositoryId, consent.OwnerId, consent.Operation, Granted = false, Reason = reason })}::jsonb, now()
                FROM removed
                """, ct);
        }
    }

    public void Grant(GitHubRepository repository, string operation, string actor)
    {
        var now = DateTimeOffset.UtcNow;
        db.GitHubPublicConsents.Add(new GitHubPublicConsent
        {
            RepositoryId = repository.Id, OwnerId = repository.OwnerId, Operation = operation, Actor = actor, GrantedAt = now
        });
        db.AuditLogs.Add(new AuditLog
        {
            Id = Guid.NewGuid(), Actor = actor, Action = "GitHub.PublicConsentChanged", EntityType = "GitHubRepository",
            EntityId = GitHubAppClient.Text(repository.Id), Timestamp = now,
            DetailsJson = JsonSerializer.Serialize(new { RepositoryId = repository.Id, repository.OwnerId, Operation = operation, Granted = true })
        });
    }

    private static GitHubException Blocked(string message) => new(GitHubFailure.Blocked, message);
}
