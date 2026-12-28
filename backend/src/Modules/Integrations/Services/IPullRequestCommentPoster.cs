using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Modules.Integrations.Services;

/// <summary>
/// Delivers advisory AI PR review comments to a specific Git hosting provider via the Outbox.
/// </summary>
public interface IPullRequestCommentPoster
{
    string Provider { get; }
    Task PostAsync(OutboxMessage message, CancellationToken ct);
}
