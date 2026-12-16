using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Modules.Integrations.Services;

public interface IIntegrationEventHandler
{
    Task HandleAsync(OutboxMessage message, CancellationToken ct);
}
