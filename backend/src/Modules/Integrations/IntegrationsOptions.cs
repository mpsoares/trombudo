namespace TrombaPortal.Modules.Integrations;

public sealed class IntegrationsOptions
{
    public const string SectionName = "BackgroundJobs:OutboxDispatcher";

    public int BatchSize { get; set; } = 20;
    public int MaxAttempts { get; set; } = 5;
}
