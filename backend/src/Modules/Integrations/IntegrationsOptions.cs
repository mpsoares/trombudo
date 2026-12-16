namespace TrombaPortal.Modules.Integrations;

public sealed class IntegrationsOptions
{
    public const string SectionName = "Integrations";

    public bool EnableOutboxWorker { get; set; }
    public int PollIntervalSeconds { get; set; } = 10;
    public int BatchSize { get; set; } = 20;
    public int MaxAttempts { get; set; } = 5;
}
