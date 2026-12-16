namespace TrombaPortal.Modules.Scanning;

public sealed class ScanningOptions
{
    public const string SectionName = "Scanning";

    public bool EnableBackgroundWorker { get; set; }
    public int IntervalMinutes { get; set; } = 360;
    public decimal EpssSpikeDelta { get; set; } = 0.20m;
    public decimal EpssSpikeFloor { get; set; } = 0.50m;
    public int SuppressionExpiryNoticeDays { get; set; } = 7;

    public string OsvBatchUrl { get; set; } = "https://api.osv.dev/v1/querybatch";
    public string OsvVulnUrlTemplate { get; set; } = "https://api.osv.dev/v1/vulns/{0}";
    public string EpssApiUrl { get; set; } = "https://api.first.org/data/v1/epss";
    public string CisaKevUrl { get; set; } = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
}

public sealed record ActiveScanRunResponse(
    bool LockAcquired,
    int DistinctPackagesEvaluated,
    int ProjectsScanned,
    int NewFindings,
    int UpdatedFindings,
    int OutboxEventsEnqueued,
    DateTimeOffset CompletedAt);
