namespace TrombaPortal.Modules.Scanning;

public sealed class ScanningOptions
{
    public const string SectionName = "Scanning";

    public int ProjectBatchSize { get; set; } = 20;
    public decimal EpssSpikeDelta { get; set; } = 0.20m;
    public decimal EpssSpikeFloor { get; set; } = 0.50m;
    public int SuppressionExpiryNoticeDays { get; set; } = 7;

    public string OsvBatchUrl { get; set; } = "https://api.osv.dev/v1/querybatch";
    public string OsvVulnUrlTemplate { get; set; } = "https://api.osv.dev/v1/vulns/{0}";
    public string EpssApiUrl { get; set; } = "https://api.first.org/data/v1/epss";
    public string CisaKevUrl { get; set; } = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
    public string NvdCveUrl { get; set; } = "https://services.nvd.nist.gov/rest/json/cves/2.0";
    public bool NvdEnabled { get; set; } = true;
    public string EuvdBaseUrl { get; set; } = "https://euvdservices.enisa.europa.eu";
    public bool EuvdEnabled { get; set; } = true;

    public string NuGetRegistrationBaseUrl { get; set; } = "https://api.nuget.org/v3/registration5-gz-semver2/";
    public string NpmRegistryBaseUrl { get; set; } = "https://registry.npmjs.org/";

    public string DepsDevBaseUrl { get; set; } = "https://api.deps.dev/v3/";
    public string NpmDownloadsBaseUrl { get; set; } = "https://api.npmjs.org/downloads/point/last-month/";
    public string NuGetSearchBaseUrl { get; set; } = "https://azuresearch-usnc.nuget.org/query";

    public int PackageHealthRefreshHours { get; set; } = 24;
    public int PackageHealthErrorRetryHours { get; set; } = 6;
    public int PackageHealthMaxNamesPerRun { get; set; } = 2000;
    public int PackageHealthMaxConcurrency { get; set; } = 4;
    public long PackageHealthNpmMaxBytes { get; set; } = 67_108_864L;
    public int PackageScoreRefreshHours { get; set; } = 48;
    public int PackageScoreErrorRetryHours { get; set; } = 6;
    public int PackageScoreMaxPackagesPerRun { get; set; } = 1000;
    public int PackageScoreMaxConcurrency { get; set; } = 4;
    public int LicenseEvaluationProjectBatchSize { get; set; } = 50;
}

public sealed record ActiveScanRunResponse(
    bool LockAcquired,
    int DistinctPackagesEvaluated,
    int ProjectsScanned,
    int NewFindings,
    int UpdatedFindings,
    int OutboxEventsEnqueued,
    DateTimeOffset CompletedAt);
