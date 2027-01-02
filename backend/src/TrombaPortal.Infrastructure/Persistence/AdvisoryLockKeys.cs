namespace TrombaPortal.Infrastructure.Persistence;

/// <summary>
/// Central registry of PostgreSQL session advisory lock keys (matches plan/specs/background-jobs.md §3.1).
/// Every pg_try_advisory_lock call must reference a constant defined here; never reuse a key.
/// </summary>
public static class AdvisoryLockKeys
{
    public const long FeedSync = 728391044L;
    public const long ActiveScan = 728391045L;
    public const long OutboxDispatcher = 728391046L;
    public const long ReportsDigest = 728391047L;
    public const long SlaAlerts = 728391048L;
    public const long ReportGenerator = 728391049L;
    public const long ReportCleanup = 728391050L;
    public const long AzureDevOpsWorkItem = 728391051L;
    public const long LicenseEvaluation = 728391052L;
    // 728391053 is PackageHealthSyncService.AdvisoryLockKey.
    public const long CraDeadlines = 728391054L;
    public const long WatchlistSync = 728391055L;
    public const long UserEmails = 728391056L;
    public const long AiReviewCleanup = 728391057L;
    public const long PackageScoreSync = 728391058L;
}
