using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Reflection;

namespace TrombaPortal.Infrastructure.Observability;

/// <summary>
/// Shared OpenTelemetry ActivitySource and bounded domain Meter (`TrombaPortal`) for OBS-01.
/// Label sets are strictly bounded — never emit project slugs, user IDs, emails, or raw URLs as metric tags.
/// </summary>
public static class TrombaTelemetry
{
    public const string DefaultServiceName = "tromba-portal-api";
    public const string ActivitySourceName = "TrombaPortal";
    public const string MeterName = "TrombaPortal";

    public static string ServiceVersion { get; } =
        typeof(TrombaTelemetry).Assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
        ?? typeof(TrombaTelemetry).Assembly.GetName().Version?.ToString()
        ?? "1.0.0";

    public static readonly ActivitySource ActivitySource = new(ActivitySourceName, ServiceVersion);
    public static readonly Meter Meter = new(MeterName, ServiceVersion);

    // Bounded domain metrics (plan/specs/monitoring.md §6)
    private static readonly Histogram<double> IngestDurationMs = Meter.CreateHistogram<double>(
        "tromba.ingest.duration",
        unit: "ms",
        description: "Scan and reachability ingest processing duration.");

    private static readonly Counter<long> IngestWarnings = Meter.CreateCounter<long>(
        "tromba.ingest.warnings",
        unit: "{warning}",
        description: "Tolerant-reader warnings emitted during ingest.");

    private static readonly Counter<long> IngestFailures = Meter.CreateCounter<long>(
        "tromba.ingest.failures",
        unit: "{failure}",
        description: "Ingest validation, schema, or unexpected failures.");

    private static readonly Counter<long> JobRuns = Meter.CreateCounter<long>(
        "tromba.jobs.runs",
        unit: "{run}",
        description: "Background job executions by job name, status, and trigger.");

    private static readonly Counter<long> GitHubDeliveries = Meter.CreateCounter<long>(
        "tromba.outbox.github_deliveries",
        unit: "{delivery}",
        description: "Queued GitHub deliveries by operation and outcome.");

    private static readonly Counter<long> OutboxAzdoRetries = Meter.CreateCounter<long>(
        "tromba.outbox.azdo_retries",
        unit: "{retry}",
        description: "Azure DevOps outbox delivery failures and retries.");

    private static readonly Counter<long> FeedFailures = Meter.CreateCounter<long>(
        "tromba.feeds.failures",
        unit: "{failure}",
        description: "Upstream vulnerability and enrichment feed sync failures.");

    private static readonly Counter<long> AuthRejections = Meter.CreateCounter<long>(
        "tromba.auth.rejections",
        unit: "{rejection}",
        description: "HTTP 401/403 authentication and authorization rejections.");

    private static readonly Counter<long> PackageHealthFetches = Meter.CreateCounter<long>(
        "tromba.package_health.fetches",
        unit: "{fetch}",
        description: "Public package registry lookups for PackageHealthSync.");

    private static readonly Counter<long> PackageScoringFetches = Meter.CreateCounter<long>(
        "tromba.package_scoring.fetches",
        unit: "{fetch}",
        description: "Lookups of public package data for PackageScoreSync.");

    // Lock-free snapshots for observable outbox gauges (refreshed asynchronously, never blocking DB in scrape callbacks)
    private static double _oldestPendingAgeSeconds;
    private static readonly ConcurrentDictionary<string, long> DeadLettersByDestination = new(StringComparer.Ordinal);

    private static long _craOpenCases, _craOverdueSteps, _craUnassessedSignals;

    static TrombaTelemetry()
    {
        Meter.CreateObservableGauge("tromba.cra.open_cases", () => Volatile.Read(ref _craOpenCases), "{case}", "Open cases about exploited vulnerabilities and severe incidents.");
        Meter.CreateObservableGauge("tromba.cra.overdue_steps", () => Volatile.Read(ref _craOverdueSteps), "{step}", "Reports to the authorities whose legal deadline has passed.");
        Meter.CreateObservableGauge("tromba.cra.unassessed_signals", () => Volatile.Read(ref _craUnassessedSignals), "{signal}", "Exploited vulnerabilities that nobody assessed yet.");

        Meter.CreateObservableGauge(
            "tromba.outbox.pending_oldest_age",
            observeValue: () => Volatile.Read(ref _oldestPendingAgeSeconds),
            unit: "s",
            description: "Age in seconds of the oldest pending outbox message.");

        Meter.CreateObservableGauge(
            "tromba.outbox.dead_letter",
            observeValues: ObserveDeadLetters,
            unit: "{message}",
            description: "Current count of dead-letter outbox messages by destination.");
    }

    private static IEnumerable<Measurement<long>> ObserveDeadLetters()
    {
        foreach (var pair in DeadLettersByDestination)
        {
            yield return new Measurement<long>(pair.Value, new KeyValuePair<string, object?>("destination", pair.Key));
        }
    }

    public static void UpdateOutboxSnapshot(double oldestPendingAgeSeconds, IReadOnlyDictionary<string, long> deadLettersByDestination)
    {
        Volatile.Write(ref _oldestPendingAgeSeconds, Math.Max(0, oldestPendingAgeSeconds));
        foreach (var known in new[] { "AzureDevOps", "AzureDevOpsPrComment", "GitHubIssue", "GitHubPrComment", "Email", "Portal", "Unsupported" })
        {
            DeadLettersByDestination[known] = deadLettersByDestination.TryGetValue(known, out var count) ? count : 0;
        }
    }

    public static void UpdateCraSnapshot(long openCases, long overdueSteps, long unassessedSignals)
    {
        Volatile.Write(ref _craOpenCases, openCases);
        Volatile.Write(ref _craOverdueSteps, overdueSteps);
        Volatile.Write(ref _craUnassessedSignals, unassessedSignals);
    }

    public static void RecordIngestDuration(double durationMs, string outcome, string ingestKind = "cli")
    {
        var bounded = outcome switch
        {
            "succeeded" or "failed" or "validation_error" => outcome,
            _ => "failed"
        };
        var boundedKind = ingestKind == "sbom" ? "sbom" : "cli";
        IngestDurationMs.Record(
            durationMs,
            new KeyValuePair<string, object?>("outcome", bounded),
            new KeyValuePair<string, object?>("ingest_kind", boundedKind));
    }

    public static void RecordIngestWarnings(long count, string source)
    {
        if (count <= 0) return;
        var bounded = source is "scan" or "reachability" or "sbom" ? source : "scan";
        IngestWarnings.Add(count, new KeyValuePair<string, object?>("source", bounded));
    }

    public static void RecordIngestFailure(string reason, string ingestKind = "cli")
    {
        var bounded = reason switch
        {
            "validation" or "project_not_found" or "schema" or "unexpected"
                or "sbom_unsupported_format" or "sbom_invalid" or "sbom_too_large"
                or "sbom_too_many_components" or "sbom_empty" => reason,
            _ => "unexpected"
        };
        var boundedKind = ingestKind == "sbom" ? "sbom" : "cli";
        IngestFailures.Add(
            1,
            new KeyValuePair<string, object?>("reason", bounded),
            new KeyValuePair<string, object?>("ingest_kind", boundedKind));
    }

    public static void RecordJobRun(string jobName, string status, string trigger)
    {
        var boundedJob = jobName switch
        {
            "FeedSync" or "ActiveScan" or "ReportsDigest" or "OutboxDispatcher" or "SlaAlerts"
                or "ReportGenerator" or "ReportCleanup" or "PackageHealthSync" or "PackageScoreSync" or "LicenseEvaluation"
                or "CraDeadlines" or "WatchlistSync" or "UserEmails" or "AiReviewCleanup" => jobName,
            _ => "Other"
        };
        var boundedStatus = status is "Succeeded" or "Failed" or "Skipped" ? status : "Failed";
        var boundedTrigger = trigger is "Scheduled" or "Manual" or "PostFeedSync" or "SbomImport"
            or "PolicyChange" or "ReleaseCreated" or "WatchlistRuleChanged" or "ScanUploaded" ? trigger : "Manual";
        JobRuns.Add(
            1,
            new KeyValuePair<string, object?>("job_name", boundedJob),
            new KeyValuePair<string, object?>("status", boundedStatus),
            new KeyValuePair<string, object?>("trigger", boundedTrigger));
    }

    public static void RecordAzdoRetry(string reason)
    {
        var bounded = reason switch
        {
            "http" or "network" or "timeout" or "credential" or "other" => reason,
            _ => "other"
        };
        OutboxAzdoRetries.Add(1, new KeyValuePair<string, object?>("reason", bounded));
    }

    public static void RecordGitHubDelivery(string destination, string outcome) =>
        GitHubDeliveries.Add(1,
            new KeyValuePair<string, object?>("operation", destination == "GitHubPrComment" ? "pr_comment" : "issue"),
            new KeyValuePair<string, object?>("outcome", outcome is "sent" or "retry" ? outcome : "failed"));

    public static void RecordFeedFailure(string feed)
    {
        var bounded = feed switch
        {
            "osv" or "kev" or "epss" or "ghsa" or "nvd" or "euvd" => feed,
            _ => "osv"
        };
        FeedFailures.Add(1, new KeyValuePair<string, object?>("feed", bounded));
    }

    public static void RecordAuthRejection(int statusCode, string? scheme)
    {
        if (statusCode is not (401 or 403)) return;
        var boundedScheme = (scheme ?? string.Empty).ToLowerInvariant() switch
        {
            "trombasession" or "session" => "session",
            "bearer" => "bearer",
            "apikey" => "apikey",
            "devauth" or "dev" => "dev",
            _ => "anonymous"
        };
        AuthRejections.Add(
            1,
            new KeyValuePair<string, object?>("status_code", statusCode.ToString()),
            new KeyValuePair<string, object?>("scheme", boundedScheme));
    }

    /// <param name="source"><c>deps_dev</c>, <c>npm_downloads</c> or <c>nuget_search</c>.</param>
    /// <param name="outcome"><c>ok</c>, <c>not_found</c>, <c>error</c> or <c>rate_limited</c>.</param>
    public static void RecordPackageScoringFetch(string source, string outcome) =>
        PackageScoringFetches.Add(1, new KeyValuePair<string, object?>("source", source), new KeyValuePair<string, object?>("outcome", outcome));

    public static void RecordPackageHealthFetch(string registry, string outcome)
    {
        var boundedRegistry = registry.Equals("npm", StringComparison.OrdinalIgnoreCase) ? "npm" : "nuget";
        var boundedOutcome = outcome switch
        {
            "ok" or "not_found" or "error" or "rate_limited" => outcome,
            _ => "error"
        };
        PackageHealthFetches.Add(
            1,
            new KeyValuePair<string, object?>("registry", boundedRegistry),
            new KeyValuePair<string, object?>("outcome", boundedOutcome));
    }
}
