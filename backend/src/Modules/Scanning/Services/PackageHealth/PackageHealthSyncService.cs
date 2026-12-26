using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;
using TrombaPortal.Infrastructure.Observability;
using TrombaPortal.Infrastructure.Health;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Modules.Integrations.Services;

namespace TrombaPortal.Modules.Scanning.Services.PackageHealth;

public sealed record PackageHealthSyncResult(
    bool LockAcquired,
    int NamesDue,
    int NamesFetched,
    int NamesNotFound,
    int NamesErrored,
    int HostsRateLimited,
    DateTimeOffset CompletedAt,
    string? SkippedReason = null);

public sealed class PackageHealthSyncService(
    TrombaDbContext db,
    JobRunner jobs,
    IPackageRegistryClient registryClient,
    TyposquatMatcher typosquatMatcher,
    IOptions<ScanningOptions> options,
    ILogger<PackageHealthSyncService> logger)
{
    /// <summary>
    /// Registered in plan/specs/background-jobs.md §3.1 (728391051 is BG-02 AzureDevOpsWorkItem; 728391052 is reserved for SBOM-03).
    /// </summary>
    public const long AdvisoryLockKey = 728391053L;

    private const int UpsertBatchSize = 200;

    public async Task<PackageHealthSyncResult> RunOnceAsync(
        CancellationToken ct,
        TimeSpan? cadence = null,
        string? trigger = null) =>
        await jobs.RunAsync(
            "PackageHealthSync",
            AdvisoryLockKey,
            cadence,
            ExecuteLockedAsync,
            r => r.NamesFetched + r.NamesNotFound,
            ct,
            trigger,
            r => r.SkippedReason)
        ?? new PackageHealthSyncResult(false, 0, 0, 0, 0, 0, DateTimeOffset.UtcNow);

    private async Task<PackageHealthSyncResult> ExecuteLockedAsync(CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        var settings = await EnsureSettingsAsync(ct);
        if (!settings.Enabled)
        {
            logger.LogInformation("PackageHealthSync skipped: package health is disabled.");
            return new PackageHealthSyncResult(true, 0, 0, 0, 0, 0, DateTimeOffset.UtcNow, "Package health is disabled");
        }

        var opts = options.Value;
        var refreshCutoff = now.AddHours(-Math.Max(1, opts.PackageHealthRefreshHours));
        var errorRetryCutoff = now.AddHours(-Math.Max(1, opts.PackageHealthErrorRetryHours));
        var maxNamesPerRun = Math.Clamp(opts.PackageHealthMaxNamesPerRun, 1, 100_000);
        var maxConcurrency = Math.Clamp(opts.PackageHealthMaxConcurrency, 1, 16);

        var inUsePackages = await db.Packages
            .AsNoTracking()
            .Where(p => (p.Ecosystem == "nuget" || p.Ecosystem == "npm")
                && p.ProjectDependencies.Any(d => !d.Project.IsArchived))
            .Select(p => new PackageCandidate(
                p.Id,
                p.Ecosystem,
                p.Name,
                p.Version,
                p.Health != null,
                p.Health != null ? p.Health.RegistryStatus : null,
                p.Health != null ? p.Health.CheckedAt : null,
                p.Health != null ? p.Health.TyposquatOf : null))
            .ToListAsync(ct);

        if (inUsePackages.Count == 0)
        {
            logger.LogInformation(
                "PackageHealthSync finished: due=0 fetched=0 notFound=0 errors=0 rateLimitedHosts=0");
            return new PackageHealthSyncResult(true, 0, 0, 0, 0, 0, DateTimeOffset.UtcNow);
        }

        var groups = inUsePackages
            .GroupBy(p => NameKey(p.Ecosystem, p.Name), StringComparer.Ordinal)
            .Select(g =>
            {
                var first = g.First();
                var packages = g.ToList();
                var typosquatOf = typosquatMatcher.Match(first.Ecosystem, first.Name);
                var hasUnchecked = packages.Any(p => !p.HasHealth);
                var isDue = hasUnchecked || packages.Any(p =>
                    (p.RegistryStatus == PackageRegistryStatus.Error && p.CheckedAt <= errorRetryCutoff)
                    || (p.RegistryStatus != PackageRegistryStatus.Error && p.CheckedAt <= refreshCutoff));
                var oldestChecked = packages.Where(p => p.CheckedAt.HasValue).Select(p => p.CheckedAt!.Value).DefaultIfEmpty(DateTimeOffset.MinValue).Min();
                return new NameGroup(g.Key, first.Ecosystem, first.Name, typosquatOf, hasUnchecked, isDue, oldestChecked, packages);
            })
            .ToList();

        var dueGroups = groups
            .Where(g => g.IsDue)
            .OrderByDescending(g => g.HasUnchecked)
            .ThenBy(g => g.OldestCheckedAt)
            .ThenBy(g => g.Key, StringComparer.Ordinal)
            .Take(maxNamesPerRun)
            .ToList();

        var dueKeys = new HashSet<string>(dueGroups.Select(g => g.Key), StringComparer.Ordinal);

        // Keep TyposquatOf fresh for non-due in-use packages without making network calls (§3.5 rule 3).
        var typosquatUpdates = groups
            .Where(g => !dueKeys.Contains(g.Key))
            .SelectMany(g => g.Packages
                .Where(p => p.HasHealth && !string.Equals(p.TyposquatOf, g.TyposquatOf, StringComparison.Ordinal))
                .Select(p => (p.PackageId, g.TyposquatOf)))
            .ToList();

        if (typosquatUpdates.Count > 0)
        {
            foreach (var chunk in typosquatUpdates.Chunk(UpsertBatchSize))
            {
                var ids = chunk.Select(c => c.PackageId).ToArray();
                var map = chunk.ToDictionary(c => c.PackageId, c => c.TyposquatOf);
                await using var tx = await db.Database.BeginTransactionAsync(ct);
                var existing = await db.PackageHealth.Where(h => ids.Contains(h.PackageId)).ToListAsync(ct);
                foreach (var row in existing)
                {
                    row.TyposquatOf = map[row.PackageId];
                }
                await db.SaveChangesAsync(ct);
                await tx.CommitAsync(ct);
            }
        }

        // Fetch outside any DB transaction, with per-host bounded concurrency and 429 host cutoff (§3.3).
        using var nugetGate = new SemaphoreSlim(maxConcurrency, maxConcurrency);
        using var npmGate = new SemaphoreSlim(maxConcurrency, maxConcurrency);
        var nugetRateLimited = 0;
        var npmRateLimited = 0;

        var fetchedResults = new FetchedGroup?[dueGroups.Count];

        var tasks = dueGroups.Select(async (group, index) =>
        {
            var isNuGet = group.Ecosystem.Equals("nuget", StringComparison.OrdinalIgnoreCase);
            var gate = isNuGet ? nugetGate : npmGate;

            if (IsHostRateLimited(isNuGet, ref nugetRateLimited, ref npmRateLimited))
            {
                return;
            }

            await gate.WaitAsync(ct);
            try
            {
                if (IsHostRateLimited(isNuGet, ref nugetRateLimited, ref npmRateLimited))
                {
                    return;
                }

                RegistryPackageMetadata meta;
                try
                {
                    meta = await registryClient.FetchAsync(group.Ecosystem, group.Name, ct);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    logger.LogDebug("PackageHealth lookup failed for {Ecosystem}/{Name}: {ExceptionType}",
                        group.Ecosystem, group.Name, ex.GetType().Name);
                    meta = RegistryPackageMetadata.Error(ex.GetType().Name);
                }

                if (meta.RateLimited)
                {
                    if (isNuGet)
                    {
                        Interlocked.Exchange(ref nugetRateLimited, 1);
                    }
                    else
                    {
                        Interlocked.Exchange(ref npmRateLimited, 1);
                    }

                    TrombaTelemetry.RecordPackageHealthFetch(group.Ecosystem, "rate_limited");
                    logger.LogDebug("PackageHealth rate-limited on host for {Ecosystem}/{Name}; pausing host for this run",
                        group.Ecosystem, group.Name);
                    return;
                }

                var outcome = meta.Status switch
                {
                    PackageRegistryStatus.Ok => "ok",
                    PackageRegistryStatus.NotFound => "not_found",
                    _ => "error"
                };
                TrombaTelemetry.RecordPackageHealthFetch(group.Ecosystem, outcome);

                if (meta.Status == PackageRegistryStatus.NotFound)
                {
                    logger.LogDebug("PackageHealth not found on public registry: {Ecosystem}/{Name}", group.Ecosystem, group.Name);
                }
                else if (meta.Status == PackageRegistryStatus.Error)
                {
                    logger.LogDebug("PackageHealth error for {Ecosystem}/{Name}: {Error}", group.Ecosystem, group.Name, meta.ErrorSummary);
                }

                fetchedResults[index] = new FetchedGroup(group, meta);
            }
            finally
            {
                gate.Release();
            }
        }).ToArray();

        await Task.WhenAll(tasks);

        var completed = fetchedResults.Where(r => r is not null).Cast<FetchedGroup>().ToList();
        var checkedAt = DateTimeOffset.UtcNow;

        var namesFetched = 0;
        var namesNotFound = 0;
        var namesErrored = 0;

        foreach (var batch in completed.Chunk(UpsertBatchSize))
        {
            var batchPackageIds = batch.SelectMany(b => b.Group.Packages.Select(p => p.PackageId)).Distinct().ToArray();

            await using var tx = await db.Database.BeginTransactionAsync(ct);
            var existingByPackage = await db.PackageHealth
                .Where(h => batchPackageIds.Contains(h.PackageId))
                .ToDictionaryAsync(h => h.PackageId, ct);
            var packagesById = await db.Packages
                .Where(p => batchPackageIds.Contains(p.Id) && p.LicenseSource == null)
                .ToDictionaryAsync(p => p.Id, ct);

            foreach (var item in batch)
            {
                if (item.Meta.Status == PackageRegistryStatus.Ok)
                {
                    namesFetched++;
                }
                else if (item.Meta.Status == PackageRegistryStatus.NotFound)
                {
                    namesNotFound++;
                }
                else
                {
                    namesErrored++;
                }

                foreach (var pkg in item.Group.Packages)
                {
                    if (!existingByPackage.TryGetValue(pkg.PackageId, out var row))
                    {
                        row = new Infrastructure.Entities.PackageHealth { PackageId = pkg.PackageId };
                        db.PackageHealth.Add(row);
                        existingByPackage[pkg.PackageId] = row;
                    }

                    var matchedVersion = ApplyMetadata(row, pkg, item.Group.TyposquatOf, item.Meta, checkedAt);
                    if (matchedVersion?.License is { } registryLicense
                        && !EffectiveLicense.IsMissing(registryLicense)
                        && packagesById.TryGetValue(pkg.PackageId, out var packageEntity)
                        && EffectiveLicense.IsMissing(packageEntity.License))
                    {
                        packageEntity.License = registryLicense;
                        packageEntity.LicenseSource = EffectiveLicense.RegistrySource;
                        packageEntity.IdentifiedLicense = null;
                        packageEntity.IdentificationRuleId = null;
                    }
                }
            }

            await db.SaveChangesAsync(ct);
            await tx.CommitAsync(ct);
            db.ChangeTracker.Clear();
        }

        var rateLimitedHosts = Volatile.Read(ref nugetRateLimited) + Volatile.Read(ref npmRateLimited);
        logger.LogInformation(
            "PackageHealthSync finished: due={NamesDue} fetched={NamesFetched} notFound={NamesNotFound} errors={NamesErrored} rateLimitedHosts={RateLimitedHosts}",
            dueGroups.Count, namesFetched, namesNotFound, namesErrored, rateLimitedHosts);

        return new PackageHealthSyncResult(
            LockAcquired: true,
            NamesDue: dueGroups.Count,
            NamesFetched: namesFetched,
            NamesNotFound: namesNotFound,
            NamesErrored: namesErrored,
            HostsRateLimited: rateLimitedHosts,
            CompletedAt: DateTimeOffset.UtcNow);
    }

    private async Task<PackageHealthSettings> EnsureSettingsAsync(CancellationToken ct)
    {
        var existing = await db.PackageHealthSettings.FirstOrDefaultAsync(ct);
        if (existing is not null)
        {
            return existing;
        }

        var created = new PackageHealthSettings
        {
            Id = Guid.NewGuid(),
            Enabled = PackageHealthRules.DefaultEnabled,
            AbandonedAfterDays = PackageHealthRules.DefaultAbandonedAfterDays
        };
        db.PackageHealthSettings.Add(created);
        await db.SaveChangesAsync(ct);
        return created;
    }

    private static bool IsHostRateLimited(bool isNuGet, ref int nugetRateLimited, ref int npmRateLimited) =>
        isNuGet ? Volatile.Read(ref nugetRateLimited) != 0 : Volatile.Read(ref npmRateLimited) != 0;

    private static RegistryVersionMetadata? ApplyMetadata(
        Infrastructure.Entities.PackageHealth row,
        PackageCandidate pkg,
        string? typosquatOf,
        RegistryPackageMetadata meta,
        DateTimeOffset checkedAt)
    {
        row.TyposquatOf = typosquatOf;
        row.CheckedAt = checkedAt;

        if (meta.Status == PackageRegistryStatus.NotFound)
        {
            row.RegistryStatus = PackageRegistryStatus.NotFound;
            row.IsDeprecated = false;
            row.DeprecationMessage = null;
            row.DeprecationReasons = null;
            row.AlternativePackage = null;
            row.IsUnlisted = false;
            row.LatestVersion = null;
            row.LatestPublishedAt = null;
            row.LastError = null;
            return null;
        }

        if (meta.Status == PackageRegistryStatus.Error)
        {
            row.RegistryStatus = PackageRegistryStatus.Error;
            row.IsDeprecated = false;
            row.DeprecationMessage = null;
            row.DeprecationReasons = null;
            row.AlternativePackage = null;
            row.IsUnlisted = false;
            row.LatestVersion = null;
            row.LatestPublishedAt = null;
            row.LastError = meta.ErrorSummary;
            return null;
        }

        var isNuGet = pkg.Ecosystem.Equals("nuget", StringComparison.OrdinalIgnoreCase);
        RegistryVersionMetadata? versionMeta = null;
        if (meta.Versions is not null)
        {
            if (isNuGet)
            {
                var normalized = HttpPackageRegistryClient.NormalizeNuGetVersion(pkg.Version);
                if (!meta.Versions.TryGetValue(normalized, out versionMeta))
                {
                    meta.Versions.TryGetValue(pkg.Version, out versionMeta);
                }
            }
            else
            {
                meta.Versions.TryGetValue(pkg.Version, out versionMeta);
            }
        }

        row.LatestVersion = meta.LatestVersion;
        row.LatestPublishedAt = meta.LatestPublishedAt;
        row.LastError = null;

        if (versionMeta is not null)
        {
            row.RegistryStatus = PackageRegistryStatus.Ok;
            row.IsDeprecated = versionMeta.IsDeprecated;
            row.DeprecationMessage = versionMeta.DeprecationMessage;
            row.DeprecationReasons = versionMeta.DeprecationReasons;
            row.AlternativePackage = versionMeta.AlternativePackage;
            row.IsUnlisted = versionMeta.IsUnlisted || (!isNuGet && meta.HasUnpublishedFlag);
            return versionMeta;
        }

        if (!isNuGet && (meta.HasUnpublishedFlag || (meta.TimeVersions is not null && meta.TimeVersions.Contains(pkg.Version))))
        {
            row.RegistryStatus = PackageRegistryStatus.Ok;
            row.IsDeprecated = false;
            row.DeprecationMessage = null;
            row.DeprecationReasons = null;
            row.AlternativePackage = null;
            row.IsUnlisted = true;
            return null;
        }

        row.RegistryStatus = PackageRegistryStatus.VersionNotFound;
        row.IsDeprecated = false;
        row.DeprecationMessage = null;
        row.DeprecationReasons = null;
        row.AlternativePackage = null;
        row.IsUnlisted = false;
        return null;
    }

    private static string NameKey(string ecosystem, string name)
    {
        var eco = ecosystem.ToLowerInvariant();
        return eco == "nuget" ? $"{eco}/{name.ToLowerInvariant()}" : $"{eco}/{name}";
    }

    private sealed record PackageCandidate(
        Guid PackageId,
        string Ecosystem,
        string Name,
        string Version,
        bool HasHealth,
        PackageRegistryStatus? RegistryStatus,
        DateTimeOffset? CheckedAt,
        string? TyposquatOf);

    private sealed record NameGroup(
        string Key,
        string Ecosystem,
        string Name,
        string? TyposquatOf,
        bool HasUnchecked,
        bool IsDue,
        DateTimeOffset OldestCheckedAt,
        List<PackageCandidate> Packages);

    private sealed record FetchedGroup(NameGroup Group, RegistryPackageMetadata Meta);
}
