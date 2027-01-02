using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Governance;
using TrombaPortal.Infrastructure.Health;
using TrombaPortal.Infrastructure.PackageScoring;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Modules.Integrations.Services;
using Outcome = TrombaPortal.Modules.Scanning.Services.PackageScoring.PackageFactsClient.Outcome;

namespace TrombaPortal.Modules.Scanning.Services.PackageScoring;

public sealed record PackageScoreSyncResult(int Due, int Scored, int NotFound, int Errors, int PausedHosts, string? SkippedReason = null);

/// <summary>Scores every package in use. Rules: <c>plan/specs/sbom-vex-generation.md</c>, section 3.5.</summary>
public sealed class PackageScoreSyncService(
    TrombaDbContext db, JobRunner jobs, IHttpClientFactory http, IOptions<ScanningOptions> options, ILogger<PackageScoreSyncService> logger)
{
    private const int BatchSize = 200;

    private sealed record Candidate(Guid Id, string Ecosystem, string Name, string Version, string? License, string? IdentifiedLicense,
        Infrastructure.Entities.PackageHealth? Health, DateTimeOffset? CheckedAt, bool Failed);

    /// <param name="Facts">Null when deps.dev could not be read.</param>
    private sealed record Fetched(Candidate Package, PublicPackageFacts? Facts, string? RepoUrl, decimal? Scorecard, IReadOnlyList<string> Sources, string? Error)
    {
        /// <summary>The package is on no public registry that was asked.</summary>
        public bool IsPrivate { get; init; }
    }

    /// <returns>Null when another run holds the lock, or this one is not due.</returns>
    public Task<PackageScoreSyncResult?> RunOnceAsync(CancellationToken ct, TimeSpan? cadence = null, string? trigger = null) =>
        jobs.RunAsync("PackageScoreSync", AdvisoryLockKeys.PackageScoreSync, cadence, RunAsync, r => r.Scored + r.NotFound, ct, trigger, r => r.SkippedReason);

    private async Task<PackageScoreSyncResult> RunAsync(CancellationToken ct)
    {
        var settings = await db.PackageScoreSettings.AsNoTracking().FirstOrDefaultAsync(ct) ?? new PackageScoreSettings();
        if (!settings.Enabled) return new(0, 0, 0, 0, 0, "Package scoring is disabled");

        var now = DateTimeOffset.UtcNow;
        var opts = options.Value;
        var health = await db.PackageHealthSettings.AsNoTracking().FirstOrDefaultAsync(ct) ?? new PackageHealthSettings();
        var inUse = await db.Packages.AsNoTracking()
            .Where(p => PackageScoreRules.Ecosystems.Contains(p.Ecosystem) && p.ProjectDependencies.Any(d => !d.Project.IsArchived))
            .Select(p => new Candidate(p.Id, p.Ecosystem, p.Name, p.Version, p.License, p.IdentifiedLicense, health.Enabled ? p.Health : null,
                p.Score != null ? p.Score.CheckedAt : null, p.Score != null && p.Score.LastError != null))
            .ToListAsync(ct);
        var vulnerabilities = await LoadVulnerabilitiesAsync(ct);

        var refreshBefore = now.AddHours(-Math.Max(1, opts.PackageScoreRefreshHours));
        var retryBefore = now.AddHours(-Math.Max(1, opts.PackageScoreErrorRetryHours));
        var due = inUse.Where(p => p.CheckedAt is null || p.CheckedAt <= (p.Failed ? retryBefore : refreshBefore))
            .OrderBy(p => p.CheckedAt ?? DateTimeOffset.MinValue).ThenBy(p => p.Ecosystem, StringComparer.Ordinal).ThenBy(p => p.Name, StringComparer.Ordinal)
            .Take(Math.Clamp(opts.PackageScoreMaxPackagesPerRun, 1, 100_000)).ToList();

        // No transaction is open while this waits for other servers.
        var client = new PackageFactsClient(http, opts);
        var fetched = new List<Fetched>();
        await Parallel.ForEachAsync(due.GroupBy(p => (p.Ecosystem, Name: p.Ecosystem == "nuget" ? p.Name.ToLowerInvariant() : p.Name)),
            new ParallelOptions { MaxDegreeOfParallelism = Math.Clamp(opts.PackageScoreMaxConcurrency, 1, 16), CancellationToken = ct },
            async (sameName, token) =>
            {
                var results = await FetchAsync(client, [.. sameName], settings, now, token);
                lock (fetched) fetched.AddRange(results);
            });

        var (scored, notFound, errors) = (0, 0, 0);
        foreach (var batch in fetched.Chunk(BatchSize))
        {
            var ids = batch.Select(f => f.Package.Id).ToArray();
            var rows = await db.PackageScores.Where(s => ids.Contains(s.PackageId)).ToDictionaryAsync(s => s.PackageId, ct);
            // A package can be gone since this run began.
            var existing = (await db.Packages.Where(p => ids.Contains(p.Id)).Select(p => p.Id).ToListAsync(ct)).ToHashSet();
            foreach (var item in batch.Where(f => existing.Contains(f.Package.Id)))
            {
                if (!rows.TryGetValue(item.Package.Id, out var row)) db.PackageScores.Add(row = new PackageScore { PackageId = item.Package.Id });
                Apply(row, item, vulnerabilities[item.Package.Id].ToList(), health.AbandonedAfterDays, now);
                if (row.Status == PackageScoreStatus.Error) errors++;
                else if (row.Status == PackageScoreStatus.NotFound) notFound++;
                else scored++;
            }
            await db.SaveChangesAsync(ct);
            db.ChangeTracker.Clear();
        }

        await RefreshSecurityAsync(inUse.Select(p => p.Id).Except(fetched.Select(f => f.Package.Id)), vulnerabilities, ct);

        logger.LogInformation("PackageScoreSync finished: due={Due} scored={Scored} notFound={NotFound} errors={Errors} pausedHosts={PausedHosts}",
            due.Count, scored, notFound, errors, client.PausedHosts);
        return new(due.Count, scored, notFound, errors, client.PausedHosts);
    }

    private static async Task<List<Fetched>> FetchAsync(
        PackageFactsClient client, List<Candidate> versions, PackageScoreSettings settings, DateTimeOffset now, CancellationToken ct)
    {
        var (ecosystem, name) = (versions[0].Ecosystem, versions[0].Name);
        var releases = settings.DepsDevEnabled ? await client.GetReleasesAsync(ecosystem, name, now, ct) : null;
        // Nothing is stored, so that the next run asks again.
        if (releases?.Outcome == Outcome.RateLimited) return [];
        var downloads = settings.RegistryDownloadsEnabled ? await client.GetDownloadsAsync(ecosystem, name, ct) : null;
        var downloadError = downloads is { Outcome: Outcome.Error or Outcome.RateLimited } ? downloads.Error : null;
        long? monthly = downloads?.Value is not { } counted ? null
            : !counted.IsTotal ? counted.Count
            // NuGet only tells the total of all time.
            : releases?.Value?.First is { } first ? (long)(counted.Count / Math.Max(1, (now - first).TotalDays / 30.44))
            : null;

        var results = new List<Fetched>();
        foreach (var package in versions)
        {
            var sources = new List<string> { "osv" };
            var facts = new PublicPackageFacts
            {
                IsPublic = package.Health?.RegistryStatus == PackageRegistryStatus.Ok,
                HasLicense = !EffectiveLicense.IsMissing(EffectiveLicense.Resolve(null, package.License, package.IdentifiedLicense)),
                IsDeprecated = package.Health is { RegistryStatus: PackageRegistryStatus.Ok, IsDeprecated: true },
                IsUnlisted = package.Health is { RegistryStatus: PackageRegistryStatus.Ok, IsUnlisted: true },
                TyposquatOf = package.Health?.TyposquatOf,
                LatestPublishedAt = releases?.Value?.Latest ?? package.Health?.LatestPublishedAt,
                ReleasesInTwoYears = releases?.Value?.InTwoYears ?? 0,
                MonthlyDownloads = monthly
            };
            if (downloads?.Value is not null) sources.Add(ecosystem + "-downloads");

            var version = releases?.Outcome == Outcome.Ok ? await client.GetVersionAsync(ecosystem, name, package.Version, ct) : null;
            var repository = version?.Value?.RepositoryKey is { } key ? await client.GetRepositoryAsync(key, ct) : null;
            if (version?.Outcome == Outcome.RateLimited || repository?.Outcome == Outcome.RateLimited) continue;
            if ((releases is { Outcome: Outcome.Error } ? releases.Error : version is { Outcome: Outcome.Error } ? version.Error : repository is { Outcome: Outcome.Error } ? repository.Error : null) is { } error)
            {
                results.Add(new(package, null, null, null, sources, error));
                continue;
            }

            if (releases?.Outcome == Outcome.Ok) sources.Add("deps.dev");
            if (version?.Value is { } known)
            {
                facts = facts with
                {
                    IsPublic = true, HasLicense = facts.HasLicense || known.HasLicense, HasSourceRepo = known.SourceRepoUrl is not null || known.RepositoryKey is not null,
                    IsDeprecated = facts.IsDeprecated || known.IsDeprecated, IsUnlisted = facts.IsUnlisted || known.IsUnlisted
                };
            }
            if (repository?.Value is { } repo)
            {
                facts = facts with { Stars = repo.Stars, Forks = repo.Forks, Checks = repo.Checks };
                if (repo.Checks.Count > 0) sources.Add("scorecard");
            }
            results.Add(new(package, facts, version?.Value?.SourceRepoUrl, repository?.Value?.Scorecard, sources, downloadError)
            {
                IsPrivate = releases?.Outcome == Outcome.NotFound && downloadError is null && downloads?.Value is null && !facts.IsPublic
            });
        }
        return results;
    }

    private static void Apply(PackageScore row, Fetched item, List<KnownVulnerability> vulnerabilities, int abandonedAfterDays, DateTimeOffset now)
    {
        row.CheckedAt = now;
        row.LastError = item.Error;
        if (item.Facts is not { } facts)
        {
            // What an earlier run found is better than nothing.
            row.Status = PackageScoreStatus.Error;
            SetSecurity(row, vulnerabilities, Factors(row));
            return;
        }

        // The download count failed alone, so the last one still stands.
        if (item.Error is not null && facts.MonthlyDownloads is null) facts = facts with { MonthlyDownloads = row.MonthlyDownloads };
        // Nothing public belongs to a private package, whatever another source says about the name.
        if (item.IsPrivate) facts = new PublicPackageFacts();
        var activity = PackageScoreCalculator.Activity(facts, abandonedAfterDays, now);
        var popularity = PackageScoreCalculator.Popularity(facts);
        var quality = PackageScoreCalculator.Quality(facts);
        (row.ActivityScore, row.PopularityScore, row.QualityScore) = ((short?)activity.Score, (short?)popularity.Score, (short?)quality.Score);
        row.Status = item.IsPrivate ? PackageScoreStatus.NotFound
            : activity.Score is null || popularity.Score is null || quality.Score is null ? PackageScoreStatus.Partial : PackageScoreStatus.Ok;
        (row.ScorecardScore, row.MonthlyDownloads, row.StarsCount, row.ForksCount) = (item.Scorecard, facts.MonthlyDownloads, facts.Stars, facts.Forks);
        (row.LatestPublishedAt, row.SourceRepoUrl) = (facts.LatestPublishedAt, item.RepoUrl);
        row.SourcesJson = JsonSerializer.Serialize(item.Sources);
        SetSecurity(row, vulnerabilities, new([], activity.Factors, popularity.Factors, quality.Factors, PackageScoreCalculator.ScorecardSecurity(facts)));
    }

    /// <summary>New vulnerabilities count at once, also for a package whose public data is not due.</summary>
    private async Task RefreshSecurityAsync(IEnumerable<Guid> packageIds, ILookup<Guid, KnownVulnerability> vulnerabilities, CancellationToken ct)
    {
        foreach (var ids in packageIds.Chunk(BatchSize))
        {
            foreach (var row in await db.PackageScores.Where(s => ids.Contains(s.PackageId)).ToListAsync(ct))
            {
                var factors = Factors(row);
                var (score, reasons) = PackageScoreCalculator.Security([.. vulnerabilities[row.PackageId]], factors.ScorecardSecurity);
                if (row.SecurityScore != score || !reasons.SequenceEqual(factors.Security)) SetSecurity(row, [.. vulnerabilities[row.PackageId]], factors);
            }
            await db.SaveChangesAsync(ct);
            db.ChangeTracker.Clear();
        }
    }

    private static void SetSecurity(PackageScore row, List<KnownVulnerability> vulnerabilities, PackageScoreFactors factors)
    {
        var (score, reasons) = PackageScoreCalculator.Security(vulnerabilities, factors.ScorecardSecurity);
        row.SecurityScore = (short)score;
        row.OverallScore = (short?)PackageScoreCalculator.Overall(score, row.ActivityScore, row.PopularityScore, row.QualityScore);
        row.FactorsJson = PackageScoreRules.Write(factors with { Security = reasons });
    }

    private static PackageScoreFactors Factors(PackageScore row) => PackageScoreRules.ReadFactors(row.FactorsJson);

    /// <summary>
    /// What the findings of all active projects say about each package. A suppression is about one project, so it does not count here.
    /// </summary>
    private async Task<ILookup<Guid, KnownVulnerability>> LoadVulnerabilitiesAsync(CancellationToken ct)
    {
        var exploited = (await db.ExploitationSignals.AsNoTracking().Select(s => new { s.AdvisoryId, s.Ids }).ToListAsync(ct))
            .SelectMany(s => s.Ids.Append(s.AdvisoryId)).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var findings = await db.Findings.AsNoTracking()
            .Where(f => f.Type == FindingType.Vulnerability && f.Status != FindingStatus.Resolved && !f.Project.IsArchived)
            .Select(f => new { f.PackageId, f.ExternalId, f.Aliases, f.Severity, f.IsKev }).Distinct().ToListAsync(ct);
        return findings.GroupBy(f => f.PackageId).SelectMany(package =>
        {
            // Two projects can name one advisory by different IDs.
            var advisories = new List<(HashSet<string> Ids, FindingSeverity Severity, bool IsKev)>();
            foreach (var finding in package)
            {
                var ids = finding.Aliases.Append(finding.ExternalId).ToHashSet(StringComparer.OrdinalIgnoreCase);
                var (severity, isKev) = (finding.Severity, finding.IsKev || exploited.Overlaps(ids));
                foreach (var same in advisories.Where(a => a.Ids.Overlaps(ids)).ToList())
                {
                    advisories.Remove(same);
                    ids.UnionWith(same.Ids);
                    (severity, isKev) = ((FindingSeverity)Math.Max((int)severity, (int)same.Severity), isKev || same.IsKev);
                }
                advisories.Add((ids, severity, isKev));
            }
            return advisories.Select(a => (package.Key, Vulnerability: new KnownVulnerability(a.Severity, a.IsKev, a.Ids.Any(id => id.StartsWith("MAL-", StringComparison.OrdinalIgnoreCase)))));
        }).ToLookup(x => x.Key, x => x.Vulnerability);
    }
}
