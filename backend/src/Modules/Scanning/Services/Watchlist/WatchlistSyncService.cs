using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;
using TrombaPortal.Infrastructure.Watchlist;
using TrombaPortal.Modules.Integrations.Services;

namespace TrombaPortal.Modules.Scanning.Services.Watchlist;

/// <summary>
/// Periodic and manual sync for product watchlist rules across NVD API 2.0, ENISA EUVD, CISA KEV, and ENISA KEV.
/// Never touches findings, SLA, health scores, or CRA exploitation signals (plan/specs/watchlist.md §2).
/// </summary>
public sealed class WatchlistSyncService(
    TrombaDbContext db,
    JobRunner jobs,
    IVulnerabilityFeedClient feeds,
    NvdRatings nvd,
    EuvdClient euvd,
    AdvisoryService advisorySettings,
    IOptions<ScanningOptions> options,
    TimeProvider clock,
    ILogger<WatchlistSyncService> logger)
{
    public const long AdvisoryLockKey = AdvisoryLockKeys.WatchlistSync;

    private static readonly WatchlistSource[] FirstRunSourcePriority =
    [
        WatchlistSource.Nvd,
        WatchlistSource.Euvd,
        WatchlistSource.CisaKev,
        WatchlistSource.EnisaKev
    ];

    public async Task<WatchlistSyncResult> RunOnceAsync(
        CancellationToken ct,
        TimeSpan? cadence = null,
        string? trigger = null) =>
        await jobs.RunAsync(
            "WatchlistSync",
            AdvisoryLockKey,
            cadence,
            ExecuteLockedAsync,
            r => r.AdvisoriesChanged,
            ct,
            trigger,
            failureReason: r => r.FailureMessage)
        ?? new WatchlistSyncResult(false, 0, 0, 0, [], clock.GetUtcNow());

    private async Task<WatchlistSyncResult> ExecuteLockedAsync(CancellationToken ct)
    {
        var runStartedAt = clock.GetUtcNow();
        var rules = await db.WatchlistRules
            .AsNoTracking()
            .Where(r => r.IsEnabled)
            .OrderBy(r => r.CreatedAt)
            .ThenBy(r => r.Id)
            .ToListAsync(ct);

        if (rules.Count == 0)
        {
            return new WatchlistSyncResult(true, 0, 0, 0, [], clock.GetUtcNow());
        }

        var ruleIds = rules.Select(r => r.Id).ToArray();
        var existingStates = await db.WatchlistSyncStates
            .AsNoTracking()
            .Where(s => ruleIds.Contains(s.RuleId))
            .ToListAsync(ct);

        var initialStates = existingStates.ToDictionary(s => (s.RuleId, s.Source));

        DateTimeOffset ComputeSince(WatchlistRule rule, WatchlistSource source) =>
            initialStates.TryGetValue((rule.Id, source), out var state) && state.LastSucceededAt.HasValue
                ? state.LastSucceededAt.Value.AddDays(-1)
                : rule.StartedAt.AddDays(-WatchlistMatcher.AgeWindowDays);

        bool WasPastFirstRun(Guid ruleId, WatchlistSource source) =>
            initialStates.TryGetValue((ruleId, source), out var state) && state.LastSucceededAt.HasValue;

        var rawRecords = new List<WatchlistRawRecord>();
        var cisaKevById = new Dictionary<string, DateTimeOffset?>(StringComparer.Ordinal);
        var enisaKevById = new Dictionary<string, DateTimeOffset?>(StringComparer.Ordinal);
        var failedSources = new HashSet<string>(StringComparer.Ordinal);
        var stateUpdates = new Dictionary<(Guid RuleId, WatchlistSource Source), (bool Succeeded, string? Error)>();

        // 1. CISA KEV (one fetch for all rules)
        try
        {
            var kevEntries = await feeds.FetchKevEntriesAsync(ct);
            foreach (var entry in kevEntries)
            {
                var normId = SystemAdvisoryIds.Normalize(entry.CveId);
                if (normId is null) continue;
                cisaKevById[normId] = entry.DateAdded;

                rawRecords.Add(new WatchlistRawRecord(
                    Source: WatchlistSource.CisaKev,
                    PrimaryId: normId,
                    Aliases: [],
                    Title: entry.VulnerabilityName,
                    Summary: entry.ShortDescription,
                    Vendor: WatchlistMetadata.SanitizeLabel(entry.VendorProject),
                    Product: WatchlistMetadata.SanitizeLabel(entry.Product),
                    Severity: FindingSeverity.Unknown,
                    CvssScore: null,
                    IsKev: true,
                    PublishedAt: entry.DateAdded,
                    ExploitedSince: entry.DateAdded));
            }

            foreach (var rule in rules)
            {
                stateUpdates[(rule.Id, WatchlistSource.CisaKev)] = (true, null);
            }
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            failedSources.Add("CISA KEV");
            var err = SafeError(ex);
            logger.LogWarning(ex, "WatchlistSync: CISA KEV fetch failed.");
            foreach (var rule in rules)
            {
                stateUpdates[(rule.Id, WatchlistSource.CisaKev)] = (false, err);
            }
        }

        // 2. ENISA KEV list + per-ID lookup for EU-only entries added since the earliest rule window
        if (options.Value.EuvdEnabled)
        {
            try
            {
                var dump = await euvd.FetchKevDumpAsync(ct);
                var minSinceDate = rules
                    .Select(r => ComputeSince(r, WatchlistSource.EnisaKev).UtcDateTime.Date)
                    .Min();

                var euOnlyToLookup = new Dictionary<string, DateTimeOffset?>(StringComparer.Ordinal);
                foreach (var entry in dump)
                {
                    if (entry.CveId is not null) enisaKevById[entry.CveId] = entry.DateAdded;
                    if (entry.EuvdId is not null) enisaKevById[entry.EuvdId] = entry.DateAdded;

                    if (!entry.IsCisa && entry.LookupId is { } lookupId)
                    {
                        var addedDate = entry.DateAdded?.UtcDateTime.Date;
                        if (!addedDate.HasValue || addedDate.Value >= minSinceDate)
                        {
                            euOnlyToLookup.TryAdd(lookupId, entry.DateAdded);
                        }
                    }
                }

                foreach (var (lookupId, dateAdded) in euOnlyToLookup)
                {
                    if (await euvd.LookupByIdAsync(lookupId, dateAdded, ct) is { } detail)
                    {
                        rawRecords.Add(detail);
                    }
                }

                foreach (var rule in rules)
                {
                    stateUpdates[(rule.Id, WatchlistSource.EnisaKev)] = (true, null);
                }
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                failedSources.Add("ENISA KEV");
                var err = SafeError(ex);
                logger.LogWarning(ex, "WatchlistSync: ENISA KEV fetch failed.");
                foreach (var rule in rules)
                {
                    stateUpdates[(rule.Id, WatchlistSource.EnisaKev)] = (false, err);
                }
            }
        }

        // 3. ENISA EUVD keyword search per enabled rule
        if (options.Value.EuvdEnabled)
        {
            foreach (var rule in rules)
            {
                try
                {
                    var since = ComputeSince(rule, WatchlistSource.Euvd);
                    var items = await euvd.SearchAsync(rule.Keyword, since, ct);
                    rawRecords.AddRange(items);
                    stateUpdates[(rule.Id, WatchlistSource.Euvd)] = (true, null);
                }
                catch (Exception ex) when (!ct.IsCancellationRequested)
                {
                    failedSources.Add("EUVD");
                    var err = SafeError(ex);
                    logger.LogWarning(ex, "WatchlistSync: EUVD search failed for rule {RuleId}.", rule.Id);
                    stateUpdates[(rule.Id, WatchlistSource.Euvd)] = (false, err);
                }
            }
        }

        // 4. NVD API 2.0 keyword search per enabled rule (shares NvdRatings gate & spacing)
        if (options.Value.NvdEnabled)
        {
            foreach (var rule in rules)
            {
                try
                {
                    var since = ComputeSince(rule, WatchlistSource.Nvd);
                    var items = await nvd.SearchKeywordAsync(rule.Keyword, since, runStartedAt, advisorySettings.ReadNvdKeyAsync, ct);
                    foreach (var item in items)
                    {
                        rawRecords.Add(new WatchlistRawRecord(
                            Source: WatchlistSource.Nvd,
                            PrimaryId: item.CveId,
                            Aliases: [],
                            Title: null,
                            Summary: item.Description,
                            Vendor: item.Vendor,
                            Product: item.Product,
                            Severity: item.Severity,
                            CvssScore: item.CvssScore,
                            IsKev: false,
                            PublishedAt: item.PublishedAt,
                            ExploitedSince: null,
                            AffectedEntries: item.AffectedVersions));
                    }

                    stateUpdates[(rule.Id, WatchlistSource.Nvd)] = (true, null);
                }
                catch (Exception ex) when (!ct.IsCancellationRequested)
                {
                    failedSources.Add("NVD");
                    var err = SafeError(ex);
                    logger.LogWarning(ex, "WatchlistSync: NVD search failed for rule {RuleId}.", rule.Id);
                    stateUpdates[(rule.Id, WatchlistSource.Nvd)] = (false, err);
                }
            }
        }

        // Merge across sources before matching (§3.4 rule 1).
        var mergedCandidates = WatchlistMerger.Merge(rawRecords, cisaKevById, enisaKevById);

        // Persist matched advisories, KEV upgrades on stored advisories, outbox events, and sync states.
        var now = clock.GetUtcNow();
        var advisoriesChanged = 0;
        var eventsEnqueued = 0;
        var firstRunCounts = new Dictionary<(Guid RuleId, WatchlistSource Source), (WatchlistRule Rule, int Count)>();

        await using var tx = await db.Database.BeginTransactionAsync(ct);

        // Load existing advisories to reconcile merges, CVE promotions (§3.5.2), and KEV promotions (§3.5.3).
        var existingAdvisories = await db.SystemAdvisories.ToListAsync(ct);
        var pendingOutboxKeys = new HashSet<string>(StringComparer.Ordinal);
        var ticketRoute = await IntegrationRouting.AutomaticAdvisoryRouteAsync(db, ct);
        var rulesById = rules.ToDictionary(r => r.Id);

        foreach (var merged in mergedCandidates)
        {
            var candidate = merged.Candidate;
            var existing = FindMatchingAdvisory(existingAdvisories, candidate);
            var matchResults = WatchlistMatcher.EvaluateMatches(rules, candidate);
            if (matchResults.Count == 0 && existing is null) continue;

            var primaryMatch = matchResults.FirstOrDefault();
            var primaryRule = primaryMatch?.Rule;
            var matchedRules = matchResults.Select(m => m.Rule).ToList();
            var workItemRule = matchedRules.FirstOrDefault(r => r.CreateWorkItem);

            if (existing is null)
            {
                var created = new SystemAdvisory
                {
                    Id = Guid.NewGuid(),
                    ExternalId = WatchlistMerger.Truncate(candidate.ExternalId, 100),
                    Aliases = candidate.Aliases.Select(a => WatchlistMerger.Truncate(a, 100)).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToArray(),
                    Title = WatchlistMerger.Truncate(candidate.Title, 300),
                    Summary = WatchlistMerger.TruncateNullable(candidate.Summary, 2000),
                    Vendor = WatchlistMerger.TruncateNullable(candidate.Vendor, 200),
                    Product = WatchlistMerger.TruncateNullable(candidate.Product, 200),
                    AffectedVersions = WatchlistMerger.TruncateNullable(candidate.AffectedVersions, 500),
                    VersionMatch = primaryMatch!.VersionMatch,
                    Severity = candidate.Severity,
                    CvssScore = candidate.CvssScore,
                    IsKev = candidate.IsKev,
                    ExploitedSince = candidate.ExploitedSince,
                    Sources = candidate.Sources.Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToArray(),
                    PublishedAt = candidate.PublishedAt,
                    Status = SystemAdvisoryStatus.New,
                    MatchedRuleId = primaryRule!.Id,
                    MatchedKeyword = WatchlistMerger.Truncate(primaryRule.Keyword, 100),
                    FirstSeenAt = now,
                    LastSeenAt = now,
                    UpdatedBy = "system:watchlist-sync",
                    UpdatedAt = now
                };

                db.SystemAdvisories.Add(created);
                existingAdvisories.Add(created);
                advisoriesChanged++;

                var isNormalMatch = matchedRules.Any(r =>
                    merged.ContributingSources.Any(s => WasPastFirstRun(r.Id, s)));

                if (isNormalMatch)
                {
                    if (await TryAddOutboxAsync(
                        $"watchlist:{created.Id:D}",
                        new
                        {
                            destination = "Portal",
                            advisoryId = created.Id,
                            ruleId = primaryRule.Id,
                            keyword = primaryRule.Keyword,
                            externalId = created.ExternalId,
                            kind = "match"
                        },
                        now,
                        pendingOutboxKeys,
                        ct))
                    {
                        eventsEnqueued++;
                    }

                    if (workItemRule is not null && ticketRoute is not null)
                    {
                        if (await TryAddOutboxAsync(
                            $"watchlist:{created.Id:D}:ticket{IntegrationRouting.KeySuffix(ticketRoute)}",
                            new
                            {
                                destination = ticketRoute.Provider,
                                routingRevision = ticketRoute.Revision,
                                repositoryId = ticketRoute.RepositoryId,
                                advisoryId = created.Id,
                                ruleId = workItemRule.Id,
                                areaPath = workItemRule.TargetAreaPath,
                                tags = workItemRule.TargetTags
                            },
                            now,
                            pendingOutboxKeys,
                            ct))
                        {
                            eventsEnqueued++;
                        }
                    }
                }
                else
                {
                    var firstSource = FirstRunSourcePriority.FirstOrDefault(s => merged.ContributingSources.Contains(s));
                    var key = (primaryRule.Id, firstSource);
                    firstRunCounts[key] = firstRunCounts.TryGetValue(key, out var prev)
                        ? (primaryRule, prev.Count + 1)
                        : (primaryRule, 1);
                }
            }
            else
            {
                var wasKev = existing.IsKev;
                var wasStatus = existing.Status;
                var matchedRuleForExisting = existing.MatchedRuleId is { } existingRuleId
                    && rulesById.TryGetValue(existingRuleId, out var existingRule)
                        ? existingRule
                        : primaryRule;
                var changed = UpdateExistingAdvisory(existing, candidate, matchedRuleForExisting, now);

                // §3.5 rule 3: Acknowledged or Dismissed advisory that becomes known exploited goes back to New.
                var reopenedForExploited = !wasKev && existing.IsKev
                    && wasStatus is SystemAdvisoryStatus.Acknowledged or SystemAdvisoryStatus.Dismissed;
                if (reopenedForExploited)
                {
                    existing.Status = SystemAdvisoryStatus.New;
                    changed = true;

                    if (await TryAddOutboxAsync(
                        $"watchlist:{existing.Id:D}:exploited",
                        new
                        {
                            destination = "Portal",
                            advisoryId = existing.Id,
                            ruleId = existing.MatchedRuleId ?? primaryRule?.Id,
                            keyword = existing.MatchedKeyword,
                            externalId = existing.ExternalId,
                            kind = "exploited"
                        },
                        now,
                        pendingOutboxKeys,
                        ct))
                    {
                        eventsEnqueued++;
                    }

                    if (workItemRule is not null && string.IsNullOrWhiteSpace(existing.WorkItemId) && ticketRoute is not null)
                    {
                        if (await TryAddOutboxAsync(
                            $"watchlist:{existing.Id:D}:exploited:ticket{IntegrationRouting.KeySuffix(ticketRoute)}",
                            new
                            {
                                destination = ticketRoute.Provider,
                                routingRevision = ticketRoute.Revision,
                                repositoryId = ticketRoute.RepositoryId,
                                advisoryId = existing.Id,
                                ruleId = workItemRule.Id,
                                areaPath = workItemRule.TargetAreaPath,
                                tags = workItemRule.TargetTags
                            },
                            now,
                            pendingOutboxKeys,
                            ct))
                        {
                            eventsEnqueued++;
                        }
                    }
                }

                if (changed)
                {
                    existing.UpdatedAt = now;
                    existing.UpdatedBy = "system:watchlist-sync";
                    advisoriesChanged++;
                }
            }
        }

        // Also check already-stored non-KEV advisories against CISA/ENISA KEV maps so an advisory that becomes
        // exploited is always promoted back to New even if its KEV text didn't match the keyword directly (§3.5.3).
        foreach (var existing in existingAdvisories.Where(a => !a.IsKev))
        {
            var allIds = existing.Aliases.Prepend(existing.ExternalId);
            var matchedCisa = false;
            var matchedEnisa = false;
            DateTimeOffset? exploitedSince = null;

            foreach (var id in allIds)
            {
                if (cisaKevById.TryGetValue(id, out var cisaDate))
                {
                    matchedCisa = true;
                    if (cisaDate.HasValue && (!exploitedSince.HasValue || cisaDate.Value < exploitedSince.Value))
                    {
                        exploitedSince = cisaDate.Value;
                    }
                }

                if (enisaKevById.TryGetValue(id, out var enisaDate))
                {
                    matchedEnisa = true;
                    if (enisaDate.HasValue && (!exploitedSince.HasValue || enisaDate.Value < exploitedSince.Value))
                    {
                        exploitedSince = enisaDate.Value;
                    }
                }
            }

            if (!matchedCisa && !matchedEnisa) continue;

            var wasStatus = existing.Status;
            existing.IsKev = true;
            existing.ExploitedSince ??= exploitedSince ?? now;
            var updatedSources = existing.Sources.ToHashSet(StringComparer.Ordinal);
            if (matchedCisa) updatedSources.Add(WatchlistSource.CisaKev.ToString());
            if (matchedEnisa) updatedSources.Add(WatchlistSource.EnisaKev.ToString());
            existing.Sources = updatedSources.Order(StringComparer.Ordinal).ToArray();
            existing.LastSeenAt = now;
            existing.UpdatedAt = now;
            existing.UpdatedBy = "system:watchlist-sync";
            advisoriesChanged++;

            if (wasStatus is SystemAdvisoryStatus.Acknowledged or SystemAdvisoryStatus.Dismissed)
            {
                existing.Status = SystemAdvisoryStatus.New;

                if (await TryAddOutboxAsync(
                    $"watchlist:{existing.Id:D}:exploited",
                    new
                    {
                        destination = "Portal",
                        advisoryId = existing.Id,
                        ruleId = existing.MatchedRuleId,
                        keyword = existing.MatchedKeyword,
                        externalId = existing.ExternalId,
                        kind = "exploited"
                    },
                    now,
                    pendingOutboxKeys,
                    ct))
                {
                    eventsEnqueued++;
                }

                WatchlistRule? workItemRule = existing.MatchedRuleId is { } rid
                    && rulesById.TryGetValue(rid, out var matchedRule)
                    && matchedRule.CreateWorkItem
                        ? matchedRule
                        : null;

                if (workItemRule is not null && string.IsNullOrWhiteSpace(existing.WorkItemId) && ticketRoute is not null)
                {
                    if (await TryAddOutboxAsync(
                        $"watchlist:{existing.Id:D}:exploited:ticket{IntegrationRouting.KeySuffix(ticketRoute)}",
                        new
                        {
                            destination = ticketRoute.Provider,
                            routingRevision = ticketRoute.Revision,
                            repositoryId = ticketRoute.RepositoryId,
                            advisoryId = existing.Id,
                            ruleId = workItemRule.Id,
                            areaPath = workItemRule.TargetAreaPath,
                            tags = workItemRule.TargetTags
                        },
                        now,
                        pendingOutboxKeys,
                        ct))
                    {
                        eventsEnqueued++;
                    }
                }
            }
        }

        // First-run summary events (§3.6 rule 2): one event per (rule, source) with count > 0, no work items.
        foreach (var ((ruleId, source), (rule, count)) in firstRunCounts)
        {
            if (count <= 0) continue;
            var key = $"watchlist-first:{ruleId:D}:{source}:{rule.StartedAt.UtcDateTime:O}";
            if (await TryAddOutboxAsync(
                key,
                new
                {
                    destination = "Portal",
                    ruleId,
                    keyword = rule.Keyword,
                    source = source.ToString(),
                    count,
                    kind = "firstRun"
                },
                now,
                pendingOutboxKeys,
                ct))
            {
                eventsEnqueued++;
            }
        }

        // Persist sync states: save runStartedAt on success; keep previous LastSucceededAt on failure (§3.3 rule 3).
        var trackedStates = await db.WatchlistSyncStates
            .Where(s => ruleIds.Contains(s.RuleId))
            .ToDictionaryAsync(s => (s.RuleId, s.Source), ct);

        foreach (var ((ruleId, source), (succeeded, error)) in stateUpdates)
        {
            if (!trackedStates.TryGetValue((ruleId, source), out var state))
            {
                state = new WatchlistSyncState { RuleId = ruleId, Source = source };
                db.WatchlistSyncStates.Add(state);
                trackedStates[(ruleId, source)] = state;
            }

            if (succeeded)
            {
                state.LastSucceededAt = runStartedAt;
                state.LastError = null;
                state.LastErrorAt = null;
            }
            else
            {
                state.LastError = WatchlistMerger.TruncateNullable(error, 500);
                state.LastErrorAt = now;
            }
        }

        await db.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);

        var orderedFailures = failedSources.Order(StringComparer.Ordinal).ToList();
        return new WatchlistSyncResult(
            LockAcquired: true,
            RulesChecked: rules.Count,
            AdvisoriesChanged: advisoriesChanged,
            EventsEnqueued: eventsEnqueued,
            FailedSources: orderedFailures,
            CompletedAt: clock.GetUtcNow());
    }

    private static SystemAdvisory? FindMatchingAdvisory(
        List<SystemAdvisory> existingAdvisories,
        AdvisoryCandidate candidate)
    {
        // Exact ExternalId match wins first.
        var exact = existingAdvisories.FirstOrDefault(a =>
            string.Equals(a.ExternalId, candidate.ExternalId, StringComparison.OrdinalIgnoreCase));
        if (exact is not null) return exact;

        var candidateIds = candidate.Aliases.Prepend(candidate.ExternalId).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var candidateCves = candidateIds.Where(SystemAdvisoryIds.IsCve).ToHashSet(StringComparer.OrdinalIgnoreCase);

        foreach (var row in existingAdvisories)
        {
            var rowIds = row.Aliases.Prepend(row.ExternalId).ToHashSet(StringComparer.OrdinalIgnoreCase);
            if (!rowIds.Overlaps(candidateIds)) continue;

            // Never merge rows with different CVEs (§3.4 rule 1, AC #12).
            var rowCves = rowIds.Where(SystemAdvisoryIds.IsCve).ToHashSet(StringComparer.OrdinalIgnoreCase);
            if (rowCves.Count > 0 && candidateCves.Count > 0 && !rowCves.SetEquals(candidateCves))
            {
                continue;
            }

            return row;
        }

        return null;
    }

    private static bool UpdateExistingAdvisory(
        SystemAdvisory existing,
        AdvisoryCandidate candidate,
        WatchlistRule? matchedRule,
        DateTimeOffset now)
    {
        var changed = false;

        // Combine all known IDs and pick canonical ID (§3.5 rule 2: GHSA/EUVD upgraded to CVE).
        var allIds = existing.Aliases.Prepend(existing.ExternalId)
            .Concat(candidate.Aliases.Prepend(candidate.ExternalId))
            .Select(SystemAdvisoryIds.Normalize)
            .OfType<string>()
            .ToHashSet(StringComparer.Ordinal);
        var newCanonical = WatchlistMerger.Truncate(SystemAdvisoryIds.ChooseCanonical(allIds), 100);
        var newAliases = allIds.Where(id => !string.Equals(id, newCanonical, StringComparison.Ordinal))
            .Select(a => WatchlistMerger.Truncate(a, 100))
            .Order(StringComparer.Ordinal)
            .ToArray();

        if (!string.Equals(existing.ExternalId, newCanonical, StringComparison.Ordinal))
        {
            existing.ExternalId = newCanonical;
            changed = true;
        }

        if (!existing.Aliases.SequenceEqual(newAliases, StringComparer.Ordinal))
        {
            existing.Aliases = newAliases;
            changed = true;
        }

        var newTitle = WatchlistMerger.Truncate(candidate.Title, 300);
        if (!string.Equals(existing.Title, newTitle, StringComparison.Ordinal)
            && !(string.Equals(newTitle, existing.ExternalId, StringComparison.Ordinal) && !string.Equals(existing.Title, existing.ExternalId, StringComparison.Ordinal)))
        {
            existing.Title = newTitle;
            changed = true;
        }

        var newSummary = WatchlistMerger.TruncateNullable(candidate.Summary, 2000);
        if (newSummary is not null && !string.Equals(existing.Summary, newSummary, StringComparison.Ordinal))
        {
            existing.Summary = newSummary;
            changed = true;
        }

        var newVendor = WatchlistMerger.TruncateNullable(candidate.Vendor, 200);
        if (newVendor is not null && !string.Equals(existing.Vendor, newVendor, StringComparison.Ordinal))
        {
            existing.Vendor = newVendor;
            changed = true;
        }

        var newProduct = WatchlistMerger.TruncateNullable(candidate.Product, 200);
        if (newProduct is not null && !string.Equals(existing.Product, newProduct, StringComparison.Ordinal))
        {
            existing.Product = newProduct;
            changed = true;
        }

        // A run sees only what changed since the last one. NVD outranks EUVD (§3.4 rule 3) and the catalogues of exploited
        // vulnerabilities rate nothing, so a run without the better source does not replace what that source said earlier.
        var nvd = nameof(WatchlistSource.Nvd);
        var outranked = !candidate.Sources.Contains(nvd)
            && (existing.Sources.Contains(nvd) || !candidate.Sources.Contains(nameof(WatchlistSource.Euvd)));

        var newAffectedVersions = WatchlistMerger.TruncateNullable(candidate.AffectedVersions, 500);
        if (newAffectedVersions is not null && !(outranked && existing.AffectedVersions is not null) && !string.Equals(existing.AffectedVersions, newAffectedVersions, StringComparison.Ordinal))
        {
            existing.AffectedVersions = newAffectedVersions;
            changed = true;
        }

        // A confirmed match holds as long as the rule has not started over with another scope.
        var keepsConfirmed = outranked && existing.VersionMatch == SystemAdvisoryVersionMatch.Confirmed
            && matchedRule?.StartedAt <= existing.LastSeenAt;
        if (matchedRule is not null && !keepsConfirmed
            && WatchlistMatcher.EvaluateVersionScope(matchedRule, candidate, out var nextVersionMatch)
            && existing.VersionMatch != nextVersionMatch)
        {
            existing.VersionMatch = nextVersionMatch;
            changed = true;
        }

        var keepsRating = outranked && existing.Severity != FindingSeverity.Unknown;
        if (!keepsRating && candidate.Severity != FindingSeverity.Unknown && existing.Severity != candidate.Severity)
        {
            existing.Severity = candidate.Severity;
            changed = true;
        }

        if (!keepsRating && candidate.CvssScore.HasValue && existing.CvssScore != candidate.CvssScore)
        {
            existing.CvssScore = candidate.CvssScore;
            changed = true;
        }

        if (candidate.IsKev && !existing.IsKev)
        {
            existing.IsKev = true;
            changed = true;
        }

        if (candidate.ExploitedSince.HasValue
            && (!existing.ExploitedSince.HasValue || candidate.ExploitedSince.Value < existing.ExploitedSince.Value))
        {
            existing.ExploitedSince = candidate.ExploitedSince;
            changed = true;
        }

        if (!existing.PublishedAt.HasValue && candidate.PublishedAt.HasValue)
        {
            existing.PublishedAt = candidate.PublishedAt;
            changed = true;
        }

        var mergedSources = existing.Sources.Concat(candidate.Sources)
            .Distinct(StringComparer.Ordinal)
            .Order(StringComparer.Ordinal)
            .ToArray();
        if (!existing.Sources.SequenceEqual(mergedSources, StringComparer.Ordinal))
        {
            existing.Sources = mergedSources;
            changed = true;
        }

        existing.LastSeenAt = now;
        return changed;
    }

    private async Task<bool> TryAddOutboxAsync(
        string deduplicationKey,
        object payload,
        DateTimeOffset now,
        HashSet<string> pendingKeys,
        CancellationToken ct)
    {
        if (!pendingKeys.Add(deduplicationKey)) return false;

        var exists = await db.OutboxMessages.AsNoTracking()
            .AnyAsync(m => m.DeduplicationKey == deduplicationKey, ct);
        if (exists) return false;

        db.OutboxMessages.Add(new OutboxMessage
        {
            Id = Guid.NewGuid(),
            EventType = DomainEventTypes.SystemAdvisoryMatched,
            ProjectId = null,
            DeduplicationKey = deduplicationKey,
            PayloadJson = JsonSerializer.Serialize(payload),
            CreatedAt = now,
            NextAttemptAt = now
        });
        return true;
    }

    private static string SafeError(Exception ex) => ex switch
    {
        WatchlistSourceException w => w.Message,
        HttpRequestException { StatusCode: { } status } => $"HTTP {(int)status}",
        HttpRequestException => "Network failure",
        OperationCanceledException => "Request timed out",
        _ => ex.GetType().Name
    };
}
