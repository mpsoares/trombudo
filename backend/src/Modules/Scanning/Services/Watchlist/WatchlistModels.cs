using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Watchlist;

namespace TrombaPortal.Modules.Scanning.Services.Watchlist;

public interface IWatchlistSyncNotifier
{
    bool Requested(string trigger);
}

public sealed class WatchlistSourceException(string sourceName, string message, Exception? inner = null)
    : Exception(message, inner)
{
    public string SourceName { get; } = sourceName;
}

public sealed record EnisaKevEntry(
    string? CveId,
    string? EuvdId,
    DateTimeOffset? DateAdded,
    IReadOnlyList<string> Sources)
{
    public bool IsCisa => Sources.Any(s => string.Equals(s, "cisa_kev", StringComparison.OrdinalIgnoreCase));
    public string? LookupId => !string.IsNullOrWhiteSpace(CveId) ? CveId : EuvdId;
}

public sealed record WatchlistRawRecord(
    WatchlistSource Source,
    string PrimaryId,
    IReadOnlyList<string> Aliases,
    string? Title,
    string? Summary,
    string? Vendor,
    string? Product,
    FindingSeverity Severity,
    decimal? CvssScore,
    bool IsKev,
    DateTimeOffset? PublishedAt,
    DateTimeOffset? ExploitedSince,
    IReadOnlyList<AffectedVersionEntry>? AffectedEntries = null);

public sealed record MergedWatchlistCandidate(
    AdvisoryCandidate Candidate,
    IReadOnlySet<WatchlistSource> ContributingSources);

public sealed record WatchlistSyncResult(
    bool LockAcquired,
    int RulesChecked,
    int AdvisoriesChanged,
    int EventsEnqueued,
    IReadOnlyList<string> FailedSources,
    DateTimeOffset CompletedAt)
{
    public string? FailureMessage => FailedSources.Count == 0
        ? null
        : $"Sources failed: {string.Join(", ", FailedSources)}";
}

/// <summary>
/// Merges raw records from NVD, ENISA EUVD, CISA KEV and ENISA KEV before rule matching.
/// Rules (plan/specs/watchlist.md §3.4):
/// - Records sharing any normalized ID or alias merge, EXCEPT records with different CVEs never merge.
/// - Canonical ID: CVE &gt; GHSA &gt; EUVD.
/// - Severity: NVD rating if known, otherwise EUVD score rating, otherwise Unknown.
/// - Exploited: in CISA KEV or ENISA KEV list.
/// </summary>
public static class WatchlistMerger
{
    public static IReadOnlyList<MergedWatchlistCandidate> Merge(
        IEnumerable<WatchlistRawRecord> records,
        IReadOnlyDictionary<string, DateTimeOffset?> cisaKevById,
        IReadOnlyDictionary<string, DateTimeOffset?> enisaKevById)
    {
        var clusters = new List<Cluster>();

        foreach (var record in records)
        {
            var ids = CollectNormalizedIds(record);
            if (ids.Count == 0) continue;

            var recordCves = ids.Where(SystemAdvisoryIds.IsCve).ToHashSet(StringComparer.Ordinal);

            var compatible = new List<Cluster>();
            foreach (var cluster in clusters)
            {
                if (!cluster.Ids.Overlaps(ids)) continue;
                if (!CanMergeCves(cluster.Cves, recordCves)) continue;
                compatible.Add(cluster);
            }

            if (compatible.Count == 0)
            {
                var created = new Cluster();
                created.Add(record, ids, recordCves);
                clusters.Add(created);
                continue;
            }

            var target = compatible[0];
            target.Add(record, ids, recordCves);

            for (var i = 1; i < compatible.Count; i++)
            {
                var other = compatible[i];
                if (!CanMergeCves(target.Cves, other.Cves)) continue;
                target.Absorb(other);
                clusters.Remove(other);
            }
        }

        var merged = new List<MergedWatchlistCandidate>(clusters.Count);
        foreach (var cluster in clusters)
        {
            merged.Add(cluster.Build(cisaKevById, enisaKevById));
        }

        return merged;
    }

    public static bool CanMergeCves(IReadOnlySet<string> leftCves, IReadOnlySet<string> rightCves)
    {
        if (leftCves.Count == 0 || rightCves.Count == 0) return true;
        return leftCves.SetEquals(rightCves);
    }

    public static string BuildTitle(string externalId, string? explicitTitle, string? summary)
    {
        if (!string.IsNullOrWhiteSpace(explicitTitle))
        {
            return Truncate(explicitTitle.Trim(), 300);
        }

        if (!string.IsNullOrWhiteSpace(summary))
        {
            var cleaned = summary.Trim().Replace("\r\n", " ").Replace('\n', ' ');
            var sentenceEnd = cleaned.IndexOf(". ", StringComparison.Ordinal);
            var candidate = sentenceEnd is > 10 and <= 280 ? cleaned[..(sentenceEnd + 1)] : cleaned;
            return Truncate(candidate, 300);
        }

        return Truncate(externalId, 300);
    }

    public static string Truncate(string value, int maxLength) =>
        value.Length <= maxLength ? value : value[..maxLength];

    public static string? TruncateNullable(string? value, int maxLength)
    {
        var trimmed = value?.Trim();
        if (string.IsNullOrEmpty(trimmed)) return null;
        return Truncate(trimmed, maxLength);
    }

    private static HashSet<string> CollectNormalizedIds(WatchlistRawRecord record)
    {
        var ids = new HashSet<string>(StringComparer.Ordinal);
        if (SystemAdvisoryIds.Normalize(record.PrimaryId) is { } primary)
        {
            ids.Add(primary);
        }

        foreach (var alias in record.Aliases)
        {
            if (SystemAdvisoryIds.Normalize(alias) is { } norm)
            {
                ids.Add(norm);
            }
        }

        return ids;
    }

    private sealed class Cluster
    {
        public HashSet<string> Ids { get; } = new(StringComparer.Ordinal);
        public HashSet<string> Cves { get; } = new(StringComparer.Ordinal);
        public List<WatchlistRawRecord> Records { get; } = [];

        public void Add(WatchlistRawRecord record, HashSet<string> ids, HashSet<string> cves)
        {
            Records.Add(record);
            Ids.UnionWith(ids);
            Cves.UnionWith(cves);
        }

        public void Absorb(Cluster other)
        {
            Records.AddRange(other.Records);
            Ids.UnionWith(other.Ids);
            Cves.UnionWith(other.Cves);
        }

        public MergedWatchlistCandidate Build(
            IReadOnlyDictionary<string, DateTimeOffset?> cisaKevById,
            IReadOnlyDictionary<string, DateTimeOffset?> enisaKevById)
        {
            var canonical = SystemAdvisoryIds.ChooseCanonical(Ids);
            var aliases = Ids.Where(id => !string.Equals(id, canonical, StringComparison.Ordinal))
                .Order(StringComparer.Ordinal)
                .ToArray();

            // Severity: NVD if rated, otherwise EUVD if rated, otherwise Unknown (§3.4 rule 3).
            var nvdRated = Records
                .Where(r => r.Source == WatchlistSource.Nvd && r.Severity != FindingSeverity.Unknown)
                .OrderByDescending(r => r.Severity)
                .ThenByDescending(r => r.CvssScore ?? -1m)
                .FirstOrDefault();

            var euvdRated = Records
                .Where(r => r.Source is WatchlistSource.Euvd or WatchlistSource.EnisaKev && r.Severity != FindingSeverity.Unknown)
                .OrderByDescending(r => r.Severity)
                .ThenByDescending(r => r.CvssScore ?? -1m)
                .FirstOrDefault();

            var severity = nvdRated?.Severity ?? euvdRated?.Severity ?? FindingSeverity.Unknown;
            var cvssScore = nvdRated is not null ? nvdRated.CvssScore : euvdRated?.CvssScore;

            var contributing = Records.Select(r => r.Source).ToHashSet();
            var sources = Records.Select(r => r.Source.ToString()).ToHashSet(StringComparer.Ordinal);

            var isKev = Records.Any(r => r.IsKev);
            DateTimeOffset? exploitedSince = Records.Where(r => r.ExploitedSince.HasValue)
                .Select(r => r.ExploitedSince!.Value)
                .DefaultIfEmpty()
                .Min();
            if (!Records.Any(r => r.ExploitedSince.HasValue)) exploitedSince = null;

            foreach (var id in Ids)
            {
                if (cisaKevById.TryGetValue(id, out var cisaDate))
                {
                    isKev = true;
                    sources.Add(WatchlistSource.CisaKev.ToString());
                    if (cisaDate.HasValue && (!exploitedSince.HasValue || cisaDate.Value < exploitedSince.Value))
                    {
                        exploitedSince = cisaDate.Value;
                    }
                }

                if (enisaKevById.TryGetValue(id, out var enisaDate))
                {
                    isKev = true;
                    sources.Add(WatchlistSource.EnisaKev.ToString());
                    if (enisaDate.HasValue && (!exploitedSince.HasValue || enisaDate.Value < exploitedSince.Value))
                    {
                        exploitedSince = enisaDate.Value;
                    }
                }
            }

            var publishedAt = Records.Where(r => r.PublishedAt.HasValue)
                .Select(r => r.PublishedAt!.Value)
                .Order()
                .Cast<DateTimeOffset?>()
                .FirstOrDefault();

            var explicitTitle = Records
                .OrderBy(r => r.Source == WatchlistSource.CisaKev ? 0 : 1)
                .Select(r => r.Title)
                .FirstOrDefault(t => !string.IsNullOrWhiteSpace(t));

            var summary = Records
                .Select(r => r.Summary?.Trim())
                .Where(s => !string.IsNullOrWhiteSpace(s))
                .OrderByDescending(s => s!.Length)
                .FirstOrDefault();

            var title = BuildTitle(canonical, explicitTitle, summary);

            var vendor = CombineField(Records.Select(r => r.Vendor));
            var product = CombineField(Records.Select(r => r.Product));
            var affectedEntries = Records
                .Where(r => r.AffectedEntries is { Count: > 0 })
                .SelectMany(r => r.AffectedEntries!)
                .ToList();
            var affectedVersions = FormatAffectedVersions(affectedEntries);

            var candidate = new AdvisoryCandidate(
                ExternalId: canonical,
                Aliases: aliases,
                Title: title,
                Summary: summary,
                Vendor: vendor,
                Product: product,
                Severity: severity,
                CvssScore: cvssScore,
                IsKev: isKev,
                PublishedAt: publishedAt,
                ExploitedSince: exploitedSince,
                Sources: sources.Order(StringComparer.Ordinal).ToArray(),
                AffectedVersions: affectedVersions,
                AffectedEntries: affectedEntries);

            return new MergedWatchlistCandidate(candidate, contributing);
        }

        private static string? FormatAffectedVersions(IReadOnlyList<AffectedVersionEntry> entries)
        {
            if (entries.Count == 0) return null;

            var source = entries.Any(e => e.Source == WatchlistSource.Nvd && e.Range is not null)
                ? WatchlistSource.Nvd
                : WatchlistSource.Euvd;
            var labels = ExtractDisplayLabels(entries.Where(e => e.Source == source));
            if (labels.Count == 0) labels = ExtractDisplayLabels(entries);

            return labels.Count == 0 ? null : Truncate(string.Join("; ", labels), 500);
        }

        private static List<string> ExtractDisplayLabels(IEnumerable<AffectedVersionEntry> entries)
        {
            var distinct = new List<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (var entry in entries)
            {
                var text = entry.Range?.FormatDisplay() ?? entry.RawText?.Trim();
                if (string.IsNullOrWhiteSpace(text)) continue;
                if (seen.Add(text))
                {
                    distinct.Add(text);
                }
            }

            return distinct;
        }

        private static string? CombineField(IEnumerable<string?> values)
        {
            var distinct = values
                .SelectMany(v => (v ?? string.Empty).Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                .Select(WatchlistMetadata.SanitizeLabel)
                .OfType<string>()
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            return distinct.Count == 0 ? null : string.Join(", ", distinct);
        }
    }
}
