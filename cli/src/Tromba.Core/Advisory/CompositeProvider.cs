using Tromba.Model;

namespace Tromba.Advisory;

/// <summary>Fans out to several providers and merges overlapping records deterministically.</summary>
public sealed class CompositeProvider : IAdvisoryProvider
{
    private readonly IReadOnlyList<IAdvisoryProvider> _providers;

    private CompositeProvider(IReadOnlyList<IAdvisoryProvider> providers) => _providers = providers;

    public static IAdvisoryProvider Create(IReadOnlyList<IAdvisoryProvider> providers) =>
        providers.Count == 1 ? providers[0] : new CompositeProvider(providers);

    public string Name => string.Join(" + ", _providers.Select(p => p.Name));

    public async Task<QueryResult> QueryAsync(IReadOnlyCollection<PackageCoordinate> coordinates, CancellationToken cancellationToken)
    {
        var outRes = new QueryResult();
        if (_providers.Count == 0)
        {
            outRes.Failed = true;
            return outRes;
        }

        var tasks = _providers.Select(async p =>
        {
            try
            {
                return (Result: await p.QueryAsync(coordinates, cancellationToken).ConfigureAwait(false), Error: (Exception?)null);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                return (Result: (QueryResult?)null, Error: ex);
            }
        }).ToList();
        var results = await Task.WhenAll(tasks).ConfigureAwait(false);

        var succeeded = 0;
        var anyPartial = false;
        for (var i = 0; i < results.Length; i++)
        {
            var (r, err) = results[i];
            if (err is not null || r is null)
            {
                anyPartial = true;
                outRes.Providers.Add(new ProviderEvidence(_providers[i].Name, "advisory", AssessmentStatuses.Failed, "", 0, null));
                outRes.OperationalErrors.Add(new OperationalError { Code = "PROVIDER_ERROR", Scope = _providers[i].Name, Message = err?.Message ?? "provider returned no result" });
                continue;
            }

            outRes.Providers.AddRange(r.Evidence(_providers[i].Name, coordinates.Count));
            outRes.WithdrawnFiltered += r.WithdrawnFiltered;
            outRes.OperationalErrors.AddRange(r.OperationalErrors);
            if (r.Failed)
            {
                anyPartial = true;
                continue;
            }

            succeeded++;
            anyPartial |= r.Partial;
            foreach (var (coord, ids) in r.Matches)
            {
                if (!outRes.Matches.TryGetValue(coord, out var list))
                {
                    outRes.Matches[coord] = list = [];
                }

                foreach (var id in ids.Where(id => !list.Contains(id, StringComparer.Ordinal)))
                {
                    list.Add(id);
                }
            }

            foreach (var (id, rec) in r.Advisories)
            {
                outRes.Advisories[id] = outRes.Advisories.TryGetValue(id, out var existing) ? Merge(existing, rec) : rec;
            }
        }

        foreach (var list in outRes.Matches.Values)
        {
            list.Sort(StringComparer.Ordinal);
        }

        var sortedErrors = outRes.OperationalErrors
            .OrderBy(e => e.Code, StringComparer.Ordinal).ThenBy(e => e.Scope ?? "", StringComparer.Ordinal).ThenBy(e => e.Message, StringComparer.Ordinal).ToList();
        outRes.OperationalErrors.Clear();
        outRes.OperationalErrors.AddRange(sortedErrors);

        if (succeeded == 0)
        {
            outRes.Failed = true;
        }
        else if (anyPartial || outRes.OperationalErrors.Count > 0)
        {
            outRes.Partial = true;
        }

        return outRes;
    }

    /// <summary>Same-id merge: union aliases/references/severity/affected, earliest published, latest modified/retrievedAt.</summary>
    public static AdvisoryRecord Merge(AdvisoryRecord a, AdvisoryRecord b)
    {
        var merged = new AdvisoryRecord
        {
            Id = a.Id,
            Aliases = a.Aliases.Union(b.Aliases, StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList(),
            Summary = a.Summary.Length > 0 ? a.Summary : b.Summary,
            Details = a.Details.Length > 0 ? a.Details : b.Details,
            Published = MinNonEmpty(a.Published, b.Published),
            Modified = MaxNonEmpty(a.Modified, b.Modified),
            RetrievedAt = MaxNonEmpty(a.RetrievedAt, b.RetrievedAt) ?? "",
            DatabaseSeverity = a.DatabaseSeverity ?? b.DatabaseSeverity,
            DatabaseSource = a.DatabaseSource,
            Severity = [.. a.Severity, .. b.Severity],
            Affected = [.. a.Affected, .. b.Affected],
            References = a.References.Union(b.References).ToList(),
        };
        if (!string.IsNullOrEmpty(b.DatabaseSource) && (merged.DatabaseSource is null || !merged.DatabaseSource.Contains(b.DatabaseSource, StringComparison.Ordinal)))
        {
            merged.DatabaseSource = merged.DatabaseSource is null ? b.DatabaseSource : $"{merged.DatabaseSource}, {b.DatabaseSource}";
        }

        return merged;
    }

    private static string? MinNonEmpty(string? a, string? b) =>
        string.IsNullOrEmpty(a) ? b : string.IsNullOrEmpty(b) ? a : string.CompareOrdinal(b, a) < 0 ? b : a;

    private static string? MaxNonEmpty(string? a, string? b) =>
        string.IsNullOrEmpty(a) ? b : string.IsNullOrEmpty(b) ? a : string.CompareOrdinal(b, a) > 0 ? b : a;
}
