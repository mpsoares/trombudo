using System.Text.Json;
using Tromba.Inventory;
using Tromba.Model;

namespace Tromba.Advisory;

/// <summary>
/// OSV v1 API: POST /querybatch (≤500 coordinates per chunk), follow next_page_token via POST /query with loop detection,
/// hydrate each unique id via GET /vulns/{id} (≤8 concurrent), drop withdrawn records.
/// </summary>
public sealed class OsvHttpProvider(AdvisoryHttp http, Func<DateTimeOffset> clock, Action<string>? verboseLog = null, string? baseUrl = null) : IAdvisoryProvider
{
    public const string DefaultBaseUrl = "https://api.osv.dev/v1";
    public const int MaxBatchSize = 500;
    public const int MaxHydrateConcurrency = 8;

    private static readonly KeyValuePair<string, string>[] Headers = [new("Accept", "application/json")];

    public string BaseUrl { get; } = string.IsNullOrWhiteSpace(baseUrl) ? DefaultBaseUrl : baseUrl.Trim().TrimEnd('/');
    public int BatchSize { get; init; } = MaxBatchSize;
    public int Concurrency { get; init; } = MaxHydrateConcurrency;

    public string Name => $"OSV ({UrlRedaction.SanitizeUrl(BaseUrl)})";

    public async Task<QueryResult> QueryAsync(IReadOnlyCollection<PackageCoordinate> coordinates, CancellationToken cancellationToken)
    {
        var res = new QueryResult();
        var unique = Coordinates.Dedupe(coordinates);
        if (unique.Count == 0)
        {
            return res;
        }

        verboseLog?.Invoke($"querying OSV for {unique.Count} unique package coordinates (from {coordinates.Count} input occurrences)");
        var chunkSize = Math.Clamp(BatchSize, 1, MaxBatchSize);
        var totalChunks = (unique.Count + chunkSize - 1) / chunkSize;
        var succeededChunks = 0;
        var hadErrors = false;
        var rawMatches = new Dictionary<PackageCoordinate, HashSet<string>>();
        var ids = new SortedSet<string>(StringComparer.Ordinal);

        void AddMatch(PackageCoordinate c, string id)
        {
            if (!rawMatches.TryGetValue(c, out var set))
            {
                rawMatches[c] = set = new HashSet<string>(StringComparer.Ordinal);
            }

            set.Add(id);
            ids.Add(id);
        }

        for (var start = 0; start < unique.Count; start += chunkSize)
        {
            var chunk = unique.GetRange(start, Math.Min(chunkSize, unique.Count - start));
            var scope = $"chunk {(start / chunkSize) + 1}/{totalChunks}";
            List<(List<string> Ids, string Token)> results;
            try
            {
                var payload = await http.SendAsync(HttpMethod.Post, BaseUrl + "/querybatch", BatchBody(chunk), Headers, cancellationToken).ConfigureAwait(false);
                results = ParseBatch(payload.Body, BaseUrl + "/querybatch");
            }
            catch (AdvisoryHttpException ex)
            {
                hadErrors = true;
                res.OperationalErrors.Add(new OperationalError { Code = "OSV_QUERYBATCH_ERROR", Scope = scope, Message = UrlRedaction.SanitizeErrorText(ex.Message) });
                continue;
            }

            finally
            {
                http.Policy.AdvisoryBatch?.Invoke(chunk.Count, 0);
            }

            if (results.Count != chunk.Count)
            {
                hadErrors = true;
                res.OperationalErrors.Add(new OperationalError { Code = "OSV_QUERYBATCH_MISMATCH", Scope = scope, Message = $"OSV querybatch returned {results.Count} results for {chunk.Count} queries" });
                continue;
            }

            succeededChunks++;
            for (var i = 0; i < results.Count; i++)
            {
                var coord = chunk[i];
                foreach (var id in results[i].Ids)
                {
                    AddMatch(coord, id);
                }

                if (results[i].Token.Length == 0)
                {
                    continue;
                }

                var (pageIds, err) = await FollowPaginationAsync(coord, results[i].Token, cancellationToken).ConfigureAwait(false);
                foreach (var id in pageIds)
                {
                    AddMatch(coord, id);
                }

                if (err is not null)
                {
                    hadErrors = true;
                    res.OperationalErrors.Add(new OperationalError { Code = "OSV_PAGINATION_ERROR", Scope = $"{coord.Ecosystem}:{coord.Name}@{coord.ResolvedVersion}", Message = UrlRedaction.SanitizeErrorText(err) });
                }
            }
        }

        if (succeededChunks == 0)
        {
            res.Failed = true;
            return res;
        }

        if (ids.Count > 0)
        {
            verboseLog?.Invoke($"hydrating {ids.Count} unique OSV advisories (max concurrency {Concurrency})");
        }

        var retrievedAt = Coordinates.Utc(clock());
        using var sem = new SemaphoreSlim(Math.Clamp(Concurrency, 1, MaxHydrateConcurrency));
        var hydrated = await Task.WhenAll(ids.Select(async id =>
        {
            await sem.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                return await HydrateAsync(id, retrievedAt, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                sem.Release();
            }
        })).ConfigureAwait(false);

        var withdrawn = new HashSet<string>(StringComparer.Ordinal);
        foreach (var h in hydrated)
        {
            if (h.Error is not null)
            {
                hadErrors = true;
                res.OperationalErrors.Add(new OperationalError { Code = "OSV_HYDRATION_ERROR", Scope = h.Id, Message = UrlRedaction.SanitizeErrorText(h.Error) });
            }
            else if (h.Withdrawn)
            {
                withdrawn.Add(h.Id);
                res.WithdrawnFiltered++;
            }
            else
            {
                res.Advisories[h.Id] = h.Record!;
            }
        }

        if (res.WithdrawnFiltered > 0)
        {
            verboseLog?.Invoke($"filtered {res.WithdrawnFiltered} withdrawn OSV advisories");
        }

        foreach (var (coord, set) in rawMatches)
        {
            var active = set.Where(id => !withdrawn.Contains(id) && res.Advisories.ContainsKey(id)).OrderBy(id => id, StringComparer.Ordinal).ToList();
            if (active.Count > 0)
            {
                res.Matches[coord] = active;
            }
        }

        var sorted = res.OperationalErrors.OrderBy(e => e.Code, StringComparer.Ordinal).ThenBy(e => e.Scope, StringComparer.Ordinal).ThenBy(e => e.Message, StringComparer.Ordinal).ToList();
        res.OperationalErrors.Clear();
        res.OperationalErrors.AddRange(sorted);
        res.Partial = hadErrors;
        return res;
    }

    private async Task<(List<string> Ids, string? Error)> FollowPaginationAsync(PackageCoordinate coord, string initialToken, CancellationToken ct)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var ids = new List<string>();
        var token = initialToken.Trim();
        while (token.Length > 0)
        {
            if (!seen.Add(token))
            {
                return (ids, "OSV pagination loop detected: repeated next_page_token");
            }

            try
            {
                var payload = await http.SendAsync(HttpMethod.Post, BaseUrl + "/query", QueryBody(coord, token), Headers, ct).ConfigureAwait(false);
                using var doc = ParseJson(payload.Body, BaseUrl + "/query");
                ids.AddRange(VulnIds(doc.RootElement));
                token = JsonUtil.Str(doc.RootElement, "next_page_token").Trim();
            }
            catch (AdvisoryHttpException ex)
            {
                return (ids, ex.Message);
            }
        }

        return (ids, null);
    }

    private async Task<(string Id, AdvisoryRecord? Record, bool Withdrawn, string? Error)> HydrateAsync(string id, string retrievedAt, CancellationToken ct)
    {
        var url = BaseUrl + "/vulns/" + Uri.EscapeDataString(id);
        try
        {
            var payload = await http.SendAsync(HttpMethod.Get, url, null, Headers, ct).ConfigureAwait(false);
            using var doc = ParseJson(payload.Body, url);
            var rec = OsvJson.ToRecord(doc.RootElement, sourceLabel: "", retrievedAt, out var withdrawn);
            return rec is null
                ? (id, null, false, $"hydrated OSV record for {id} is missing 'id' field")
                : (id, rec, withdrawn, null);
        }
        catch (AdvisoryHttpException ex)
        {
            return (id, null, false, ex.Message);
        }
    }

    private static List<(List<string> Ids, string Token)> ParseBatch(byte[] body, string url)
    {
        using var doc = ParseJson(body, url);
        var list = new List<(List<string>, string)>();
        if (doc.RootElement.ValueKind == JsonValueKind.Object && doc.RootElement.TryGetProperty("results", out var results) && results.ValueKind == JsonValueKind.Array)
        {
            foreach (var r in results.EnumerateArray())
            {
                list.Add((VulnIds(r).ToList(), JsonUtil.Str(r, "next_page_token").Trim()));
            }
        }

        return list;
    }

    private static IEnumerable<string> VulnIds(JsonElement e)
    {
        if (e.ValueKind == JsonValueKind.Object && e.TryGetProperty("vulns", out var vulns) && vulns.ValueKind == JsonValueKind.Array)
        {
            foreach (var v in vulns.EnumerateArray())
            {
                var id = JsonUtil.Str(v, "id").Trim();
                if (id.Length > 0)
                {
                    yield return id;
                }
            }
        }
    }

    internal static JsonDocument ParseJson(byte[] body, string url)
    {
        try
        {
            return JsonDocument.Parse(body, JsonUtil.DocOptions);
        }
        catch (JsonException ex)
        {
            throw new AdvisoryHttpException($"malformed JSON from {UrlRedaction.SanitizeUrl(url)}: {ex.Message}", ex);
        }
    }

    private static byte[] BatchBody(IReadOnlyList<PackageCoordinate> chunk)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms))
        {
            w.WriteStartObject();
            w.WriteStartArray("queries");
            foreach (var c in chunk)
            {
                WriteQuery(w, c, null);
            }

            w.WriteEndArray();
            w.WriteEndObject();
        }

        return ms.ToArray();
    }

    private static byte[] QueryBody(PackageCoordinate c, string token)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms))
        {
            WriteQuery(w, c, token);
        }

        return ms.ToArray();
    }

    private static void WriteQuery(Utf8JsonWriter w, PackageCoordinate c, string? token)
    {
        w.WriteStartObject();
        w.WriteStartObject("package");
        w.WriteString("ecosystem", c.Ecosystem);
        w.WriteString("name", c.Name);
        w.WriteEndObject();
        w.WriteString("version", c.ResolvedVersion);
        if (token is not null)
        {
            w.WriteString("page_token", token);
        }

        w.WriteEndObject();
    }
}
