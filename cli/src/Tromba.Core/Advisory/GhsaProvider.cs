using System.Text;
using System.Text.Json;
using Tromba.Inventory;
using Tromba.Model;
using Tromba.Versioning;

namespace Tromba.Advisory;

/// <summary>
/// GitHub Advisory Database REST API (GET /advisories). Coordinates are grouped by ecosystem slug and batched with
/// <c>affects[]=name@version</c> array encoding (≤4 concurrent batches), Link rel="next" pagination is followed, and every
/// returned advisory is re-verified against <c>vulnerable_version_range</c>. Optional bearer auth from GITHUB_TOKEN.
/// </summary>
public sealed class GhsaProvider(AdvisoryHttp http, Func<DateTimeOffset> clock, string? token, Action<string>? verboseLog = null, string? baseUrl = null) : IAdvisoryProvider
{
    public const string DefaultBaseUrl = "https://api.github.com";
    public const int DefaultBatchSize = 20;
    public const int MaxConcurrency = 4;

    private readonly string? _token = string.IsNullOrWhiteSpace(token) ? null : token.Trim();

    public string BaseUrl { get; } = string.IsNullOrWhiteSpace(baseUrl) ? DefaultBaseUrl : baseUrl.Trim().TrimEnd('/');
    public int BatchSize { get; init; } = DefaultBatchSize;
    public int Concurrency { get; init; } = MaxConcurrency;

    public string Name => $"GHSA ({UrlRedaction.SanitizeUrl(BaseUrl)}/advisories)";

    internal bool HasToken => _token is not null;

    public async Task<QueryResult> QueryAsync(IReadOnlyCollection<PackageCoordinate> coordinates, CancellationToken cancellationToken)
    {
        var res = new QueryResult();
        var unique = Coordinates.Dedupe(coordinates);
        if (unique.Count == 0)
        {
            return res;
        }

        var batchSize = BatchSize > 0 ? BatchSize : DefaultBatchSize;
        var jobs = new List<(string Slug, List<PackageCoordinate> Chunk)>();
        foreach (var group in unique.Select(c => (Slug: Slug(c.Ecosystem), Coord: c)).Where(x => x.Slug is not null)
                     .GroupBy(x => x.Slug!, StringComparer.Ordinal).OrderBy(g => g.Key, StringComparer.Ordinal))
        {
            var list = group.Select(x => x.Coord).ToList();
            for (var start = 0; start < list.Count; start += batchSize)
            {
                jobs.Add((group.Key, list.GetRange(start, Math.Min(batchSize, list.Count - start))));
            }
        }

        verboseLog?.Invoke($"querying GitHub Advisory API across {jobs.Count} batches for {unique.Count} unique coordinates (authenticated: {(HasToken ? "yes" : "no")})");

        using var sem = new SemaphoreSlim(Math.Clamp(Concurrency, 1, MaxConcurrency));
        var outcomes = await Task.WhenAll(jobs.Select(async job =>
        {
            await sem.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                return (Items: await FetchBatchAsync(job.Slug, job.Chunk, cancellationToken).ConfigureAwait(false), Error: (string?)null);
            }
            catch (AdvisoryHttpException ex)
            {
                return (Items: (List<JsonElement>?)null, Error: ex.Message);
            }
            finally
            {
                sem.Release();
                http.Policy.AdvisoryBatch?.Invoke(job.Chunk.Count, 0);
            }
        })).ConfigureAwait(false);

        var retrievedAt = Coordinates.Utc(clock());
        var sourceUrl = UrlRedaction.SanitizeUrl(BaseUrl) + "/advisories";
        var succeeded = 0;
        var hadErrors = false;
        var withdrawn = new HashSet<string>(StringComparer.Ordinal);

        // Merge in job order so output never depends on completion order.
        for (var j = 0; j < jobs.Count; j++)
        {
            var (slug, chunk) = jobs[j];
            var (items, error) = outcomes[j];
            if (error is not null)
            {
                hadErrors = true;
                res.OperationalErrors.Add(new OperationalError { Code = "GHSA_QUERY_ERROR", Scope = $"{slug} batch {j + 1}/{jobs.Count}", Message = UrlRedaction.SanitizeErrorText(error) });
                continue;
            }

            succeeded++;
            foreach (var ga in items!)
            {
                var id = JsonUtil.Str(ga, "ghsa_id").Trim();
                if (id.Length == 0)
                {
                    continue;
                }

                if (JsonUtil.Str(ga, "withdrawn_at").Trim().Length > 0)
                {
                    withdrawn.Add(id);
                    continue;
                }

                var matchedAny = false;
                foreach (var coord in chunk.Where(c => Matches(ga, c)))
                {
                    matchedAny = true;
                    if (!res.Matches.TryGetValue(coord, out var ids))
                    {
                        res.Matches[coord] = ids = [];
                    }

                    if (!ids.Contains(id, StringComparer.Ordinal))
                    {
                        ids.Add(id);
                    }
                }

                if (matchedAny && !res.Advisories.ContainsKey(id))
                {
                    res.Advisories[id] = ToRecord(ga, retrievedAt, sourceUrl);
                }
            }
        }

        res.WithdrawnFiltered = withdrawn.Count;
        foreach (var ids in res.Matches.Values)
        {
            ids.Sort(StringComparer.Ordinal);
        }

        var sorted = res.OperationalErrors.OrderBy(e => e.Scope, StringComparer.Ordinal).ThenBy(e => e.Message, StringComparer.Ordinal).ToList();
        res.OperationalErrors.Clear();
        res.OperationalErrors.AddRange(sorted);

        if (succeeded == 0 && jobs.Count > 0)
        {
            res.Failed = true;
        }
        else
        {
            res.Partial = hadErrors;
        }

        return res;
    }

    internal string BuildBatchUrl(string slug, IEnumerable<PackageCoordinate> chunk)
    {
        var sb = new StringBuilder(BaseUrl).Append("/advisories?ecosystem=").Append(Uri.EscapeDataString(slug)).Append("&per_page=100");
        foreach (var c in chunk)
        {
            // Repeated scalar params filter only the last package; the documented array encoding queries all of them.
            sb.Append("&affects%5B%5D=").Append(Uri.EscapeDataString(c.Name + "@" + c.ResolvedVersion));
        }

        return sb.ToString();
    }

    private async Task<List<JsonElement>> FetchBatchAsync(string slug, List<PackageCoordinate> chunk, CancellationToken ct)
    {
        var headers = new List<KeyValuePair<string, string>>
        {
            new("Accept", "application/vnd.github+json"),
            new("X-GitHub-Api-Version", "2022-11-28"),
        };
        if (_token is not null)
        {
            headers.Add(new("Authorization", "Bearer " + _token));
        }

        var all = new List<JsonElement>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        string? next = BuildBatchUrl(slug, chunk);
        while (next is not null && seen.Add(next))
        {
            if (!SameOrigin(next))
            {
                // Never forward the bearer token to a host other than the configured API origin.
                throw new AdvisoryHttpException($"refusing cross-origin pagination link to {UrlRedaction.SanitizeUrl(next)}");
            }

            var payload = await http.SendAsync(HttpMethod.Get, next, null, headers, ct).ConfigureAwait(false);
            using var doc = OsvHttpProvider.ParseJson(payload.Body, next);
            if (doc.RootElement.ValueKind != JsonValueKind.Array)
            {
                throw new AdvisoryHttpException($"malformed JSON from {UrlRedaction.SanitizeUrl(next)}: expected an array of advisories");
            }

            all.AddRange(doc.RootElement.EnumerateArray().Select(e => e.Clone()));
            next = LinkHeader.Next(payload.LinkHeader);
        }

        return all;
    }

    private bool SameOrigin(string url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var u) && Uri.TryCreate(BaseUrl, UriKind.Absolute, out var b)
        && Uri.Compare(u, b, UriComponents.SchemeAndServer, UriFormat.Unescaped, StringComparison.OrdinalIgnoreCase) == 0;

    internal static string? Slug(string ecosystem) => ecosystem switch
    {
        Ecosystems.Npm => "npm",
        Ecosystems.NuGet => "nuget",
        _ => null,
    };

    internal static bool Matches(JsonElement ga, PackageCoordinate coord)
    {
        var want = Slug(coord.Ecosystem);
        if (!ga.TryGetProperty("vulnerabilities", out var vulns) || vulns.ValueKind != JsonValueKind.Array)
        {
            return false;
        }

        foreach (var v in vulns.EnumerateArray())
        {
            JsonUtil.TryObject(v, "package", out var pkg);
            if (!string.Equals(JsonUtil.Str(pkg, "ecosystem").Trim(), want, StringComparison.OrdinalIgnoreCase)
                || !string.Equals(JsonUtil.Str(pkg, "name").Trim(), coord.Name, Ecosystems.NameComparison(coord.Ecosystem)))
            {
                continue;
            }

            if (SemVer.MatchesGhsaRange(coord.ResolvedVersion, JsonUtil.Str(v, "vulnerable_version_range")))
            {
                return true;
            }
        }

        return false;
    }

    internal static AdvisoryRecord ToRecord(JsonElement ga, string retrievedAt, string sourceUrl)
    {
        var id = JsonUtil.Str(ga, "ghsa_id").Trim();
        var rec = new AdvisoryRecord
        {
            Id = id,
            Summary = JsonUtil.Str(ga, "summary").Trim(),
            Details = JsonUtil.Str(ga, "description").Trim(),
            Published = NullIfEmpty(JsonUtil.Str(ga, "published_at")),
            Modified = NullIfEmpty(JsonUtil.Str(ga, "updated_at")),
            DatabaseSeverity = NullIfEmpty(JsonUtil.Str(ga, "severity").ToUpperInvariant()),
            DatabaseSource = sourceUrl,
            RetrievedAt = retrievedAt,
        };

        var cve = JsonUtil.Str(ga, "cve_id").Trim();
        if (cve.Length > 0 && !string.Equals(cve, id, StringComparison.Ordinal))
        {
            rec.Aliases.Add(cve);
        }

        if (JsonUtil.TryObject(ga, "cvss_severities", out var cs))
        {
            AddVector(rec, cs, "cvss_v4", "CVSS_V4", id);
            AddVector(rec, cs, "cvss_v3", "CVSS_V3", id);
        }

        AddVector(rec, ga, "cvss", "CVSS_V3", id);

        var html = JsonUtil.Str(ga, "html_url").Trim();
        if (html.Length > 0)
        {
            rec.References.Add(new AdvisoryReference { Type = "ADVISORY", Url = html });
        }

        foreach (var u in JsonUtil.StringArray(ga, "references").Select(u => u.Trim()).Where(u => u.Length > 0))
        {
            rec.References.Add(new AdvisoryReference { Type = "WEB", Url = u });
        }

        if (ga.TryGetProperty("vulnerabilities", out var vulns) && vulns.ValueKind == JsonValueKind.Array)
        {
            foreach (var v in vulns.EnumerateArray())
            {
                JsonUtil.TryObject(v, "package", out var pkg);
                var eco = JsonUtil.Str(pkg, "ecosystem").Trim();
                eco = string.Equals(eco, "nuget", StringComparison.OrdinalIgnoreCase) ? Ecosystems.NuGet
                    : string.Equals(eco, "npm", StringComparison.OrdinalIgnoreCase) ? Ecosystems.Npm : eco;
                var fixedVersion = FirstPatched(v);
                var vulnRange = NullIfEmpty(JsonUtil.Str(v, "vulnerable_version_range"));
                rec.Affected.Add(new RawAffected
                {
                    Ecosystem = eco,
                    PackageName = JsonUtil.Str(pkg, "name").Trim(),
                    Ranges = fixedVersion is null ? [] : [new RawRange("SEMVER", [new RawRangeEvent("0", null, null, null), new RawRangeEvent(null, fixedVersion, null, null)])],
                    VulnerableVersionRange = vulnRange,
                    DatabaseSource = sourceUrl,
                    VulnerableSymbols = Reachability.VulnerableSymbols.Normalize(JsonUtil.StringArray(v, "vulnerable_functions")),
                });
            }
        }

        return rec;
    }

    /// <summary>Global advisories return a string; repository advisories an object with "identifier". Accept both.</summary>
    private static string? FirstPatched(JsonElement v)
    {
        if (!v.TryGetProperty("first_patched_version", out var fp))
        {
            return null;
        }

        var s = fp.ValueKind switch
        {
            JsonValueKind.String => fp.GetString(),
            JsonValueKind.Object => JsonUtil.Str(fp, "identifier"),
            _ => null,
        };
        return NullIfEmpty(s ?? "");
    }

    private static void AddVector(AdvisoryRecord rec, JsonElement parent, string prop, string type, string id)
    {
        if (JsonUtil.TryObject(parent, prop, out var o))
        {
            var vector = JsonUtil.Str(o, "vector_string").Trim();
            if (vector.Length > 0)
            {
                rec.Severity.Add(new RawSeverity(type, vector, id));
            }
        }
    }

    private static string? NullIfEmpty(string s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim();
}
