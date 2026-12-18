using System.Text.Json;
using Tromba.Inventory;
using Tromba.IO;
using Tromba.Model;

namespace Tromba.Advisory;

/// <summary>
/// Offline provider: loads OSV JSON advisories from a file or (recursively) a directory. Accepts a single record, an array
/// of records, or {"advisories": [...]} / {"vulns": [...]} wrappers. Zero network calls; never cached.
/// </summary>
public sealed class LocalOsvProvider(string path, Func<DateTimeOffset> clock, Action<string>? verboseLog = null) : IAdvisoryProvider
{
    public string Path { get; } = path;

    public string Name => $"Local ({FileUtil.ToSlash(Path)})";

    public Task<QueryResult> QueryAsync(IReadOnlyCollection<PackageCoordinate> coordinates, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(Query(coordinates, cancellationToken));
    }

    private QueryResult Query(IReadOnlyCollection<PackageCoordinate> coordinates, CancellationToken ct)
    {
        var res = new QueryResult();
        var unique = coordinates.Distinct().ToList();
        if (unique.Count == 0)
        {
            return res;
        }

        List<string> files;
        try
        {
            files = CollectJsonFiles(Path, ct);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            res.Failed = true;
            res.OperationalErrors.Add(new OperationalError { Code = "LOCAL_ADVISORY_READ_ERROR", Scope = Path, Message = ex.Message });
            return res;
        }

        var records = new List<AdvisoryRecord>();
        var withdrawn = new HashSet<string>(StringComparer.Ordinal);
        var loaded = 0;
        var hadErrors = false;
        var sourceLabel = "local:" + FileUtil.ToSlash(Path);
        var now = clock().UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", System.Globalization.CultureInfo.InvariantCulture);

        foreach (var f in files)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                using var doc = JsonDocument.Parse(FileUtil.ReadStripped(f), JsonUtil.DocOptions);
                foreach (var el in ExtractRecords(doc.RootElement))
                {
                    ct.ThrowIfCancellationRequested();
                    var rec = OsvJson.ToRecord(el, sourceLabel, now, out var isWithdrawn);
                    if (rec is null)
                    {
                        continue;
                    }

                    if (isWithdrawn)
                    {
                        withdrawn.Add(rec.Id);
                        continue;
                    }

                    records.Add(rec);
                }

                loaded++;
            }
            catch (Exception ex) when (ex is JsonException or InvalidDataException)
            {
                hadErrors = true;
                res.OperationalErrors.Add(new OperationalError { Code = "LOCAL_ADVISORY_PARSE_ERROR", Scope = FileUtil.ToSlash(f), Message = ex.Message });
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                hadErrors = true;
                res.OperationalErrors.Add(new OperationalError { Code = "LOCAL_ADVISORY_READ_ERROR", Scope = FileUtil.ToSlash(f), Message = ex.Message });
            }
        }

        if (loaded == 0 && files.Count > 0)
        {
            res.Failed = true;
            return res;
        }

        res.Partial = hadErrors;
        res.WithdrawnFiltered = withdrawn.Count;

        foreach (var rec in records)
        {
            ct.ThrowIfCancellationRequested();
            var matched = false;
            foreach (var coord in unique)
            {
                if (!Affects(rec, coord))
                {
                    continue;
                }

                matched = true;
                if (!res.Matches.TryGetValue(coord, out var ids))
                {
                    res.Matches[coord] = ids = [];
                }

                if (!ids.Contains(rec.Id, StringComparer.Ordinal))
                {
                    ids.Add(rec.Id);
                }
            }

            if (matched)
            {
                res.Advisories[rec.Id] = res.Advisories.TryGetValue(rec.Id, out var existing) ? CompositeProvider.Merge(existing, rec) : rec;
            }
        }

        foreach (var ids in res.Matches.Values)
        {
            ids.Sort(StringComparer.Ordinal);
        }

        verboseLog?.Invoke($"local source \"{Path}\" matched {res.Advisories.Count} advisories across {unique.Count} unique coordinates");
        return res;
    }

    internal static bool Affects(AdvisoryRecord rec, PackageCoordinate coord)
    {
        foreach (var af in rec.Affected)
        {
            if (!string.Equals(af.Ecosystem, coord.Ecosystem, StringComparison.OrdinalIgnoreCase)
                || !string.Equals(af.PackageName, coord.Name, Ecosystems.NameComparison(coord.Ecosystem)))
            {
                continue;
            }

            if (af.Versions.Any(v => string.Equals(v.Trim(), coord.ResolvedVersion, StringComparison.Ordinal))
                || af.Ranges.Any(r => OsvRanges.Contains(r, coord.ResolvedVersion)))
            {
                return true;
            }
        }

        return false;
    }

    private static List<string> CollectJsonFiles(string path, CancellationToken ct)
    {
        if (File.Exists(path))
        {
            return [path];
        }

        if (!Directory.Exists(path))
        {
            throw new IOException($"local advisory source \"{path}\" not accessible");
        }

        var files = new List<string>();
        var options = new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = FileAttributes.ReparsePoint, IgnoreInaccessible = false };
        foreach (var file in Directory.EnumerateFiles(path, "*", options))
        {
            ct.ThrowIfCancellationRequested();
            if (file.EndsWith(".json", StringComparison.OrdinalIgnoreCase)) files.Add(file);
        }
        files.Sort(StringComparer.Ordinal);
        return files;
    }

    private static IEnumerable<JsonElement> ExtractRecords(JsonElement root)
    {
        switch (root.ValueKind)
        {
            case JsonValueKind.Array:
                return root.EnumerateArray().ToList();
            case JsonValueKind.Object:
                foreach (var wrapper in new[] { "advisories", "vulns" })
                {
                    if (root.TryGetProperty(wrapper, out var list) && list.ValueKind == JsonValueKind.Array && list.GetArrayLength() > 0)
                    {
                        return list.EnumerateArray().ToList();
                    }
                }

                if (JsonUtil.Str(root, "id").Trim().Length == 0)
                {
                    throw new InvalidDataException("JSON file does not contain a valid OSV record or array");
                }

                return [root];
            default:
                throw new InvalidDataException("JSON file does not contain a valid OSV record or array");
        }
    }
}

/// <summary>OSV schema → <see cref="AdvisoryRecord"/> mapping shared by local and (later) HTTP OSV providers.</summary>
public static class OsvJson
{
    public static AdvisoryRecord? ToRecord(JsonElement e, string sourceLabel, string retrievedAt, out bool withdrawn)
    {
        withdrawn = false;
        if (e.ValueKind != JsonValueKind.Object)
        {
            return null;
        }

        var id = JsonUtil.Str(e, "id").Trim();
        if (id.Length == 0)
        {
            return null;
        }

        var rec = new AdvisoryRecord
        {
            Id = id,
            Aliases = JsonUtil.StringArray(e, "aliases").Select(a => a.Trim()).Where(a => a.Length > 0).ToList(),
            Summary = JsonUtil.Str(e, "summary").Trim(),
            Details = JsonUtil.Str(e, "details").Trim(),
            Published = NullIfEmpty(JsonUtil.Str(e, "published").Trim()),
            Modified = NullIfEmpty(JsonUtil.Str(e, "modified").Trim()),
            RetrievedAt = retrievedAt,
        };
        withdrawn = JsonUtil.Str(e, "withdrawn").Trim().Length > 0;

        if (e.TryGetProperty("references", out var refs) && refs.ValueKind == JsonValueKind.Array)
        {
            foreach (var r in refs.EnumerateArray())
            {
                var url = JsonUtil.Str(r, "url").Trim();
                if (url.Length > 0)
                {
                    rec.References.Add(new AdvisoryReference { Type = NullIfEmpty(JsonUtil.Str(r, "type").Trim()), Url = url });
                }
            }
        }

        rec.Severity.AddRange(Severities(e, id));
        JsonUtil.TryObject(e, "database_specific", out var dbs);
        rec.DatabaseSeverity = NullIfEmpty(JsonUtil.Str(dbs, "severity"));
        rec.DatabaseSource = NullIfEmpty(JsonUtil.Str(dbs, "source")) ?? sourceLabel;

        if (e.TryGetProperty("affected", out var affected) && affected.ValueKind == JsonValueKind.Array)
        {
            foreach (var af in affected.EnumerateArray())
            {
                if (af.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                JsonUtil.TryObject(af, "package", out var pkg);
                JsonUtil.TryObject(af, "database_specific", out var adb);
                JsonUtil.TryObject(af, "ecosystem_specific", out var aes);
                var ranges = new List<RawRange>();
                if (af.TryGetProperty("ranges", out var rs) && rs.ValueKind == JsonValueKind.Array)
                {
                    foreach (var r in rs.EnumerateArray())
                    {
                        var events = new List<RawRangeEvent>();
                        if (r.ValueKind == JsonValueKind.Object && r.TryGetProperty("events", out var evs) && evs.ValueKind == JsonValueKind.Array)
                        {
                            foreach (var ev in evs.EnumerateArray())
                            {
                                events.Add(new RawRangeEvent(
                                    NullIfEmpty(JsonUtil.Str(ev, "introduced")),
                                    NullIfEmpty(JsonUtil.Str(ev, "fixed")),
                                    NullIfEmpty(JsonUtil.Str(ev, "last_affected")),
                                    NullIfEmpty(JsonUtil.Str(ev, "limit"))));
                            }
                        }

                        ranges.Add(new RawRange(JsonUtil.Str(r, "type"), events));
                    }
                }

                rec.Affected.Add(new RawAffected
                {
                    Ecosystem = JsonUtil.Str(pkg, "ecosystem").Trim(),
                    PackageName = JsonUtil.Str(pkg, "name").Trim(),
                    Versions = JsonUtil.StringArray(af, "versions").ToList(),
                    Ranges = ranges,
                    Severity = Severities(af, id).ToList(),
                    DatabaseSeverity = NullIfEmpty(JsonUtil.Str(adb, "severity")),
                    EcosystemSeverity = NullIfEmpty(JsonUtil.Str(aes, "severity")),
                    DatabaseSource = NullIfEmpty(JsonUtil.Str(adb, "source")) ?? sourceLabel,
                    VulnerableSymbols = Reachability.VulnerableSymbols.FromOsvAffected(aes, adb),
                });
            }
        }

        return rec;
    }

    private static IEnumerable<RawSeverity> Severities(JsonElement e, string id)
    {
        if (e.ValueKind == JsonValueKind.Object && e.TryGetProperty("severity", out var sev) && sev.ValueKind == JsonValueKind.Array)
        {
            foreach (var s in sev.EnumerateArray())
            {
                // OSV score is a string (vector or number); tolerate numeric JSON scores too.
                var score = s.ValueKind == JsonValueKind.Object && s.TryGetProperty("score", out var sc)
                    ? sc.ValueKind switch
                    {
                        JsonValueKind.String => sc.GetString() ?? "",
                        JsonValueKind.Number => sc.GetRawText(),
                        _ => "",
                    }
                    : "";
                yield return new RawSeverity(JsonUtil.Str(s, "type").Trim(), score.Trim(), id);
            }
        }
    }

    private static string? NullIfEmpty(string s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim();
}
