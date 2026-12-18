using System.Text.Json;
using Tromba.IO;

namespace Tromba.Org;

/// <summary>
/// <c>history.json</c>: one entry per org run (UTC timestamp, org totals, per-repository counts keyed by slug), oldest first,
/// capped to the most recent N runs. A missing file starts a new history; an unreadable one is an error rather than being
/// silently replaced, so a trend is never lost by accident.
/// </summary>
public static class OrgHistory
{
    public const string Schema = "tromba-org-history/1";

    public static List<OrgRun> Load(string path)
    {
        if (!File.Exists(path))
        {
            return [];
        }

        try
        {
            using var doc = JsonDocument.Parse(File.ReadAllBytes(path));
            var root = doc.RootElement;
            if (!root.TryGetProperty("schema", out var s) || s.GetString() != Schema || !root.TryGetProperty("runs", out var runs) || runs.ValueKind != JsonValueKind.Array)
            {
                throw new InvalidDataException($"{path}: not a {Schema} file");
            }

            var list = new List<OrgRun>();
            foreach (var run in runs.EnumerateArray())
            {
                var repos = new SortedDictionary<string, OrgCounts>(StringComparer.Ordinal);
                if (run.TryGetProperty("repos", out var rp) && rp.ValueKind == JsonValueKind.Object)
                {
                    foreach (var p in rp.EnumerateObject())
                    {
                        repos[p.Name] = Counts(p.Value);
                    }
                }

                list.Add(new OrgRun(run.GetProperty("timestamp").GetString() ?? "", Counts(run.GetProperty("totals")), repos));
            }

            return list;
        }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException)
        {
            throw new InvalidDataException($"{path}: unreadable history ({ex.Message}); move it aside to start a new trend");
        }
    }

    public static void Save(string path, IReadOnlyList<OrgRun> runs, int keep)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms, new JsonWriterOptions { Indented = true }))
        {
            w.WriteStartObject();
            w.WriteString("schema", Schema);
            w.WriteStartArray("runs");
            foreach (var run in runs.Skip(Math.Max(0, runs.Count - keep)))
            {
                w.WriteStartObject();
                w.WriteString("timestamp", run.Timestamp);
                w.WritePropertyName("totals");
                Write(w, run.Totals);
                w.WriteStartObject("repos");
                foreach (var (slug, c) in run.Repos.OrderBy(k => k.Key, StringComparer.Ordinal))
                {
                    w.WritePropertyName(slug);
                    Write(w, c);
                }

                w.WriteEndObject();
                w.WriteEndObject();
            }

            w.WriteEndArray();
            w.WriteEndObject();
        }

        AtomicFile.Write(path, ms.ToArray());
    }

    private static void Write(Utf8JsonWriter w, OrgCounts c)
    {
        w.WriteStartObject();
        w.WriteNumber("critical", c.Critical);
        w.WriteNumber("high", c.High);
        w.WriteNumber("medium", c.Medium);
        w.WriteNumber("low", c.Low);
        w.WriteNumber("unknown", c.Unknown);
        w.WriteNumber("kev", c.Kev);
        w.WriteNumber("fixable", c.Fixable);
        w.WriteNumber("findings", c.Findings);
        w.WriteEndObject();
    }

    private static OrgCounts Counts(JsonElement e)
    {
        int I(string n) => e.TryGetProperty(n, out var v) && v.TryGetInt32(out var i) ? i : 0;
        return new OrgCounts(I("critical"), I("high"), I("medium"), I("low"), I("unknown"), I("kev"), I("fixable"), I("findings"));
    }
}
