using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using Tromba.IO;
using Tromba.Model;

namespace Tromba.Render;

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    WriteIndented = true)]
[JsonSerializable(typeof(Feeds.FeedReport))]
[JsonSerializable(typeof(AssessmentReport))]
internal sealed partial class ReportJsonContext : JsonSerializerContext;

/// <summary>Canonical report.v1 JSON: 2-space indent, LF newlines, relaxed escaping (no > for '>' / '+'), UTF-8 without BOM, trailing newline.</summary>
public static class JsonReport
{
    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        WriteIndented = true,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        NewLine = "\n",
        IndentSize = 2,
    };

    private static readonly ReportJsonContext Context = new(Options);

    public static string SerializeFeeds(Feeds.FeedReport report) => JsonSerializer.Serialize(report, Context.FeedReport);

    public static byte[] Serialize(AssessmentReport report)
    {
        var json = JsonSerializer.SerializeToUtf8Bytes(report, Context.AssessmentReport);
        var result = new byte[json.Length + 1];
        json.CopyTo(result, 0);
        result[^1] = (byte)'\n';
        return result;
    }

    public static string SerializeToString(AssessmentReport report) => FileUtil.Utf8NoBom.GetString(Serialize(report));
}
