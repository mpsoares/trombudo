using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Modules.Ingestion.Contracts;

namespace TrombaPortal.Modules.Ingestion.Services;

/// <summary>What reading a scan body found that the portal could not take at face value. Reported back as <c>warnings[]</c>.</summary>
public sealed class ScanReadNotes
{
    public List<string> Warnings { get; } = [];
}

public sealed record ScanReadResult(CreateScanRequest? Request, ScanReadNotes Notes, string? Error);

/// <summary>
/// Reads a scan upload without letting a value from a newer CLI fail the whole upload. A value of one of the four enums the CLI
/// sends (<c>source</c>, a finding's <c>severity</c> and <c>type</c>, a local suppression's <c>targetType</c>) that this portal
/// does not know is replaced with the safest known reading, or marked <see cref="Unrecognised"/> where there is none, and
/// reported in <c>warnings[]</c>. A mistake in anything else (a malformed body, a wrong type, a bad reachability status) is still
/// an error. The governance endpoints are untouched and keep rejecting unknown values.
/// </summary>
public static class ScanRequestReader
{
    /// <summary>
    /// Stands in for a value with no safe reading. Ingestion leaves that finding or suppression out, so it is never stored under a
    /// meaning the CLI did not give it. Validation still runs on it first, so error indexes match the uploaded arrays.
    /// </summary>
    public const int Unrecognised = -1;

    private static readonly JsonNodeOptions NodeOptions = new() { PropertyNameCaseInsensitive = true };

    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    public static async Task<ScanReadResult> ReadAsync(Stream body, CancellationToken ct)
    {
        var notes = new ScanReadNotes();
        try
        {
            if (await JsonNode.ParseAsync(body, NodeOptions, cancellationToken: ct) is not JsonObject root)
            {
                return new ScanReadResult(null, notes, "The request body must be a JSON object.");
            }

            var nullElement = NullElement(root, "packages") ?? NullElement(root, "findings") ?? NullElement(root, "localSuppressions")
                ?? NullElement(root, "components")
                ?? Elements(root, "packages").Select(p => NullElement(p, "components")).FirstOrDefault(e => e is not null);
            if (nullElement is not null)
            {
                return new ScanReadResult(null, notes, nullElement);
            }

            var counts = new Dictionary<(string Field, string Value, string Reading), int>();
            if (IsSbomImportSource(root))
            {
                root["source"] = JsonValue.Create(ScanSource.CI.ToString());
                notes.Warnings.Add("source 'SbomImport' is set only by the portal's SBOM import; read as CI.");
            }
            Tolerate<ScanSource>(root, "source", "source", ScanSource.CI.ToString(), counts);
            foreach (var finding in Elements(root, "findings"))
            {
                Tolerate<FindingSeverity>(finding, "severity", "findings[].severity", FindingSeverity.Unknown.ToString(), counts);
                Tolerate<FindingType>(finding, "type", "findings[].type", null, counts);
            }
            foreach (var local in Elements(root, "localSuppressions"))
            {
                Tolerate<SuppressionTargetType>(local, "targetType", "localSuppressions[].targetType", null, counts);
            }

            foreach (var ((field, value, reading), count) in counts.OrderBy(c => c.Key.Field, StringComparer.Ordinal).ThenBy(c => c.Key.Value, StringComparer.Ordinal))
            {
                notes.Warnings.Add($"{field}: '{value}' is not a value this portal knows ({count}x); {reading}.");
            }

            var request = root.Deserialize<CreateScanRequest>(Options);
            return request is null
                ? new ScanReadResult(null, notes, "The request body must be a JSON object.")
                : new ScanReadResult(request, notes, null);
        }
        // JsonNode reports a property that is there twice, or text that is not valid UTF-16, with the last two.
        catch (Exception ex) when (ex is JsonException or ArgumentException or InvalidOperationException)
        {
            return new ScanReadResult(null, notes, ex.Message);
        }
    }

    private static string? NullElement(JsonObject owner, string property) =>
        owner.TryGetPropertyValue(property, out var node) && node is JsonArray array && array.IndexOf(null) is >= 0 and var index
            ? $"{property}[{index}] must be an object, not null."
            : null;

    private static IEnumerable<JsonObject> Elements(JsonObject owner, string property) =>
        owner.TryGetPropertyValue(property, out var node) && node is JsonArray array
            ? array.OfType<JsonObject>()
            : [];

    /// <summary>Leaves a known value alone. An unknown one becomes <paramref name="fallback"/>, or <see cref="Unrecognised"/> without one.</summary>
    private static void Tolerate<T>(
        JsonObject owner, string property, string field, string? fallback,
        Dictionary<(string Field, string Value, string Reading), int> counts) where T : struct, Enum
    {
        if (!owner.TryGetPropertyValue(property, out var node) || node is null) return;
        if (node is JsonValue value && IsKnown<T>(value)) return;

        var shown = node.ToJsonString();
        shown = shown.Length > 2 && shown[0] == '"' ? shown[1..^1] : shown;
        if (shown.Length > 60) shown = shown[..59] + "…";
        var reading = fallback is null ? "left out" : $"read as {fallback}";
        counts[(field, shown, reading)] = counts.GetValueOrDefault((field, shown, reading)) + 1;

        // The indexer replaces the existing property whatever its casing.
        owner[property] = fallback is null ? JsonValue.Create(Unrecognised) : JsonValue.Create(fallback);
    }

    private static bool IsKnown<T>(JsonValue value) where T : struct, Enum
    {
        if (value.TryGetValue<string>(out var text))
        {
            return !string.IsNullOrWhiteSpace(text)
                && (Enum.GetNames<T>().Contains(text.Trim(), StringComparer.OrdinalIgnoreCase)
                    || (long.TryParse(text, out var asNumber) && IsDefined<T>(asNumber)));
        }

        return value.TryGetValue<long>(out var number) && IsDefined<T>(number);
    }

    private static bool IsSbomImportSource(JsonObject root)
    {
        if (!root.TryGetPropertyValue("source", out var node) || node is not JsonValue value)
        {
            return false;
        }

        if (value.TryGetValue<string>(out var text))
        {
            var trimmed = text.Trim();
            return string.Equals(trimmed, nameof(ScanSource.SbomImport), StringComparison.OrdinalIgnoreCase)
                || (long.TryParse(trimmed, out var asNum) && asNum == (int)ScanSource.SbomImport);
        }

        return value.TryGetValue<long>(out var num) && num == (int)ScanSource.SbomImport;
    }

    private static bool IsDefined<T>(long number) where T : struct, Enum =>
        number is >= int.MinValue and <= int.MaxValue && Enum.IsDefined(typeof(T), (int)number);
}
