using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Tromba.Tests.Unit;

/// <summary>Minimal JSON Schema (2020-12 subset) validator: type, required, properties, additionalProperties:false, items, enum, const, minimum, maximum, pattern.</summary>
internal static class JsonSchemaValidator
{
    public static List<string> Validate(JsonElement schema, JsonElement instance, string path = "$")
    {
        var errors = new List<string>();
        Check(schema, instance, path, errors);
        return errors;
    }

    private static void Check(JsonElement s, JsonElement v, string path, List<string> errors)
    {
        if (s.TryGetProperty("type", out var type) && !TypeMatches(type.GetString()!, v))
        {
            errors.Add($"{path}: expected {type.GetString()}, got {v.ValueKind}");
            return;
        }

        if (s.TryGetProperty("const", out var c) && c.GetRawText() != v.GetRawText())
        {
            errors.Add($"{path}: expected const {c.GetRawText()}");
        }

        if (s.TryGetProperty("enum", out var en) && !en.EnumerateArray().Any(e => e.GetRawText() == v.GetRawText()))
        {
            errors.Add($"{path}: {v.GetRawText()} not in enum");
        }

        if (v.ValueKind == JsonValueKind.Number)
        {
            var d = v.GetDouble();
            if (s.TryGetProperty("minimum", out var min) && d < min.GetDouble()) errors.Add($"{path}: {d} < minimum");
            if (s.TryGetProperty("maximum", out var max) && d > max.GetDouble()) errors.Add($"{path}: {d} > maximum");
        }

        if (v.ValueKind == JsonValueKind.String && s.TryGetProperty("pattern", out var pat) && pat.ValueKind == JsonValueKind.String
            && !Regex.IsMatch(v.GetString()!, pat.GetString()!, RegexOptions.CultureInvariant))
        {
            errors.Add($"{path}: does not match {pat.GetString()}");
        }

        if (v.ValueKind == JsonValueKind.Object)
        {
            if (s.TryGetProperty("required", out var req))
            {
                foreach (var r in req.EnumerateArray().Select(r => r.GetString()!).Where(r => !v.TryGetProperty(r, out _)))
                {
                    errors.Add($"{path}: missing required '{r}'");
                }
            }

            s.TryGetProperty("properties", out var props);
            var closed = s.TryGetProperty("additionalProperties", out var ap) && ap.ValueKind == JsonValueKind.False;
            foreach (var p in v.EnumerateObject())
            {
                if (props.ValueKind == JsonValueKind.Object && props.TryGetProperty(p.Name, out var ps))
                {
                    Check(ps, p.Value, $"{path}.{p.Name}", errors);
                }
                else if (closed)
                {
                    errors.Add($"{path}: unexpected property '{p.Name}'");
                }
            }
        }

        if (v.ValueKind == JsonValueKind.Array && s.TryGetProperty("items", out var items))
        {
            var i = 0;
            foreach (var item in v.EnumerateArray())
            {
                Check(items, item, $"{path}[{i++.ToString(CultureInfo.InvariantCulture)}]", errors);
            }
        }
    }

    private static bool TypeMatches(string type, JsonElement v) => type switch
    {
        "object" => v.ValueKind == JsonValueKind.Object,
        "array" => v.ValueKind == JsonValueKind.Array,
        "string" => v.ValueKind == JsonValueKind.String,
        "boolean" => v.ValueKind is JsonValueKind.True or JsonValueKind.False,
        "integer" => v.ValueKind == JsonValueKind.Number && v.TryGetInt64(out _),
        "number" => v.ValueKind == JsonValueKind.Number,
        "null" => v.ValueKind == JsonValueKind.Null,
        _ => true,
    };
}
