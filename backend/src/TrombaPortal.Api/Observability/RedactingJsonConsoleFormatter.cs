using System.Buffers;
using System.Diagnostics;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Logging.Console;
using TrombaPortal.Infrastructure.Observability;

namespace TrombaPortal.Api.Observability;

/// <summary>
/// Structured JSON console log formatter that attaches W3C TraceId/SpanId and
/// redacts all secrets/tokens from messages, structured fields, scopes, and exceptions.
/// </summary>
public sealed class RedactingJsonConsoleFormatter() : ConsoleFormatter(FormatterName)
{
    public const string FormatterName = "tromba-json";

    public override void Write<TState>(
        in LogEntry<TState> logEntry,
        IExternalScopeProvider? scopeProvider,
        TextWriter textWriter)
    {
        var message = logEntry.Formatter?.Invoke(logEntry.State, logEntry.Exception);
        if (string.IsNullOrEmpty(message) && logEntry.Exception is null)
        {
            return;
        }

        var buffer = new ArrayBufferWriter<byte>(512);
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions { Indented = false }))
        {
            writer.WriteStartObject();
            writer.WriteString("timestamp", DateTimeOffset.UtcNow.ToString("O"));
            writer.WriteString("level", logEntry.LogLevel.ToString());
            writer.WriteString("category", logEntry.Category);
            if (logEntry.EventId.Id != 0)
            {
                writer.WriteNumber("eventId", logEntry.EventId.Id);
            }

            var activity = Activity.Current;
            if (activity is not null)
            {
                writer.WriteString("traceId", activity.TraceId.ToString());
                writer.WriteString("spanId", activity.SpanId.ToString());
            }
            else
            {
                writer.WriteNull("traceId");
                writer.WriteNull("spanId");
            }

            writer.WriteString("message", SecretRedactor.Redact(message));

            var writtenKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                "timestamp", "level", "category", "eventId", "traceId", "spanId", "message", "exception"
            };

            if (logEntry.State is IEnumerable<KeyValuePair<string, object?>> statePairs)
            {
                foreach (var pair in statePairs)
                {
                    if (string.IsNullOrWhiteSpace(pair.Key) || pair.Key == "{OriginalFormat}") continue;
                    WriteSafeProperty(writer, pair.Key, pair.Value, writtenKeys);
                }
            }

            scopeProvider?.ForEachScope((scope, state) =>
            {
                if (scope is IEnumerable<KeyValuePair<string, object?>> scopePairs)
                {
                    foreach (var pair in scopePairs)
                    {
                        if (string.IsNullOrWhiteSpace(pair.Key) || pair.Key == "{OriginalFormat}") continue;
                        WriteSafeProperty(state.writer, pair.Key, pair.Value, state.writtenKeys);
                    }
                }
            }, (writer, writtenKeys));

            if (logEntry.Exception is { } ex)
            {
                writer.WriteStartObject("exception");
                writer.WriteString("type", ex.GetType().FullName ?? ex.GetType().Name);
                writer.WriteString("message", SecretRedactor.Redact(ex.Message));
                writer.WriteEndObject();
            }

            writer.WriteEndObject();
        }

        textWriter.WriteLine(Encoding.UTF8.GetString(buffer.WrittenSpan));
    }

    private static void WriteSafeProperty(
        Utf8JsonWriter writer,
        string key,
        object? value,
        HashSet<string> writtenKeys)
    {
        if (!writtenKeys.Add(key)) return;

        var safe = SecretRedactor.RedactKeyValue(key, value);
        switch (safe)
        {
            case null:
                writer.WriteNull(key);
                break;
            case string s:
                writer.WriteString(key, s);
                break;
            case bool b:
                writer.WriteBoolean(key, b);
                break;
            case int i:
                writer.WriteNumber(key, i);
                break;
            case long l:
                writer.WriteNumber(key, l);
                break;
            case double d when double.IsFinite(d):
                writer.WriteNumber(key, d);
                break;
            case float f when float.IsFinite(f):
                writer.WriteNumber(key, f);
                break;
            case decimal dec:
                writer.WriteNumber(key, dec);
                break;
            case Guid g:
                writer.WriteString(key, g.ToString());
                break;
            case DateTimeOffset dto:
                writer.WriteString(key, dto.ToString("O"));
                break;
            default:
                writer.WriteString(key, SecretRedactor.Redact(safe.ToString()));
                break;
        }
    }
}
