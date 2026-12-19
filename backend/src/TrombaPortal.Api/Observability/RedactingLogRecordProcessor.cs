using OpenTelemetry;
using OpenTelemetry.Logs;
using TrombaPortal.Infrastructure.Observability;

namespace TrombaPortal.Api.Observability;

/// <summary>
/// Redacts secrets from OpenTelemetry LogRecords before OTLP export.
/// </summary>
public sealed class RedactingLogRecordProcessor : BaseProcessor<LogRecord>
{
    public override void OnEnd(LogRecord data)
    {
        if (!string.IsNullOrEmpty(data.FormattedMessage))
        {
            data.FormattedMessage = SecretRedactor.Redact(data.FormattedMessage);
        }

        if (!string.IsNullOrEmpty(data.Body))
        {
            data.Body = SecretRedactor.Redact(data.Body);
        }

        if (data.Attributes is { Count: > 0 } attrs)
        {
            var sanitized = new List<KeyValuePair<string, object?>>(attrs.Count);
            foreach (var pair in attrs)
            {
                sanitized.Add(new KeyValuePair<string, object?>(
                    pair.Key,
                    SecretRedactor.RedactKeyValue(pair.Key, pair.Value)));
            }
            data.Attributes = sanitized;
        }
    }
}
