namespace TrombaPortal.Infrastructure.Observability;

public sealed class ObservabilityOptions
{
    public const string SectionName = "Observability";

    /// <summary>Service name emitted on OpenTelemetry resources (falls back to OTEL_SERVICE_NAME).</summary>
    public string ServiceName { get; set; } = TrombaTelemetry.DefaultServiceName;

    /// <summary>OTLP endpoint URL (falls back to OTEL_EXPORTER_OTLP_ENDPOINT). Empty disables OTLP export.</summary>
    public string? OtlpEndpoint { get; set; }

    /// <summary>Head trace sampling ratio between 0.0 and 1.0 (default 1.0).</summary>
    public double TraceSamplingRatio { get; set; } = 1.0;

    /// <summary>Optional external observability deep links displayed in /admin/integrations.</summary>
    public ObservabilityLinksOptions Links { get; set; } = new();

    public string ResolveServiceName(string? envServiceName) =>
        !string.IsNullOrWhiteSpace(ServiceName) && ServiceName != TrombaTelemetry.DefaultServiceName
            ? ServiceName.Trim()
            : !string.IsNullOrWhiteSpace(envServiceName)
                ? envServiceName.Trim()
                : TrombaTelemetry.DefaultServiceName;

    public Uri? ResolveOtlpEndpoint(string? envOtlpEndpoint)
    {
        var raw = !string.IsNullOrWhiteSpace(OtlpEndpoint) ? OtlpEndpoint : envOtlpEndpoint;
        if (string.IsNullOrWhiteSpace(raw)) return null;
        return Uri.TryCreate(raw.Trim(), UriKind.Absolute, out var uri)
            && (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps)
            ? uri
            : null;
    }

    public double EffectiveSamplingRatio => Math.Clamp(TraceSamplingRatio, 0.0, 1.0);
}

public sealed class ObservabilityLinksOptions
{
    public string? LogsUrl { get; set; }
    public string? TracesUrl { get; set; }
    public string? DashboardsUrl { get; set; }

    public static string? SanitizeHttpUrl(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        return Uri.TryCreate(raw.Trim(), UriKind.Absolute, out var uri)
            && (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps)
            && string.IsNullOrEmpty(uri.UserInfo)
            ? uri.AbsoluteUri
            : null;
    }
}
