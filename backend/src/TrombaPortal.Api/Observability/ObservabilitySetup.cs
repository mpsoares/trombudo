using System.Diagnostics;
using Microsoft.Extensions.Logging.Console;
using Npgsql;
using OpenTelemetry.Logs;
using OpenTelemetry.Metrics;
using OpenTelemetry.Resources;
using OpenTelemetry.Trace;
using TrombaPortal.Infrastructure.Observability;
using TrombaPortal.Infrastructure.Security;

namespace TrombaPortal.Api.Observability;

public static class ObservabilitySetup
{
    public static void AddTrombaObservability(this WebApplicationBuilder builder)
    {
        Activity.DefaultIdFormat = ActivityIdFormat.W3C;
        Activity.ForceDefaultIdFormat = true;

        builder.Services.Configure<ObservabilityOptions>(
            builder.Configuration.GetSection(ObservabilityOptions.SectionName));

        var obs = builder.Configuration.GetSection(ObservabilityOptions.SectionName).Get<ObservabilityOptions>()
            ?? new ObservabilityOptions();

        var serviceName = obs.ResolveServiceName(builder.Configuration["OTEL_SERVICE_NAME"]);
        var otlpEndpoint = obs.ResolveOtlpEndpoint(builder.Configuration["OTEL_EXPORTER_OTLP_ENDPOINT"]);
        var samplingRatio = obs.EffectiveSamplingRatio;

        // Structured JSON logs on Console in all environments, with TraceId/SpanId and mandatory secret redaction.
        builder.Logging.ClearProviders();
        builder.Logging.AddConsoleFormatter<RedactingJsonConsoleFormatter, ConsoleFormatterOptions>();
        builder.Logging.AddConsole(options =>
        {
            options.FormatterName = RedactingJsonConsoleFormatter.FormatterName;
        });

        builder.Logging.AddOpenTelemetry(logging =>
        {
            logging.IncludeFormattedMessage = true;
            logging.IncludeScopes = true;
            logging.ParseStateValues = true;
            logging.SetResourceBuilder(ResourceBuilder.CreateDefault()
                .AddService(serviceName: serviceName, serviceVersion: TrombaTelemetry.ServiceVersion));
            logging.AddProcessor(new RedactingLogRecordProcessor());
            if (otlpEndpoint is not null)
            {
                logging.AddOtlpExporter(o => o.Endpoint = otlpEndpoint);
            }
        });

        var otel = builder.Services.AddOpenTelemetry()
            .ConfigureResource(resource => resource.AddService(
                serviceName: serviceName,
                serviceVersion: TrombaTelemetry.ServiceVersion));

        otel.WithTracing(tracing =>
        {
            tracing
                .SetSampler(new ParentBasedSampler(new TraceIdRatioBasedSampler(samplingRatio)))
                .AddSource(TrombaTelemetry.ActivitySourceName)
                .AddAspNetCoreInstrumentation(options =>
                {
                    options.RecordException = false;
                    options.Filter = ctx =>
                        !ctx.Request.Path.StartsWithSegments("/healthz")
                        && !ctx.Request.Path.StartsWithSegments("/readyz")
                        && !ctx.Request.Path.StartsWithSegments("/health");
                })
                .AddHttpClientInstrumentation(options =>
                {
                    options.RecordException = false;
                    // Never record raw query strings (may contain tokens) in outbound spans.
                    options.EnrichWithHttpRequestMessage = (activity, request) =>
                    {
                        if (request.RequestUri is { } uri)
                        {
                            activity.SetTag("url.full", SecretRedactor.Redact(uri.GetLeftPart(UriPartial.Path)));
                        }
                    };
                })
                .AddNpgsql();

            if (otlpEndpoint is not null)
            {
                tracing.AddOtlpExporter(o => o.Endpoint = otlpEndpoint);
            }
        });

        otel.WithMetrics(metrics =>
        {
            metrics
                .AddMeter(TrombaTelemetry.MeterName)
                .AddAspNetCoreInstrumentation()
                .AddHttpClientInstrumentation();

            if (otlpEndpoint is not null)
            {
                metrics.AddOtlpExporter(o => o.Endpoint = otlpEndpoint);
            }
        });
    }

    /// <summary>
    /// Echoes the active W3C traceparent on responses and records bounded 401/403 auth rejection metrics.
    /// </summary>
    public static IApplicationBuilder UseTrombaObservabilityMiddleware(this IApplicationBuilder app)
    {
        return app.Use(async (context, next) =>
        {
            context.Response.OnStarting(() =>
            {
                var activity = Activity.Current;
                if (activity is { IdFormat: ActivityIdFormat.W3C, Id: not null }
                    && !context.Response.Headers.ContainsKey("traceparent"))
                {
                    context.Response.Headers["traceparent"] = activity.Id;
                }
                return Task.CompletedTask;
            });

            await next();

            var status = context.Response.StatusCode;
            if (status is StatusCodes.Status401Unauthorized or StatusCodes.Status403Forbidden)
            {
                var scheme = context.User.FindFirst(AuthClaimTypes.AuthScheme)?.Value
                    ?? (context.Request.Headers.ContainsKey(AuthHeaders.ApiKey) ? "apikey"
                        : context.Request.Headers.ContainsKey("Authorization") ? "bearer"
                        : "anonymous");
                TrombaTelemetry.RecordAuthRejection(status, scheme);
            }
        });
    }
}
