using OidcBridge.Oidc;
using OpenTelemetry;
using OpenTelemetry.Logs;
using OpenTelemetry.Metrics;
using OpenTelemetry.Resources;
using OpenTelemetry.Trace;

namespace OidcBridge.Telemetry;

internal static class BridgeTelemetryConfiguration
{
    public static void AddBridgeTelemetry(this WebApplicationBuilder builder)
    {
        builder.Services.AddSingleton<BridgeTelemetry>();
        if (string.IsNullOrWhiteSpace(builder.Configuration["OTEL_EXPORTER_OTLP_ENDPOINT"]))
        {
            return;
        }

        builder.Services.PostConfigure<LoggerFilterOptions>(options =>
        {
            var provider = typeof(OpenTelemetryLoggerProvider).FullName;
            // Keep raw framework and third-party diagnostics out of the OTLP log pipeline.
            foreach (var rule in options.Rules.Where(rule => rule.ProviderName == provider || rule.ProviderName == "OpenTelemetry").ToArray())
            {
                options.Rules.Remove(rule);
            }

            options.Rules.Add(new LoggerFilterRule(provider, null, LogLevel.Information, (_, category, _) =>
                category == typeof(BridgeTelemetry).FullName || category == typeof(OidcClientRegistry).FullName));
        });

        var serviceName = builder.Configuration["OTEL_SERVICE_NAME"];
        builder.Services.AddOpenTelemetry()
            .ConfigureResource(resource => resource.AddService(string.IsNullOrWhiteSpace(serviceName) ? "oidc-bridge" : serviceName))
            .WithTracing(traces => traces.AddSource(BridgeTelemetry.Name)
                .AddAspNetCoreInstrumentation(options => options.RecordException = false)
                .AddProcessor(new TracePrivacyProcessor()))
            .WithMetrics(metrics => metrics.AddMeter(BridgeTelemetry.Name, "Microsoft.AspNetCore.Hosting", "System.Runtime"))
            .UseOtlpExporter();
    }
}
