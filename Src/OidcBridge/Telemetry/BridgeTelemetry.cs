using OidcBridge.Providers;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Text.Json;

namespace OidcBridge.Telemetry;

internal sealed class BridgeTelemetry
{
    public const string Name = "OidcBridge";
    private static readonly ActivitySource ActivitySource = new(Name);
    private readonly Counter<long> _tokenRequests;
    private readonly Histogram<double> _upstreamDuration;
    private readonly ILogger<BridgeTelemetry> _logger;

    public BridgeTelemetry(IMeterFactory meterFactory, ILogger<BridgeTelemetry> logger)
    {
        var meter = meterFactory.Create(Name);
        _tokenRequests = meter.CreateCounter<long>("oidc_bridge.token.requests", description: "OIDC token request results.");
        _upstreamDuration = meter.CreateHistogram<double>("oidc_bridge.upstream.duration", "s", "Duration of upstream OAuth operations.");
        _logger = logger;
    }

    public void RecordTokenResult(string provider, int statusCode, OAuthError? error)
    {
        var outcome = statusCode >= 500 ? "upstream_error" : statusCode >= 400 ? "rejected" : "success";
        _tokenRequests.Add(1, new TagList { { "oidc.provider", provider }, { "oidc.outcome", outcome } });

        Activity.Current?.SetTag("oidc.provider", provider);
        Activity.Current?.SetTag("oidc.outcome", outcome);
        if (error is not null)
        {
            // OAuthError descriptions are normalized by the bridge and its provider adapters.
            _logger.LogWarning("OIDC token rejected for {Provider} with {Error}. {Reason}", provider, error.Error, error.ErrorDescription);
        }
    }

    public async Task<TResult> ObserveUpstreamAsync<TResult>(string provider, string operation,
        Func<Task<TResult>> call, CancellationToken cancellationToken)
    {
        using var activity = ActivitySource.StartActivity($"oidc.upstream.{operation}", ActivityKind.Client);
        var start = Stopwatch.GetTimestamp();
        var outcome = "success";
        try
        {
            return await call();
        }
        catch (Exception exception)
        {
            outcome = exception switch
            {
                OperationCanceledException when cancellationToken.IsCancellationRequested => "cancelled",
                OperationCanceledException => "timeout",
                OAuthProviderException => "rejected",
                HttpRequestException => "unavailable",
                JsonException => "invalid_response",
                _ => "error"
            };
            if (outcome != "cancelled")
            {
                activity?.SetStatus(ActivityStatusCode.Error);
                _logger.LogWarning("Upstream OIDC operation {Operation} for {Provider} ended with {Outcome}.", operation, provider, outcome);
            }

            throw;
        }
        finally
        {
            var tags = new TagList { { "oidc.provider", provider }, { "oidc.operation", operation }, { "oidc.outcome", outcome } };
            activity?.SetTag("oidc.provider", provider);
            activity?.SetTag("oidc.outcome", outcome);
            _upstreamDuration.Record(Stopwatch.GetElapsedTime(start).TotalSeconds, tags);
        }
    }
}
