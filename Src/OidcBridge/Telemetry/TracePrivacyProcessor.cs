using OpenTelemetry;
using System.Diagnostics;

namespace OidcBridge.Telemetry;

internal sealed class TracePrivacyProcessor : BaseProcessor<Activity>
{
    public override void OnEnd(Activity activity)
    {
        // The request's trace ID is sufficient for correlation. Vendor trace state is caller controlled.
        activity.TraceStateString = string.Empty;
        if (activity.Kind != ActivityKind.Server || activity.Source.Name != "Microsoft.AspNetCore")
        {
            return;
        }

        // Route templates are safe to export even when a request path includes user input.
        foreach (var tag in activity.TagObjects.ToArray())
        {
            if (tag.Key is not ("http.request.method" or "http.response.status_code" or "http.route" or
                "network.protocol.version" or "url.scheme" or "error.type" or "oidc.provider" or "oidc.outcome"))
            {
                activity.SetTag(tag.Key, null);
            }
        }

        var method = activity.GetTagItem("http.request.method") as string ?? "HTTP";
        var route = activity.GetTagItem("http.route") as string;
        activity.DisplayName = route is null ? method : $"{method} {route}";
        if (activity.Status == ActivityStatusCode.Error)
        {
            activity.SetStatus(ActivityStatusCode.Error);
        }
    }
}
