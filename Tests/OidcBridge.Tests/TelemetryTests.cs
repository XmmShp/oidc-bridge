using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using OidcBridge.Oidc;
using OidcBridge.Providers;
using OidcBridge.Telemetry;
using OpenTelemetry.Instrumentation.AspNetCore;
using System.Collections.Concurrent;
using System.Net;
using System.Text;

namespace OidcBridge.Tests;

public sealed class TelemetryTests
{
    private const string ClientId = "telemetry-test-private-client-id";
    private const string ClientSecret = "telemetry-test-private-client-secret";
    private const string RedirectUri = "https://client.example/callback";
    private const string UpstreamCode = "telemetry-test-private-native-code";
    private const string CallbackState = "telemetry-test-private-callback-state";
    private const string UpstreamAccess = "telemetry-test-private-native-access-token";
    private const string UpstreamSubject = "telemetry-test-private-subject";
    private const string FailedCode = "telemetry-test-private-failed-code";
    private const string FailedBody = "telemetry-test-private-upstream-response";
    private const string TraceId = "3400aafbd0bc4ca0a6f87d727b361e31";

    [Fact]
    public async Task ExportsCorrelatedOtlpSignalsWithoutOAuthSecrets()
    {
        var received = new ConcurrentQueue<(string Signal, byte[] Body)>();
        var receiverBuilder = CreateLoopbackBuilder();
        await using var receiver = receiverBuilder.Build();
        receiver.MapPost("/v1/{signal}", async (string signal, HttpRequest request) =>
        {
            using var buffer = new MemoryStream();
            await request.Body.CopyToAsync(buffer, request.HttpContext.RequestAborted);
            received.Enqueue((signal, buffer.ToArray()));
            return Results.Bytes([], "application/x-protobuf");
        });
        await receiver.StartAsync();

        using var upstream = new ProviderFixture("dingtalk", async request =>
        {
            if (request.Method == HttpMethod.Get)
            {
                return ProviderFixture.Json($$"""{"unionId":"{{UpstreamSubject}}"}""");
            }

            var parameters = await request.Content!.ReadAsStringAsync();
            return parameters.Contains(FailedCode, StringComparison.Ordinal)
                ? ProviderFixture.Json($$"""{"message":"{{FailedBody}}"}""", 503)
                : ProviderFixture.Json($$"""{"accessToken":"{{UpstreamAccess}}","expireIn":3600}""");
        });
        string bridgeCode;
        await using (var bridge = BuildBridge(receiver.Urls.Single(), upstream.Provider))
        {
            await bridge.StartAsync();
            using var client = new HttpClient(new SocketsHttpHandler { UseProxy = false, AllowAutoRedirect = false })
            {
                BaseAddress = new Uri(bridge.Urls.Single()),
                Timeout = TimeSpan.FromSeconds(20)
            };

            using var callback = await client.GetAsync($"/dingtalk/callback?state={CallbackState}&code={UpstreamCode}");
            Assert.Equal(HttpStatusCode.BadRequest, callback.StatusCode);
            using var missing = await client.GetAsync("/telemetry-test-private-path");
            Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);
            using var rejection = await SubmitTokenAsync(client, "telemetry-test-private-rejected-code");
            Assert.Equal(HttpStatusCode.BadRequest, rejection.StatusCode);

            var oidc = bridge.Services.GetRequiredService<OidcService>();
            bridgeCode = IssueCode(oidc, UpstreamCode);
            using var issued = await SubmitTokenAsync(client, bridgeCode);
            Assert.Equal(HttpStatusCode.OK, issued.StatusCode);
            using var failure = await SubmitTokenAsync(client, IssueCode(oidc, FailedCode));
            Assert.Equal(HttpStatusCode.BadGateway, failure.StatusCode);
            await bridge.StopAsync();
        }

        var logs = Payload(received, "logs");
        var traces = Payload(received, "traces");
        var metrics = Payload(received, "metrics");
        Assert.Contains("OIDC token rejected", logs);
        Assert.Contains("invalid_grant", logs);
        Assert.Contains("unavailable", logs);
        Assert.Contains("GET /{provider}/callback", traces);
        Assert.Contains("POST /{provider}/token", traces);
        Assert.Contains("oidc.upstream.exchange_code", traces);
        Assert.Contains("oidc.upstream.userinfo", traces);
        Assert.Contains("http.server.request.duration", metrics);
        Assert.Contains("dotnet.gc.collections", metrics);
        Assert.Contains("oidc_bridge.token.requests", metrics);
        Assert.Contains("oidc_bridge.upstream.duration", metrics);
        Assert.Contains("upstream_error", metrics);

        var expectedTraceId = Convert.FromHexString(TraceId);
        Assert.Contains(received, item => item.Signal == "traces" && item.Body.AsSpan().IndexOf(expectedTraceId) >= 0);
        Assert.Contains(received, item => item.Signal == "logs" && item.Body.AsSpan().IndexOf(expectedTraceId) >= 0);

        var telemetry = logs + traces + metrics;
        foreach (var secret in new[] { ClientId, ClientSecret, RedirectUri, UpstreamCode, CallbackState, UpstreamAccess,
            UpstreamSubject, bridgeCode, FailedCode, FailedBody, "telemetry-test-private-rejected-code",
            "telemetry-test-private-baggage", "telemetry-test-private-tracestate", "telemetry-test-private-path" })
        {
            Assert.DoesNotContain(secret, telemetry);
        }
    }

    private static string IssueCode(OidcService oidc, string upstreamCode)
    {
        var transaction = new OidcTransaction(ClientId, RedirectUri, "", "openid", "", "", "", "", "");
        return OidcService.TokenPrefix + oidc.Seal("https://auth.example/dingtalk", "code",
            new OidcCode(transaction, upstreamCode), TimeSpan.FromMinutes(2));
    }

    private static async Task<HttpResponseMessage> SubmitTokenAsync(HttpClient client, string code)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "/dingtalk/token")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "authorization_code",
                ["client_id"] = ClientId,
                ["client_secret"] = ClientSecret,
                ["code"] = code,
                ["redirect_uri"] = RedirectUri
            })
        };
        request.Headers.TryAddWithoutValidation("traceparent", $"00-{TraceId}-1111111111111111-01");
        request.Headers.TryAddWithoutValidation("tracestate", "vendor=telemetry-test-private-tracestate");
        request.Headers.TryAddWithoutValidation("baggage", "private=telemetry-test-private-baggage");
        return await client.SendAsync(request);
    }

    private static WebApplication BuildBridge(string receiverUrl, IOAuthProvider upstream)
    {
        var builder = CreateLoopbackBuilder();
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["BaseUrl"] = "https://auth.example",
            ["SigningKey"] = TestSigningKeys.Primary,
            ["Clients:0:Provider"] = "dingtalk",
            ["Clients:0:ClientId"] = ClientId,
            ["Clients:0:RedirectUris:0"] = RedirectUri,
            ["OTEL_EXPORTER_OTLP_ENDPOINT"] = receiverUrl,
            ["OTEL_EXPORTER_OTLP_PROTOCOL"] = "http/protobuf",
            ["OTEL_DOTNET_EXPERIMENTAL_ASPNETCORE_DISABLE_URL_QUERY_REDACTION"] = "true",
            ["Logging:OpenTelemetry:LogLevel:Microsoft.AspNetCore.Hosting.Diagnostics"] = "Trace"
        });
        builder.Services.Configure<AspNetCoreTraceInstrumentationOptions>(options =>
            options.Filter = context => !context.Request.Path.StartsWithSegments("/v1"));
        builder.Services.AddOptions<OidcBridgeOptions>().Bind(builder.Configuration);
        builder.Services.AddSingleton(TimeProvider.System);
        builder.Services.AddSingleton<OidcClientRegistry>();
        builder.Services.AddSingleton<OidcService>();
        builder.Services.AddSingleton(upstream);
        builder.Services.AddScoped<OAuthProviderRegistry>();
        builder.Services.AddProblemDetails();
        builder.AddBridgeTelemetry();
        var app = builder.Build();
        app.MapOidcEndpoints();
        return app;
    }

    private static WebApplicationBuilder CreateLoopbackBuilder()
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Logging.ClearProviders();
        return builder;
    }

    private static string Payload(ConcurrentQueue<(string Signal, byte[] Body)> received, string signal) =>
        string.Join('\n', received.Where(item => item.Signal == signal).Select(item => Encoding.UTF8.GetString(item.Body)));
}
