using Microsoft.AspNetCore.Server.Kestrel.Core;
using OidcBridge;
using OidcBridge.Oidc;
using OidcBridge.Providers;
using OidcBridge.Telemetry;

var builder = WebApplication.CreateBuilder(args);
builder.AddBridgeTelemetry();
builder.Services.AddSingleton<ClientCertificateTrust>();
builder.Services.AddOptions<KestrelServerOptions>()
    .Configure<ClientCertificateTrust>((options, trust) => trust.Configure(options));
builder.Services.AddOptions<OidcBridgeOptions>()
    .Bind(builder.Configuration)
    .Validate(options => Uri.TryCreate(options.BaseUrl, UriKind.Absolute, out var uri) &&
        (uri.Scheme == "https" || uri.Scheme == "http" && uri.IsLoopback) && !string.IsNullOrWhiteSpace(uri.Host) &&
        string.IsNullOrEmpty(uri.UserInfo) && string.IsNullOrEmpty(uri.Query) && string.IsNullOrEmpty(uri.Fragment),
        "BaseUrl must be an absolute HTTPS URL without credentials, query, or fragment (HTTP loopback is allowed).")
    .ValidateOnStart();
addProvider<FeishuOAuthProvider>();
addProvider<DingTalkOAuthProvider>();
addProvider<GitHubOAuthProvider>();
addProvider<GiteeOAuthProvider>();
addProvider<WeiboOAuthProvider>();
addProvider<QqOAuthProvider>();
builder.Services.AddScoped<OAuthProviderRegistry>();
builder.Services.AddProblemDetails();
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddSingleton<OidcService>();
builder.Services.AddSingleton<OidcClientRegistry>();

var app = builder.Build();
builder.Configuration.KeepValidJsonOnReload();
// Validate externally supplied keys and client configuration before serving requests.
_ = app.Services.GetRequiredService<OidcService>();
_ = app.Services.GetRequiredService<DingTalkOAuthProvider>();
app.UseExceptionHandler();

app.MapGet("/", (OAuthProviderRegistry providers) => Results.Ok(new
{
    service = "oidc-bridge",
    providers = providers.All.Select(provider => new
    {
        name = provider.Name,
        metadata = $"{OAuthRequestHelpers.ResolveBaseUrl(providers.Options)}/{provider.Name}/.well-known/openid-configuration"
    }),
    direct_providers = NativeOAuthProviders.All
}));
app.MapOidcEndpoints();
app.Run();

void addProvider<TProvider>() where TProvider : class, IOAuthProvider
{
    // Some upstream APIs require credentials in their query string. Keep URLs and incoming
    // trace context out of platform requests and diagnostics.
    builder.Services.AddHttpClient<TProvider>().RemoveAllLoggers()
        .ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler
        {
            ActivityHeadersPropagator = null,
            AllowAutoRedirect = false,
            UseCookies = false
        });
    builder.Services.AddTransient<IOAuthProvider>(services => services.GetRequiredService<TProvider>());
}

public partial class Program;
