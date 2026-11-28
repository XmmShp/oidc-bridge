using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;

namespace OidcBridge.Tests;

public sealed class TlsTests
{
    private const string DiscoveryPath = "/dingtalk/.well-known/openid-configuration";
    private static readonly DateTimeOffset CertificateStart = new(DateTime.UtcNow.Date.AddDays(-1), TimeSpan.Zero);

    [Fact]
    public async Task Https_ServesDiscoveryWithoutAClientCertificate()
    {
        using var certificates = new TestCertificates();
        await using var factory = new TlsFactory(certificates.DirectoryPath);
        factory.UseKestrel();
        using var client = CreateClient(factory, certificates.ServerRoot);
        using var metadata = JsonDocument.Parse(await client.GetStringAsync(DiscoveryPath));

        Assert.Equal("https://auth.example/dingtalk", metadata.RootElement.GetProperty("issuer").GetString());
    }

    [Fact]
    public async Task MutualTls_RequiresAClientCertificateIssuedByTheConfiguredAuthority()
    {
        using var certificates = new TestCertificates();
        using var intermediate = IssueCertificate("Client Intermediate", certificates.ClientRoot, isCa: true);
        using var trusted = IssueCertificate("Trusted Client", intermediate);
        using var otherRoot = IssueCertificate("Other Root", isCa: true);
        using var untrusted = IssueCertificate("Untrusted Client", otherRoot);
        await using var factory = new TlsFactory(certificates.DirectoryPath, "client-ca.pem");
        factory.UseKestrel();

        // Check rejection before a successful handshake can cache Windows client credentials.
        using var anonymousClient = CreateClient(factory, certificates.ServerRoot);
        await Assert.ThrowsAsync<HttpRequestException>(() => anonymousClient.GetAsync(DiscoveryPath));

        using var untrustedClient = CreateClient(factory, certificates.ServerRoot,
            SslStreamCertificateContext.Create(untrusted, null, offline: true));
        await Assert.ThrowsAsync<HttpRequestException>(() => untrustedClient.GetAsync(DiscoveryPath));

        using var trustedClient = CreateClient(factory, certificates.ServerRoot,
            SslStreamCertificateContext.Create(trusted, [intermediate], offline: true));
        using var response = await trustedClient.GetAsync(DiscoveryPath);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task MutualTls_RejectsALeafCertificateAsTheConfiguredAuthority()
    {
        using var certificates = new TestCertificates();
        await using var factory = new TlsFactory(certificates.DirectoryPath, "server.pem");
        factory.UseKestrel();

        var error = Assert.Throws<InvalidOperationException>(factory.StartServer);
        Assert.Contains("Kestrel:ClientCertificateTrust:RootPath", error.Message);
    }

    private static HttpClient CreateClient(TlsFactory factory, X509Certificate2 serverRoot,
        SslStreamCertificateContext? clientCertificate = null)
    {
        factory.StartServer();
        var serverTrust = new X509ChainPolicy
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            RevocationMode = X509RevocationMode.NoCheck
        };
        serverTrust.CustomTrustStore.Add(serverRoot);
        var handler = new SocketsHttpHandler
        {
            UseProxy = false,
            SslOptions = new SslClientAuthenticationOptions
            {
                AllowTlsResume = false,
                CertificateChainPolicy = serverTrust,
                ClientCertificateContext = clientCertificate
            }
        };
        return new HttpClient(handler) { BaseAddress = factory.ClientOptions.BaseAddress, Timeout = TimeSpan.FromSeconds(15) };
    }

    private static X509Certificate2 IssueCertificate(string name, X509Certificate2? issuer = null, bool isCa = false,
        bool isServer = false)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(isCa, false, 0, critical: true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            isCa ? X509KeyUsageFlags.KeyCertSign : X509KeyUsageFlags.DigitalSignature, critical: true));
        if (!isCa)
        {
            var usage = new Oid(isServer ? "1.3.6.1.5.5.7.3.1" : "1.3.6.1.5.5.7.3.2");
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { usage }, critical: true));
        }
        if (isServer)
        {
            var names = new SubjectAlternativeNameBuilder();
            names.AddIpAddress(IPAddress.Loopback);
            request.CertificateExtensions.Add(names.Build());
        }

        var notAfter = CertificateStart.AddDays(7);
        if (issuer is null)
        {
            return request.CreateSelfSigned(CertificateStart, notAfter);
        }

        using var signed = request.Create(issuer, CertificateStart, notAfter, RandomNumberGenerator.GetBytes(16));
        using var withKey = signed.CopyWithPrivateKey(key);
        // Windows Schannel cannot use client certificates with ephemeral private keys.
        return X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pkcs12), null, X509KeyStorageFlags.Exportable);
    }

    private sealed class TlsFactory(string directory, string? clientRoot = null) : WebApplicationFactory<Program>
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.ConfigureAppConfiguration(configuration => configuration.AddInMemoryCollection(
                new Dictionary<string, string?>
                {
                    ["BaseUrl"] = "https://auth.example",
                    ["SigningKey"] = "TLS integration test signing seed",
                    ["Kestrel:Endpoints:Https:Url"] = "https://127.0.0.1:0",
                    ["Kestrel:Endpoints:Https:Certificate:Path"] = Path.Combine(directory, "server.pfx"),
                    ["Kestrel:Endpoints:Https:ClientCertificateMode"] = clientRoot is null ? "NoCertificate" : "RequireCertificate",
                    ["Kestrel:ClientCertificateTrust:RootPath"] = clientRoot is null ? null : Path.Combine(directory, clientRoot)
                }));
        }
    }

    private sealed class TestCertificates : IDisposable
    {
        public string DirectoryPath { get; } = Directory.CreateTempSubdirectory("oidc-bridge-tls-").FullName;
        public X509Certificate2 ServerRoot { get; } = IssueCertificate("Server Root", isCa: true);
        public X509Certificate2 ClientRoot { get; } = IssueCertificate("Client Root", isCa: true);

        public TestCertificates()
        {
            using var server = IssueCertificate("Bridge", ServerRoot, isServer: true);
            File.WriteAllBytes(Path.Combine(DirectoryPath, "server.pfx"), server.Export(X509ContentType.Pkcs12));
            File.WriteAllText(Path.Combine(DirectoryPath, "server.pem"), server.ExportCertificatePem());
            File.WriteAllText(Path.Combine(DirectoryPath, "client-ca.pem"), ClientRoot.ExportCertificatePem());
        }

        public void Dispose()
        {
            ServerRoot.Dispose();
            ClientRoot.Dispose();
            foreach (var file in Directory.EnumerateFiles(DirectoryPath))
            {
                File.Delete(file);
            }
            Directory.Delete(DirectoryPath);
        }
    }
}
