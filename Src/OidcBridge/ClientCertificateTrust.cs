using Microsoft.AspNetCore.Server.Kestrel.Core;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace OidcBridge;

internal sealed class ClientCertificateTrust : IDisposable
{
    private readonly X509Certificate2? _root;
    private readonly bool _checkRevocation;

    public ClientCertificateTrust(IConfiguration configuration, IWebHostEnvironment environment)
    {
        var settings = configuration.GetSection("Kestrel:ClientCertificateTrust");
        _checkRevocation = settings.GetValue<bool>("CheckRevocation");
        if (settings["RootPath"] is not { } path)
        {
            return;
        }

        if (string.IsNullOrWhiteSpace(path))
        {
            throw new InvalidOperationException("Kestrel:ClientCertificateTrust:RootPath must point to a PEM root CA certificate.");
        }

        var root = X509Certificate2.CreateFromPem(File.ReadAllText(Path.Combine(environment.ContentRootPath, path)));
        if (!root.Extensions.OfType<X509BasicConstraintsExtension>().Any(extension => extension.CertificateAuthority) ||
            !root.SubjectName.RawData.AsSpan().SequenceEqual(root.IssuerName.RawData))
        {
            root.Dispose();
            throw new InvalidOperationException("Kestrel:ClientCertificateTrust:RootPath must point to a PEM root CA certificate.");
        }

        _root = root;
    }

    public void Configure(KestrelServerOptions options)
    {
        options.ConfigureHttpsDefaults(https =>
        {
            https.CheckCertificateRevocation = _root is null && _checkRevocation;
            if (_root is not null)
            {
                https.ClientCertificateValidation = ValidateCertificate;
            }
        });
    }

    private bool ValidateCertificate(X509Certificate2 certificate, X509Chain? chain, SslPolicyErrors errors)
    {
        if (chain is null || (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) != SslPolicyErrors.None)
        {
            return false;
        }

        using var trustedChain = new X509Chain();
        var policy = trustedChain.ChainPolicy;
        policy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        policy.CustomTrustStore.Add(_root!);
        policy.ExtraStore.AddRange(chain.ChainPolicy.ExtraStore);
        policy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.2")); // TLS client authentication
        policy.DisableCertificateDownloads = true;
        policy.RevocationMode = _checkRevocation ? X509RevocationMode.Online : X509RevocationMode.NoCheck;
        policy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
        policy.VerificationFlags = X509VerificationFlags.NoFlag;
        return trustedChain.Build(certificate);
    }

    public void Dispose() => _root?.Dispose();
}
