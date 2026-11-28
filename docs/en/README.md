# OIDC Bridge

[简体中文](../zh-CN/README.md) · [Project README](../../README.md) · [Development standards](../../.standards/docs/en/README.md)

OIDC Bridge exposes a standard OpenID Connect authorization-code interface for supported OAuth providers. The [project README](../../README.md) covers provider setup, client registration, and local development.

## TLS and mTLS

OIDC Bridge can terminate TLS directly in Kestrel. The existing HTTP listener remains available for local development or deployments where a reverse proxy terminates TLS. `BaseUrl` sets the public issuer and callback URLs. It is independent of the listener address, so use the externally reachable HTTPS URL in production.

### Direct HTTPS

Add the following to the existing configuration. An explicit `Kestrel:Endpoints` listener takes precedence over `ASPNETCORE_URLS`, including the container's default HTTP listener.

```json
{
  "BaseUrl": "https://auth.example.com",
  "Kestrel": {
    "Endpoints": {
      "Https": {
        "Url": "https://0.0.0.0:8443",
        "Certificate": {
          "Path": "/tls/server.pfx"
        }
      }
    }
  }
}
```

Set the PFX password through `Kestrel__Endpoints__Https__Certificate__Password` if required. For PEM, set `Certificate:Path` to the certificate chain file with the server certificate first, and set `Certificate:KeyPath` to the private key file. Set `Password` if the PEM key is encrypted. Paths can be absolute or relative to the content root. The PFX, private key, and any password are secrets. Mount certificate files read-only and supply passwords from your deployment's secret store. See [Kestrel endpoint configuration](https://learn.microsoft.com/en-us/aspnet/core/fundamentals/servers/kestrel/endpoints?view=aspnetcore-10.0).

### Require client certificates

Set `Kestrel:Endpoints:Https:ClientCertificateMode` to `RequireCertificate`. This requires a valid client certificate during the TLS handshake for every route on that listener, including discovery, authorization, and callbacks. The default `NoCertificate` provides server-only TLS.

| Setting | Type and default | Behavior |
| --- | --- | --- |
| `Kestrel:ClientCertificateTrust:RootPath` | Optional path, unset by default | Loads a PEM root CA certificate at startup. Only chains anchored at this CA are accepted. When omitted, Kestrel uses the operating system's trust store. Clients should send any required intermediate certificates. |
| `Kestrel:ClientCertificateTrust:CheckRevocation` | Optional boolean, `false` | Set to `true` to check client certificate revocation online. Issue certificates with reachable revocation information before enabling it. |

These trust settings apply to listeners that request client certificates. A relative CA path resolves against the content root. The public CA certificate contains no private key. Restart the bridge after replacing the client CA or changing its revocation policy. Kestrel settings use the [configuration precedence in the project README](../../README.md#configuration). Environment variables use `__` between key segments.

Run the following with `./tls/server.pfx` and `./tls/client-ca.pem` mounted read-only. Supply `SigningKey` and the PFX password through the host environment. To serve regular HTTPS, omit the client certificate mode and CA settings.

```bash
docker run -d --name oidc-bridge -p 443:8443 \
  --mount type=bind,source="$(pwd)/tls",target=/tls,readonly \
  -e BaseUrl=https://auth.example.com \
  -e SigningKey \
  -e Kestrel__Endpoints__Https__Url=https://0.0.0.0:8443 \
  -e Kestrel__Endpoints__Https__Certificate__Path=/tls/server.pfx \
  -e Kestrel__Endpoints__Https__Certificate__Password \
  -e Kestrel__Endpoints__Https__ClientCertificateMode=RequireCertificate \
  -e Kestrel__ClientCertificateTrust__RootPath=/tls/client-ca.pem \
  ghcr.io/xmmshp/oidc-bridge:latest
```

Verify discovery from a client that trusts the server CA. The same request without a client certificate should fail at the handshake when using `RequireCertificate`.

```bash
curl --cert client.pem --key client.key \
  https://auth.example.com/dingtalk/.well-known/openid-configuration
```

For public browser sign-in, a reverse proxy can serve regular HTTPS to browsers and present its own client certificate over mTLS to the bridge. If the bridge listener is the security boundary, expose its mTLS port only to authorized peers and leave plaintext or server-only listeners off. Client certificates authenticate the TLS peer. OIDC token requests still use the registered platform credentials and existing OIDC validation.
